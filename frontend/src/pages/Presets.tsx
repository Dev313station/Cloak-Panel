import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Play, PowerOff, RefreshCw, ShieldCheck, Sparkles } from 'lucide-react'
import { api, ApiError } from '../api'
import type {
  PresetActionResponse, PresetItem, PresetRollbackResult, PresetsPayload, PresetStatus,
  PresetStepResult,
} from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner, Warn } from '../components/Cards'
import { useT } from '../i18n'

const STATUS_KEY: Record<PresetStatus, string> = {
  active: 'نشط',
  partial: 'جزئي',
  ready: 'جاهز',
  blocked: 'محجوب',
}

const STATUS_TONE: Record<PresetStatus, string> = {
  active: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  partial: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  ready: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  blocked: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
}

interface LastOp {
  label: string
  ok: boolean
  steps: PresetStepResult[]
  rollback?: PresetRollbackResult[]
}

export function PresetsPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [acting, setActing] = useState<string | null>(null)
  const [checking, setChecking] = useState<string | null>(null)
  const [lastOp, setLastOp] = useState<LastOp | null>(null)
  const [wgSel, setWgSel] = useState('')

  const q = useQuery({
    queryKey: ['presets', lang],
    queryFn: () => api<PresetsPayload>('/api/presets'),
    refetchInterval: 10_000,
  })

  const invalidate = () => {
    for (const key of ['presets', 'compatibility', 'advisor', 'notifications', 'overview',
      'services', 'wireguard', 'anonymity', 'dns', 'opsec', 'session']) {
      qc.invalidateQueries({ queryKey: [key] })
    }
  }

  const applyMut = useMutation({
    mutationFn: (arg: { id: string; name?: string }) =>
      api<PresetActionResponse>(`/api/presets/${arg.id}/apply`, {
        method: 'POST',
        body: JSON.stringify(arg.name ? { name: arg.name } : {}),
      }),
    onSuccess: (res, arg) => {
      const label = q.data?.presets.find((p) => p.id === arg.id)?.label ?? arg.id
      setLastOp({ label, ok: true, steps: res.steps ?? [], rollback: res.rollback })
      setMsg({
        ok: true,
        text: res.already_active ? t('النمط نشط بالفعل') : t('تم تطبيق النمط'),
      })
      invalidate()
    },
    onError: (e, arg) => onActionError(e, arg.id),
    onSettled: () => setActing(null),
  })

  const stopMut = useMutation({
    mutationFn: (arg: { id: string }) =>
      api<PresetActionResponse>(`/api/presets/${arg.id}/stop`, { method: 'POST' }),
    onSuccess: (res, arg) => {
      const label = q.data?.presets.find((p) => p.id === arg.id)?.label ?? arg.id
      setLastOp({ label, ok: true, steps: res.steps ?? [], rollback: res.rollback })
      setMsg({ ok: true, text: t('تم إيقاف طبقات النمط') })
      invalidate()
    },
    onError: (e, arg) => onActionError(e, arg.id),
    onSettled: () => setActing(null),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) {
    return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب البيانات')} />
  }

  const d = q.data
  const current = d.presets.find((p) => p.id === d.current) ?? null

  function onActionError(e: unknown, id: string) {
    const label = d.presets.find((p) => p.id === id)?.label ?? id
    if (e instanceof ApiError) {
      const body = e.body as Partial<PresetActionResponse> | undefined
      if (body && Array.isArray(body.steps)) {
        setLastOp({ label, ok: false, steps: body.steps, rollback: body.rollback })
      }
      setMsg({ ok: false, text: e.message || t('خطأ') })
      return
    }
    setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') })
  }
  const chosenConfig = (p: PresetItem) => {
    if (wgSel && d.wireguard_configs.includes(wgSel)) return wgSel
    return p.plan.wireguard_config ?? d.wireguard_configs[0] ?? ''
  }

  const doApply = (p: PresetItem) => {
    const stopNames = p.plan.stop.map((s) => s.label).join(' · ')
    const startNames = p.plan.start.map((s) => s.label).join(' · ')
    const lines: string[] = [t('يُطبَّق على الجهاز بالكامل — أكمل؟')]
    if (p.id === 'tunnel' && d.wireguard_configs.length > 1) {
      lines.push(`${t('إعداد WireGuard')}: ${chosenConfig(p)}`)
    }
    if (stopNames) lines.push(t('سيُوقف أولاً: {names}', { names: stopNames }))
    if (startNames) lines.push(t('سيُشغّل: {names}', { names: startNames }))
    for (const w of p.plan.warnings) lines.push(`⚠ ${w}`)
    if (!window.confirm(lines.join('\n'))) return
    setActing(`${p.id}:apply`)
    applyMut.mutate({
      id: p.id,
      name: p.id === 'tunnel' ? chosenConfig(p) || undefined : undefined,
    })
  }

  const doStop = (p: PresetItem) => {
    if (!window.confirm(t('إيقاف طبقات النمط «{name}»؟', { name: p.label }))) return
    setActing(`${p.id}:stop`)
    stopMut.mutate({ id: p.id })
  }

  const doCheck = async (p: PresetItem) => {
    setChecking(p.id)
    try {
      const res = await q.refetch()
      if (res.isError || res.error || !res.data) {
        setMsg({ ok: false, text: t('تعذّر الفحص') })
        return
      }
      const fresh = res.data.presets.find((x) => x.id === p.id) ?? p
      const activeNames = fresh.layers.filter((l) => l.active).map((l) => l.label)
      let text = t('فحص «{name}»: {status} — النشط: {layers}', {
        name: fresh.label,
        status: t(STATUS_KEY[fresh.status]),
        layers: activeNames.join(' · ') || t('لا شيء'),
      })
      if (fresh.reason) text = `${text} — ${fresh.reason}`
      setMsg({ ok: fresh.status !== 'blocked', text })
    } catch (e) {
      setMsg({ ok: false, text: t('تعذّر الفحص') })
    } finally {
      setChecking(null)
    }
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}

      <Warn>
        {t('هذه الأنماط تُطبَّق على الجهاز بالكامل، وليس على بيئة المختبر فقط. أوقف كل الطبقات يدوياً قبل العمل على المختبرات.')}
      </Warn>

      <Panel
        title={t('الوضع الفعّال الآن')}
        action={
          <button
            type="button"
            onClick={() => q.refetch()}
            className="flex items-center gap-1.5 rounded-lg border border-lime-500/30 bg-lime-500/10 px-2.5 py-1.5 text-xs font-semibold text-lime-200 hover:bg-lime-500/20"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${q.isFetching ? 'animate-spin' : ''}`} /> {t('فحص')}
          </button>
        }
      >
        {current ? (
          <p className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs leading-6 text-emerald-200">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span><b>{current.label}</b> — {t('نشط')}</span>
          </p>
        ) : (
          <p className="rounded-xl border border-slate-800 bg-slate-950/40 p-3 text-xs leading-6 text-slate-400">
            {t('لا يوجد نمط مكتمل نشط الآن')}
          </p>
        )}
      </Panel>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {d.presets.map((p) => {
          const busy = acting !== null || applyMut.isPending || stopMut.isPending
          const isChecking = checking === p.id
          const canStop = p.status === 'active' || p.status === 'partial'
          return (
            <article key={p.id} className="rounded-xl border border-neutral-800/80 bg-[#0b0d08]/85 p-4">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-2">
                  <Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-lime-300" />
                  <div>
                    <h3 className="text-sm font-bold text-slate-100">{p.label}</h3>
                    <p className="mt-1 text-xs leading-6 text-slate-400">{p.desc}</p>
                  </div>
                </div>
                <span
                  title={p.reason || undefined}
                  className={`inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${STATUS_TONE[p.status] ?? STATUS_TONE.blocked}`}
                >
                  ● {t(STATUS_KEY[p.status] ?? 'غير معروف')}
                </span>
              </div>

              {p.reason && (
                <p className="mt-2 rounded-lg border border-rose-500/30 bg-rose-500/[0.06] px-2.5 py-1.5 text-[11px] text-rose-200">
                  {p.reason}
                </p>
              )}

              <div className="mt-3 flex flex-wrap gap-1.5 text-[11px]">
                {p.layers.map((l) => (
                  <span
                    key={l.id}
                    title={!l.available ? t('غير متاح') : l.optional ? t('اختياري') : undefined}
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 ${
                      l.active
                        ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
                        : l.available
                          ? 'border-slate-700 bg-slate-900/60 text-slate-300'
                          : 'border-slate-800 bg-slate-950/60 text-slate-500'
                    }`}
                  >
                    <span className={`inline-block h-1.5 w-1.5 rounded-full ${l.active ? 'bg-emerald-400' : 'bg-slate-600'}`} />
                    {l.label}
                    {l.optional && <span className="text-slate-500">({t('اختياري')})</span>}
                  </span>
                ))}
              </div>

              {p.companions.length > 0 && (
                <p className="mt-2 text-[11px] leading-6 text-slate-500">
                  <b className="text-slate-400">{t('مرافقون')}:</b>{' '}
                  {p.companions.map((c) => c.label).join(' · ')}
                  <span className="ms-1 text-slate-600">— {t('اختياري')}</span>
                </p>
              )}

              {p.id === 'tunnel' && d.wireguard_configs.length > 1 && (
                <label className="mt-3 flex items-center justify-between gap-2 text-[11px] text-slate-400">
                  <span>{t('إعداد WireGuard')}</span>
                  <select
                    value={chosenConfig(p)}
                    onChange={(e) => setWgSel(e.target.value)}
                    dir="ltr"
                    className="rounded-lg border border-slate-700 bg-slate-950/60 px-2 py-1 font-mono text-[11px] text-slate-200"
                  >
                    {d.wireguard_configs.map((name) => (
                      <option key={name} value={name}>{name}</option>
                    ))}
                  </select>
                </label>
              )}

              {p.plan.warnings.length > 0 && (
                <ul className="mt-3 space-y-1">
                  {p.plan.warnings.map((w, i) => (
                    <li key={i} className="rounded-lg border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-1.5 text-[11px] leading-6 text-amber-100">
                      ⚠ {w}
                    </li>
                  ))}
                </ul>
              )}

              <details className="mt-3 rounded-lg border border-slate-800 bg-slate-950/40 px-2.5 py-1.5 text-[11px] text-slate-300">
                <summary className="cursor-pointer select-none font-semibold text-slate-400">
                  {t('الإيجابيات والسلبيات')}
                </summary>
                <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <ul className="space-y-1">
                    {p.pros.map((x, i) => (
                      <li key={i} className="text-emerald-200/90">+ {x}</li>
                    ))}
                  </ul>
                  <ul className="space-y-1">
                    {p.cons.map((x, i) => (
                      <li key={i} className="text-rose-200/90">− {x}</li>
                    ))}
                  </ul>
                </div>
              </details>

              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy || !p.can_apply}
                  onClick={() => doApply(p)}
                  title={p.reason || t('تشغيل النمط')}
                  className="flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40"
                >
                  <Play className="h-3 w-3" /> {t('تشغيل')}
                </button>
                <button
                  type="button"
                  disabled={busy || !canStop}
                  onClick={() => doStop(p)}
                  className="flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] font-semibold text-amber-200 hover:bg-amber-500/15 disabled:opacity-40"
                >
                  <PowerOff className="h-3 w-3" /> {t('إيقاف')}
                </button>
                <button
                  type="button"
                  disabled={isChecking}
                  onClick={() => doCheck(p)}
                  className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-[11px] font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40"
                >
                  <RefreshCw className={`h-3 w-3 ${isChecking ? 'animate-spin' : ''}`} /> {t('فحص')}
                </button>
                {acting === `${p.id}:apply` || acting === `${p.id}:stop` ? (
                  <span className="self-center text-[11px] text-slate-500">{t('جارٍ التنفيذ…')}</span>
                ) : null}
              </div>
            </article>
          )
        })}
      </div>

      {lastOp && (
        <Panel
          title={t('نتيجة آخر عملية')}
          hint={lastOp.label}
          action={<span className={lastOp.ok ? 'text-emerald-300' : 'text-rose-300'}>{lastOp.ok ? t('تم') : t('فشل')}</span>}
        >
          {lastOp.steps.length === 0 ? (
            <p className="text-[11px] text-slate-500">{t('لا شيء')}</p>
          ) : (
            <ol className="space-y-1 text-[11px]">
              {lastOp.steps.map((s, i) => (
                <li
                  key={i}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 ${
                    s.ok ? 'border-emerald-500/25 bg-emerald-500/[0.05] text-emerald-100' : 'border-rose-500/30 bg-rose-500/[0.06] text-rose-100'
                  }`}
                >
                  <span className="font-semibold">
                    {s.ok ? '✓' : '✗'} {s.label}
                    <span dir="ltr" className="ms-2 font-mono text-[10px] text-slate-500">{s.action}</span>
                  </span>
                  {s.detail && <span className="max-w-full break-all text-[10px] text-slate-400">{s.detail}</span>}
                </li>
              ))}
            </ol>
          )}
          {lastOp.rollback && lastOp.rollback.length > 0 && (
            <div className="mt-2 rounded-lg border border-amber-500/30 bg-amber-500/[0.06] p-2.5 text-[11px] text-amber-100">
              {t('تراجع')}:{' '}
              {lastOp.rollback.map((r, i) => (
                <span key={i} className="ms-1 font-mono" dir="ltr">
                  {r.ok ? t('نجح') : t('فشل')}{r.detail ? ` (${r.detail})` : ''}
                </span>
              ))}
            </div>
          )}
        </Panel>
      )}

      <Hint>
        {t('تشغيل أي نمط يوقف أولاً الطبقات المتعارضة معه تلقائياً، ثم يطبّق طبقاته بالترتيب. الإيقاف يعطّل طبقات النمط فقط.')}
      </Hint>
    </div>
  )
}
