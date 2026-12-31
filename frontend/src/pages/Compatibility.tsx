import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Check, Layers, Play, RefreshCw, Wrench, X } from 'lucide-react'
import { api } from '../api'
import type { ActiveConflict, CompatLayer, CompatibilityPayload, CompatState } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner } from '../components/Cards'
import { SEVERITY_KEY, SEVERITY_TONE } from '../lib/labels'
import { useT } from '../i18n'

const STATE_KEY: Record<CompatState, string> = {
  active: 'نشط',
  inactive: 'غير نشط',
  ready: 'جاهز',
  unavailable: 'غير متاح',
}

const STATE_TONE: Record<CompatState, string> = {
  active: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  ready: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  inactive: 'border-slate-600/50 bg-slate-500/10 text-slate-300',
  unavailable: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
}

export function CompatibilityPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [pending, setPending] = useState<string | null>(null)

  const q = useQuery({
    queryKey: ['compatibility', lang],
    queryFn: () => api<CompatibilityPayload>('/api/compatibility'),
    refetchInterval: 10_000,
  })

  const runAction = useMutation({
    mutationFn: (c: ActiveConflict) =>
      api<{ ok: boolean }>(c.action!.path, { method: c.action!.method || 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      setMsg({ ok: true, text: t('تم تنفيذ الإجراء') })
      for (const key of ['compatibility', 'advisor', 'notifications', 'overview', 'services',
        'wireguard', 'anonymity', 'dns', 'opsec']) {
        qc.invalidateQueries({ queryKey: [key] })
      }
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
    onSettled: () => setPending(null),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب البيانات')} />

  const d = q.data
  const layers = d.layers
  const byId = new Map<string, CompatLayer>(layers.map((l) => [l.id, l]))
  const names = (ids: string[]) => ids.map((id) => byId.get(id)?.label ?? id).join(' · ')

  const act = (c: ActiveConflict) => {
    if (!c.action) return
    if (!window.confirm(c.action.confirm || `${c.action.label}?`)) return
    setPending(c.id)
    runAction.mutate(c)
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}

      <Panel
        title={t('تعارضات نشطة الآن')}
        action={
          <button
            type="button"
            onClick={() => q.refetch()}
            className="flex items-center gap-1.5 rounded-lg border border-lime-500/30 bg-lime-500/10 px-2.5 py-1.5 text-xs font-semibold text-lime-200 hover:bg-lime-500/20"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${q.isFetching ? 'animate-spin' : ''}`} /> {t('أعد الفحص الآن')}
          </button>
        }
      >
        {d.active_conflicts.length === 0 ? (
          <p className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs leading-6 text-emerald-200">
            {t('لا تعارضات نشطة — الطبقات النشطة متوافقة')}
          </p>
        ) : (
          <ul className="space-y-2">
            {d.active_conflicts.map((c) => (
              <li key={c.id} className="rounded-xl border border-rose-500/30 bg-rose-500/[0.06] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-100">{c.title}</span>
                  <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${SEVERITY_TONE[c.severity] ?? SEVERITY_TONE.info}`}>
                    {t(SEVERITY_KEY[c.severity] ?? 'معلومات')}
                  </span>
                </div>
                <p className="mt-1 text-xs leading-6 text-slate-400">{c.detail}</p>
                {c.fix && (
                  <p className="mt-2 flex items-start gap-1.5 rounded-lg border border-lime-500/20 bg-lime-500/[0.04] p-2.5 text-[11px] leading-6 text-lime-100">
                    <Wrench className="mt-1 h-3.5 w-3.5 shrink-0 text-lime-300" />
                    <span><b>{t('تلميح الإصلاح')}:</b> {c.fix}</span>
                  </p>
                )}
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  {c.page && c.page !== '/' && (
                    <Link to={c.page} className="rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] font-semibold text-slate-300 hover:bg-slate-800/60">
                      {t('عرض الصفحة')} ←
                    </Link>
                  )}
                  {c.action && (
                    <button
                      type="button"
                      disabled={pending === c.id}
                      onClick={() => act(c)}
                      className="flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40"
                    >
                      <Play className="h-3 w-3" /> {c.action.label}
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {layers.map((l) => (
          <article key={l.id} className="rounded-xl border border-neutral-800/80 bg-[#0b0d08]/85 p-4">
            <div className="flex items-start justify-between gap-2">
              <h3 className="text-sm font-bold text-slate-100">{l.label}</h3>
              <span className={`inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${STATE_TONE[l.state] ?? STATE_TONE.unavailable}`}>
                ● {t(STATE_KEY[l.state] ?? 'غير معروف')}
              </span>
            </div>
            <p className="mt-2 text-xs leading-6 text-slate-400">{l.summary}</p>
            <p className="mt-2 rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-1.5 text-[11px] text-slate-300" dir="auto">
              {l.detail}
            </p>
            <p className="mt-2 text-[11px] leading-6 text-slate-500">
              <b className="text-slate-400">{t('كيف تعمل')}:</b> {l.tip}
            </p>
            <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
              {l.compatible_with.length > 0 && (
                <span className="rounded-full border border-emerald-500/25 bg-emerald-500/[0.06] px-2 py-0.5 text-emerald-200/90">
                  {t('متوافق مع: {names}', { names: names(l.compatible_with) })}
                </span>
              )}
              {l.conflicts_with.length > 0 && (
                <span className="rounded-full border border-rose-500/30 bg-rose-500/[0.08] px-2 py-0.5 text-rose-200">
                  {t('يتعارض مع: {names}', { names: names(l.conflicts_with) })}
                </span>
              )}
            </div>
            <Link
              to={l.page}
              className="mt-3 inline-flex rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] font-semibold text-slate-300 hover:bg-slate-800/60"
            >
              {t('عرض الصفحة')} ←
            </Link>
          </article>
        ))}
      </div>

      <Panel title={t('مصفوفة التوافق')} action={<Layers className="h-4 w-4 text-lime-300" />}>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[620px] border-collapse text-[11px]">
            <thead>
              <tr>
                <th className="p-1.5 text-start text-slate-500">{t('الطبقة')}</th>
                {layers.map((c) => (
                  <th key={c.id} className="p-1.5 font-semibold text-slate-400">{c.label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {layers.map((row) => (
                <tr key={row.id} className="border-t border-slate-800/70">
                  <th className="p-1.5 text-start font-semibold text-slate-300">{row.label}</th>
                  {layers.map((col) => {
                    if (row.id === col.id) {
                      return <td key={col.id} className="p-1.5 text-center text-slate-600">—</td>
                    }
                    const conflict = row.conflicts_with.includes(col.id)
                    return (
                      <td key={col.id} className="p-1.5 text-center">
                        {conflict ? (
                          <span title={t('✗ متعارض')} className="inline-flex items-center rounded-full border border-rose-500/30 bg-rose-500/10 p-0.5 text-rose-300">
                            <X className="h-3.5 w-3.5" />
                          </span>
                        ) : (
                          <span title={t('✓ متوافق')} className="inline-flex items-center rounded-full border border-emerald-500/25 bg-emerald-500/[0.06] p-0.5 text-emerald-300">
                            <Check className="h-3.5 w-3.5" />
                          </span>
                        )}
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Hint>
        {t('اختر طبقة خروج واحدة (WireGuard أو Tor)؛ بقية الطبقات متوافقة معها — الأزواج المتعارضة بالأحمر في المصفوفة.')}
      </Hint>
    </div>
  )
}
