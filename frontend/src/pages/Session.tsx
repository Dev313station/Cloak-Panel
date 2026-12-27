import { useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Play, Square, Timer } from 'lucide-react'
import { api } from '../api'
import type { BrowsersPayload, SessionInfo, TraceVerify } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner, Warn } from '../components/Cards'
import { CodeBlock, CopyButton } from '../components/Commands'
import { VerifySummary } from '../components/VerifySummary'
import { fmtRelative } from '../lib/format'
import { useT } from '../i18n'

interface SessionPayload {
  session: SessionInfo
}

interface StopResult {
  ok: boolean
  detail?: string
  verify?: TraceVerify
}

export function SessionPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [browser, setBrowser] = useState('')
  const [sizeMb, setSizeMb] = useState(512)
  const [firejail, setFirejail] = useState(true)
  const [resetSwap, setResetSwap] = useState(false)
  const [trim, setTrim] = useState(false)
  const [stopped, setStopped] = useState<StopResult | null>(null)

  const q = useQuery({
    queryKey: ['session', lang],
    queryFn: () => api<SessionPayload>('/api/session'),
    refetchInterval: 5000,
  })
  const browsers = useQuery({
    queryKey: ['browsers', lang],
    queryFn: () => api<BrowsersPayload>('/api/browsers'),
    staleTime: 60_000,
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['session'] })
    qc.invalidateQueries({ queryKey: ['overview'] })
  }

  const start = useMutation({
    mutationFn: () => api<{ ok: boolean; session: SessionInfo; browser_command?: string | null }>('/api/session/start', {
      method: 'POST',
      body: JSON.stringify({ browser: browser || null, size_mb: sizeMb, firejail }),
    }),
    onSuccess: (res) => {
      setStopped(null)
      setMsg({ ok: true, text: t('تم بدء الجلسة {id}', { id: res.session.id ?? '—' }) })
      refresh()
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const stop = useMutation({
    mutationFn: () => api<StopResult>('/api/session/stop', {
      method: 'POST',
      body: JSON.stringify({ reset_swap: resetSwap, trim }),
    }),
    onSuccess: (res) => {
      setStopped(res)
      setMsg({ ok: res.ok, text: t('تم إيقاف الجلسة') })
      refresh()
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب الجلسة')} />
  const s = q.data.session
  const sInstalled = (browsers.data?.browsers ?? []).filter((b) => b.installed)
  const busy = start.isPending || stop.isPending

  const doStop = () => {
    if (window.confirm(t('إيقاف الجلسة؟ ستُفصل مساحة tmpfs وتُمحى.'))) stop.mutate()
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}

      <Panel
        title={t('الجلسة الحالية')}
        hint={t('مساحة tmpfs مؤقتة وتنظيف كامل')}
        action={<Timer className="h-4 w-4 text-lime-300" />}
      >
        {!s.active ? (
          <p className="text-xs text-slate-500">{t('لا توجد جلسة نشطة')}</p>
        ) : (
          <>
            <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
              <Meta label={t('المعرّف')} value={<span dir="ltr" className="font-mono text-lime-200">{s.id ?? '—'}</span>} />
              <Meta label={t('بدأت')} value={fmtRelative(s.started_at ?? null)} />
              <Meta label={t('الحجم (MB)')} value={String(s.size_mb ?? '—')} />
              <Meta label={t('مجلد العزل')} value={<span dir="ltr" className="break-all font-mono text-[11px]">{s.workdir ?? '—'}</span>} />
            </dl>
            {s.command && (
              <div className="mt-3">
                <p className="mb-1 text-[11px] text-slate-500">{t('أمر المتصفح')}</p>
                <CodeBlock text={s.command} />
                <div className="mt-1.5"><CopyButton text={s.command} /></div>
              </div>
            )}
            <div className="mt-4 space-y-2 rounded-xl border border-slate-800 bg-black/40 p-3 text-xs">
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={resetSwap} onChange={(e) => setResetSwap(e.target.checked)} className="accent-lime-500" />
                {t('إعادة ضبط swap عند الإيقاف')}
              </label>
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={trim} onChange={(e) => setTrim(e.target.checked)} className="accent-lime-500" />
                {t('تقليم القرص عند الإيقاف')}
              </label>
            </div>
            <button
              disabled={busy}
              onClick={doStop}
              className="mt-4 flex items-center gap-1.5 rounded-lg border border-amber-500/30 px-3 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/15 disabled:opacity-40"
            >
              <Square className="h-3.5 w-3.5" /> {t('إيقاف الجلسة')}
            </button>
          </>
        )}
      </Panel>

      {!s.active && (
        <Panel title={t('بدء جلسة')} hint={t('جلسة بلا أثر')}>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="flex flex-col gap-1 text-[11px] text-slate-500">
              {t('المتصفح (اختياري)')}
              <select
                value={browser}
                onChange={(e) => setBrowser(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950/70 px-2 py-2 text-xs text-slate-200 outline-none focus:border-lime-500/60"
              >
                <option value="">{t('بدون متصفح')}</option>
                {sInstalled.map((b) => (
                  <option key={b.id} value={b.id}>{b.label}</option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-[11px] text-slate-500">
              {t('الحجم (MB)')}
              <input
                dir="ltr"
                type="number"
                min={64}
                max={4096}
                value={sizeMb}
                onChange={(e) => setSizeMb(Number(e.target.value) || 512)}
                className="rounded-lg border border-slate-700 bg-slate-950/70 px-2 py-2 text-left font-mono text-xs text-slate-200 outline-none focus:border-lime-500/60"
              />
            </label>
            <label className="flex items-end gap-2 pb-2 text-xs text-slate-300">
              <input type="checkbox" checked={firejail} onChange={(e) => setFirejail(e.target.checked)} className="accent-lime-500" />
              {t('تشغيل داخل firejail')}
            </label>
          </div>
          <button
            disabled={busy}
            onClick={() => start.mutate()}
            className="mt-4 flex items-center gap-1.5 rounded-lg border border-emerald-500/30 px-3 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5" /> {t('بدء الجلسة')}
          </button>
        </Panel>
      )}

      {stopped?.verify && (
        <Panel title={t('التحقق بعد المحو')}>
          <VerifySummary verify={stopped.verify} />
        </Panel>
      )}

      {stopped && !stopped.ok && stopped.detail && <Warn>{stopped.detail}</Warn>}

      <Hint>{t('مساحة العمل tmpfs في الذاكرة فقط وتُمحى عند الإيقاف؛ الجلسة لا تمسح بقية آثار النظام — استخدم «محو الأثر» لذلك.')}</Hint>
    </div>
  )
}

function Meta({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
      <dt className="text-[11px] text-slate-500">{label}</dt>
      <dd className="mt-1 break-all text-slate-200">{value}</dd>
    </div>
  )
}
