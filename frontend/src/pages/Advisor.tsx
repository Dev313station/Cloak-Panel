import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { BellRing, Bot, Play, RefreshCw, Wrench } from 'lucide-react'
import { api } from '../api'
import type { AdvisorNotice, AdvisorPayload, NoticeSeverity } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner } from '../components/Cards'
import { fmtRelative } from '../lib/format'
import { LEVEL_KEY, LEVEL_TONE, SEVERITY_KEY, SEVERITY_TONE, VERDICT_KEY, VERDICT_TONE } from '../lib/labels'
import { useT } from '../i18n'

const SEV_ORDER: NoticeSeverity[] = ['critical', 'high', 'medium', 'info']

export function AdvisorPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [pending, setPending] = useState<string | null>(null)

  const q = useQuery({
    queryKey: ['advisor', lang],
    queryFn: () => api<AdvisorPayload>('/api/advisor'),
    refetchInterval: 15_000,
  })

  const runAction = useMutation({
    mutationFn: (n: AdvisorNotice) =>
      api<{ ok: boolean }>(n.action!.path, { method: n.action!.method || 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      setMsg({ ok: true, text: t('تم تنفيذ الإجراء') })
      for (const key of ['advisor', 'notifications', 'overview', 'services', 'wireguard', 'anonymity', 'opsec']) {
        qc.invalidateQueries({ queryKey: [key] })
      }
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
    onSettled: () => setPending(null),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب البيانات')} />

  const d = q.data
  const levelClass = LEVEL_TONE[d.level] ?? 'text-slate-200'

  const act = (n: AdvisorNotice) => {
    if (!n.action) return
    if (!window.confirm(n.action.confirm || `${n.action.label}?`)) return
    setPending(n.id)
    runAction.mutate(n)
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}

      <Panel
        title={t('المساعد الذكي')}
        hint={t('ملاحظات وإجراءات مقترحة من حالة اللوحة')}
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
        <div className="flex flex-wrap items-center gap-3">
          <span className={`inline-flex items-center rounded-full border px-3 py-1 text-sm font-bold ${VERDICT_TONE[d.verdict] ?? VERDICT_TONE.exposed}`}>
            {t(VERDICT_KEY[d.verdict] ?? 'مكشوف الآن')}
          </span>
          <span className={`text-2xl font-black tabular-nums ${levelClass}`}>{d.score}<span className="text-sm text-slate-500">/100</span></span>
          <span className={`text-xs font-semibold ${levelClass}`}>
            {t('درجة الكشف: {score}/100 — {level}', { score: d.score, level: t(LEVEL_KEY[d.level] ?? 'مكشوف') })}
          </span>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px]">
          {SEV_ORDER.map((sev) => (
            <span key={sev} className={`rounded-full border px-2.5 py-0.5 font-semibold ${SEVERITY_TONE[sev]}`}>
              {t(SEVERITY_KEY[sev])}: {d.counts[sev] ?? 0}
            </span>
          ))}
          <span className="text-slate-500">· {t('آخر فحص: {rel}', { rel: fmtRelative(q.dataUpdatedAt ? new Date(q.dataUpdatedAt).toISOString() : d.time) })}</span>
        </div>
      </Panel>

      <Panel
        title={t('الإشعارات')}
        hint={t('يُحدَّث كل 15 ثانية مع حالة اللوحة')}
        action={<Bot className="h-4 w-4 text-lime-300" />}
      >
        {d.notices.length === 0 ? (
          <p className="text-xs text-slate-500">{t('لا توجد ملاحظات — كل الفحوصات سليمة')}</p>
        ) : (
          <ul className="space-y-2">
            {d.notices.map((n) => (
              <li key={n.id} className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-100">{n.title}</span>
                  <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${SEVERITY_TONE[n.severity] ?? SEVERITY_TONE.info}`}>
                    {t(SEVERITY_KEY[n.severity] ?? 'معلومات')}
                  </span>
                </div>
                <p className="mt-1 text-xs leading-6 text-slate-400">{n.detail}</p>
                {n.fix && (
                  <p className="mt-2 flex items-start gap-1.5 rounded-lg border border-lime-500/20 bg-lime-500/[0.04] p-2.5 text-[11px] leading-6 text-lime-100">
                    <Wrench className="mt-1 h-3.5 w-3.5 shrink-0 text-lime-300" />
                    <span><b>{t('تلميح الإصلاح')}:</b> {n.fix}</span>
                  </p>
                )}
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  {n.page && n.page !== '/' && (
                    <Link to={n.page} className="rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] font-semibold text-slate-300 hover:bg-slate-800/60">
                      {t('عرض الصفحة')} ←
                    </Link>
                  )}
                  {n.action && (
                    <button
                      type="button"
                      disabled={pending === n.id}
                      onClick={() => act(n)}
                      className="flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40"
                    >
                      <Play className="h-3 w-3" /> {n.action.label}
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel title={t('تنبيهات سطح المكتب')} action={<BellRing className="h-4 w-4 text-lime-300" />}>
        <p className="text-xs leading-6 text-slate-400">
          {t('تُرسل التنبيهات الحرجة والمرتفعة إلى سطح المكتب كل دقيقة عبر notify-send')}
        </p>
      </Panel>

      <Hint>{t('الإجراءات المقترحة آمنة وتُنفَّذ بنقرة بعد تأكيد')}</Hint>
    </div>
  )
}
