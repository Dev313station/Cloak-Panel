import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Eye, Globe2, RefreshCw } from 'lucide-react'
import { api } from '../api'
import type { OnlineCheck, OpsecPayload } from '../types'
import { BandBadge, CheckBadge } from '../components/Badges'
import { ErrorBox, Hint, KeyValue, Panel, Spinner, Warn } from '../components/Cards'
import { useT } from '../i18n'

export function ExposurePage() {
  const { t, lang } = useT()
  const [online, setOnline] = useState<OnlineCheck | null>(null)
  const [onlineErr, setOnlineErr] = useState('')

  const q = useQuery({
    queryKey: ['opsec', lang],
    queryFn: () => api<OpsecPayload>('/api/opsec'),
    refetchInterval: 10_000,
  })

  const check = useMutation({
    mutationFn: () => api<OnlineCheck>('/api/opsec/online', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: (data) => {
      setOnlineErr('')
      setOnline(data)
    },
    onError: (e) => {
      setOnline(null)
      setOnlineErr(e instanceof Error ? e.message : t('تعذّر الفحص الخارجي'))
    },
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب فحوصات التعرّض')} />

  const d = q.data
  const totalWeight = d.checks.reduce((a, c) => a + c.weight, 0)
  const bandClass = d.band === 'good' ? 'text-emerald-300' : d.band === 'warn' ? 'text-amber-300' : 'text-rose-300'

  return (
    <div className="space-y-4">
      <Panel
        title={t('هل تم كشفي؟')}
        hint={t('فحوصات التعرّض وفحص IP الخارجي')}
        action={<Eye className="h-4 w-4 text-lime-300" />}
      >
        <div className="flex flex-wrap items-center gap-3">
          <p className={`text-4xl font-black tabular-nums ${bandClass}`}>{d.score}</p>
          <BandBadge band={d.band} />
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-400">
            {t('إجمالي الوزن: {n}', { n: totalWeight })}
          </span>
        </div>
        <div className="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
          <div
            className={`h-full rounded-full ${d.score >= 80 ? 'bg-emerald-400' : d.score >= 50 ? 'bg-amber-400' : 'bg-rose-400'}`}
            style={{ width: `${Math.min(100, d.score)}%` }}
          />
        </div>
      </Panel>

      <Panel title={t('الفحوصات')} hint={t('لا فحوصات')}>
        {d.checks.length === 0 ? (
          <p className="text-xs text-slate-500">{t('لا فحوصات')}</p>
        ) : (
          <ul className="space-y-2">
            {d.checks.map((c) => (
              <li key={c.id} className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-100">{c.title}</span>
                  <span className="flex items-center gap-2">
                    <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2 py-0.5 text-[10px] text-slate-500">{t('وزن {n}', { n: c.weight })}</span>
                    <CheckBadge status={c.status} />
                  </span>
                </div>
                <p className="mt-1 text-xs leading-6 text-slate-400">{c.detail}</p>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel
        title={t('فحص الاتصال الخارجي (ipinfo.io)')}
        hint={t('يرسل طلب HTTPS إلى ipinfo.io ليعرض IP الظاهر للخارج فقط عند طلبك.')}
        action={
          <button
            disabled={check.isPending}
            onClick={() => check.mutate()}
            className="flex items-center gap-1.5 rounded-lg border border-lime-500/30 bg-lime-500/10 px-3 py-1.5 text-xs font-semibold text-lime-200 hover:bg-lime-500/20 disabled:opacity-40"
          >
            {check.isPending ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Globe2 className="h-3.5 w-3.5" />}
            {check.isPending ? t('جارٍ الفحص…') : t('افحص الآن')}
          </button>
        }
      >
        {onlineErr && <ErrorBox message={`${t('تعذّر الفحص الخارجي')}: ${onlineErr}`} />}
        {online && (
          <dl className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
            <KeyValue label={t('عنوان IP الظاهر')} value={<span dir="ltr" className="font-mono text-lime-200">{online.ip}</span>} />
            <KeyValue label={t('المدينة')} value={online.city || '—'} />
            <KeyValue label={t('الدولة')} value={online.country || '—'} />
            <KeyValue label={t('المزوّد')} value={<span dir="ltr">{online.org || '—'}</span>} />
          </dl>
        )}
        {!online && !onlineErr && <Warn>{t('الفحص الخارجي يكشف IP الحقيقي لجهازك — إن لم تكن طبقة الإخفاء نشطة فسيظهر عنوان مزوّدك.')}</Warn>}
      </Panel>

      <Hint>
        {t('درجة «هل تم كشفي؟»')}
      </Hint>
    </div>
  )
}
