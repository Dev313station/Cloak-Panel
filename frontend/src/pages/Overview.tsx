import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ShieldCheck, ShieldHalf, TriangleAlert } from 'lucide-react'
import { api } from '../api'
import type { AuditPayload, OverviewPayload } from '../types'
import { ErrorBox, Hint, KeyValue, Panel, Spinner } from '../components/Cards'
import { fmtRelative } from '../lib/format'
import { LEVEL_KEY, LEVEL_TONE, VERDICT_KEY, VERDICT_TONE } from '../lib/labels'
import { useT } from '../i18n'

export function OverviewPage() {
  const { t, lang } = useT()
  const q = useQuery({
    queryKey: ['overview', lang],
    queryFn: () => api<OverviewPayload>('/api/overview'),
    refetchInterval: 10_000,
  })
  const audit = useQuery({
    queryKey: ['audit', lang],
    queryFn: () => api<AuditPayload>('/api/audit'),
    refetchInterval: 15_000,
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب البيانات')} />
  const d = q.data
  const level = d.opsec.level ?? null
  const verdict = d.opsec.verdict ?? null
  const levelKey = level ? LEVEL_KEY[level] : d.opsec.band === 'good' ? 'محمي' : d.opsec.band === 'warn' ? 'جزئي' : 'مكشوف'
  const bandClass = level ? LEVEL_TONE[level] : d.opsec.band === 'good' ? 'text-emerald-300' : d.opsec.band === 'warn' ? 'text-amber-300' : 'text-rose-300'
  const pass = d.opsec.checks.filter((c) => c.status === 'pass').length
  const warn = d.opsec.checks.filter((c) => c.status === 'warn').length
  const fail = d.opsec.checks.filter((c) => c.status === 'fail').length

  const mode = d.wireguard.active
    ? t('عبر VPN')
    : d.anonymity.anonsurf
      ? t('عبر Tor')
      : t('مكشوف')

  return (
    <div className="space-y-5">
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel className="lg:col-span-1">
          <div className="flex items-start justify-between">
            <div>
              <p className="text-xs text-slate-500">{t('درجة الكشف')}</p>
              <p className={`mt-1 text-5xl font-black tabular-nums ${bandClass}`}>
                {d.opsec.score}<span className="text-lg font-bold text-slate-500">/100</span>
              </p>
              <p className="mt-1 flex flex-wrap items-center gap-2">
                {verdict && (
                  <span className={`inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-semibold ${VERDICT_TONE[verdict]}`}>
                    {t(VERDICT_KEY[verdict])}
                  </span>
                )}
                <span className={`text-xs font-semibold ${bandClass}`}>
                  {t('درجة الكشف: {score}/100 — {level}', { score: d.opsec.score, level: t(levelKey) })}
                </span>
              </p>
            </div>
            <div className="rounded-2xl bg-slate-800/60 p-3 text-lime-300"><ShieldCheck className="h-6 w-6" /></div>
          </div>
          <div className="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
            <div className={`h-full rounded-full ${d.opsec.score >= 80 ? 'bg-emerald-400' : d.opsec.score >= 50 ? 'bg-amber-400' : 'bg-rose-400'}`} style={{ width: `${Math.min(100, d.opsec.score)}%` }} />
          </div>
          <p className="mt-3 text-[11px] leading-5 text-slate-500">
            {t('الفحوصات: {pass} ناجح، {warn} تحذير، {fail} فشل', { pass, warn, fail })}
            {typeof d.opsec.earned_weight === 'number' && typeof d.opsec.max_weight === 'number' && (
              <> · {t('الوزن المكتسب {earned} من {max}', { earned: d.opsec.earned_weight, max: d.opsec.max_weight })}</>
            )}
          </p>
          <Link to="/exposure" className="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-lime-500/30 bg-lime-500/10 px-3 py-1.5 text-xs font-semibold text-lime-200 hover:bg-lime-500/20">
            {t('هل تم كشفي؟')} ←
          </Link>
        </Panel>

        <Panel className="lg:col-span-2">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat label={t('طبقة الإخفاء')} value={d.wireguard.active ? t('نشط عبر {name}', { name: d.wireguard.interfaces[0] }) : d.anonymity.anonsurf ? 'AnonSurf' : t('غير نشط')} accent={d.wireguard.active || d.anonymity.anonsurf ? 'text-emerald-300' : 'text-rose-300'} />
            <Stat label={t('kill-switch')} value={d.killswitch.active ? t('مفعّل') : t('معطّل')} accent={d.killswitch.active ? 'text-emerald-300' : 'text-slate-300'} />
            <Stat label={t('DNS مشفّر')} value={d.dns.service_active ? t('محلي (127.0.0.1)') : t('resolver المزوّد')} accent={d.dns.service_active ? 'text-emerald-300' : 'text-amber-300'} />
            <Stat label={t('جلسة بلا أثر')} value={d.session.active ? t('نشطة') : t('لا توجد')} accent={d.session.active ? 'text-lime-200' : 'text-slate-300'} />
          </div>
          <div className="mt-3 grid grid-cols-1 gap-2 border-t border-slate-800 pt-3 text-[11px] text-slate-500 sm:grid-cols-2">
            <KeyValue label={t('أنت الآن')} value={
              <span className={d.wireguard.active || d.anonymity.anonsurf ? 'text-emerald-300' : 'text-rose-300'}>{mode}</span>
            } />
            <KeyValue label={t('سلسلة التدقيق')} value={
              d.audit.ok
                ? <span className="text-emerald-300">{t('سليمة ({n} سجل)', { n: d.audit.count })}</span>
                : <span className="text-rose-300">{t('مكسورة عند {id}', { id: d.audit.broken_at })}</span>
            } />
            <KeyValue label={t('آخر تحديث')} value={fmtRelative(d.time)} />
            <KeyValue label={d.version ? `v${d.version}` : '—'} value={
              d.updates?.update_available
                ? <Link to="/updates" className="text-orange-200">{t('إصدار أحدث متاح:')} v{d.updates.latest}</Link>
                : <span className="text-slate-400">{t('هذه أحدث نسخة منشورة')}</span>
            } />
          </div>
        </Panel>
      </div>

      {d.session.active && (
        <div className="rounded-2xl border border-lime-500/35 bg-lime-500/[0.05] p-4 text-xs leading-6 text-lime-100">
          <b>{t('جلسة بلا أثر')}</b> · {t('نشطة')} · {t('معرّف الجلسة: {id}', { id: d.session.id })}
          <Link to="/session" className="ms-3 rounded-lg border border-lime-500/40 px-2.5 py-1 font-semibold hover:bg-lime-500/15">{t('فتح')}</Link>
        </div>
      )}

      {d.opsec.band !== 'good' && (
        <div className="rounded-2xl border border-amber-500/35 bg-amber-500/[0.05] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <TriangleAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" />
              <div>
                <p className="text-sm font-bold text-amber-200">{t('يحتاج انتباهاً — أكمل الطبقات الناقصة')}</p>
                <p className="mt-0.5 text-xs leading-6 text-slate-300">
                  {t('الفحوصات: {pass} ناجح، {warn} تحذير، {fail} فشل', { pass, warn, fail })}
                </p>
              </div>
            </div>
            <div className="flex shrink-0 flex-wrap gap-2 text-xs">
              <Link to="/wireguard" className="rounded-lg border border-lime-500/35 bg-lime-500/10 px-3 py-1.5 font-semibold text-lime-200 hover:bg-lime-500/20">WireGuard</Link>
              <Link to="/anonymity" className="rounded-lg border border-slate-700 px-3 py-1.5 font-semibold text-slate-300 hover:bg-slate-800/60">{t('Tor و AnonSurf')}</Link>
              <Link to="/exposure" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-semibold text-amber-200 hover:bg-amber-500/20">{t('هل تم كشفي؟')} ←</Link>
            </div>
          </div>
        </div>
      )}

      <Panel title={t('آخر سجلات التدقيق')} hint={t('سلسلة hash متصلة — كل إجراء يُسجَّل ولا يُعاد كتابته')}>
        {audit.data && audit.data.entries.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs">
              <thead className="text-[11px] text-slate-500">
                <tr className="border-b border-slate-800">
                  <th className="py-2 ps-2 text-start font-medium">{t('الوقت')}</th>
                  <th className="px-2 text-start font-medium">{t('الإجراء')}</th>
                  <th className="pe-2 text-start font-medium">{t('التفاصيل')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {audit.data.entries.slice(0, 10).map((e) => (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap py-2 ps-2 font-mono text-[11px] text-slate-400">{fmtRelative(e.ts)}</td>
                    <td dir="ltr" className="whitespace-nowrap px-2 py-2 text-start font-mono text-[11px] text-lime-200">{e.action}</td>
                    <td dir="ltr" className="px-2 py-2 text-left font-mono text-[11px] text-slate-400">{e.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-500">{t('لا سجلات بعد')}</p>
        )}
      </Panel>

      <Hint>
        {t('درجة الإخفاء')}: {d.opsec.score}/100 — {t('سلسلة التدقيق')}: {d.audit.count}. <ShieldHalf className="inline h-3.5 w-3.5 text-lime-300" /> {t('ابدأ من هنا')}
      </Hint>
    </div>
  )
}

function Stat({ label, value, accent = '', small = false }: { label: string; value: string; accent?: string; small?: boolean }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
      <p className="text-[11px] text-slate-500">{label}</p>
      <p className={`mt-1 truncate font-mono font-bold ${small ? 'text-sm' : 'text-lg'} ${accent || 'text-slate-100'}`} title={value}>{value}</p>
    </div>
  )
}
