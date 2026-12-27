import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowUpCircle, Clock, ExternalLink, Github, PackageCheck, RefreshCw } from 'lucide-react'
import { api } from '../api'
import type { ToolRow, UpdatesPayload } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner } from '../components/Cards'
import { CopyButton } from '../components/Commands'
import { fmtRelative } from '../lib/format'
import { REPO_URL } from '../lib/links'
import { useT } from '../i18n'

const REFRESH_CMD = 'sudo systemctl start cloak-panel-updates.service'

export function UpdatesPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const q = useQuery({
    queryKey: ['updates', lang],
    queryFn: () => api<UpdatesPayload>('/api/updates'),
    refetchInterval: 30_000,
  })

  const refresh = useMutation({
    mutationFn: () => api<UpdatesPayload>('/api/updates/refresh', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      setMsg({ ok: true, text: t('تم تحديث حالة الحزم') })
      qc.invalidateQueries({ queryKey: ['updates'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب حالة التحديثات')} />

  const d = q.data
  const pending = d.tools.filter((x) => x.upgradable).length
  const security = d.tools.filter((x) => x.security).length
  const installed = d.tools.filter((x) => x.installed).length

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}

      <Panel
        title={t('أدوات اللوحة وحزمها')}
        hint={t('آخر نتيجة من الفحص الدوري — تنبيه فقط: لا ترقية تلقائية.')}
        action={
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-400">
            {t('آخر فحص: {rel}', { rel: fmtRelative(d.checked_at) })}
          </span>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-300">
            {t('مثبّت: {installed}/{total}', { installed, total: d.tools.length })}
          </span>
          {pending > 0 ? (
            <span className={`flex items-center gap-1.5 rounded-full border px-3 py-1 ${security > 0 ? 'border-amber-500/35 bg-amber-500/10 text-amber-200' : 'border-lime-500/35 bg-lime-500/10 text-lime-200'}`}>
              <ArrowUpCircle className="h-3.5 w-3.5" /> {t('تحديثات متاحة: {n}', { n: pending })}
            </span>
          ) : (
            <span className="flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-emerald-200">
              <PackageCheck className="h-3.5 w-3.5" /> {t('لا تحديثات متاحة لأدوات اللوحة')}
            </span>
          )}
          <button
            disabled={refresh.isPending}
            onClick={() => refresh.mutate()}
            className="flex items-center gap-1.5 rounded-full border border-lime-500/30 bg-lime-500/10 px-3 py-1 font-semibold text-lime-200 hover:bg-lime-500/20 disabled:opacity-40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refresh.isPending ? 'animate-spin' : ''}`} /> {t('فحص الآن')}
          </button>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-slate-800 bg-black/40 p-2.5 text-xs">
          <span className="flex items-center gap-1.5 text-slate-400"><Clock className="h-3.5 w-3.5" /> {t('لتشغيل الفحص يدوياً:')}</span>
          <code dir="ltr" className="rounded bg-black/70 px-2 py-1 font-mono text-[11px] text-lime-200">{REFRESH_CMD}</code>
          <CopyButton text={REFRESH_CMD} />
        </div>
      </Panel>

      <Panel
        title={t('إصدار لوحة الإخفاء والأثر')}
        hint={t('فحص قراءة فقط لآخر إصدار منشور في مستودع GitHub — لا تنزيل ولا ترقية تلقائية')}
        action={
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer"
            className="flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-[11px] text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            <Github className="h-3.5 w-3.5" /> {t('المستودع')}
          </a>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-300">
            {t('المثبّت:')} <b dir="ltr" className="font-mono text-lime-200">v{d.panel.current}</b>
          </span>
          {d.panel.update_available ? (
            <span className="flex items-center gap-1.5 rounded-full border border-orange-500/40 bg-orange-500/10 px-3 py-1 font-semibold text-orange-200">
              <ArrowUpCircle className="h-3.5 w-3.5" /> {t('إصدار أحدث متاح:')} <span dir="ltr">v{d.panel.latest}</span>
            </span>
          ) : d.panel.checked ? (
            <span className="flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1 text-emerald-200">
              <PackageCheck className="h-3.5 w-3.5" /> {t('هذه أحدث نسخة منشورة')}
            </span>
          ) : (
            <span className="rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1 text-slate-400">
              {t('لم يُفحص المستودع في آخر فحص (شبكة؟)')}
            </span>
          )}
          <a href={d.panel.url} target="_blank" rel="noopener noreferrer"
            className="flex items-center gap-1.5 rounded-full border border-slate-800 px-3 py-1 text-[11px] text-slate-300 hover:border-lime-500/50 hover:text-lime-200">
            {t('صفحة الإصدار على GitHub')} <ExternalLink className="h-3 w-3" />
          </a>
        </div>
        {d.panel.update_available && (
          <div className="mt-3 rounded-xl border border-orange-500/30 bg-orange-500/[0.05] p-3 text-xs leading-6 text-orange-100">
            <p className="font-semibold">{t('لتحديث اللوحة يدوياً:')}</p>
            <ol className="mt-1 list-inside list-decimal space-y-1 text-[11px] text-slate-300">
              <li>{t('اقرأ ملاحظات الإصدار في صفحة الإصدار أعلاه.')}</li>
              <li>{t('اسحب آخر نسخة من المستودع داخل مجلد اللوحة:')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">git pull</code></li>
              <li>{t('ثم')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">sudo bash install/install.sh --phase 70</code> {t('ثم')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">--phase 80</code> {t('ثم')} <code dir="ltr" className="rounded bg-black/60 px-1 text-lime-200">--phase 90</code>.</li>
            </ol>
          </div>
        )}
      </Panel>

      <Panel title={t('الأداة')} hint={t('الإصدار المثبّت مقابل المتاح في المستودعات')}>
        <div className="overflow-x-auto">
          <table className="w-full text-start text-sm">
            <thead className="text-[11px] text-slate-500">
              <tr className="border-b border-slate-800">
                <th className="py-2 ps-2 text-start font-medium">{t('الأداة')}</th>
                <th className="px-2 text-start font-medium">{t('الحزمة')}</th>
                <th className="px-2 text-start font-medium">{t('المثبّت')}</th>
                <th className="px-2 text-start font-medium">{t('المتاح')}</th>
                <th className="pe-2 text-start font-medium">{t('الحالة')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {d.tools.map((x) => <ToolLine key={x.package} row={x} />)}
            </tbody>
          </table>
        </div>
      </Panel>

      <Hint>
        {t('هذه الصفحة تعرض /var/lib/cloak-panel/updates.json قراءة، وزر الفحص يشغّل فاحص الحزم فقط.')} {t('بعد أي ترقية أعد تشغيل خدمة اللوحة وتحقّق من الصفحات.')}
      </Hint>
    </div>
  )
}

function ToolLine({ row }: { row: ToolRow }) {
  const { t } = useT()
  return (
    <tr>
      <td className="py-2.5 ps-2 font-semibold text-slate-100">{row.label}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-500">{row.package}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-300">{row.installed ?? '—'}</td>
      <td dir="ltr" className="px-2 text-left font-mono text-[11px] text-slate-300">{row.candidate ?? '—'}</td>
      <td className="pe-2">
        {row.upgradable ? (
          <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${row.security ? 'border-amber-500/40 bg-amber-500/15 text-amber-200' : 'border-lime-500/40 bg-lime-500/10 text-lime-200'}`}>
            {row.security ? t('تحديث أمني متاح') : t('تحديث متاح')}
          </span>
        ) : row.installed ? (
          <span className="text-[11px] text-emerald-300">{t('محدّث')}</span>
        ) : (
          <span className="text-[11px] text-slate-500">{t('غير مثبّت')}</span>
        )}
      </td>
    </tr>
  )
}
