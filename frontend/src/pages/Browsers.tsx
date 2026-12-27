import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Compass, ShieldCheck, ShieldX } from 'lucide-react'
import { api } from '../api'
import type { BrowserInfo, BrowsersPayload, BrowserPreview } from '../types'
import { ErrorBox, Hint, Panel, Spinner, Warn } from '../components/Cards'
import { CodeBlock, CopyButton } from '../components/Commands'
import { useT } from '../i18n'

type PreviewState = { browser: string; ok: boolean; data?: BrowserPreview; error?: string }

export function BrowsersPage() {
  const { t, lang } = useT()
  const [preview, setPreview] = useState<PreviewState | null>(null)

  const q = useQuery({
    queryKey: ['browsers', lang],
    queryFn: () => api<BrowsersPayload>('/api/browsers'),
    refetchInterval: 30_000,
  })

  const pv = useMutation({
    mutationFn: (browser: string) =>
      api<BrowserPreview>('/api/browsers/preview', {
        method: 'POST',
        body: JSON.stringify({ browser, firejail: true }),
      }),
    onSuccess: (data, browser) => setPreview({ browser, ok: true, data }),
    onError: (e, browser) => setPreview({
      browser,
      ok: false,
      error: e instanceof Error ? e.message : t('خطأ'),
    }),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب المتصفحات')} />
  const d = q.data

  return (
    <div className="space-y-4">
      {!d.firejail_installed ? (
        <Warn>{t('firejail غير مثبّت — شغّل المرحلة 10 من التنصيب')}</Warn>
      ) : (
        <p className="flex items-center gap-1.5 text-xs text-emerald-300"><ShieldCheck className="h-3.5 w-3.5" /> {t('firejail مثبّت')}</p>
      )}

      <Panel title={t('المتصفحات المكتشفة')} hint={t('Tor و AnonSurf')} action={<Compass className="h-4 w-4 text-lime-300" />}>
        <div className="grid gap-3 lg:grid-cols-3">
          {d.browsers.map((b) => (
            <BrowserCard
              key={b.id}
              b={b}
              onPreview={() => {
                setPreview(null)
                pv.mutate(b.id)
              }}
              busy={pv.isPending && pv.variables === b.id}
            />
          ))}
        </div>
      </Panel>

      {preview && (
        <Panel title={t('معاينة أمر التشغيل')}>
          {preview.ok && preview.data ? (
            <div>
              <p className="text-xs text-slate-400">{t('أمر التشغيل لـ {label}', { label: preview.data.browser })}</p>
              <CodeBlock text={preview.data.command} />
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <CopyButton text={preview.data.command} />
                <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${preview.data.firejail ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-amber-500/40 bg-amber-500/10 text-amber-200'}`}>
                  firejail {preview.data.firejail ? 'ON' : 'OFF'}
                </span>
                {preview.data.profile && (
                  <span className="text-[11px] text-slate-500">{t('مجلد العزل')}: <span dir="ltr" className="font-mono">{preview.data.profile.path}</span></span>
                )}
              </div>
              <p className="mt-2 text-[11px] leading-5 text-slate-500">{t('انسخ الأمر وشغّله في طرفيتك — اللوحة لا تشغّل متصفحات.')}</p>
            </div>
          ) : (
            <ErrorBox message={t('تعذّر توليد المعاينة: {detail}', { detail: preview.error ?? '—' })} />
          )}
        </Panel>
      )}

      <Hint>
        {t('Tor Browser و Mullvad Browser يعزلان الشبكة عن المتصفح؛ شغّلهما دائماً داخل firejail.')}
      </Hint>
    </div>
  )
}

function BrowserCard({ b, onPreview, busy }: { b: BrowserInfo; onPreview: () => void; busy: boolean }) {
  const { t } = useT()
  const prof = b.firejail_profile
  return (
    <article className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-bold text-slate-100">{b.label}</h3>
        <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
          b.installed ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-slate-600/50 bg-slate-500/10 text-slate-400'
        }`}>
          {b.installed ? <ShieldCheck className="h-3 w-3" /> : <ShieldX className="h-3 w-3" />}
          {b.installed ? t('مثبّت') : t('غير مثبّت')}
        </span>
      </div>
      <dl className="mt-2 space-y-1.5 text-[11px]">
        <div>
          <dt className="text-slate-600">{t('المسار')}</dt>
          <dd dir="ltr" className="truncate text-left font-mono text-slate-300" title={b.binary ?? ''}>{b.binary ?? '—'}</dd>
        </div>
        <div>
          <dt className="text-slate-600">{t('مجلد العزل')}</dt>
          <dd className={`leading-5 ${prof.valid ? 'text-emerald-300' : prof.exists ? 'text-amber-200' : 'text-slate-500'}`}>
            {prof.valid
              ? t('ملف firejail صالح')
              : prof.exists
                ? t('ملف firejail ناقص: {missing}', { missing: prof.missing.join(', ') })
                : t('لا ملف firejail')}
          </dd>
        </div>
      </dl>
      <button
        disabled={busy || !b.installed}
        onClick={onPreview}
        className="mt-3 rounded-lg border border-lime-500/30 px-2.5 py-1.5 text-xs font-semibold text-lime-200 hover:bg-lime-500/15 disabled:opacity-40"
      >
        {t('معاينة')}
      </button>
    </article>
  )
}
