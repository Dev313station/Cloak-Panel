import type { TraceVerify } from '../types'
import { fmtBytes } from '../lib/format'
import { useT } from '../i18n'

export function VerifySummary({ verify }: { verify: TraceVerify }) {
  const { t, lang } = useT()
  return (
    <div className="space-y-2 text-xs">
      <p className={verify.clean ? 'text-emerald-300' : 'text-amber-200'}>
        {verify.clean ? t('نظيف — لا بقايا في الفئات المفحوصة') : t('بقايا متبقية: {n}', { n: verify.residuals.length })}
      </p>
      {verify.residuals.length > 0 && (
        <ul className="space-y-1">
          {verify.residuals.map((r) => (
            <li key={r.id} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/40 px-2 py-1 text-[11px]">
              <span className="text-slate-300">{lang === 'en' ? r.label_en : r.label}</span>
              <span dir="ltr" className="font-mono text-slate-400">{t('ملفات: {n}', { n: r.files })} · {fmtBytes(r.bytes)}</span>
            </li>
          ))}
        </ul>
      )}
      <p dir="ltr" className="text-left font-mono text-[11px] text-slate-500">
        {t('swap: {devices} ({enc})', { devices: verify.swap.devices.join(', ') || '—', enc: verify.swap.encrypted ? t('مشفّر') : t('غير مشفّر') })}
      </p>
      <p className="text-[11px] text-slate-500">{t('swap مستخدم: {size}', { size: fmtBytes(verify.swap.used_bytes) })}</p>
    </div>
  )
}
