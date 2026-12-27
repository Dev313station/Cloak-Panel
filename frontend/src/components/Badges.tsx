import type { Band, CheckStatus, ServiceState } from '../types'
import { useT } from '../i18n'

export function CheckBadge({ status }: { status: CheckStatus }) {
  const { t } = useT()
  const map = {
    pass: { c: 'text-emerald-300 border-emerald-500/40 bg-emerald-500/10', k: 'سليم' },
    warn: { c: 'text-amber-200 border-amber-500/40 bg-amber-500/10', k: 'تحذير' },
    fail: { c: 'text-rose-300 border-rose-500/40 bg-rose-500/10', k: 'فشل' },
    info: { c: 'text-sky-300 border-sky-500/40 bg-sky-500/10', k: 'معلومات' },
  } as const
  const s = map[status] ?? map.info
  return <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${s.c}`}>{t(s.k)}</span>
}

export function BandBadge({ band }: { band: Band }) {
  const { t } = useT()
  const map = {
    good: { c: 'text-emerald-300 border-emerald-500/40 bg-emerald-500/10', k: 'الوضع جيد — الطبقات الأساسية فعّالة' },
    warn: { c: 'text-amber-200 border-amber-500/40 bg-amber-500/10', k: 'يحتاج انتباهاً — أكمل الطبقات الناقصة' },
    bad: { c: 'text-rose-300 border-rose-500/40 bg-rose-500/10', k: 'لا طبقة إخفاء نشطة — حركتك مكشوفة' },
  } as const
  const s = map[band] ?? map.bad
  return <span className={`inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-semibold ${s.c}`}>{t(s.k)}</span>
}

export function OnOffBadge({ on, onKey, offKey }: { on: boolean; onKey: string; offKey: string }) {
  const { t } = useT()
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-semibold ${
      on ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-slate-600/50 bg-slate-500/10 text-slate-300'
    }`}>
      ● {t(on ? onKey : offKey)}
    </span>
  )
}

export function ServiceStateBadge({ state }: { state: ServiceState }) {
  const { t } = useT()
  const map: Record<ServiceState, { c: string; k: string }> = {
    running: { c: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40', k: 'يعمل' },
    stopped: { c: 'bg-slate-500/15 text-slate-300 border-slate-500/40', k: 'متوقف' },
    failed: { c: 'bg-rose-500/15 text-rose-300 border-rose-500/40', k: 'فشل' },
    'not-installed': { c: 'bg-slate-500/15 text-slate-400 border-slate-600/50', k: 'غير مثبّت' },
    unknown: { c: 'bg-amber-500/15 text-amber-200 border-amber-500/40', k: 'غير معروف' },
  }
  const s = map[state] ?? map.unknown
  return <span className={`inline-flex shrink-0 items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${s.c}`}>● {t(s.k)}</span>
}
