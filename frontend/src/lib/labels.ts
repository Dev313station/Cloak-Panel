import type { ExposureVerdict, NoticeSeverity, OpsecLevel } from '../types'

export const LEVEL_KEY: Record<OpsecLevel, string> = {
  protected: 'محمي',
  partial: 'جزئي',
  exposed: 'مكشوف',
  critical: 'مكشوف جداً',
}

export const VERDICT_KEY: Record<ExposureVerdict, string> = {
  protected: 'غير مكشوف',
  partial: 'مكشوف جزئياً',
  exposed: 'مكشوف الآن',
}

export const LEVEL_TONE: Record<OpsecLevel, string> = {
  protected: 'text-emerald-300',
  partial: 'text-amber-300',
  exposed: 'text-rose-300',
  critical: 'text-rose-400',
}

export const VERDICT_TONE: Record<ExposureVerdict, string> = {
  protected: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  partial: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  exposed: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
}

export const SEVERITY_KEY: Record<NoticeSeverity, string> = {
  critical: 'حرج',
  high: 'مرتفع',
  medium: 'متوسط',
  info: 'معلومات',
}

export const SEVERITY_TONE: Record<NoticeSeverity, string> = {
  critical: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  high: 'border-orange-500/40 bg-orange-500/10 text-orange-200',
  medium: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  info: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
}
