import { t } from '../i18n'

export function fmtRelative(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso).getTime()
  if (Number.isNaN(d)) return iso
  const diff = Math.round((Date.now() - d) / 1000)
  if (diff < 60) return t('قبل {n} ثانية', { n: Math.max(diff, 0) })
  if (diff < 3600) return t('قبل {n} دقيقة', { n: Math.round(diff / 60) })
  if (diff < 86400) return t('قبل {n} ساعة', { n: Math.round(diff / 3600) })
  return t('قبل {n} يوم', { n: Math.round(diff / 86400) })
}

export function fmtDuration(seconds?: number | null): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds)) return '—'
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return t('{n} ثانية', { n: s })
  if (s < 3600) return t('{n} دقيقة', { n: Math.floor(s / 60) })
  if (s < 86400) return t('{n} ساعة', { n: Math.floor(s / 3600) })
  return t('{n} يوم', { n: Math.floor(s / 86400) })
}

export function fmtBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—'
  const units = ['B', 'KB', 'MB', 'GB']
  let v = Math.max(0, bytes)
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i += 1
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

export function shortHash(hash?: string | null): string {
  if (!hash) return '—'
  return hash.length > 16 ? `${hash.slice(0, 12)}…${hash.slice(-4)}` : hash
}
