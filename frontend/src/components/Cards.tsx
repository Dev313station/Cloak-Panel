import type { ReactNode } from 'react'
import { useT } from '../i18n'

export function Panel({ title, hint, action, children, className = '' }: {
  title?: string; hint?: string; action?: ReactNode; children: ReactNode; className?: string
}) {
  return (
    <section className={`rounded-xl border border-neutral-800/80 bg-[#0b0d08]/85 p-4 shadow-[0_10px_40px_-20px_rgba(0,0,0,.9)] backdrop-blur-sm ${className}`}>
      {(title || action) && (
        <div className="mb-3 flex items-start justify-between gap-3">
          <div>
            {title && <h2 className="text-sm font-bold text-slate-100">{title}</h2>}
            {hint && <p className="mt-0.5 text-[11px] leading-5 text-slate-500">{hint}</p>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  )
}

export function Hint({ children }: { children: ReactNode }) {
  return (
    <div className="flex gap-2 rounded-xl border border-lime-500/15 bg-lime-500/[0.04] p-3 text-xs leading-6 text-slate-400">
      <span className="shrink-0 text-lime-300">💡</span>
      <div>{children}</div>
    </div>
  )
}

export function Warn({ children }: { children: ReactNode }) {
  return (
    <div className="flex gap-2 rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-3 text-xs leading-6 text-amber-100">
      <span className="shrink-0 text-amber-300">⚠</span>
      <div>{children}</div>
    </div>
  )
}

export function ErrorBox({ message }: { message: string }) {
  return <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-200">{message}</div>
}

export function Spinner({ label }: { label?: string }) {
  const { t } = useT()
  return (
    <div className="flex items-center justify-center gap-2 py-10 text-sm text-slate-400">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-600 border-t-lime-400" />
      {label ?? t('جارٍ التحميل…')}
    </div>
  )
}

export function Msg({ ok, text }: { ok: boolean; text: string }) {
  return (
    <p className={`rounded-xl border p-2.5 text-xs leading-6 ${ok ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200' : 'border-rose-500/30 bg-rose-500/10 text-rose-200'}`}>
      {text}
    </p>
  )
}

export function KeyValue({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex flex-col">
      <dt className="text-slate-600">{label}</dt>
      <dd className="break-all tabular-nums text-slate-300">{value}</dd>
    </div>
  )
}
