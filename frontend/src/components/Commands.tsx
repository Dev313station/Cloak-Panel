import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { useT } from '../i18n'

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fall through to the legacy path */
  }
  const ta = document.createElement('textarea')
  try {
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    ta.remove()
  }
}

export function CopyButton({ text, label, className = '' }: { text: string; label?: string; className?: string }) {
  const { t } = useT()
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      onClick={async () => {
        const ok = await copyText(text)
        if (ok) {
          setCopied(true)
          window.setTimeout(() => setCopied(false), 1600)
        }
      }}
      className={`inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-700 bg-slate-900/70 px-2 py-1 text-[11px] font-semibold text-slate-300 transition hover:border-lime-500/50 hover:text-lime-200 ${className}`}
      title={copied ? t('نُسخ إلى الحافظة') : t('نسخ الأمر')}
    >
      {copied ? <Check className="h-3 w-3 text-emerald-300" /> : <Copy className="h-3 w-3" />}
      {copied ? t('نُسخ') : label ?? t('نسخ')}
    </button>
  )
}

export function CodeBlock({ text }: { text: string }) {
  return (
    <code dir="ltr" className="mt-1.5 block overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/60 px-2 py-1.5 text-left font-mono text-[11px] leading-5 text-lime-200/90">
      {text}
    </code>
  )
}
