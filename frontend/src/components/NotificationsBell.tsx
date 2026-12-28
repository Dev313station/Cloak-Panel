import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bell, CheckCheck, X } from 'lucide-react'
import { api } from '../api'
import type { NotificationItem, NotificationsPayload } from '../types'
import { fmtRelative } from '../lib/format'
import { SEVERITY_KEY, SEVERITY_TONE } from '../lib/labels'
import { useT } from '../i18n'

export function NotificationsBell() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [toast, setToast] = useState<NotificationItem | null>(null)
  const seenTop = useRef<number | null>(null)
  const initialized = useRef(false)

  const q = useQuery({
    queryKey: ['notifications', lang],
    queryFn: () => api<NotificationsPayload>('/api/notifications'),
    refetchInterval: 15_000,
    retry: false,
  })

  const invalidate = () => qc.invalidateQueries({ queryKey: ['notifications'] })
  const read = useMutation({
    mutationFn: (id: number) => api(`/api/notifications/${id}/read`, { method: 'POST' }),
    onSuccess: invalidate,
  })
  const readAll = useMutation({
    mutationFn: () => api('/api/notifications/read-all', { method: 'POST' }),
    onSuccess: invalidate,
  })

  useEffect(() => {
    const top = q.data?.items?.[0]
    if (!initialized.current) {
      initialized.current = true
      seenTop.current = top?.id ?? null
      return
    }
    if (top && top.id !== seenTop.current) {
      seenTop.current = top.id
      if (!top.read) {
        setToast(top)
        const timer = setTimeout(() => setToast(null), 12_000)
        return () => clearTimeout(timer)
      }
    }
  }, [q.data])

  const unread = q.data?.unread ?? 0
  const items = q.data?.items ?? []

  return (
    <>
      <div className="relative">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          title={t('الإشعارات')}
          className="relative flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-[11px] text-slate-300 hover:border-lime-500/40 hover:text-lime-200"
        >
          <Bell className="h-3.5 w-3.5" />
          {unread > 0 && (
            <span className="absolute -end-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-rose-500 px-1 text-[10px] font-bold text-white">
              {unread > 99 ? '99+' : unread}
            </span>
          )}
        </button>
        {open && (
          <div className="absolute end-0 top-full z-50 mt-2 w-80 max-w-[90vw] rounded-xl border border-neutral-800 bg-[#0b0d08] p-3 shadow-xl">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="text-xs font-bold text-slate-100">{t('الإشعارات')}</span>
              <button
                type="button"
                disabled={unread === 0 || readAll.isPending}
                onClick={() => readAll.mutate()}
                className="flex items-center gap-1 rounded-lg border border-slate-700 px-2 py-1 text-[10px] font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40"
              >
                <CheckCheck className="h-3 w-3" /> {t('تحديد الكل كمقروء')}
              </button>
            </div>
            {items.length === 0 ? (
              <p className="text-xs text-slate-500">{t('لا إشعارات')}</p>
            ) : (
              <ul className="max-h-80 space-y-2 overflow-y-auto">
                {items.map((n) => (
                  <li key={n.id}>
                    <button
                      type="button"
                      onClick={() => { if (!n.read) read.mutate(n.id) }}
                      className={`w-full rounded-lg border p-2 text-start transition ${n.read ? 'border-slate-800 bg-slate-950/40 opacity-70' : 'border-rose-500/30 bg-rose-500/[0.06] hover:bg-rose-500/10'}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-100">{n.title}</span>
                        <span className={`shrink-0 rounded-full border px-1.5 py-0.5 text-[9px] font-semibold ${SEVERITY_TONE[n.severity] ?? SEVERITY_TONE.info}`}>
                          {t(SEVERITY_KEY[n.severity] ?? 'معلومات')}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] leading-5 text-slate-400">{n.detail}</p>
                      <span className="mt-1 block text-[10px] text-slate-500">{fmtRelative(n.ts)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      {toast && (
        <div className={`fixed bottom-4 end-4 z-50 w-80 max-w-[92vw] rounded-xl border p-3 shadow-2xl backdrop-blur ${SEVERITY_TONE[toast.severity] ?? SEVERITY_TONE.info}`}>
          <div className="flex items-start justify-between gap-2">
            <p className="text-xs font-bold">{t('تنبيه جديد: {title}', { title: toast.title })}</p>
            <button type="button" onClick={() => setToast(null)} title={t('إغلاق')} className="shrink-0 opacity-70 hover:opacity-100">
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <p className="mt-1 text-[11px] leading-5 opacity-90">{toast.detail}</p>
        </div>
      )}
    </>
  )
}
