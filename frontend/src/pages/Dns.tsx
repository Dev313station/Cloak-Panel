import { useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Network } from 'lucide-react'
import { api } from '../api'
import type { DnsStatus } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner, Warn } from '../components/Cards'
import { OnOffBadge } from '../components/Badges'
import { useT } from '../i18n'

export function DnsPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const q = useQuery({
    queryKey: ['dns', lang],
    queryFn: () => api<DnsStatus>('/api/dns'),
    refetchInterval: 10_000,
  })

  const act = useMutation({
    mutationFn: (action: 'enable' | 'disable') =>
      api<{ ok: boolean }>(`/api/dns/${action}`, { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: (_r, action) => {
      setMsg({ ok: true, text: action === 'enable' ? t('تم تفعيل DNS المشفّر') : t('تم تعطيل DNS المشفّر') })
      qc.invalidateQueries({ queryKey: ['dns'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب حالة DNS')} />
  const d = q.data
  const busy = act.isPending

  const toggle = (action: 'enable' | 'disable') => {
    const ok = window.confirm(action === 'enable'
      ? t('تفعيل DNS المشفّر؟ سيكتب 127.0.0.1 في /etc/resolv.conf ويشغّل dnscrypt-proxy.')
      : t('تعطيل DNS المشفّر؟ سيعيد النسخة الاحتياطية ويوقف الخدمة.'))
    if (ok) act.mutate(action)
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}
      {!d.dnscrypt_installed && <Warn>{t('dnscrypt-proxy غير مثبّت — شغّل المرحلة 10 من التنصيب')}</Warn>}

      <Panel
        title={t('DNS مشفّر')}
        hint={t('dnscrypt-proxy وحالة resolv.conf')}
        action={<Network className="h-4 w-4 text-lime-300" />}
      >
        <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <Card label={t('الخدمة')}>
            <OnOffBadge on={d.service_active} onKey="نشط" offKey="غير نشط" />
          </Card>
          <Card label={t('ملف الإعداد (dnscrypt-proxy.toml)')}>
            <span className={d.config_exists ? 'text-emerald-300' : 'text-amber-300'}>{d.config_exists ? t('موجود') : t('غير موجود')}</span>
          </Card>
          <Card label={t('عنوان الاستماع')}>
            <span dir="ltr" className="font-mono">{d.listen_addresses.join(', ') || '—'}</span>
          </Card>
          <Card label={t('السيرفرات المختارة')}>
            <span dir="ltr" className="font-mono">{d.server_names.join(', ') || '—'}</span>
          </Card>
          <Card label={t('خوادم resolv.conf الحالية')}>
            <span dir="ltr" className="font-mono">{d.resolv_nameservers.join(', ') || '—'}</span>
          </Card>
          <Card label="resolv.conf">
            <span className={d.resolv_loopback ? 'text-emerald-300' : 'text-amber-300'}>
              {d.resolv_loopback ? t('resolv.conf يشير إلى 127.0.0.1') : t('resolv.conf يشير إلى الخارج')}
            </span>
          </Card>
          <Card label={t('النسخة الاحتياطية')}>
            <span className={d.backup_exists ? 'text-emerald-300' : 'text-slate-300'}>{d.backup_exists ? t('نسخة احتياطية موجودة') : t('لا نسخة احتياطية')}</span>
          </Card>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {d.service_active ? (
            <button disabled={busy} onClick={() => toggle('disable')}
              className="rounded-lg border border-amber-500/30 px-3 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/15 disabled:opacity-40">
              {t('تعطيل DNS المشفّر')}
            </button>
          ) : (
            <button disabled={busy || !d.dnscrypt_installed} onClick={() => toggle('enable')}
              className="rounded-lg border border-emerald-500/30 px-3 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40">
              {t('تفعيل DNS المشفّر')}
            </button>
          )}
        </div>
      </Panel>

      <Hint>
        {t('لا تفعّله مع AnonSurf نشط — AnonSurf يدير DNS بنفسه.')}
      </Hint>
    </div>
  )
}

function Card({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
      <p className="text-[11px] text-slate-500">{label}</p>
      <div className="mt-1 break-all text-slate-200">{children}</div>
    </div>
  )
}
