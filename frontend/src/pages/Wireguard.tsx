import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowDownCircle, ArrowUpCircle, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api } from '../api'
import type { WgConfig, WireguardPayload } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner, Warn } from '../components/Cards'
import { OnOffBadge } from '../components/Badges'
import { fmtBytes, fmtDuration, fmtRelative } from '../lib/format'
import { useT } from '../i18n'

export function WireguardPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [ksOn, setKsOn] = useState(true)

  const q = useQuery({
    queryKey: ['wireguard', lang],
    queryFn: () => api<WireguardPayload>('/api/wireguard'),
    refetchInterval: 5000,
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['wireguard'] })
    qc.invalidateQueries({ queryKey: ['overview'] })
  }

  const up = useMutation({
    mutationFn: (name: string) => api<{ ok: boolean }>(`/api/wireguard/${name}/up`, {
      method: 'POST',
      body: JSON.stringify({ killswitch: ksOn }),
    }),
    onSuccess: (_r, name) => { setMsg({ ok: true, text: t('تم تشغيل النفق {name}', { name }) }); refresh() },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const down = useMutation({
    mutationFn: (name: string) => api<{ ok: boolean }>(`/api/wireguard/${name}/down`, { method: 'POST' }),
    onSuccess: (_r, name) => { setMsg({ ok: true, text: t('تم إيقاف النفق {name}', { name }) }); refresh() },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const ks = useMutation({
    mutationFn: (action: 'on' | 'off') => api<{ ok: boolean }>(`/api/wireguard/killswitch/${action}`, { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: (_r, action) => { setMsg({ ok: true, text: action === 'on' ? t('مفعّل') : t('معطّل') }); refresh() },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const stopAnon = useMutation({
    mutationFn: () => api<{ ok: boolean }>('/api/anonymity/anonsurf/stop', { method: 'POST', body: JSON.stringify({}) }),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب حالة WireGuard')} />
  const d = q.data
  const busy = up.isPending || down.isPending || ks.isPending || stopAnon.isPending

  const bringUp = async (name: string, withKs: boolean) => {
    if (d.anonymity.anonsurf) {
      const ok = window.confirm(t('AnonSurf نشط. سأوقفه أولاً ثم أشغّل النفق {name}. متابعة؟', { name }))
      if (!ok) return
      try {
        await stopAnon.mutateAsync()
      } catch (e) {
        setMsg({ ok: false, text: t('فشل إيقاف AnonSurf: {err}', { err: e instanceof Error ? e.message : t('خطأ') }) })
        return
      }
    } else {
      const ok = window.confirm(withKs
        ? t('تشغيل النفق {name} مع kill-switch؟', { name })
        : t('تشغيل النفق {name}', { name }))
      if (!ok) return
    }
    up.mutate(name)
  }
  const bringDown = (name: string) => {
    if (window.confirm(t('إيقاف النفق {name}', { name }))) down.mutate(name)
  }
  const toggleKs = (action: 'on' | 'off') => {
    if (!window.confirm(action === 'on' ? t('تفعيل kill-switch؟') : t('تعطيل kill-switch؟'))) return
    if (action === 'on') {
      const warning = d.status.active
        ? t('سيُقطع كل اتصال خارج نفق WireGuard حتى تعطّله. هل أنت متأكد؟')
        : t('لا يوجد نفق نشط: سيُحجب كل الاتصال الخارجي فوراً عدا loopback وDHCP وشبكات المختبر. هل أنت متأكد؟')
      if (!window.confirm(warning)) return
    }
    ks.mutate(action)
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}
      {d.anonymity.anonsurf && <Warn>{t('تعارض: AnonSurf نشط — أوقفه قبل تشغيل WireGuard')}</Warn>}

      <Panel
        title={t('حالة النفق')}
        hint={t('آخر تحديث: {rel}', { rel: fmtRelative(q.dataUpdatedAt ? new Date(q.dataUpdatedAt).toISOString() : null) })}
        action={<OnOffBadge on={d.status.active} onKey="نفق نشط" offKey="لا نفق نشط" />}
      >
        {!d.status.available ? (
          <Warn>{t('أدوات WireGuard غير مثبّتة — شغّل المرحلة 10 من التنصيب')}</Warn>
        ) : d.status.interfaces.length === 0 ? (
          <p className="text-xs leading-6 text-slate-400">{t('لا نفق نشط')}</p>
        ) : (
          <div className="space-y-3">
            {d.status.interfaces.map((iface) => (
              <div key={iface.name} className="rounded-xl border border-slate-800 bg-black/40 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span dir="ltr" className="font-mono text-sm font-bold text-lime-200">{iface.name}</span>
                  <span className="rounded-full border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300">
                    {iface.full_tunnel ? t('نفق كامل (0.0.0.0/0)') : t('نفق جزئي')}
                  </span>
                </div>
                <ul className="mt-2 space-y-2">
                  {iface.peers.map((p, i) => (
                    <li key={i} className="rounded-lg border border-slate-800/80 bg-slate-950/50 p-2 text-[11px]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span dir="ltr" className="font-mono text-slate-200">{p.endpoint ?? '—'}</span>
                        <span className={`rounded-full border px-2 py-0.5 font-semibold ${p.handshake_age !== null && p.handshake_age <= 180 ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-amber-500/40 bg-amber-500/10 text-amber-200'}`}>
                          {t('المصافحة')}: {p.handshake_age !== null ? fmtDuration(p.handshake_age) : '—'} {p.handshake_age !== null && p.handshake_age <= 180 ? t('حديثة') : t('قديمة')}
                        </span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-slate-400">
                        <span dir="ltr">{t('استقبال')}: {fmtBytes(p.rx_bytes)}</span>
                        <span dir="ltr">{t('إرسال')}: {fmtBytes(p.tx_bytes)}</span>
                        <span dir="ltr" className="break-all font-mono text-slate-500">{p.allowed_ips.join(', ') || '—'}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title={t('إعدادات WireGuard')}
        hint="/etc/wireguard/*.conf"
        action={
          <label className="flex items-center gap-2 text-[11px] text-slate-400">
            <input type="checkbox" checked={ksOn} onChange={(e) => setKsOn(e.target.checked)} className="accent-lime-500" />
            {t('تشغيل مع kill-switch')}
          </label>
        }
      >
        {d.configs.length === 0 ? (
          <p className="text-xs text-slate-500">{t('لا ملفات إعداد في /etc/wireguard')}</p>
        ) : (
          <div className="grid gap-3 lg:grid-cols-2">
            {d.configs.map((c: WgConfig) => (
              <article key={c.name} className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span dir="ltr" className="font-mono text-sm font-bold text-lime-200">{c.name}</span>
                  <OnOffBadge on={c.active} onKey="نفق نشط" offKey="غير نشط" />
                </div>
                <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px]">
                  <div><dt className="text-slate-600">{t('العنوان')}</dt><dd dir="ltr" className="font-mono text-slate-300">{c.address.join(', ') || '—'}</dd></div>
                  <div><dt className="text-slate-600">{t('DNS')}</dt><dd dir="ltr" className="font-mono text-slate-300">{c.dns.join(', ') || '—'}</dd></div>
                  <div><dt className="text-slate-600">{t('الواجهة')}</dt><dd dir="ltr" className="truncate font-mono text-slate-400">{c.endpoints.join(', ') || '—'}</dd></div>
                  <div><dt className="text-slate-600">{t('النمط')}</dt><dd className="text-slate-300">{c.full_tunnel ? t('نفق كامل (0.0.0.0/0)') : t('نفق جزئي')}</dd></div>
                </dl>
                <p className={`mt-2 text-[11px] ${c.private_key_present ? 'text-slate-500' : 'text-rose-300'}`}>
                  {c.private_key_present ? t('المفتاح الخاص محفوظ (لا يُعرض)') : t('المفتاح الخاص مفقود')}
                </p>
                <div className="mt-3 flex flex-wrap gap-2">
                  {c.active ? (
                    <button disabled={busy} onClick={() => bringDown(c.name)} className="flex items-center gap-1.5 rounded-lg border border-amber-500/30 px-2.5 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/15 disabled:opacity-40">
                      <ArrowDownCircle className="h-3.5 w-3.5" /> {t('إيقاف النفق')}
                    </button>
                  ) : (
                    <>
                      <button disabled={busy || !c.private_key_present} onClick={() => bringUp(c.name, true)} className="flex items-center gap-1.5 rounded-lg border border-emerald-500/30 px-2.5 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40">
                        <ArrowUpCircle className="h-3.5 w-3.5" /> {t('تشغيل مع kill-switch')}
                      </button>
                      <button disabled={busy || !c.private_key_present} onClick={() => bringUp(c.name, false)} className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40">
                        {t('تشغيل النفق')}
                      </button>
                    </>
                  )}
                </div>
              </article>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title={t('kill-switch (nftables)')}
        hint={t('يعمل الآن حتى بلا نفق نشط — يحجب كل شيء عدا loopback و DHCP وشبكات المختبر')}
        action={
          d.killswitch.active
            ? <button disabled={busy} onClick={() => toggleKs('off')} className="flex items-center gap-1.5 rounded-lg border border-amber-500/30 px-2.5 py-1.5 text-xs font-semibold text-amber-200 hover:bg-amber-500/15 disabled:opacity-40"><ShieldAlert className="h-3.5 w-3.5" /> {t('تعطيل')}</button>
            : <button disabled={busy} onClick={() => toggleKs('on')} className="flex items-center gap-1.5 rounded-lg border border-emerald-500/30 px-2.5 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40"><ShieldCheck className="h-3.5 w-3.5" /> {t('تفعيل')}</button>
        }
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <OnOffBadge on={d.killswitch.active} onKey="مفعّل" offKey="معطّل" />
          {d.killswitch.active && d.killswitch.wg_iface && (
            <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-slate-300">
              {t('الواجهة المحمية: {iface}', { iface: d.killswitch.wg_iface })}
            </span>
          )}
          {d.killswitch.active && !d.killswitch.wg_iface && (
            <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-1 text-slate-300">
              {t('بلا واجهة — كل الحركة محجوبة عدا loopback وDHCP والمختبر')}
            </span>
          )}
          {d.killswitch.applied_at && (
            <span className="text-[11px] text-slate-500">{t('مفعّل منذ {rel}', { rel: fmtRelative(d.killswitch.applied_at) })}</span>
          )}
        </div>
        {!d.killswitch.active && !d.status.active && (
          <p className="mt-2 text-[11px] leading-6 text-slate-500">
            {d.configs.length > 0
              ? t('سيُستخدم أول إعداد WireGuard ({name}) كواجهة مسموحة عند تشغيل النفق.', { name: d.configs[0].name })
              : t('لا يوجد أي إعداد WireGuard — سيمنع kill-switch كل الحركة الخارجية.')}
          </p>
        )}
        {d.killswitch.active && d.killswitch.rules_output && (
          <details className="mt-3">
            <summary className="cursor-pointer text-xs font-semibold text-slate-400">{t('قواعد nftables')}</summary>
            <pre dir="ltr" className="mt-2 max-h-72 overflow-auto rounded-lg bg-black/60 p-3 text-left font-mono text-[11px] leading-5 text-lime-200/90">{d.killswitch.rules_output}</pre>
          </details>
        )}
      </Panel>

      <Hint>{t('أوقف AnonSurf قبل تشغيل WireGuard، وأوقف WireGuard قبل تشغيل AnonSurf. لا تعمل الطبقتان معاً.')}</Hint>
    </div>
  )
}
