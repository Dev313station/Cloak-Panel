import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Globe2, Power, PowerOff, ShieldAlert } from 'lucide-react'
import { api } from '../api'
import type { AnonymityPayload } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner, Warn } from '../components/Cards'
import { OnOffBadge } from '../components/Badges'
import { useT } from '../i18n'

export function AnonymityPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [switching, setSwitching] = useState(false)

  const q = useQuery({
    queryKey: ['anonymity', lang],
    queryFn: () => api<AnonymityPayload>('/api/anonymity'),
    refetchInterval: 5000,
  })

  const act = useMutation({
    mutationFn: (action: 'start' | 'stop') =>
      api<{ ok: boolean }>(`/api/anonymity/anonsurf/${action}`, { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: (_r, action) => {
      setMsg({ ok: true, text: action === 'start' ? t('تم تشغيل AnonSurf') : t('تم إيقاف AnonSurf') })
      qc.invalidateQueries({ queryKey: ['anonymity'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const wgDown = useMutation({
    mutationFn: (name: string) => api<{ ok: boolean }>(`/api/wireguard/${name}/down`, { method: 'POST' }),
  })
  const ksOff = useMutation({
    mutationFn: () => api<{ ok: boolean }>('/api/wireguard/killswitch/off', { method: 'POST', body: JSON.stringify({}) }),
  })
  const dnsOff = useMutation({
    mutationFn: () => api<{ ok: boolean }>('/api/dns/disable', { method: 'POST', body: JSON.stringify({}) }),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب حالة الإخفاء')} />

  const a = q.data.anonsurf
  const px = q.data.proxychains
  const busy = act.isPending || switching

  const errText = (e: unknown) => (e instanceof Error ? e.message : t('خطأ'))

  const toggle = async (action: 'start' | 'stop') => {
    const d = q.data
    if (!d) return
    if (action === 'stop') {
      if (window.confirm(t('إيقاف AnonSurf؟'))) act.mutate('stop')
      return
    }
    const wgActive = d.wireguard_active
    const ksActive = d.killswitch_active
    const dnsActive = d.dnscrypt_active
    const stopNames = [
      wgActive ? 'WireGuard' : '',
      ksActive ? t('kill-switch') : '',
      dnsActive ? t('DNS المشفّر') : '',
    ].filter(Boolean)
    if (stopNames.length > 0) {
      if (!window.confirm(t('سأوقف أولاً: {names} ثم أشغّل AnonSurf. متابعة؟', { names: stopNames.join(' · ') }))) return
    } else if (!window.confirm(t('تشغيل AnonSurf؟ سيُوجَّه كل ترافيك الجهاز عبر Tor.'))) {
      return
    }
    setSwitching(true)
    try {
      if (wgActive) {
        for (const name of d.wireguard_interfaces) {
          try {
            await wgDown.mutateAsync(name)
          } catch (e) {
            setMsg({ ok: false, text: t('فشل إيقاف WireGuard: {err}', { err: errText(e) }) })
            return
          }
        }
      }
      if (ksActive) {
        try {
          await ksOff.mutateAsync()
        } catch (e) {
          setMsg({ ok: false, text: t('فشل تعطيل kill-switch: {err}', { err: errText(e) }) })
          return
        }
      }
      if (dnsActive) {
        try {
          await dnsOff.mutateAsync()
        } catch (e) {
          setMsg({ ok: false, text: t('فشل تعطيل DNS المشفّر: {err}', { err: errText(e) }) })
          return
        }
      }
      act.mutate('start')
    } finally {
      setSwitching(false)
      qc.invalidateQueries({ queryKey: ['anonymity'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
      qc.invalidateQueries({ queryKey: ['wireguard'] })
      qc.invalidateQueries({ queryKey: ['dns'] })
      qc.invalidateQueries({ queryKey: ['compatibility'] })
    }
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}
      {q.data.wireguard_active && (
        <Warn>
          {t('تعارض: WireGuard نشط — أوقفه قبل تشغيل AnonSurf')}
          {q.data.wireguard_interfaces.length > 0 && (
            <span className="ms-2 font-mono text-[11px]" dir="ltr">
              {t('النفق النشط: {names}', { names: q.data.wireguard_interfaces.join(', ') })}
            </span>
          )}
        </Warn>
      )}
      {q.data.killswitch_active && <Warn>{t('تعارض: kill-switch نشط — عطّله قبل تشغيل AnonSurf')}</Warn>}
      {q.data.dnscrypt_active && <Warn>{t('تعارض: DNS المشفّر (dnscrypt-proxy) نشط — أوقفه قبل تشغيل AnonSurf')}</Warn>}

      <Panel
        title={t('AnonSurf')}
        hint={t('Tor و AnonSurf')}
        action={<OnOffBadge on={a.anonsurf} onKey="نشط" offKey="غير نشط" />}
      >
        {!a.installed ? (
          <Warn>{t('AnonSurf غير مثبّت')}</Warn>
        ) : (
          <>
            <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
              <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
                <dt className="text-[11px] text-slate-500">{t('tor')}</dt>
                <dd className="mt-1">
                  <OnOffBadge on={a.tor} onKey="نشط" offKey="غير نشط" />
                </dd>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
                <dt className="text-[11px] text-slate-500">{t('DNS')}</dt>
                <dd dir="ltr" className="mt-1 truncate text-left font-mono text-slate-200" title={a.dns}>{a.dns || '—'}</dd>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
                <dt className="text-[11px] text-slate-500">{t('السيرفرات')}</dt>
                <dd dir="ltr" className="mt-1 truncate text-left font-mono text-slate-200" title={a.servers}>{a.servers || '—'}</dd>
              </div>
            </dl>
            {a.detail && <p dir="ltr" className="mt-3 rounded-lg bg-rose-500/10 p-2 text-left text-[11px] text-rose-200">{a.detail}</p>}
            <div className="mt-4 flex flex-wrap gap-2">
              {a.anonsurf ? (
                <button disabled={busy} onClick={() => toggle('stop')}
                  className="flex items-center gap-1.5 rounded-lg border border-amber-500/30 px-3 py-2 text-xs font-semibold text-amber-200 hover:bg-amber-500/15 disabled:opacity-40">
                  <PowerOff className="h-3.5 w-3.5" /> {t('إيقاف AnonSurf')}
                </button>
              ) : (
                <button disabled={busy} onClick={() => toggle('start')}
                  className="flex items-center gap-1.5 rounded-lg border border-emerald-500/30 px-3 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40">
                  <Power className="h-3.5 w-3.5" /> {t('تشغيل AnonSurf')}
                </button>
              )}
            </div>
          </>
        )}
      </Panel>

      <Panel title="proxychains" hint={px.config_path ?? undefined} action={<Globe2 className="h-4 w-4 text-lime-300" />}>
        <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
            <dt className="text-[11px] text-slate-500">{t('المثبّت')}</dt>
            <dd className="mt-1"><OnOffBadge on={px.installed} onKey="جاهز" offKey="غير مثبّت" /></dd>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
            <dt className="text-[11px] text-slate-500">{t('السلسلة')}</dt>
            <dd dir="ltr" className="mt-1 font-mono text-slate-200">{px.chain ?? '—'}</dd>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
            <dt className="text-[11px] text-slate-500">{t('ملف الإعداد')}</dt>
            <dd dir="ltr" className="mt-1 truncate text-left font-mono text-[11px] text-slate-300" title={px.config_path ?? ''}>{px.config_path ?? '—'}</dd>
          </div>
        </dl>
        <p className={`mt-3 rounded-xl border p-2.5 text-xs leading-6 ${px.tor_socks_configured ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200' : 'border-amber-500/30 bg-amber-500/10 text-amber-200'}`}>
          {px.tor_socks_configured ? t('Tor SOCKS5 (9050) مضبوط في proxychains') : t('Tor SOCKS5 غير مضبوط في proxychains')}
        </p>
        {px.proxies.length > 0 && (
          <div className="mt-3">
            <p className="mb-1 text-[11px] text-slate-500">proxylist</p>
            <ul dir="ltr" className="space-y-1 font-mono text-[11px] text-slate-300">
              {px.proxies.map((p, i) => (
                <li key={i} className="rounded bg-black/50 px-2 py-1 text-left">{p}</li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      <Hint>
        {t('أوقف AnonSurf قبل تشغيل WireGuard، وأوقف WireGuard قبل تشغيل AnonSurf. لا تعمل الطبقتان معاً.')}
        <span className="ms-2 inline-flex items-center gap-1 text-amber-200"><ShieldAlert className="h-3.5 w-3.5" /> AnonSurf + Tor</span>
      </Hint>
    </div>
  )
}
