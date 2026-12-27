import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Fingerprint, RefreshCw, Shuffle, Undo2 } from 'lucide-react'
import { api } from '../api'
import type { MacInterface, MacPayload } from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner, Warn } from '../components/Cards'
import { useT } from '../i18n'

export function IdentityPage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [reactivate, setReactivate] = useState(false)

  const q = useQuery({
    queryKey: ['mac', lang],
    queryFn: () => api<MacPayload>('/api/mac'),
    refetchInterval: 15_000,
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['mac'] })
    qc.invalidateQueries({ queryKey: ['overview'] })
  }

  const policy = useMutation({
    mutationFn: (vars: { connection: string; policy: string }) =>
      api<{ ok: boolean }>('/api/mac/policy', {
        method: 'POST',
        body: JSON.stringify({ ...vars, reactivate }),
      }),
    onSuccess: (_r, vars) => {
      setMsg({ ok: true, text: t('تم تحديث سياسة MAC لـ {conn}', { conn: vars.connection }) })
      refresh()
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const macchanger = useMutation({
    mutationFn: (vars: { interface: string; mode: 'show' | 'random' | 'permanent' }) =>
      api<{ ok: boolean; current_mac?: string; permanent_mac?: string; output?: string }>('/api/mac/macchanger', {
        method: 'POST',
        body: JSON.stringify(vars),
      }),
    onSuccess: (res, vars) => {
      if (vars.mode === 'show') {
        setMsg({
          ok: true,
          text: t('MAC الحالي: {mac} · الدائم: {perm}', {
            mac: res.current_mac ?? '—',
            perm: res.permanent_mac ?? '—',
          }),
        })
      } else {
        setMsg({ ok: true, text: t('تم') })
        refresh()
      }
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  if (q.isLoading) return <Spinner />
  if (q.error || !q.data) return <ErrorBox message={q.error instanceof Error ? q.error.message : t('تعذّر جلب حالة الهوية')} />
  const d = q.data
  const busy = policy.isPending || macchanger.isPending

  const changeMac = (iface: MacInterface, mode: 'random' | 'permanent') => {
    if (iface.state === 'up' || macchanger.isPending) return
    const ok = window.confirm(mode === 'random' ? t('عشوائي جديد') : t('استعادة الدائم'))
    if (ok) macchanger.mutate({ interface: iface.name, mode })
  }

  const applyPolicy = (conn: string, pol: string) => policy.mutate({ connection: conn, policy: pol })

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}
      {!d.macchanger_available && <Warn>macchanger — {t('غير مثبّت')}</Warn>}

      <Panel
        title={t('واجهات الشبكة')}
        hint={t('عشوائية MAC وواجهات الشبكة')}
        action={<Fingerprint className="h-4 w-4 text-lime-300" />}
      >
        <div className="overflow-x-auto">
          <table className="w-full text-start text-xs">
            <thead className="text-[11px] text-slate-500">
              <tr className="border-b border-slate-800">
                <th className="py-2 ps-2 text-start font-medium">{t('الواجهة')}</th>
                <th className="px-2 text-start font-medium">MAC</th>
                <th className="px-2 text-start font-medium">{t('الحالة')}</th>
                <th className="px-2 text-start font-medium">{t('النوع')}</th>
                <th className="pe-2 text-start font-medium">{t('الإجراء')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {d.interfaces.map((iface) => (
                <tr key={iface.name}>
                  <td dir="ltr" className="whitespace-nowrap py-2 ps-2 text-left font-mono font-semibold text-lime-200">{iface.name}</td>
                  <td dir="ltr" className="whitespace-nowrap px-2 py-2 text-left font-mono text-slate-300">{iface.mac}</td>
                  <td className="whitespace-nowrap px-2 py-2 text-slate-400">{iface.state}</td>
                  <td className="whitespace-nowrap px-2 py-2 text-slate-400">{iface.wireless ? t('لاسلكي') : t('سلكي')}</td>
                  <td className="pe-2 py-2">
                    <div className="flex flex-wrap gap-1.5">
                      <button disabled={busy} onClick={() => macchanger.mutate({ interface: iface.name, mode: 'show' })}
                        className="rounded-lg border border-slate-700 px-2 py-1 text-[11px] font-semibold text-slate-300 hover:border-lime-500/40 hover:text-lime-200 disabled:opacity-40">
                        {t('عرض MAC')}
                      </button>
                      <button disabled={busy || iface.state === 'up'} onClick={() => changeMac(iface, 'random')}
                        title={iface.state === 'up' ? t('الواجهة تعمل (up) — افصلها أولاً قبل تغيير MAC') : t('عشوائي جديد')}
                        className="flex items-center gap-1 rounded-lg border border-emerald-500/30 px-2 py-1 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40">
                        <Shuffle className="h-3 w-3" /> {t('عشوائي جديد')}
                      </button>
                      <button disabled={busy || iface.state === 'up'} onClick={() => changeMac(iface, 'permanent')}
                        title={iface.state === 'up' ? t('الواجهة تعمل (up) — افصلها أولاً قبل تغيير MAC') : t('استعادة الدائم')}
                        className="flex items-center gap-1 rounded-lg border border-slate-700 px-2 py-1 text-[11px] font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40">
                        <Undo2 className="h-3 w-3" /> {t('استعادة الدائم')}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {d.interfaces.length === 0 && (
                <tr><td colSpan={5} className="py-3 text-slate-500">—</td></tr>
              )}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-[11px] leading-5 text-slate-500">{t('عشوائية MAC تكسر اتصالك الحالي مؤقتاً؛ غيّرها فقط عندما تكون مستعداً لإعادة الاتصال.')}</p>
      </Panel>

      <Panel
        title={t('سياسة MAC')}
        hint="NetworkManager cloned-mac-address"
        action={
          <label className="flex items-center gap-2 text-[11px] text-slate-400">
            <input type="checkbox" checked={reactivate} onChange={(e) => setReactivate(e.target.checked)} className="accent-lime-500" />
            {t('إعادة تفعيل الاتصال بعد التطبيق')}
          </label>
        }
      >
        {d.connections.length === 0 ? (
          <p className="text-xs text-slate-500">—</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs">
              <thead className="text-[11px] text-slate-500">
                <tr className="border-b border-slate-800">
                  <th className="py-2 ps-2 text-start font-medium">{t('الاتصال')}</th>
                  <th className="px-2 text-start font-medium">{t('النوع')}</th>
                  <th className="px-2 text-start font-medium">{t('الجهاز')}</th>
                  <th className="px-2 text-start font-medium">{t('سياسة الاتصال')}</th>
                  <th className="pe-2 text-start font-medium">{t('الإجراء')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {d.connections.map((c) => {
                  const randomized = c.randomized ?? (c.cloned_mac === 'random' || c.cloned_mac === 'stable')
                  return (
                    <tr key={c.name}>
                      <td className="py-2 ps-2 font-semibold text-slate-100">{c.name}</td>
                      <td dir="ltr" className="px-2 py-2 text-left font-mono text-[11px] text-slate-400">{c.type}</td>
                      <td dir="ltr" className="px-2 py-2 text-left font-mono text-[11px] text-slate-400">{c.device || '—'}</td>
                      <td className="px-2 py-2">
                        <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${randomized ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-slate-600/50 bg-slate-500/10 text-slate-300'}`}>
                          {c.cloned_mac || t('افتراضي')}
                        </span>
                      </td>
                      <td className="pe-2 py-2">
                        <div className="flex flex-wrap gap-1.5">
                          <button disabled={busy} onClick={() => applyPolicy(c.name, 'random')}
                            className="flex items-center gap-1 rounded-lg border border-emerald-500/30 px-2 py-1 text-[11px] font-semibold text-emerald-200 hover:bg-emerald-500/15 disabled:opacity-40">
                            <RefreshCw className="h-3 w-3" /> {t('تفعيل العشوائية')}
                          </button>
                          <button disabled={busy} onClick={() => applyPolicy(c.name, '')}
                            className="rounded-lg border border-slate-700 px-2 py-1 text-[11px] font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40">
                            {t('تعطيل العشوائية')}
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Hint>
        {t('سياسة MAC')}: <span dir="ltr" className="font-mono">random</span> / <span dir="ltr" className="font-mono">stable</span> / <span dir="ltr" className="font-mono">permanent</span> — {t('تطبيق السياسة')} <code dir="ltr" className="rounded bg-slate-800 px-1 text-lime-200">nmcli connection modify</code>.
      </Hint>
    </div>
  )
}
