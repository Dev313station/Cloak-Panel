import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, ClipboardX, Eraser, FileSearch, HardDriveDownload, RefreshCw, ShieldAlert } from 'lucide-react'
import { api } from '../api'
import type {
  EvidenceDetail, EvidenceRow, EvidenceRun, TraceApproval, TraceCategory, TracePlan, TraceRunPayload,
  TraceScanPayload, TraceVerify,
} from '../types'
import { ErrorBox, Hint, Msg, Panel, Spinner, Warn } from '../components/Cards'
import { CopyButton } from '../components/Commands'
import { VerifySummary } from '../components/VerifySummary'
import { fmtBytes, fmtRelative, shortHash } from '../lib/format'
import { useT } from '../i18n'

interface ExtraResult {
  ok: boolean
  verify?: TraceVerify
  detail?: string
  output?: string
}

export function TracePage() {
  const { t, lang } = useT()
  const qc = useQueryClient()
  const [selected, setSelected] = useState<string[] | null>(null)
  const [shred, setShred] = useState(false)
  const [plan, setPlan] = useState<TracePlan | null>(null)
  const [approvals, setApprovals] = useState<Record<string, TraceApproval>>({})
  const [result, setResult] = useState<TraceRunPayload | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [extraMsg, setExtraMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [runOpen, setRunOpen] = useState<string | null>(null)

  const scanQ = useQuery({
    queryKey: ['trace-scan', lang],
    queryFn: () => api<TraceScanPayload>('/api/trace/scan'),
    staleTime: 30_000,
  })

  const evidenceQ = useQuery({
    queryKey: ['trace-evidence', lang],
    queryFn: () => api<{ runs: EvidenceRun[]; rows: EvidenceRow[] }>('/api/trace/evidence'),
    staleTime: 15_000,
  })

  const detailQ = useQuery({
    queryKey: ['trace-evidence-detail', runOpen],
    queryFn: () => api<EvidenceDetail>(`/api/trace/evidence/${runOpen}`),
    enabled: Boolean(runOpen),
  })

  const verifyQ = useQuery({
    queryKey: ['trace-verify', lang],
    queryFn: () => api<TraceVerify>('/api/trace/verify'),
    staleTime: 15_000,
  })

  const cats: TraceCategory[] = useMemo(() => scanQ.data?.scan.categories ?? [], [scanQ.data])

  useEffect(() => {
    if (selected === null && cats.length > 0) {
      setSelected(cats.filter((c) => c.available && !c.requires_approval).map((c) => c.id))
    }
  }, [cats, selected])

  const sel = selected ?? []

  const refreshAfterRun = () => {
    qc.invalidateQueries({ queryKey: ['trace-scan'] })
    qc.invalidateQueries({ queryKey: ['trace-evidence'] })
    qc.invalidateQueries({ queryKey: ['trace-verify'] })
    qc.invalidateQueries({ queryKey: ['overview'] })
  }

  const makePlan = useMutation({
    mutationFn: () => api<TracePlan>('/api/trace/plan', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: (p) => {
      setPlan(p)
      setApprovals({})
      setResult(null)
      setMsg({ ok: true, text: t('خطة جاهزة: {id}', { id: p.run_id }) })
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const approve = useMutation({
    mutationFn: (vars: { run_id: string; category: string; reason: string; confirm: string }) =>
      api<TraceApproval>('/api/trace/approve', { method: 'POST', body: JSON.stringify(vars) }),
    onSuccess: (a, vars) => {
      setApprovals((prev) => ({ ...prev, [vars.category]: a }))
      setMsg({ ok: true, text: t('تم إصدار توكن موافقة لـ {cat}', { cat: vars.category }) })
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const run = useMutation({
    mutationFn: (vars: { run_id: string; categories: string[]; approvals: Record<string, string>; shred: boolean }) =>
      api<TraceRunPayload>('/api/trace/run', { method: 'POST', body: JSON.stringify(vars) }),
    onSuccess: (res) => {
      setResult(res)
      setPlan(null)
      setApprovals({})
      setMsg({ ok: true, text: t('تم المحو بنجاح') })
      refreshAfterRun()
    },
    onError: (e) => setMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  const extra = useMutation({
    mutationFn: (path: string) => api<ExtraResult>(path, { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: (res, path) => {
      const label = path === '/api/trace/reset-swap' ? t('تمت إعادة ضبط swap')
        : path === '/api/trace/fstrim' ? t('تم التقليم')
          : t('تم مسح الحافظة')
      setExtraMsg({ ok: res.ok, text: label })
      refreshAfterRun()
    },
    onError: (e) => setExtraMsg({ ok: false, text: e instanceof Error ? e.message : t('خطأ') }),
  })

  if (scanQ.isLoading) return <Spinner />
  if (scanQ.error || !scanQ.data) return <ErrorBox message={scanQ.error instanceof Error ? scanQ.error.message : t('تعذّر جلب نتيجة الفحص')} />
  const data = scanQ.data
  const scan = data.scan
  const labelOf = (id: string) => {
    const c = scan.categories.find((x) => x.id === id)
    return c ? (lang === 'en' ? c.label_en : c.label) : id
  }
  const selectedApprovalCats = sel.filter((id) => data.approval_categories.includes(id))
  const missingApprovals = selectedApprovalCats.filter((id) => !approvals[id]?.token)
  const canRun = Boolean(plan) && sel.length > 0 && missingApprovals.length === 0 && !run.isPending
  const busy = run.isPending || makePlan.isPending

  const toggle = (id: string) => {
    setSelected((prev) => {
      const cur = prev ?? []
      return cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]
    })
  }
  const selectAll = () => setSelected(scan.categories.map((c) => c.id))
  const clearAll = () => setSelected([])

  const doScan = () => {
    setSelected(null)
    setPlan(null)
    setApprovals({})
    qc.invalidateQueries({ queryKey: ['trace-scan'] })
  }

  const doRun = () => {
    if (!plan) return
    if (sel.length === 0) {
      setMsg({ ok: false, text: t('اختر فئة واحدة على الأقل') })
      return
    }
    if (missingApprovals.length > 0) {
      setMsg({ ok: false, text: t('الموافقة البشرية مطلوبة') })
      return
    }
    if (!window.confirm(`${t('تنفيذ المحو؟')}\n${t('ستُمسح الفئات المختارة نهائياً. هل أنت متأكد؟')}`)) return
    const tokenMap: Record<string, string> = {}
    for (const id of selectedApprovalCats) tokenMap[id] = approvals[id].token
    run.mutate({ run_id: plan.run_id, categories: sel, approvals: tokenMap, shred })
  }

  return (
    <div className="space-y-4">
      {msg && <Msg ok={msg.ok} text={msg.text} />}

      <Panel
        title={t('فحص ما يمكن محوه')}
        hint={`${t('الحجم الكلي: {size}', { size: fmtBytes(scan.total_bytes) })} · ${t('المستخدم')}: ${scan.home}`}
        action={
          <button
            disabled={scanQ.isFetching || busy}
            onClick={doScan}
            className="flex items-center gap-1.5 rounded-lg border border-lime-500/30 bg-lime-500/10 px-3 py-1.5 text-xs font-semibold text-lime-200 hover:bg-lime-500/20 disabled:opacity-40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanQ.isFetching ? 'animate-spin' : ''}`} /> {t('إعادة الفحص')}
          </button>
        }
      >
        <div className="mb-3 flex flex-wrap items-center gap-2 text-xs">
          <button onClick={selectAll} className="rounded-lg border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800/60">{t('تحديد الكل')}</button>
          <button onClick={clearAll} className="rounded-lg border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800/60">{t('إلغاء الكل')}</button>
          <label className="ms-auto flex items-center gap-2 text-slate-300">
            <input type="checkbox" checked={shred} onChange={(e) => setShred(e.target.checked)} className="accent-lime-500" />
            {t('استخدم shred عند الحذف (أبطأ وأكثر أماناً)')}
          </label>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-start text-xs">
            <thead className="text-[11px] text-slate-500">
              <tr className="border-b border-slate-800">
                <th className="py-2 ps-2 text-start font-medium"> </th>
                <th className="px-2 text-start font-medium">{t('الفئة')}</th>
                <th className="px-2 text-start font-medium">{t('الملفات')}</th>
                <th className="px-2 text-start font-medium">{t('الحجم')}</th>
                <th className="px-2 text-start font-medium">{t('النمط')}</th>
                <th className="px-2 text-start font-medium">{t('الحالة')}</th>
                <th className="pe-2 text-start font-medium">{t('نماذج')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {scan.categories.map((c) => {
                const on = sel.includes(c.id)
                return (
                  <tr key={c.id} className={on ? 'bg-lime-500/[0.03]' : ''}>
                    <td className="py-2 ps-2">
                      <input type="checkbox" checked={on} onChange={() => toggle(c.id)} className="accent-lime-500" />
                    </td>
                    <td className="px-2 py-2">
                      <div className="font-semibold text-slate-100">{lang === 'en' ? c.label_en : c.label}</div>
                      <div dir="ltr" className="text-start font-mono text-[10px] text-slate-600">{c.id}</div>
                    </td>
                    <td className="px-2 py-2 tabular-nums text-slate-300">{c.files}</td>
                    <td className="px-2 py-2 tabular-nums text-slate-300">{fmtBytes(c.bytes)}</td>
                    <td dir="ltr" className="px-2 py-2 text-left font-mono text-[11px] text-slate-400">{c.mode}</td>
                    <td className="px-2 py-2">
                      {c.requires_approval
                        ? <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] font-semibold text-amber-200"><ShieldAlert className="h-3 w-3" /> {t('تحتاج موافقة')}</span>
                        : c.available
                          ? <span className="text-[11px] text-emerald-300">{t('متاحة')}</span>
                          : <span className="text-[11px] text-slate-500">{t('غير متاحة')}</span>}
                    </td>
                    <td className="pe-2 py-2">
                      {c.sample.length > 0 ? (
                        <details>
                          <summary className="cursor-pointer text-[11px] text-slate-400">{c.sample.length}</summary>
                          <ul dir="ltr" className="mt-1 max-w-md space-y-0.5 text-left font-mono text-[10px] text-slate-500">
                            {c.sample.map((s, i) => <li key={i} className="break-all">{s}</li>)}
                          </ul>
                        </details>
                      ) : (
                        <span className="text-[11px] text-slate-600">{t('فارغ')}</span>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-[11px] leading-5 text-slate-500">
          {t('الملفات المرشّحة')}: {sel.length} / {scan.categories.length}
        </p>
      </Panel>

      <Panel
        title={t('الخطة')}
        hint={t('الخطة صالحة 30 دقيقة — أعد الفحص إن انتهت.')}
        action={
          <button
            disabled={busy}
            onClick={() => makePlan.mutate()}
            className="flex items-center gap-1.5 rounded-lg border border-lime-500/30 bg-lime-500/10 px-3 py-1.5 text-xs font-semibold text-lime-200 hover:bg-lime-500/20 disabled:opacity-40"
          >
            <FileSearch className="h-3.5 w-3.5" /> {t('إنشاء خطة')}
          </button>
        }
      >
        {!plan ? (
          <p className="text-xs text-slate-500">{t('لا توجد خطة بعد — اضغط «إنشاء خطة»')}</p>
        ) : (
          <div className="space-y-3">
            <p className="flex flex-wrap items-center gap-2 text-xs text-slate-300">
              <b>{t('خطة جاهزة: {id}', { id: plan.run_id })}</b>
              <span className="rounded-full border border-slate-800 bg-slate-900/60 px-2.5 py-0.5 text-[11px] text-slate-400">
                {t('جولة')} {plan.run_id}
              </span>
            </p>

            {selectedApprovalCats.length > 0 && (
              <div className="rounded-xl border border-amber-500/35 bg-amber-500/[0.05] p-3">
                <p className="flex items-center gap-1.5 text-xs font-bold text-amber-200">
                  <ShieldAlert className="h-4 w-4" /> {t('الموافقة البشرية مطلوبة')}
                </p>
                <p className="mt-1 text-[11px] leading-5 text-amber-100/80">
                  {t('هذه الفئات تمسح سجلات النظام/journald — تتطلب موافقة بشرية صريحة لكل فئة.')}
                </p>
                <div className="mt-3 space-y-2">
                  {selectedApprovalCats.map((id) => (
                    <ApprovalRow
                      key={id}
                      runId={plan.run_id}
                      categoryId={id}
                      label={labelOf(id)}
                      phrase={data.confirm_phrase}
                      approval={approvals[id]}
                      busy={approve.isPending}
                      onApprove={(reason, confirm) => approve.mutate({ run_id: plan.run_id, category: id, reason, confirm })}
                    />
                  ))}
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <button
                disabled={!canRun}
                onClick={doRun}
                className="flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 disabled:opacity-40"
              >
                <Eraser className="h-3.5 w-3.5" /> {t('تنفيذ المحو')}
              </button>
              {missingApprovals.length > 0 && (
                <span className="text-[11px] text-amber-200">{t('الموافقة البشرية مطلوبة')}: {missingApprovals.map(labelOf).join(', ')}</span>
              )}
              {sel.length === 0 && <span className="text-[11px] text-amber-200">{t('اختر فئة واحدة على الأقل')}</span>}
            </div>
          </div>
        )}
      </Panel>

      <Warn>{t('تحذير: هذه العملية لا رجعة فيها. راجع الفئات والأحجام أولاً.')}</Warn>

      {result && (
        <Panel title={t('نتيجة المحو')} hint={`${t('جولة')} ${result.run_id} · ${result.shred ? 'shred' : 'unlink'}`}>
          <p className="mb-3 text-xs font-semibold text-emerald-300">{t('تم المحو بنجاح')}</p>
          <ul className="space-y-2">
            {result.results.map((r) => (
              <li key={r.id} className="rounded-xl border border-slate-800 bg-slate-950/40 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{labelOf(r.id)}</span>
                  <span className="text-emerald-300">{t('محو {n} ملف ({size})', { n: r.removed ?? r.files, size: fmtBytes(r.freed ?? r.bytes ?? 0) })}</span>
                </div>
                {r.method && <p className="mt-1 text-[11px] text-slate-500">{t('طريقة: {method}', { method: r.method })}</p>}
                {r.detail && <p dir="ltr" className="mt-1 break-all font-mono text-[10px] text-rose-300">{r.detail}</p>}
              </li>
            ))}
          </ul>

          <h3 className="mt-4 text-xs font-bold text-slate-200">{t('الأدلة (قبل/بعد)')}</h3>
          <div className="mt-2 grid gap-3 sm:grid-cols-2">
            <EvidenceRefCard phase={t('قبل')} path={result.evidence.before.path} sha={result.evidence.before.sha256} files={result.evidence.before.files} bytes={result.evidence.before.bytes} />
            <EvidenceRefCard phase={t('بعد')} path={result.evidence.after.path} sha={result.evidence.after.sha256} files={result.evidence.after.files} bytes={result.evidence.after.bytes} />
          </div>

          <h3 className="mt-4 text-xs font-bold text-slate-200">{t('التحقق بعد المحو')}</h3>
          <div className="mt-2"><VerifySummary verify={result.verify} /></div>
        </Panel>
      )}

      <Panel title={t('التحقق بعد المحو')} action={<HardDriveDownload className="h-4 w-4 text-lime-300" />}>
        {verifyQ.isLoading ? <Spinner /> : verifyQ.data ? <VerifySummary verify={verifyQ.data} /> : <p className="text-xs text-slate-500">—</p>}
        {extraMsg && <p className={`mt-3 text-xs ${extraMsg.ok ? 'text-emerald-300' : 'text-rose-300'}`}>{extraMsg.text}</p>}
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            disabled={extra.isPending}
            onClick={() => {
              if (window.confirm(t('إعادة ضبط swap (swapoff + swapon)؟'))) extra.mutate('/api/trace/reset-swap')
            }}
            className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40"
          >
            {t('إعادة ضبط swap')}
          </button>
          <button
            disabled={extra.isPending}
            onClick={() => extra.mutate('/api/trace/fstrim')}
            className="rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40"
          >
            {t('تقليم القرص (fstrim)')}
          </button>
          <button
            disabled={extra.isPending}
            onClick={() => extra.mutate('/api/trace/clipboard')}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs font-semibold text-slate-300 hover:bg-slate-800/60 disabled:opacity-40"
          >
            <ClipboardX className="h-3.5 w-3.5" /> {t('مسح الحافظة')}
          </button>
        </div>
      </Panel>

      <Panel title={t('آخر جولات الأدلة')} hint="/var/lib/cloak-panel/evidence">
        {!evidenceQ.data || evidenceQ.data.runs.length === 0 ? (
          <p className="text-xs text-slate-500">{t('لا جولات أدلة بعد')}</p>
        ) : (
          <>
            <ul className="space-y-1.5">
              {evidenceQ.data.runs.map((r) => (
                <li key={r.run_id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs">
                  <span dir="ltr" className="font-mono text-slate-300">{r.run_id}</span>
                  <span className="flex items-center gap-2 text-[11px] text-slate-500">
                    {t('قبل')}: {r.has_before ? '✓' : '—'} · {t('بعد')}: {r.has_after ? '✓' : '—'}
                    <button
                      onClick={() => setRunOpen(runOpen === r.run_id ? null : r.run_id)}
                      className="rounded-lg border border-lime-500/30 px-2 py-1 font-semibold text-lime-200 hover:bg-lime-500/15"
                    >
                      {t('عرض الأدلة')}
                    </button>
                  </span>
                </li>
              ))}
            </ul>
            {runOpen && (
              <div className="mt-3 rounded-xl border border-slate-800 bg-black/50 p-3">
                {detailQ.isLoading ? <Spinner /> : detailQ.data ? (
                  <EvidenceDetailView detail={detailQ.data} labelOf={labelOf} />
                ) : (
                  <p className="text-xs text-slate-500">{t('لا بيانات')}</p>
                )}
              </div>
            )}
            {evidenceQ.data.rows.length > 0 && (
              <details className="mt-3">
                <summary className="cursor-pointer text-xs text-slate-400">{t('جولة')} / evidence rows ({evidenceQ.data.rows.length})</summary>
                <div className="mt-2 overflow-x-auto">
                  <table className="w-full text-start text-[11px]">
                    <thead className="text-slate-500">
                      <tr className="border-b border-slate-800">
                        <th className="py-1 ps-2 text-start font-medium">{t('وقت الجولة')}</th>
                        <th className="px-2 text-start font-medium">{t('الإجراء')}</th>
                        <th className="px-2 text-start font-medium">{t('المسار')}</th>
                        <th className="pe-2 text-start font-medium">{t('بصمة SHA-256')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {evidenceQ.data.rows.map((row) => (
                        <tr key={row.id}>
                          <td className="whitespace-nowrap py-1.5 ps-2 text-slate-400">{fmtRelative(row.ts)}</td>
                          <td dir="ltr" className="px-2 py-1.5 text-left font-mono text-slate-400">{row.action}</td>
                          <td dir="ltr" className="px-2 py-1.5 text-left font-mono text-slate-400">{row.path}</td>
                          <td dir="ltr" className="px-2 py-1.5 text-left font-mono text-slate-500" title={row.sha256}>{shortHash(row.sha256)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            )}
          </>
        )}
      </Panel>

      <Hint>
        <AlertTriangle className="me-1 inline h-3.5 w-3.5 text-amber-300" /> {t('هذه الفئات تمسح سجلات النظام/journald — تتطلب موافقة بشرية صريحة لكل فئة.')}
      </Hint>
    </div>
  )
}

function ApprovalRow({ runId, categoryId, label, phrase, approval, busy, onApprove }: {
  runId: string
  categoryId: string
  label: string
  phrase: string
  approval?: TraceApproval
  busy: boolean
  onApprove: (reason: string, confirm: string) => void
}) {
  const { t } = useT()
  const [reason, setReason] = useState('')
  const [confirm, setConfirm] = useState('')

  return (
    <div className="rounded-xl border border-slate-800 bg-black/40 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold text-slate-100">{label} <span dir="ltr" className="font-mono text-[10px] text-slate-600">({categoryId})</span></span>
        {approval?.token && (
          <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
            {t('توكن صالح لـ {cat} (ينتهي {rel})', { cat: categoryId, rel: fmtRelative(approval.expires_at) })}
          </span>
        )}
      </div>
      {approval?.token ? (
        <p className="mt-2 text-[11px] text-slate-500">{t('جولة')} {runId} · {approval.reason || '—'}</p>
      ) : (
        <form
          className="mt-2 grid gap-2 sm:grid-cols-[1fr_1fr_auto]"
          onSubmit={(e) => {
            e.preventDefault()
            onApprove(reason, confirm)
          }}
        >
          <input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={t('السبب (للتوثيق)')}
            className="rounded-lg border border-slate-700 bg-slate-950/70 px-2 py-1.5 text-xs text-slate-200 outline-none focus:border-amber-500/60"
          />
          <input
            dir="ltr"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            placeholder={t('اكتب العبارة حرفياً: {phrase}', { phrase })}
            className="rounded-lg border border-slate-700 bg-slate-950/70 px-2 py-1.5 text-left font-mono text-xs text-amber-200 outline-none focus:border-amber-500/60"
          />
          <button
            type="submit"
            disabled={busy}
            className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-bold text-amber-200 hover:bg-amber-500/25 disabled:opacity-40"
          >
            {t('اعتماد')}
          </button>
        </form>
      )}
    </div>
  )
}

function EvidenceRefCard({ phase, path, sha, files, bytes }: {
  phase: string
  path: string
  sha: string
  files: number
  bytes: number
}) {
  const { t } = useT()
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3 text-[11px]">
      <div className="flex items-center justify-between gap-2">
        <span className="font-semibold text-slate-200">{phase}</span>
        <span dir="ltr" className="font-mono text-slate-400">{t('ملفات: {n}', { n: files })} · {fmtBytes(bytes)}</span>
      </div>
      <p dir="ltr" className="mt-1.5 break-all text-left font-mono text-slate-400">{path}</p>
      <div className="mt-1.5 flex flex-wrap items-center gap-2">
        <span className="text-slate-500">{t('بصمة SHA-256')}:</span>
        <code dir="ltr" className="rounded bg-black/60 px-1.5 font-mono text-lime-200" title={sha}>{shortHash(sha)}</code>
        <CopyButton text={path} label={t('نسخ المسار')} />
      </div>
    </div>
  )
}

function EvidenceDetailView({ detail, labelOf }: { detail: EvidenceDetail; labelOf: (id: string) => string }) {
  const { t } = useT()
  const snaps = [
    { key: 'before', title: t('قبل'), snap: detail.before },
    { key: 'after', title: t('بعد'), snap: detail.after },
  ]
  return (
    <div className="space-y-3">
      <p dir="ltr" className="text-left font-mono text-xs text-lime-200">{detail.run_id}</p>
      <div className="grid gap-3 lg:grid-cols-2">
        {snaps.map(({ key, title, snap }) => (
          <div key={key} className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">
            <h4 className="text-xs font-bold text-slate-200">
              {title} <span className="ms-1 font-normal text-slate-500">{snap ? fmtRelative(snap.time) : ''}</span>
            </h4>
            {!snap ? (
              <p className="mt-1 text-[11px] text-slate-500">{t('لا بيانات')}</p>
            ) : (
              <ul className="mt-2 space-y-2 text-[11px]">
                {Object.entries(snap.categories).map(([cid, cat]) => (
                  <li key={cid} className="rounded-lg border border-slate-800/80 bg-black/40 p-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-200">{labelOf(cid)}</span>
                      <span dir="ltr" className="font-mono text-slate-500">{t('ملفات: {n}', { n: cat.files })} · {fmtBytes(cat.bytes)}</span>
                    </div>
                    {cat.items.length > 0 ? (
                      <ul dir="ltr" className="mt-1 max-h-44 space-y-0.5 overflow-auto text-left font-mono text-[10px] text-slate-400">
                        {cat.items.map((it, i) => (
                          <li key={i} className="break-all">{it.path} <span className="text-slate-600">· {fmtBytes(it.size)}{it.sha256 ? ` · ${shortHash(it.sha256)}` : ''}</span></li>
                        ))}
                      </ul>
                    ) : (
                      <p className="mt-1 text-[10px] text-slate-600">{t('لا ملفات')}</p>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
