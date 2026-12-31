"""FastAPI app: cloak-panel JSON API + built React frontend."""
from __future__ import annotations

import json
import logging
import secrets
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import (advisor, anonymity, browsers, compatibility, config, db, dns, exec_safe, i18n,
               killswitch, layerlock, mac, opsec, presets, services, session, trace, updates,
               version, wireguard)

log = logging.getLogger("api")

APP_NAME = "cloak-panel"

_ERROR_AR = {
    "approval_required": "محو هذه الفئة يتطلب موافقة بشرية صالحة لهذه الجولة",
    "plan_expired": "انتهت الخطة أو لم تعد موجودة — أعد الفحص أولاً",
    "confirm_mismatch": "عبارة التأكيد غير مطابقة — اكتب العبارة المطلوبة حرفياً",
    "not_restricted": "هذه الفئة لا تحتاج موافقة بشرية",
    "no_categories": "اختر فئة واحدة على الأقل",
    "unknown_category": "فئة غير معروفة",
    "session_active": "توجد جلسة نشطة — أوقفها أولاً",
    "no_session": "لا توجد جلسة نشطة",
    "conflict": "تعارض مع أداة أخرى نشطة",
    "dnscrypt": "DNS المشفّر (dnscrypt-proxy) نشط — أوقفه قبل تشغيل AnonSurf",
    "invalid": "اسم غير صالح",
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="Cloak Panel", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    ),
}


@app.middleware("http")
async def security_headers(request: Any, call_next: Any) -> Any:
    resp = await call_next(request)
    for key, value in _SECURITY_HEADERS.items():
        resp.headers.setdefault(key, value)
    return resp


def _read_token() -> str:
    try:
        return config.TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def require_token(
    authorization: str | None = Header(default=None),
    x_cp_token: str | None = Header(default=None),
    lang: str = Depends(i18n.get_lang),
) -> None:
    expected = _read_token()
    en = lang == "en"
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Server token is not configured (check /etc/cloak-panel/token)" if en
            else "التوكن غير مهيأ على الخادم (تحقق من /etc/cloak-panel/token)",
        )
    given = ""
    if authorization and authorization.lower().startswith("bearer "):
        given = authorization[7:].strip()
    elif x_cp_token:
        given = x_cp_token.strip()
    if not given or not secrets.compare_digest(given, expected):
        raise HTTPException(status_code=401, detail="Invalid token" if en else "توكن غير صالح")


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _fail(res: dict[str, Any], lang: str, status: int | None = None) -> HTTPException:
    code = res.get("error") or res.get("conflict") or "failed"
    detail = res.get("detail") or code
    if lang == "ar" and code in _ERROR_AR:
        detail = _ERROR_AR[code]
    if status is None:
        if code in ("approval_required", "confirm_mismatch"):
            status = 403
        elif code in ("session_active", "conflict", "wireguard", "anonsurf", "killswitch", "dnscrypt"):
            status = 409
        elif code in ("plan_expired", "no_categories", "unknown_category", "not_restricted",
                      "invalid", "unknown_preset"):
            status = 422
        else:
            status = 409
    return HTTPException(status_code=status, detail=detail)


@contextmanager
def _layer_guard(lang: str) -> Any:
    """Serialize direct layer mutations with preset operations (non-blocking)."""
    if not layerlock.try_acquire():
        raise HTTPException(
            status_code=409,
            detail=("Another layer operation is running — wait for it to finish" if lang == "en"
                    else "عملية طبقة أخرى قيد التنفيذ — انتظر اكتمالها"),
        )
    try:
        yield
    finally:
        layerlock.release()


# ---------------- public ----------------

@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"ok": True, "app": APP_NAME, "version": version.VERSION, "time": db.now_iso()}


@app.get("/api/meta")
def meta() -> dict[str, Any]:
    return {
        "app": APP_NAME, "version": version.VERSION, "repo_url": version.REPO_URL,
        "releases_url": version.RELEASES_URL, "host": config.HOST, "port": config.PORT,
    }


# ---------------- overview ----------------

@app.get("/api/overview", dependencies=[Depends(require_token)])
def overview(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    wg = wireguard.status()
    anon = anonymity.anonsurf_status()
    ks = killswitch.status()
    dns_st = dns.status()
    op = opsec.assess(lang)
    chain = db.verify_chain()
    return {
        "time": db.now_iso(),
        "version": version.VERSION,
        "wireguard": {"active": wg["active"], "interfaces": [i["name"] for i in wg["interfaces"]]},
        "anonymity": anon,
        "proxychains": anonymity.proxychains_status(),
        "killswitch": ks,
        "dns": dns_st,
        "opsec": {
            "score": op.get("score"), "band": op.get("band"), "checks": op.get("checks", []),
            "level": op.get("level"), "verdict": op.get("verdict"),
            "earned_weight": op.get("earned_weight"), "max_weight": op.get("max_weight"),
        },
        "session": session.current(),
        "audit": chain,
        "updates": updates.current_state().get("panel"),
    }


# ---------------- wireguard + kill-switch ----------------

@app.get("/api/wireguard", dependencies=[Depends(require_token)])
def wireguard_get() -> dict[str, Any]:
    anon = anonymity.anonsurf_status()
    return {"status": wireguard.status(), "configs": wireguard.list_configs(),
            "killswitch": killswitch.status(),
            "anonymity": {"anonsurf": bool(anon.get("anonsurf")), "tor": bool(anon.get("tor"))}}


@app.post("/api/wireguard/{name}/up", dependencies=[Depends(require_token)])
def wireguard_up(name: str, payload: dict[str, Any] | None = None,
                 lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    if not wireguard.NAME_RE.match(name or ""):
        raise _fail({"error": "invalid", "detail": "Invalid WireGuard name"}, lang)
    with _layer_guard(lang):
        res = wireguard.up(name, use_killswitch=_truthy(p.get("killswitch", True)), lang=lang)
        if not res.get("ok"):
            raise _fail(res, lang)
        return res


@app.post("/api/wireguard/{name}/down", dependencies=[Depends(require_token)])
def wireguard_down(name: str, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    with _layer_guard(lang):
        res = wireguard.down(name)
        if not res.get("ok"):
            raise _fail(res, lang)
        return res


@app.post("/api/wireguard/killswitch/{action}", dependencies=[Depends(require_token)])
def killswitch_action(action: str, payload: dict[str, Any] | None = None,
                      lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    en = lang == "en"
    if action not in ("on", "off"):
        raise HTTPException(status_code=422, detail="Action must be on or off" if en else "الإجراء يجب أن يكون on أو off")
    with _layer_guard(lang):
        if action == "off":
            res = killswitch.remove()
        else:
            p = payload or {}
            iface = str(p.get("iface") or "").strip()
            if not iface:
                st = wireguard.status()
                if st["interfaces"]:
                    iface = st["interfaces"][0]["name"]
                else:
                    # No live tunnel: fall back to the first configured endpoint so the
                    # tunnel interface is allowed as soon as it comes up, or None
                    # (standalone mode) when nothing is configured at all.
                    try:
                        cfgs = wireguard.list_configs()
                    except Exception:
                        cfgs = []
                    iface = str(cfgs[0]["name"]) if cfgs else ""
            targets = wireguard.endpoints_for(iface) if iface else None
            res = killswitch.apply(iface or None, allowed_targets=targets)
        if not res.get("ok"):
            raise _fail(res, lang)
        return res


# ---------------- anonymity ----------------

@app.get("/api/anonymity", dependencies=[Depends(require_token)])
def anonymity_get() -> dict[str, Any]:
    wg = wireguard.status()
    return {"anonsurf": anonymity.anonsurf_status(), "proxychains": anonymity.proxychains_status(),
            "wireguard_active": wg["active"],
            "wireguard_interfaces": [i["name"] for i in wg.get("interfaces", [])],
            "killswitch_active": bool(killswitch.status().get("active")),
            "dnscrypt_active": bool(dns.status().get("service_active"))}


@app.post("/api/anonymity/anonsurf/{action}", dependencies=[Depends(require_token)])
def anonsurf_action(action: str, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    en = lang == "en"
    if action not in ("start", "stop"):
        raise HTTPException(status_code=422, detail="Action must be start or stop" if en else "الإجراء يجب أن يكون start أو stop")
    with _layer_guard(lang):
        res = anonymity.start_anonsurf(lang) if action == "start" else anonymity.stop_anonsurf()
        if not res.get("ok"):
            raise _fail(res, lang)
        return res


# ---------------- MAC ----------------

@app.get("/api/mac", dependencies=[Depends(require_token)])
def mac_get() -> dict[str, Any]:
    return mac.info()


@app.post("/api/mac/policy", dependencies=[Depends(require_token)])
def mac_policy(payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    conn = str(p.get("connection") or "").strip()
    policy = str(p.get("policy") if p.get("policy") is not None else "").strip()
    if not conn:
        raise _fail({"error": "invalid", "detail": "Connection is required"}, lang)
    res = mac.set_policy(conn, policy, reactivate=_truthy(p.get("reactivate", False)))
    if not res.get("ok"):
        raise _fail(res, lang)
    return res


@app.post("/api/mac/macchanger", dependencies=[Depends(require_token)])
def mac_macchanger(payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    iface = str(p.get("interface") or "").strip()
    mode = str(p.get("mode") or "show").strip()
    res = mac.macchanger(iface, mode)
    if not res.get("ok"):
        raise _fail(res, lang)
    return res


# ---------------- DNS ----------------

@app.get("/api/dns", dependencies=[Depends(require_token)])
def dns_get() -> dict[str, Any]:
    return dns.status()


@app.post("/api/dns/{action}", dependencies=[Depends(require_token)])
def dns_action(action: str, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    en = lang == "en"
    if action not in ("enable", "disable"):
        raise HTTPException(status_code=422, detail="Action must be enable or disable" if en else "الإجراء يجب أن يكون enable أو disable")
    with _layer_guard(lang):
        res = dns.enable(lang) if action == "enable" else dns.disable()
        if not res.get("ok"):
            raise _fail(res, lang)
        return res


# ---------------- browsers / firejail ----------------

@app.get("/api/browsers", dependencies=[Depends(require_token)])
def browsers_get() -> dict[str, Any]:
    return {"browsers": browsers.detect(), "firejail_installed": bool(
        __import__("shutil").which("firejail"))}


@app.post("/api/browsers/preview", dependencies=[Depends(require_token)])
def browsers_preview(payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    res = browsers.preview(str(p.get("browser") or ""), firejail=_truthy(p.get("firejail", True)))
    if not res.get("ok"):
        raise _fail(res, lang, status=422)
    return res


# ---------------- OPSEC / exposure ----------------

@app.get("/api/opsec", dependencies=[Depends(require_token)])
def opsec_get(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return opsec.assess(lang)


@app.post("/api/opsec/online", dependencies=[Depends(require_token)])
def opsec_online(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    res = opsec.online_check(lang)
    if not res.get("ok"):
        raise HTTPException(status_code=502, detail=str(res.get("detail") or "online check failed"))
    return res


# ---------------- trace eraser ----------------

@app.get("/api/trace/scan", dependencies=[Depends(require_token)])
def trace_scan() -> dict[str, Any]:
    return {"scan": trace.scan(), "confirm_phrase": trace.CONFIRM_PHRASE,
            "approval_categories": list(trace.APPROVAL_CATEGORIES)}


@app.post("/api/trace/plan", dependencies=[Depends(require_token)])
def trace_plan() -> dict[str, Any]:
    return trace.create_plan()


@app.post("/api/trace/approve", dependencies=[Depends(require_token)])
def trace_approve(payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    res = trace.request_approval(
        str(p.get("run_id") or ""), str(p.get("category") or ""),
        str(p.get("reason") or ""), str(p.get("confirm") or ""),
    )
    if not res.get("ok"):
        raise _fail(res, lang)
    return res


@app.post("/api/trace/run", dependencies=[Depends(require_token)])
def trace_run(payload: dict[str, Any], lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    cats = p.get("categories")
    if not isinstance(cats, list):
        raise _fail({"error": "no_categories", "detail": "categories must be a list"}, lang)
    approvals = p.get("approvals") if isinstance(p.get("approvals"), dict) else {}
    res = trace.run_plan(str(p.get("run_id") or ""), cats, approvals=approvals,
                         shred=_truthy(p.get("shred", False)))
    if not res.get("ok"):
        raise _fail(res, lang)
    return res


@app.post("/api/trace/reset-swap", dependencies=[Depends(require_token)])
def trace_reset_swap(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    res = trace.reset_swap()
    if not res.get("ok"):
        raise _fail(res, lang)
    return res


@app.post("/api/trace/fstrim", dependencies=[Depends(require_token)])
def trace_fstrim(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    res = trace.trim()
    if not res.get("ok"):
        raise _fail(res, lang)
    return res


@app.post("/api/trace/clipboard", dependencies=[Depends(require_token)])
def trace_clipboard(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    rc, out, err = exec_safe.run(["qdbus", "org.kde.klipper", "/klipper", "clearClipboardHistory"], timeout=10)
    if rc != 0:
        raise HTTPException(
            status_code=409,
            detail=("Could not clear the clipboard (qdbus/klipper unavailable)" if lang == "en"
                    else "تعذّر مسح الحافظة (qdbus/klipper غير متاح)"),
        )
    db.append_audit("trace.clipboard", "")
    return {"ok": True, "detail": (out or "").strip()[:200]}


@app.get("/api/trace/verify", dependencies=[Depends(require_token)])
def trace_verify() -> dict[str, Any]:
    return trace.post_verify()


@app.get("/api/trace/evidence", dependencies=[Depends(require_token)])
def trace_evidence() -> dict[str, Any]:
    return {"runs": trace.list_evidence_runs(), "rows": db.list_evidence(limit=100)}


@app.get("/api/trace/evidence/{run_id}", dependencies=[Depends(require_token)])
def trace_evidence_detail(run_id: str, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    detail = trace.evidence_detail(run_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Evidence run not found" if lang == "en" else "جولة الأدلة غير موجودة")
    return detail


# ---------------- no-trace session ----------------

@app.get("/api/session", dependencies=[Depends(require_token)])
def session_get() -> dict[str, Any]:
    return {"session": session.current()}


@app.post("/api/session/start", dependencies=[Depends(require_token)])
def session_start(payload: dict[str, Any] | None = None, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    browser = str(p.get("browser") or "").strip() or None
    with _layer_guard(lang):
        res = session.start(browser=browser, size_mb=p.get("size_mb") or session.DEFAULT_SIZE_MB,
                            firejail=_truthy(p.get("firejail", True)), lang=lang)
        if not res.get("ok"):
            raise _fail(res, lang)
        return res


@app.post("/api/session/stop", dependencies=[Depends(require_token)])
def session_stop(payload: dict[str, Any] | None = None, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    p = payload or {}
    with _layer_guard(lang):
        res = session.stop(reset_swap=_truthy(p.get("reset_swap", False)),
                           trim=_truthy(p.get("trim", False)), lang=lang)
        if not res.get("ok"):
            raise _fail(res, lang)
        return res


# ---------------- services / updates / audit ----------------

@app.get("/api/services", dependencies=[Depends(require_token)])
def services_get(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return {"services": services.list_services(lang), "actions": list(services.ACTIONS),
            **services.layers_payload(lang)}


@app.post("/api/services/{service_id}/{action}", dependencies=[Depends(require_token)])
def service_action(service_id: str, action: str, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    en = lang == "en"
    if service_id not in services.BY_ID:
        raise HTTPException(status_code=404, detail="Unknown service" if en else "خدمة غير معروفة")
    if action not in services.ACTIONS:
        raise HTTPException(
            status_code=422,
            detail="Action not allowed (start/stop/restart only)" if en else "إجراء غير مسموح (start/stop/restart فقط)",
        )
    with _layer_guard(lang):
        res = services.act(service_id, action, lang)
        db.append_audit(f"service.{action}", f"unit={services.BY_ID[service_id]['unit']} ok={bool(res.get('ok'))}")
        if not res.get("ok"):
            raise HTTPException(status_code=409, detail=res.get("detail") or ("Command failed" if en else "فشل تنفيذ الأمر"))
        return res


@app.get("/api/updates", dependencies=[Depends(require_token)])
def updates_get() -> dict[str, Any]:
    return updates.current_state()


@app.post("/api/updates/refresh", dependencies=[Depends(require_token)])
def updates_refresh() -> dict[str, Any]:
    return updates.run_check()


# ---------------- advisor / notifications ----------------

@app.get("/api/compatibility", dependencies=[Depends(require_token)])
def compatibility_get(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return compatibility.payload(lang)


# ---------------- presets (device-wide compatible layer combos) ----------------

@app.get("/api/presets", dependencies=[Depends(require_token)])
def presets_get(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    return presets.payload(lang)


def _preset_fail(res: dict[str, Any], lang: str) -> JSONResponse:
    """Keep the full failure payload (steps/rollback) while using a normal HTTP status."""
    code = res.get("error") or "failed"
    status = 422 if code == "unknown_preset" else 409
    detail = res.get("detail") or (
        "Unknown preset" if lang == "en" else "فشل تطبيق النمط")
    return JSONResponse(status_code=status, content={**res, "detail": detail})


@app.post("/api/presets/{preset_id}/apply", dependencies=[Depends(require_token)])
def presets_apply(preset_id: str, payload: dict[str, Any] | None = None,
                  lang: str = Depends(i18n.get_lang)) -> Any:
    p = payload or {}
    res = presets.apply(preset_id, name=str(p.get("name") or "").strip() or None, lang=lang)
    if not res.get("ok"):
        return _preset_fail(res, lang)
    return res


@app.post("/api/presets/{preset_id}/stop", dependencies=[Depends(require_token)])
def presets_stop(preset_id: str, lang: str = Depends(i18n.get_lang)) -> Any:
    res = presets.stop(preset_id, lang=lang)
    if not res.get("ok"):
        return _preset_fail(res, lang)
    return res


@app.get("/api/advisor", dependencies=[Depends(require_token)])
def advisor_get(lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    data = advisor.payload(lang)
    en = lang == "en"
    out = []
    for n in data["notices"]:
        n2 = dict(n)
        if en:
            n2["title"], n2["detail"], n2["fix"] = n.get("title_en", ""), n.get("detail_en", ""), n.get("fix_en", "")
            if isinstance(n2.get("action"), dict):
                act = dict(n2["action"])
                act["label"], act["confirm"] = act.get("label_en", ""), act.get("confirm_en", "")
                n2["action"] = act
        for k in ("title_en", "detail_en", "fix_en"):
            n2.pop(k, None)
        if isinstance(n2.get("action"), dict):
            n2["action"] = {k: v for k, v in n2["action"].items() if k not in ("label_en", "confirm_en")}
        out.append(n2)
    data["notices"] = out
    return data


def _notification_view(row: dict[str, Any], lang: str) -> dict[str, Any]:
    en = lang == "en"
    action: Any = None
    if row.get("action_json"):
        try:
            action = json.loads(row["action_json"])
        except (ValueError, TypeError):
            action = None
    if en:
        title = row.get("title_en") or row.get("title", "")
        detail = row.get("detail_en") or row.get("detail", "")
        fix = row.get("fix_en") or row.get("fix", "")
        if isinstance(action, dict):
            action = {"label": action.get("label_en", action.get("label", "")),
                      "confirm": action.get("confirm_en", action.get("confirm", "")),
                      "method": action.get("method", "POST"), "path": action.get("path", "")}
    else:
        title, detail, fix = row.get("title", ""), row.get("detail", ""), row.get("fix", "")
        if isinstance(action, dict):
            action = {"label": action.get("label", ""), "confirm": action.get("confirm", ""),
                      "method": action.get("method", "POST"), "path": action.get("path", "")}
    return {"id": row["id"], "ts": row["ts"], "severity": row["severity"], "title": title,
            "detail": detail, "fix": fix, "page": row.get("page", ""),
            "action": action, "desktop_sent": bool(row.get("desktop_sent")), "read": bool(row.get("read"))}


@app.get("/api/notifications", dependencies=[Depends(require_token)])
def notifications_get(limit: int = Query(50, ge=1, le=200),
                      lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    rows = db.list_notifications(limit)
    return {"unread": db.unread_notifications(),
            "items": [_notification_view(r, lang) for r in rows]}


@app.post("/api/notifications/read-all", dependencies=[Depends(require_token)])
def notifications_read_all() -> dict[str, Any]:
    return {"ok": True, "marked": db.mark_all_notifications_read(), "unread": db.unread_notifications()}


@app.post("/api/notifications/{nid}/read", dependencies=[Depends(require_token)])
def notification_read(nid: int, lang: str = Depends(i18n.get_lang)) -> dict[str, Any]:
    if not db.mark_notification_read(nid):
        raise HTTPException(status_code=404, detail="Notification not found" if lang == "en" else "الإشعار غير موجود")
    return {"ok": True, "unread": db.unread_notifications()}


@app.get("/api/audit", dependencies=[Depends(require_token)])
def audit_list(limit: int = Query(200, ge=1, le=2000)) -> dict[str, Any]:
    return {"chain": db.verify_chain(), "entries": db.list_audit(limit)}


# ---------------- frontend (built assets) ----------------

if (FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")


@app.get("/{full_path:path}")
def spa(full_path: str, lang: str = Depends(i18n.get_lang)) -> Any:
    if full_path.startswith("api/"):
        return JSONResponse({"detail": "not found"}, status_code=404)
    index = FRONTEND_DIST / "index.html"
    if index.exists():
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.is_file() and FRONTEND_DIST in candidate.resolve().parents:
            return FileResponse(candidate)
        return FileResponse(index)
    detail = "Frontend is not built yet (npm run build)" if lang == "en" else "الواجهة غير مبنية بعد (npm run build)"
    return JSONResponse({"detail": detail}, status_code=404)
