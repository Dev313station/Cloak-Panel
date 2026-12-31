"""Ready-made compatible layer presets (device-wide).

Every preset is a fixed combination of layers that never contains a pair from
``compatibility.CONFLICTS``. State is always derived from live probes, never
stored. ``apply`` and ``stop`` run ordered steps with a non-blocking lock,
best-effort rollback on failure and an audit entry per operation.
"""
from __future__ import annotations

from typing import Any, Callable

from . import anonymity, compatibility, db, dns, killswitch, layerlock, session, wireguard

# Shared with the direct layer endpoints so a preset cannot interleave with a
# manual WireGuard / kill-switch / AnonSurf / DNS / session action.
_LOCK = layerlock.LOCK

PRESETS: tuple[dict[str, Any], ...] = (
    {
        "id": "tunnel",
        "label": "نفق موثوق",
        "label_en": "Trusted tunnel",
        "desc": "WireGuard مع kill-switch وDNS مشفّر — كل ترافيك الجهاز داخل النفق.",
        "desc_en": "WireGuard with the kill-switch and encrypted DNS — all device traffic inside the tunnel.",
        "pros": (
            "تشفير كامل للجهاز عبر النفق",
            "kill-switch يمنع أي تسريب عند سقوط النفق",
            "DNS مشفّر محلياً عبر dnscrypt-proxy",
        ),
        "pros_en": (
            "Full device encryption through the tunnel",
            "Kill-switch prevents leaks if the tunnel drops",
            "Encrypted DNS via dnscrypt-proxy",
        ),
        "cons": (
            "يحتاج ملف WireGuard وإعداداً صالحاً",
            "kill-switch يحجب الإنترنت كلياً إن انقطع النفق",
            "الاستثناء الوحيد لشبكات المختبر وواجهاتها يبقى فعّالاً",
        ),
        "cons_en": (
            "Needs a valid WireGuard config",
            "Kill-switch blocks all internet if the tunnel drops",
            "Lab networks and interfaces stay exempt from the kill-switch",
        ),
        "layers": ("wireguard", "killswitch", "dns"),
        "optional": ("dns",),
        "companions": ("firejail", "proxychains", "mac", "session"),
    },
    {
        "id": "tor",
        "label": "إخفاء Tor",
        "label_en": "Tor anonymity",
        "desc": "AnonSurf يوجّه كل الترافيك عبر Tor بعد إيقاف WireGuard وkill-switch وDNS المشفّر.",
        "desc_en": "AnonSurf routes all traffic through Tor after stopping WireGuard, the kill-switch and encrypted DNS.",
        "pros": (
            "لا يحتاج حساباً أو خادماً خاصاً",
            "يخفي عنوان IP عبر شبكة Tor",
        ),
        "pros_en": (
            "No account or private server needed",
            "Hides your IP through the Tor network",
        ),
        "cons": (
            "أبطأ من النفق المباشر",
            "بعض المواقع تحجب Tor",
            "لا يعمل مع kill-switch أو DNS المشفّر",
            "الاستثناءات الخاصة بشبكات المختبر وواجهاتها تبقى فعّالة",
        ),
        "cons_en": (
            "Slower than a direct tunnel",
            "Some sites block Tor",
            "Cannot run with the kill-switch or encrypted DNS",
            "Lab networks and interfaces stay exempt",
        ),
        "layers": ("anonsurf",),
        "optional": (),
        "companions": ("firejail", "proxychains", "mac", "session"),
    },
    {
        "id": "lockdown",
        "label": "تحصين طوارئ",
        "label_en": "Emergency lockdown",
        "desc": "kill-switch مستقل بلا واجهة نفق — يحجب كل الخروج عدا loopback وDHCP وشبكات المختبر.",
        "desc_en": "Standalone kill-switch with no tunnel interface — blocks all outbound except loopback, DHCP and lab networks.",
        "pros": (
            "يقطع أي تسريب محتمل فوراً",
            "يعمل دون نفق أو خادم",
        ),
        "pros_en": (
            "Cuts any suspected leak immediately",
            "Works without a tunnel or server",
        ),
        "cons": (
            "يقطع الإنترنت كلياً",
            "شبكات المختبر وواجهاتها تبقى مسموحة",
        ),
        "cons_en": (
            "Cuts internet access completely",
            "Lab networks and interfaces remain reachable",
        ),
        "layers": ("killswitch",),
        "optional": (),
        "also_stop": ("wireguard",),
        "companions": (),
    },
    {
        "id": "session",
        "label": "جلسة محلية بلا أثر",
        "label_en": "No-trace local session",
        "desc": "جلسة tmpfs في الذاكرة تُنظَّف بالكامل عند الإيقاف — تُجمع مع أي نمط شبكة.",
        "desc_en": "In-memory tmpfs session fully cleaned on stop — combines with any network preset.",
        "pros": (
            "لا بقايا على القرص بعد الإيقاف",
            "تتوافق مع كل الطبقات",
        ),
        "pros_en": (
            "No disk residue after stopping",
            "Compatible with every layer",
        ),
        "cons": (
            "ليست طبقة شبكة — لا تخفي IP",
            "مساحة العمل في الذاكرة محدودة",
        ),
        "cons_en": (
            "Not a network layer — it does not hide your IP",
            "The in-memory workspace is limited",
        ),
        "layers": ("session",),
        "optional": (),
        "companions": ("firejail", "mac", "proxychains"),
    },
)
BY_ID = {p["id"]: p for p in PRESETS}

_CATALOG = {spec["id"]: spec for spec in compatibility.CATALOG}
_STOP_ORDER = ("anonsurf", "wireguard", "killswitch", "dns", "session")
_LAYER_ACTIVE_KEYS = {
    "wireguard": "wg_active",
    "killswitch": "ks_active",
    "anonsurf": "anon_active",
    "dns": "dns_active",
    "session": "session_active",
}


def _en(lang: str) -> bool:
    return lang == "en"


def _layer_label(layer_id: str, en: bool) -> str:
    spec = _CATALOG.get(layer_id)
    if not spec:
        return layer_id
    return spec["label_en"] if en else spec["label"]


def _conflict_partners(layers: Any) -> list[str]:
    mine = set(layers)
    out: set[str] = set()
    for a, b in compatibility.CONFLICTS:
        if a in mine and b not in mine:
            out.add(b)
        elif b in mine and a not in mine:
            out.add(a)
    return sorted(out)


def _snapshot() -> dict[str, Any]:
    try:
        wg = wireguard.status()
    except Exception:
        wg = {}
    try:
        ks = killswitch.status()
    except Exception:
        ks = {}
    try:
        anon = anonymity.anonsurf_status()
    except Exception:
        anon = {}
    try:
        dns_st = dns.status()
    except Exception:
        dns_st = {}
    try:
        sess = session.current()
    except Exception:
        sess = {}
    try:
        cfgs = wireguard.list_configs()
    except Exception:
        cfgs = []
    ifaces = [str(i.get("name")) for i in (wg.get("interfaces") or []) if i.get("name")]
    return {
        "wg_ifaces": ifaces,
        "wg_active": bool(ifaces),
        "ks_active": bool(ks.get("active")),
        "ks_iface": ks.get("wg_iface"),
        "anon_installed": bool(anon.get("installed")),
        "anon_active": bool(anon.get("anonsurf")),
        "dns_installed": bool(dns_st.get("dnscrypt_installed")),
        "dns_active": bool(dns_st.get("service_active")),
        "session_active": bool(sess.get("active")),
        "configs": list(cfgs),
        "config_names": [str(c.get("name")) for c in cfgs if c.get("name")],
    }


def _layer_active(layer_id: str, snap: dict[str, Any]) -> bool:
    key = _LAYER_ACTIVE_KEYS.get(layer_id)
    return bool(snap.get(key)) if key else False


def _layer_available(layer_id: str, snap: dict[str, Any]) -> bool:
    if layer_id == "anonsurf":
        return snap["anon_installed"]
    if layer_id == "dns":
        return snap["dns_installed"]
    return True


def _choose_config(snap: dict[str, Any], name: str | None) -> dict[str, Any] | None:
    cfgs = snap["configs"]
    if not cfgs:
        return None
    if name:
        return next((c for c in cfgs if c.get("name") == name), None)
    active = [c for c in cfgs if c.get("name") in snap["wg_ifaces"]]
    return active[0] if active else cfgs[0]


def _managed_layers(preset: dict[str, Any], snap: dict[str, Any]) -> list[str]:
    optional = tuple(preset.get("optional", ()))
    return [l for l in preset["layers"] if not (l in optional and not _layer_available(l, snap))]


def _status_info(preset: dict[str, Any], snap: dict[str, Any], lang: str) -> tuple[str, str]:
    en = _en(lang)
    managed = _managed_layers(preset, snap)
    active = [l for l in managed if _layer_active(l, snap)]
    reason = ""
    if preset["id"] == "tunnel" and not snap["configs"]:
        reason = ("No WireGuard config in /etc/wireguard" if en
                  else "لا يوجد ملف WireGuard في /etc/wireguard")
    for layer in managed:
        if reason:
            break
        if not _layer_available(layer, snap):
            label = _layer_label(layer, en)
            reason = f"{label} is not installed" if en else f"{label} غير مثبّت"
    if reason:
        return "blocked", reason
    complete = bool(managed) and len(active) == len(managed)
    if preset["id"] == "lockdown" and snap["ks_active"] and snap["ks_iface"] is not None:
        complete = False
    if preset["id"] == "tunnel" and complete:
        # The kill-switch must be bound to a tunnel interface that is actually up.
        if not snap["wg_ifaces"] or not snap["ks_active"] or snap["ks_iface"] not in snap["wg_ifaces"]:
            complete = False
    if complete:
        return "active", ""
    if active:
        return "partial", ""
    return "ready", ""


def _stop_layers_for(preset: dict[str, Any], snap: dict[str, Any]) -> list[str]:
    layers = preset["layers"]
    stops = {l for l in _conflict_partners(layers) if _layer_active(l, snap)}
    for extra in preset.get("also_stop", ()):
        if extra not in layers and _layer_active(extra, snap):
            stops.add(extra)
    order = {name: i for i, name in enumerate(_STOP_ORDER)}
    return sorted(stops, key=lambda l: order.get(l, 99))


def _plan(preset: dict[str, Any], snap: dict[str, Any], lang: str, name: str | None = None) -> dict[str, Any]:
    en = _en(lang)
    managed = _managed_layers(preset, snap)
    chosen: dict[str, Any] | None = _choose_config(snap, name) if preset["id"] == "tunnel" else None
    chosen_name = str(chosen.get("name")) if chosen else None
    start: list[dict[str, Any]] = []
    for layer in managed:
        active = _layer_active(layer, snap)
        if active and layer == "killswitch":
            # A kill-switch bound to another interface (or standalone) is re-applied
            # as part of this preset, so it still counts as a start step.
            if preset["id"] == "lockdown" and snap["ks_iface"] is not None:
                active = False
            elif preset["id"] == "tunnel" and chosen_name is not None and snap["ks_iface"] != chosen_name:
                active = False
        if not active:
            start.append({"layer": layer, "label": _layer_label(layer, en)})
    stops = [{"layer": l, "label": _layer_label(l, en)} for l in _stop_layers_for(preset, snap)]
    warnings: list[str] = []
    if preset["id"] == "tunnel":
        if "dns" in tuple(preset.get("optional", ())) and not snap["dns_installed"]:
            warnings.append("DNS المشفّر (dnscrypt-proxy) غير مثبّت — سيُشغَّل النفق بدونه" if not en
                            else "Encrypted DNS (dnscrypt-proxy) is not installed — the tunnel runs without it")
        if chosen is not None and not chosen.get("full_tunnel"):
            warnings.append("إعداد النفق ليس full-tunnel — kill-switch سيحجب الحركة غير الموجّهة داخل النفق (ومنها DNS)" if not en
                            else "The tunnel config is not full-tunnel — the kill-switch will block traffic outside the tunnel (including DNS)")
        if snap["ks_active"] and snap["ks_iface"] is None and not snap["wg_active"]:
            warnings.append("kill-switch المستقل نشط — سيُرفع مؤقتاً قبل تشغيل النفق ثم يُعاد تطبيقه على واجهة النفق" if not en
                            else "The standalone kill-switch is active — it is lifted briefly before starting the tunnel, then re-applied on the tunnel interface")
    return {
        "start": start,
        "stop": stops,
        "warnings": warnings,
        "wireguard_config": str(chosen.get("name")) if (preset["id"] == "tunnel" and chosen) else None,
    }


def _preset_view(preset: dict[str, Any], snap: dict[str, Any], lang: str) -> dict[str, Any]:
    en = _en(lang)
    status, reason = _status_info(preset, snap, lang)
    optional = tuple(preset.get("optional", ()))
    layers = [{
        "id": l,
        "label": _layer_label(l, en),
        "active": _layer_active(l, snap),
        "available": _layer_available(l, snap),
        "optional": l in optional,
    } for l in preset["layers"]]
    companions = [{"id": l, "label": _layer_label(l, en)} for l in preset.get("companions", ())]
    return {
        "id": preset["id"],
        "label": preset["label_en"] if en else preset["label"],
        "desc": preset["desc_en"] if en else preset["desc"],
        "pros": list(preset["pros_en"] if en else preset["pros"]),
        "cons": list(preset["cons_en"] if en else preset["cons"]),
        "status": status,
        "reason": reason,
        "layers": layers,
        "companions": companions,
        "plan": _plan(preset, snap, lang),
        "can_apply": status != "blocked",
    }


def _active_conflict(snap: dict[str, Any]) -> str:
    active = {
        "wireguard": snap["wg_active"],
        "killswitch": snap["ks_active"],
        "anonsurf": snap["anon_active"],
        "dns": snap["dns_active"],
    }
    for a, b in compatibility.CONFLICTS:
        if active.get(a) and active.get(b):
            return f"{a} + {b}"
    return ""


def _validate_target(preset_id: str, after: dict[str, Any], chosen_name: str | None, lang: str) -> str:
    en = _en(lang)
    if preset_id == "tunnel":
        if not chosen_name or chosen_name not in after["wg_ifaces"]:
            return "Tunnel interface is not up after apply" if en else "واجهة النفق غير قائمة بعد التطبيق"
        if not after["ks_active"]:
            return "Kill-switch is not active" if en else "kill-switch غير مفعّل"
        if after["ks_iface"] != chosen_name:
            return ("Kill-switch is not bound to the tunnel interface" if en
                    else "kill-switch غير مرتبط بواجهة النفق")
        if after["dns_installed"] and not after["dns_active"]:
            return "Encrypted DNS is not active" if en else "DNS المشفّر غير نشط"
    elif preset_id == "tor":
        if not after["anon_active"]:
            return "AnonSurf is not active" if en else "AnonSurf غير نشط"
    elif preset_id == "lockdown":
        if not after["ks_active"] or after["ks_iface"] is not None:
            return "Standalone kill-switch is not active" if en else "kill-switch المستقل غير مفعّل"
    elif preset_id == "session":
        if not after["session_active"]:
            return "Session is not active" if en else "الجلسة غير نشطة"
    return ""


def _restore_state(before: dict[str, Any], lang: str) -> list[dict[str, Any]]:
    """Best-effort revert of the active layers to the pre-apply snapshot.

    Stops whatever this apply started, then brings back the layers it stopped
    (previous tunnel, kill-switch binding, encrypted DNS, AnonSurf). Every
    action is recorded so the caller can show what happened.
    """
    out: list[dict[str, Any]] = []

    def rec(layer: str, action: str, fn: Callable[[], Any]) -> None:
        try:
            res = fn() or {}
            if not isinstance(res, dict):
                res = {"ok": False, "detail": "unexpected result"}
            out.append({"layer": layer, "action": action, "ok": bool(res.get("ok")),
                        "detail": str(res.get("detail") or "")[:200]})
        except Exception as exc:  # never let rollback crash the request
            out.append({"layer": layer, "action": action, "ok": False, "detail": str(exc)[:200]})

    now = _snapshot()
    if now["session_active"] and not before["session_active"]:
        rec("session", "stop", lambda: session.stop(lang=lang))
        now = _snapshot()
    if now["anon_active"] and not before["anon_active"]:
        rec("anonsurf", "stop", lambda: anonymity.stop_anonsurf())
        now = _snapshot()
    if now["dns_active"] and not before["dns_active"]:
        rec("dns", "disable", lambda: dns.disable())
        now = _snapshot()
    for iface in [i for i in now["wg_ifaces"] if i not in before["wg_ifaces"]]:
        rec("wireguard", "down", lambda iface=iface: wireguard.down(iface))
    now = _snapshot()
    for iface in [i for i in before["wg_ifaces"] if i not in now["wg_ifaces"]]:
        rec("wireguard", "up", lambda iface=iface: wireguard.up(iface, use_killswitch=False, lang=lang))
    now = _snapshot()
    if now["ks_active"] != before["ks_active"] or (
            before["ks_active"] and now["ks_iface"] != before["ks_iface"]):
        if before["ks_active"]:
            prev_iface = before["ks_iface"]
            targets = wireguard.endpoints_for(prev_iface) if prev_iface else None
            rec("killswitch", "on", lambda: killswitch.apply(prev_iface, allowed_targets=targets))
        else:
            rec("killswitch", "remove", lambda: killswitch.remove())
        now = _snapshot()
    if before["dns_active"] and not now["dns_active"] and not now["anon_active"]:
        rec("dns", "enable", lambda: dns.enable(lang))
        now = _snapshot()
    if before["anon_active"] and not now["anon_active"] and not now["wg_ifaces"]:
        rec("anonsurf", "start", lambda: anonymity.start_anonsurf(lang))
    return out


def payload(lang: str = "ar") -> dict[str, Any]:
    snap = _snapshot()
    items: list[dict[str, Any]] = []
    current: str | None = None
    for preset in PRESETS:
        view = _preset_view(preset, snap, lang)
        if view["status"] == "active" and current is None:
            current = preset["id"]
        items.append(view)
    return {
        "time": db.now_iso(),
        "lang": lang,
        "current": current,
        "presets": items,
        "wireguard_configs": snap["config_names"],
    }


def apply(preset_id: str, name: str | None = None, lang: str = "ar") -> dict[str, Any]:
    en = _en(lang)
    preset = BY_ID.get(preset_id)
    if not preset:
        return {"ok": False, "error": "unknown_preset",
                "detail": "Unknown preset" if en else "نمط غير معروف"}
    if not _LOCK.acquire(blocking=False):
        return {"ok": False, "error": "busy",
                "detail": ("Another layer operation is running — wait for it to finish" if en
                           else "عملية طبقة أخرى قيد التنفيذ — انتظر اكتمالها")}
    try:
        return _apply_locked(preset, name, lang)
    finally:
        _LOCK.release()


def _apply_locked(preset: dict[str, Any], name: str | None, lang: str) -> dict[str, Any]:
    en = _en(lang)
    snap = _snapshot()
    pid = preset["id"]
    status, reason = _status_info(preset, snap, lang)
    if status == "blocked":
        return {"ok": False, "error": "blocked", "detail": reason}
    chosen: dict[str, Any] | None = None
    if pid == "tunnel":
        chosen = _choose_config(snap, name)
        if chosen is None:
            if not snap["configs"]:
                detail = "WireGuard config not found" if en else "ملف WireGuard غير موجود"
            else:
                detail = f"Unknown WireGuard config: {name}" if en else f"إعداد WireGuard غير معروف: {name}"
            return {"ok": False, "error": "blocked", "detail": detail}
    active_cfg_ok = chosen is None or str(chosen.get("name")) in snap["wg_ifaces"]
    if status == "active" and active_cfg_ok:
        return {"ok": True, "preset": pid, "steps": [], "already_active": True,
                "preset_state": _preset_view(preset, snap, lang)}

    steps: list[dict[str, Any]] = []
    failed: dict[str, Any] | None = None

    def run(layer: str, action: str, fn: Callable[[], Any]) -> bool:
        nonlocal failed
        try:
            res = fn() or {}
        except Exception as exc:
            res = {"ok": False, "detail": str(exc)[:300]}
        if not isinstance(res, dict):
            res = {"ok": False, "detail": "unexpected result"}
        ok = bool(res.get("ok"))
        detail = str(res.get("detail") or (res.get("conflict") or ""))
        steps.append({"layer": layer, "action": action, "ok": ok,
                      "detail": detail[:300], "label": _layer_label(layer, en)})
        if not ok and failed is None:
            failed = {"error": res.get("error") or "step_failed",
                      "detail": detail or ("Step failed" if en else "فشلت إحدى الخطوات")}
        return ok

    if pid == "tunnel":
        if snap["anon_active"]:
            run("anonsurf", "stop", lambda: anonymity.stop_anonsurf())
        cfg_name = str(chosen.get("name")) if chosen else ""
        if failed is None and snap["ks_active"] and cfg_name not in snap["wg_ifaces"]:
            run("killswitch", "remove", lambda: killswitch.remove())
        if failed is None and cfg_name:
            if cfg_name not in snap["wg_ifaces"]:
                for other in list(snap["wg_ifaces"]):
                    if other == cfg_name:
                        continue
                    try:
                        wireguard.down(other)
                    except Exception:
                        pass
                run("wireguard", "up",
                    lambda: wireguard.up(cfg_name, use_killswitch=True, lang=lang))
                if failed is None and cfg_name not in _snapshot()["wg_ifaces"]:
                    steps.append({"layer": "wireguard", "action": "verify", "ok": False,
                                  "detail": "tunnel interface did not appear" if en else "واجهة النفق لم تظهر بعد التشغيل",
                                  "label": _layer_label("wireguard", en)})
                    failed = {"error": "verify_failed",
                              "detail": ("Tunnel interface did not appear" if en else "واجهة النفق لم تظهر بعد التشغيل")}
            elif not snap["ks_active"] or snap["ks_iface"] != cfg_name:
                run("killswitch", "on",
                    lambda: killswitch.apply(cfg_name, allowed_targets=wireguard.endpoints_for(cfg_name)))
            if failed is None and snap["dns_installed"] and not snap["dns_active"]:
                run("dns", "enable", lambda: dns.enable(lang))

    elif pid == "tor":
        for other in list(snap["wg_ifaces"]):
            if not run("wireguard", "down", lambda other=other: wireguard.down(other)):
                break
        if failed is None and snap["ks_active"]:
            run("killswitch", "remove", lambda: killswitch.remove())
        if failed is None and snap["dns_active"]:
            run("dns", "disable", lambda: dns.disable())
        if failed is None:
            run("anonsurf", "start", lambda: anonymity.start_anonsurf(lang))

    elif pid == "lockdown":
        if snap["anon_active"]:
            run("anonsurf", "stop", lambda: anonymity.stop_anonsurf())
        if failed is None:
            for other in list(snap["wg_ifaces"]):
                if not run("wireguard", "down", lambda other=other: wireguard.down(other)):
                    break
        if failed is None:
            run("killswitch", "on", lambda: killswitch.apply(None))

    elif pid == "session":
        def start_session() -> dict[str, Any]:
            res = session.start(lang=lang)
            if not res.get("ok") and res.get("error") == "session_active":
                try:
                    if session.current().get("active"):
                        return {"ok": True, "detail": ""}
                except Exception:
                    pass
            return res

        run("session", "start", start_session)

    if failed is None:
        after = _snapshot()
        conflict = _active_conflict(after)
        if conflict:
            failed = {"error": "conflict_after_apply",
                      "detail": ("Conflict after apply: " if en else "ظهر تعارض بعد التطبيق: ") + conflict}
        else:
            verify_err = _validate_target(pid, after, str(chosen.get("name")) if chosen else None, lang)
            if verify_err:
                failed = {"error": "verify_failed", "detail": verify_err}

    if failed is not None:
        rolled = _restore_state(snap, lang)
        db.append_audit("presets.apply", f"id={pid} ok=False rolled_back={len(rolled)}")
        return {"ok": False, "preset": pid, "error": failed.get("error") or "step_failed",
                "detail": failed.get("detail") or ("Preset failed" if en else "فشل تطبيق النمط"),
                "steps": steps, "rollback": rolled}

    cfg_tag = f" name={chosen.get('name')}" if chosen else ""
    db.append_audit("presets.apply", f"id={pid}{cfg_tag} ok=True steps={len(steps)}")
    return {"ok": True, "preset": pid, "steps": steps,
            "preset_state": _preset_view(preset, _snapshot(), lang)}


def stop(preset_id: str, lang: str = "ar") -> dict[str, Any]:
    en = _en(lang)
    preset = BY_ID.get(preset_id)
    if not preset:
        return {"ok": False, "error": "unknown_preset",
                "detail": "Unknown preset" if en else "نمط غير معروف"}
    if not _LOCK.acquire(blocking=False):
        return {"ok": False, "error": "busy",
                "detail": ("Another layer operation is running — wait for it to finish" if en
                           else "عملية طبقة أخرى قيد التنفيذ — انتظر اكتمالها")}
    try:
        return _stop_locked(preset, lang)
    finally:
        _LOCK.release()


def _stop_locked(preset: dict[str, Any], lang: str) -> dict[str, Any]:
    en = _en(lang)
    snap = _snapshot()
    pid = preset["id"]
    steps: list[dict[str, Any]] = []
    ok_all = True

    def run(layer: str, action: str, fn: Callable[[], Any],
            verify: Callable[[], bool] | None = None) -> bool:
        nonlocal ok_all
        try:
            res = fn() or {}
        except Exception as exc:
            res = {"ok": False, "detail": str(exc)[:300]}
        if not isinstance(res, dict):
            res = {"ok": False, "detail": "unexpected result"}
        detail = str(res.get("detail") or "")
        ok = bool(res.get("ok"))
        if verify is not None:
            try:
                ok = bool(verify())
            except Exception:
                ok = False
        steps.append({"layer": layer, "action": action, "ok": ok,
                      "detail": detail[:300], "label": _layer_label(layer, en)})
        if not ok:
            ok_all = False
        return ok

    if pid == "tunnel":
        if snap["dns_active"]:
            run("dns", "disable", lambda: dns.disable())
        for iface in list(snap["wg_ifaces"]):
            run("wireguard", "down", lambda iface=iface: wireguard.down(iface))
        if snap["ks_active"]:
            run("killswitch", "remove", lambda: killswitch.remove())
    elif pid == "tor":
        if snap["anon_active"]:
            run("anonsurf", "stop", lambda: anonymity.stop_anonsurf())
    elif pid == "lockdown":
        if snap["ks_active"]:
            run("killswitch", "remove", lambda: killswitch.remove())
    elif pid == "session":
        if snap["session_active"]:
            run("session", "stop", lambda: session.stop(lang=lang),
                verify=lambda: not session.current().get("active"))

    if steps:
        db.append_audit("presets.stop", f"id={pid} ok={ok_all}")
    out: dict[str, Any] = {"ok": ok_all, "preset": pid, "steps": steps,
                           "preset_state": _preset_view(preset, _snapshot(), lang)}
    if not ok_all:
        out["error"] = "step_failed"
        out["detail"] = "Some layers did not stop" if en else "بعض الطبقات لم تتوقف"
    return out
