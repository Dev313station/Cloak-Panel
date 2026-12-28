"""Concealment layer catalog + compatibility matrix with live state and conflicts."""
from __future__ import annotations

import shutil
from typing import Any

from . import advisor, anonymity, browsers, db, dns, killswitch, mac, session, wireguard

# Pairs that must never run together (mirrors the guards in anonymity/dns/advisor).
CONFLICTS: tuple[tuple[str, str], ...] = (
    ("wireguard", "anonsurf"),
    ("killswitch", "anonsurf"),
    ("anonsurf", "dns"),
)

CATALOG: tuple[dict[str, str], ...] = (
    {
        "id": "wireguard",
        "label": "WireGuard",
        "label_en": "WireGuard",
        "summary": "نفق مشفّر عبر wg-quick؛ يوجّه كل ترافيك الجهاز عبر الخادم ولا يعرض المفاتيح الخاصة.",
        "summary_en": "Encrypted wg-quick tunnel; routes all device traffic via the server and never exposes private keys.",
        "tip": "يعمل مع kill-switch وDNS المشفّر — لا يعمل مع AnonSurf.",
        "tip_en": "Works with the kill-switch and encrypted DNS — incompatible with AnonSurf.",
        "page": "/wireguard",
    },
    {
        "id": "killswitch",
        "label": "kill-switch",
        "label_en": "kill-switch",
        "summary": "جدار nftables خاص (inet cloak_killswitch) يحجب كل الخروج عدا loopback وDHCP وشبكات المختبر والواجهة المسموحة؛ يعمل حتى بلا نفق.",
        "summary_en": "Dedicated nftables table (inet cloak_killswitch) blocking all outbound traffic except loopback, DHCP, lab networks and the allowed interface; works even without a tunnel.",
        "tip": "يحمي WireGuard (fail-closed) — يتعارض مع AnonSurf لأن Tor يحتاج خروجاً.",
        "tip_en": "Protects WireGuard (fail-closed) — conflicts with AnonSurf because Tor needs outbound traffic.",
        "page": "/wireguard",
    },
    {
        "id": "anonsurf",
        "label": "AnonSurf / Tor",
        "label_en": "AnonSurf / Tor",
        "summary": "AnonSurf يوجّه كل ترافيك الجهاز عبر Tor (SOCKS5 9050، tor.service) ويدير DNS بنفسه.",
        "summary_en": "AnonSurf routes all device traffic through Tor (SOCKS5 9050, tor.service) and manages DNS itself.",
        "tip": "يتعارض مع WireGuard وkill-switch وDNS المشفّر (dnscrypt-proxy).",
        "tip_en": "Conflicts with WireGuard, the kill-switch and encrypted DNS (dnscrypt-proxy).",
        "page": "/anonymity",
    },
    {
        "id": "dns",
        "label": "DNS مشفّر (dnscrypt-proxy)",
        "label_en": "Encrypted DNS (dnscrypt-proxy)",
        "summary": "dnscrypt-proxy يشغّل DNS مشفّراً محلياً على 127.0.0.1:53 ويكتب resolv.conf مع نسخة احتياطية للاستعادة.",
        "summary_en": "dnscrypt-proxy serves encrypted DNS locally on 127.0.0.1:53 and rewrites resolv.conf with a backup for rollback.",
        "tip": "يعمل مع WireGuard وkill-switch — يتعارض مع AnonSurf لأنه يدير DNS بنفسه.",
        "tip_en": "Works with WireGuard and the kill-switch — conflicts with AnonSurf, which manages DNS itself.",
        "page": "/dns",
    },
    {
        "id": "mac",
        "label": "الهوية (MAC)",
        "label_en": "Identity (MAC)",
        "summary": "عشوائية عنوان MAC لكل اتصال عبر NetworkManager (cloned-mac-address) أو macchanger.",
        "summary_en": "Per-connection MAC randomization via NetworkManager (cloned-mac-address) or macchanger.",
        "tip": "متوافق مع الجميع؛ تغيير MAC قد يقطع الاتصال لحظياً.",
        "tip_en": "Compatible with everything; changing the MAC may briefly drop the link.",
        "page": "/identity",
    },
    {
        "id": "proxychains",
        "label": "proxychains",
        "label_en": "proxychains",
        "summary": "توجيه أمر واحد عبر Tor 9050 (socks5) بدون توجيه كل الجهاز.",
        "summary_en": "Routes a single command through Tor 9050 (socks5) without tunnelling the whole device.",
        "tip": "متوافق مع الجميع؛ لا يغطّي إلا الأمر الذي تشغّله عبره.",
        "tip_en": "Compatible with everything; it only covers the command you run through it.",
        "page": "/anonymity",
    },
    {
        "id": "firejail",
        "label": "المتصفحات (firejail)",
        "label_en": "Browsers (firejail)",
        "summary": "عزل المتصفحات (Firefox / Mullvad / Tor) بملفات firejail (private-tmp، seccomp) قبل التشغيل.",
        "summary_en": "Sandboxes browsers (Firefox / Mullvad / Tor) with firejail profiles (private-tmp, seccomp) before launch.",
        "tip": "متوافق مع الجميع؛ عزل محلي ولا يُغني عن VPN/نفق.",
        "tip_en": "Compatible with everything; local sandboxing does not replace a VPN/tunnel.",
        "page": "/browsers",
    },
    {
        "id": "session",
        "label": "جلسة بلا أثر",
        "label_en": "No-trace session",
        "summary": "مساحة عمل tmpfs في الذاكرة مع تنظيف كامل عند الإيقاف والتحقق من البقايا.",
        "summary_en": "In-memory tmpfs workspace with full teardown and residue verification on stop.",
        "tip": "متوافقة مع الجميع؛ أوقفها قبل محو أثر الجلسة.",
        "tip_en": "Compatible with everything; stop it before erasing session traces.",
        "page": "/session",
    },
)


def _pick(en: bool, ar: str, en_text: str) -> str:
    return en_text if en else ar


def _state_wireguard() -> tuple[str, bool, str, str]:
    st = wireguard.status()
    ifaces = st.get("interfaces", [])
    if not st.get("available", True) and not ifaces:
        return "unavailable", False, "الأداة غير متاحة", "Tool unavailable"
    if ifaces:
        names = ", ".join(i["name"] for i in ifaces)
        fresh = any(i.get("handshake_fresh") for i in ifaces)
        return ("active", True,
                f"النفق: {names}" + (" — مصافحة حديثة" if fresh else " — بلا مصافحة حديثة"),
                f"Tunnel: {names}" + (" — fresh handshake" if fresh else " — no fresh handshake"))
    return "inactive", False, "لا نفق نشط", "No active tunnel"


def _state_killswitch() -> tuple[str, bool, str, str]:
    ks = killswitch.status()
    if not ks.get("active"):
        return "inactive", False, "غير مفعّل", "Disabled"
    iface = ks.get("wg_iface")
    if iface:
        return "active", True, f"الواجهة المحمية: {iface}", f"Protected interface: {iface}"
    return ("active", True, "بلا واجهة — كل الحركة محجوبة عدا loopback وDHCP والمختبر",
            "No interface — everything blocked except loopback, DHCP and labs")


def _state_anonsurf() -> tuple[str, bool, str, str]:
    st = anonymity.anonsurf_status()
    if not st.get("installed"):
        return "unavailable", False, "AnonSurf غير مثبّت", "AnonSurf is not installed"
    if st.get("anonsurf"):
        tor = "Tor نشط" if st.get("tor") else "Tor غير نشط"
        return "active", True, tor, "Tor active" if st.get("tor") else "Tor inactive"
    return "inactive", False, "AnonSurf غير نشط", "AnonSurf is not active"


def _state_dns() -> tuple[str, bool, str, str]:
    st = dns.status()
    if not st.get("dnscrypt_installed"):
        return "unavailable", False, "dnscrypt-proxy غير مثبّت", "dnscrypt-proxy is not installed"
    names = ", ".join(st.get("resolv_nameservers") or []) or "—"
    if st.get("service_active"):
        return "active", True, f"resolv.conf: {names}", f"resolv.conf: {names}"
    return "inactive", False, f"resolv.conf: {names}", f"resolv.conf: {names}"


def _state_mac() -> tuple[str, bool, str, str]:
    info = mac.info(refresh=False)
    if not info.get("interfaces"):
        return "unavailable", False, "لا واجهات شبكة", "No network interfaces"
    conns = info.get("connections") or []
    randomized = sum(1 for c in conns if c.get("randomized"))
    if randomized:
        return ("active", True, f"عشوائية MAC مفعّلة على {randomized} اتصال",
                f"MAC randomization enabled on {randomized} connection(s)")
    return ("ready", False, "متاح عند الطلب — لا اتصال بعشوائية MAC",
            "Available on demand — no randomized connection")


def _state_proxychains() -> tuple[str, bool, str, str]:
    st = anonymity.proxychains_status()
    if not st.get("installed"):
        return "unavailable", False, "proxychains غير مثبّت", "proxychains is not installed"
    chain = st.get("chain") or "strict_chain"
    n = len(st.get("proxies") or [])
    if st.get("tor_socks_configured"):
        return "ready", False, f"{chain} · {n} proxy · Tor 9050", f"{chain} · {n} proxy · Tor 9050"
    return "ready", False, f"{chain} · {n} proxy", f"{chain} · {n} proxy"


def _state_firejail() -> tuple[str, bool, str, str]:
    detected = browsers.detect()
    valid = sum(1 for b in detected if b.get("installed") and (b.get("firejail_profile") or {}).get("valid"))
    if not shutil.which("firejail"):
        return "unavailable", False, "firejail غير مثبّت", "firejail is not installed"
    if valid:
        return "ready", False, f"ملفات عزل صالحة لـ {valid} متصفح", f"Valid profiles for {valid} browser(s)"
    return "inactive", False, "لا ملف عزل صالح", "No valid sandbox profile"


def _state_session() -> tuple[str, bool, str, str]:
    cur = session.current()
    if cur.get("active"):
        return "active", True, f"الجلسة: {cur.get('id', '—')}", f"Session: {cur.get('id', '—')}"
    return "ready", False, "لا جلسة نشطة", "No active session"


_STATE_FUNCS = {
    "wireguard": _state_wireguard,
    "killswitch": _state_killswitch,
    "anonsurf": _state_anonsurf,
    "dns": _state_dns,
    "mac": _state_mac,
    "proxychains": _state_proxychains,
    "firejail": _state_firejail,
    "session": _state_session,
}


def _localize_conflict(n: dict[str, Any], en: bool) -> dict[str, Any]:
    action: Any = None
    raw = n.get("action")
    if isinstance(raw, dict):
        if en:
            action = {"label": raw.get("label_en", raw.get("label", "")),
                      "confirm": raw.get("confirm_en", raw.get("confirm", "")),
                      "method": raw.get("method", "POST"), "path": raw.get("path", "")}
        else:
            action = {"label": raw.get("label", ""), "confirm": raw.get("confirm", ""),
                      "method": raw.get("method", "POST"), "path": raw.get("path", "")}
    return {
        "id": n.get("id", ""),
        "severity": n.get("severity", "high"),
        "title": n.get("title_en", "") if en else n.get("title", ""),
        "detail": n.get("detail_en", "") if en else n.get("detail", ""),
        "fix": n.get("fix_en", "") if en else n.get("fix", ""),
        "page": n.get("page", ""),
        "action": action,
    }


def payload(lang: str = "ar") -> dict[str, Any]:
    en = lang == "en"
    conflict_map: dict[str, set[str]] = {c["id"]: set() for c in CATALOG}
    for a, b in CONFLICTS:
        conflict_map[a].add(b)
        conflict_map[b].add(a)
    layers: list[dict[str, Any]] = []
    for spec in CATALOG:
        lid = spec["id"]
        try:
            state, active, detail_ar, detail_en = _STATE_FUNCS[lid]()
        except Exception:  # never fail the compatibility tab on a single probe
            state, active, detail_ar, detail_en = "unavailable", False, "تعذّر قراءة الحالة", "State unavailable"
        conflicts = sorted(conflict_map[lid])
        layers.append({
            "id": lid,
            "label": _pick(en, spec["label"], spec["label_en"]),
            "summary": _pick(en, spec["summary"], spec["summary_en"]),
            "tip": _pick(en, spec["tip"], spec["tip_en"]),
            "page": spec["page"],
            "state": state,
            "active": active,
            "detail": _pick(en, detail_ar, detail_en),
            "conflicts_with": conflicts,
            "compatible_with": sorted(x["id"] for x in CATALOG if x["id"] != lid and x["id"] not in conflicts),
        })

    try:
        notes = advisor.notices()
    except Exception:  # pragma: no cover - defensive
        notes = []
    active_conflicts = [_localize_conflict(n, en) for n in notes if str(n.get("id", "")).startswith("conflict.")]
    return {
        "time": db.now_iso(),
        "lang": lang,
        "layers": layers,
        "active_conflicts": active_conflicts,
    }
