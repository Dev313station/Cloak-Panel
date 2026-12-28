"""Smart assistant: aggregates panel state into prioritized, actionable notices."""
from __future__ import annotations

from typing import Any

from . import anonymity, db, dns, killswitch, opsec, services, wireguard

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "info": 3}
DANGER = ("critical", "high")
_CHECK_SEVERITY = {"fail": "high", "warn": "medium"}


def _notice(nid: str, severity: str, title: str, title_en: str, detail: str, detail_en: str,
            fix: str, fix_en: str, page: str, action: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": nid, "severity": severity,
        "title": title, "title_en": title_en,
        "detail": detail, "detail_en": detail_en,
        "fix": fix, "fix_en": fix_en, "page": page, "action": action,
    }


def _action(label: str, label_en: str, path: str, confirm: str, confirm_en: str) -> dict[str, Any]:
    # Paths are fixed constants defined in this module — never user input.
    return {"label": label, "label_en": label_en, "method": "POST", "path": path,
            "confirm": confirm, "confirm_en": confirm_en}


def _service_states() -> dict[str, dict[str, Any]]:
    try:
        return {s["id"]: s for s in services.list_services("ar")}
    except Exception:  # pragma: no cover - defensive: advisor must never fail the panel
        return {}


def notices(assessment: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    assess = assessment or opsec.assess("ar")
    wg = wireguard.status()
    ifaces = wg.get("interfaces", [])
    wg_active = bool(ifaces)
    wg_fresh = any(i.get("handshake_fresh") for i in ifaces)
    anon = anonymity.anonsurf_status()
    anon_active = bool(anon.get("anonsurf"))
    ks_active = bool(killswitch.status().get("active"))
    dnscrypt_active = bool(dns.status().get("service_active"))

    # 1) failing / warning exposure checks with their remediation hint
    for c in assess.get("checks", []):
        status = c.get("status")
        if status not in _CHECK_SEVERITY:
            continue
        cid = c.get("id", "")
        severity = "critical" if (cid == "anonymity" and status == "fail") else _CHECK_SEVERITY[status]
        out.append(_notice(
            f"check.{cid}", severity,
            c.get("title", cid), c.get("title_en", c.get("title", cid)),
            c.get("detail", ""), c.get("detail_en", c.get("detail", "")),
            c.get("fix", ""), c.get("fix_en", c.get("fix", "")),
            c.get("page", "/"),
        ))

    # 2) two anonymity layers active together
    if wg_active and anon_active:
        out.append(_notice(
            "conflict.layers", "critical",
            "طبقتا إخفاء تعملان معاً",
            "Two anonymity layers are active together",
            "WireGuard وAnonSurf نشطان في الوقت نفسه — قواعد التوجيه والجدار قد تتصادم.",
            "WireGuard and AnonSurf are active at the same time — routing and firewall rules may collide.",
            "أوقف AnonSurf أولاً ثم أعد تشغيل WireGuard، أو أوقف WireGuard وعطّل kill-switch قبل AnonSurf.",
            "Stop AnonSurf first then restart WireGuard, or stop WireGuard and disable the kill-switch before AnonSurf.",
            "/anonymity",
            _action("أوقف AnonSurf", "Stop AnonSurf", "/api/anonymity/anonsurf/stop",
                    "إيقاف AnonSurf الآن؟", "Stop AnonSurf now?"),
        ))

    # 3) AnonSurf + encrypted DNS together
    if anon_active and dnscrypt_active:
        out.append(_notice(
            "conflict.dns", "high",
            "AnonSurf و DNS المشفّر معاً",
            "AnonSurf and encrypted DNS are both active",
            "AnonSurf يدير DNS عبر Tor؛ تشغيل dnscrypt-proxy معه قد يفسد الاستعلامات.",
            "AnonSurf routes DNS through Tor; running dnscrypt-proxy alongside it can break queries.",
            "أوقف dnscrypt-proxy قبل استخدام AnonSurf.",
            "Stop dnscrypt-proxy before using AnonSurf.",
            "/dns",
            _action("أوقف dnscrypt-proxy", "Stop dnscrypt-proxy", "/api/services/dnscrypt-proxy/stop",
                    "إيقاف dnscrypt-proxy الآن؟", "Stop dnscrypt-proxy now?"),
        ))

    # 3b) AnonSurf + kill-switch together (kill-switch blocks Tor's outbound traffic)
    if anon_active and ks_active:
        out.append(_notice(
            "conflict.killswitch", "high",
            "AnonSurf و kill-switch معاً",
            "AnonSurf and the kill-switch are both active",
            "kill-switch يحجب كل الخروج غير المسموح، وTor يحتاج خروجاً — AnonSurf لن يعمل بشكل صحيح.",
            "The kill-switch blocks all non-allowed outbound traffic and Tor needs outbound traffic — AnonSurf will not work properly.",
            "عطّل kill-switch قبل استخدام AnonSurf.",
            "Disable the kill-switch before using AnonSurf.",
            "/wireguard",
            _action("عطّل kill-switch", "Disable kill-switch", "/api/wireguard/killswitch/off",
                    "تعطيل kill-switch الآن؟", "Disable the kill-switch now?"),
        ))

    # 4) WireGuard tunnel registered but no recent handshake
    if wg_active and not wg_fresh:
        out.append(_notice(
            "wireguard.stale", "high",
            "نفق WireGuard بلا مصافحة حديثة",
            "WireGuard tunnel has no recent handshake",
            "النفق مسجّل لكن لم تصل مصافحة خلال 3 دقائق — قد يكون الاتصال مقطوعاً أو الإعداد خاطئاً.",
            "The tunnel exists but no handshake arrived in 3 minutes — the link may be down or misconfigured.",
            "تحقّق من الشبكة وملف الإعداد ثم أعد تشغيل النفق.",
            "Check the network and config file, then restart the tunnel.",
            "/wireguard",
        ))

    # 5) kill-switch blocking without a tunnel (informational)
    if ks_active and not wg_active:
        out.append(_notice(
            "killswitch.standalone", "info",
            "kill-switch يحجب الاتصال بلا نفق",
            "Kill-switch is blocking without a tunnel",
            "kill-switch مفعّل ولا يوجد نفق WireGuard — كل الحركة محجوبة عدا loopback وDHCP وشبكات المختبر.",
            "The kill-switch is on with no WireGuard tunnel — all traffic is blocked except loopback, DHCP and lab networks.",
            "شغّل نفقاً من صفحة WireGuard، أو عطّل kill-switch للعودة للاتصال العادي.",
            "Start a tunnel from the WireGuard page, or disable the kill-switch to restore normal connectivity.",
            "/wireguard",
            _action("عطّل kill-switch", "Disable kill-switch", "/api/wireguard/killswitch/off",
                    "تعطيل kill-switch الآن؟", "Disable the kill-switch now?"),
        ))

    # 6) failed units inside the allow-list
    states = _service_states()
    for spec in services.SERVICES:
        if states.get(spec["id"], {}).get("state") != "failed":
            continue
        out.append(_notice(
            f"service.{spec['id']}.failed", "high",
            f"خدمة فاشلة: {spec['label']}",
            f"Failed service: {spec['label_en']}",
            "الوحدة في حالة failed — قد تحتاج إلى إعادة تشغيل أو قراءة سجلّها.",
            "The unit is in the failed state — it may need a restart or a log review.",
            "أعد تشغيل الخدمة من هنا أو من صفحة الخدمات.",
            "Restart the service from here or from the Services page.",
            "/services",
            _action("إعادة تشغيل", "Restart", f"/api/services/{spec['id']}/restart",
                    f"إعادة تشغيل {spec['label']}؟", f"Restart {spec['label_en']}?"),
        ))

    out.sort(key=lambda n: (SEVERITY_ORDER.get(n["severity"], 9), n["id"]))
    return out


def payload(lang: str = "ar") -> dict[str, Any]:
    assess = opsec.assess("ar")
    notes = notices(assess)
    counts = {sev: sum(1 for n in notes if n["severity"] == sev) for sev in SEVERITY_ORDER}
    return {
        "time": db.now_iso(), "lang": lang,
        "score": assess["score"], "band": assess["band"], "level": assess["level"],
        "verdict": assess["verdict"],
        "earned_weight": assess["earned_weight"], "max_weight": assess["max_weight"],
        "counts": counts, "notices": notes,
    }
