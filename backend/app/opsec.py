"""Exposure / OPSEC checks: local posture + optional online IP echo."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import anonymity, config, db, exec_safe, mac

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _routing() -> dict[str, Any]:
    rc, out, _ = exec_safe.run(["ip", "-4", "route", "show", "default"])
    v4_default = None
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if "dev" in parts:
                i = parts.index("dev")
                if i + 1 < len(parts):
                    v4_default = parts[i + 1]
                    break
    rc6, out6, _ = exec_safe.run(["ip", "-6", "route", "show", "default"])
    v6_default = None
    if rc6 == 0:
        for line in out6.splitlines():
            parts = line.split()
            if "dev" in parts:
                i = parts.index("dev")
                if i + 1 < len(parts):
                    v6_default = parts[i + 1]
                    break
    return {"v4_default": v4_default, "v6_default": v6_default}


def _swap_info() -> dict[str, Any]:
    rc, out, _ = exec_safe.run(["swapon", "--show", "--noheadings", "--raw"])
    devices: list[str] = []
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if parts:
                devices.append(parts[0])
    encrypted = bool(devices) and all(
        d.startswith("/dev/mapper/") or d.startswith("/dev/dm-") or d.startswith("/dev/zram")
        for d in devices
    )
    return {"devices": devices, "encrypted": encrypted}


def _root_encrypted() -> dict[str, Any]:
    mounts: dict[str, str] = {}
    try:
        for line in Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                mounts[parts[1]] = parts[0]
    except OSError:
        pass
    roots = {}
    for mp in ("/", "/home"):
        src = mounts.get(mp, "")
        roots[mp] = {"source": src, "encrypted": src.startswith("/dev/mapper/") or src.startswith("/dev/dm-")}
    return roots


# id -> (fix_ar, fix_en, page route). One hint per check so a failing page can
# tell the user what to do and where to go, without guessing in the UI.
_FIXES: dict[str, tuple[str, str, str]] = {
    "anonymity": (
        "شغّل WireGuard مع kill-switch أو AnonSurf — طبقة واحدة فقط في كل مرة.",
        "Start WireGuard with kill-switch or AnonSurf — one layer at a time.",
        "/wireguard",
    ),
    "dns": (
        "فعّل DNS المشفّر (dnscrypt-proxy) من صفحة DNS أو شغّل AnonSurf.",
        "Enable encrypted DNS (dnscrypt-proxy) from the DNS page or start AnonSurf.",
        "/dns",
    ),
    "route": (
        "شغّل نفق WireGuard كامل (AllowedIPs = 0.0.0.0/0) من صفحة WireGuard.",
        "Bring up a full WireGuard tunnel (AllowedIPs = 0.0.0.0/0) from the WireGuard page.",
        "/wireguard",
    ),
    "ipv6": (
        "عطّل IPv6 على الوصلة (sysctl net.ipv6.conf.all.disable_ipv6=1) أو استخدم نفقاً يحجب ::/0.",
        "Disable IPv6 on the uplink (sysctl net.ipv6.conf.all.disable_ipv6=1) or use a tunnel that routes ::/0.",
        "/wireguard",
    ),
    "mac": (
        "عيّن policy=random أو stable للاتصال النشط ثم أعد الاتصال من صفحة الهوية.",
        "Set policy=random or stable for the active connection and reconnect from the Identity page.",
        "/identity",
    ),
    "killswitch": (
        "فعّل kill-switch من صفحة WireGuard — يعمل الآن حتى بلا نفق نشط.",
        "Enable the kill-switch from the WireGuard page — it now works even without an active tunnel.",
        "/wireguard",
    ),
    "swap": (
        "swap غير مشفّر: عطّله مؤقتاً (swapoff) أو استخدم swap مشفّراً أو zram.",
        "Unencrypted swap: turn it off (swapoff) or use encrypted swap or zram.",
        "/guide",
    ),
    "disk": (
        "اللوحة لا تشفّر الأقراص — خطّط لتشفير كامل للقرص (LUKS) أو خزّن الحساس في وحدة مشفّرة.",
        "The panel does not encrypt disks — plan full-disk encryption (LUKS) or keep sensitive data in an encrypted volume.",
        "/guide",
    ),
    "firejail": (
        "ثبّت firejail (المرحلة 10 من التنصيب) وشغّل المتصفح عبره من صفحة المتصفحات.",
        "Install firejail (install phase 10) and launch browsers through it from the Browsers page.",
        "/browsers",
    ),
}

_LEVELS = ((80.0, "protected"), (50.0, "partial"), (20.0, "exposed"), (0.0, "critical"))
_BAND = {"protected": "good", "partial": "warn", "exposed": "bad", "critical": "bad"}


def _level(score: float) -> str:
    for threshold, name in _LEVELS:
        if score >= threshold:
            return name
    return "critical"


def _check(cid: str, kind: str, status: str, weight: int, title: str, title_en: str,
           detail: str, detail_en: str) -> dict[str, Any]:
    fix, fix_en, page = _FIXES.get(cid, ("", "", ""))
    return {"id": cid, "kind": kind, "status": status, "weight": weight,
            "title": title, "title_en": title_en, "detail": detail, "detail_en": detail_en,
            "fix": fix, "fix_en": fix_en, "page": page}


def local_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    from . import wireguard
    wg = wireguard.status()
    anon = anonymity.anonsurf_status()
    route = _routing()
    resolv = [line.split()[1] for line in _read_resolv().splitlines()
              if line.strip().startswith("nameserver") and len(line.split()) >= 2]
    ks = _killswitch_active()
    wg_ifaces = wg.get("interfaces", [])
    wg_names = [i["name"] for i in wg_ifaces]
    wg_fresh = any(i.get("handshake_fresh") for i in wg_ifaces)
    anon_active = bool(anon.get("anonsurf"))

    # 1) anonymity layer
    if wg_fresh:
        checks.append(_check("anonymity", "vpn", "pass", 25, "طبقة إخفاء الهوية",
                             "Anonymity layer",
                             "WireGuard نشط مع مصافحة حديثة",
                             "WireGuard is up with a recent handshake"))
    elif anon_active and anon.get("tor"):
        checks.append(_check("anonymity", "tor", "pass", 25, "طبقة إخفاء الهوية", "Anonymity layer",
                             "AnonSurf/Tor نشط", "AnonSurf/Tor is active"))
    elif wg_names:
        checks.append(_check("anonymity", "vpn", "warn", 25, "طبقة إخفاء الهوية", "Anonymity layer",
                             "WireGuard يعمل لكن لا مصافحة حديثة (قد يكون الاتصال مقطوعاً)",
                             "WireGuard is up but no recent handshake (tunnel may be down)"))
    else:
        checks.append(_check("anonymity", "none", "fail", 25, "طبقة إخفاء الهوية", "Anonymity layer",
                             "لا WireGuard ولا Tor نشط — حركة المرور مكشوفة",
                             "Neither WireGuard nor Tor is active — traffic is exposed"))

    # 2) DNS
    loopback = bool(resolv) and all(ns in ("127.0.0.1", "::1", "127.0.0.53") for ns in resolv)
    if anon_active and "dns" in (anon.get("dns") or "").lower() and "clearnet" not in (anon.get("dns") or "").lower():
        checks.append(_check("dns", "dns", "pass", 15, "تسريب DNS", "DNS leak",
                             f"DNS عبر AnonSurf: {anon.get('dns')}", f"DNS via AnonSurf: {anon.get('dns')}"))
    elif loopback:
        checks.append(_check("dns", "dns", "pass", 15, "تسريب DNS", "DNS leak",
                             "الـ resolver محلي (127.0.0.1)", "Resolver is local (127.0.0.1)"))
    else:
        checks.append(_check("dns", "dns", "warn", 15, "تسريب DNS", "DNS leak",
                             f"DNS الحالي: {', '.join(resolv) or 'غير معروف'} — قد يكون DNS المزوّد",
                             f"Current DNS: {', '.join(resolv) or 'unknown'} — may be ISP DNS"))

    # 3) default route
    v4 = route["v4_default"]
    if v4 and v4 in wg_names:
        checks.append(_check("route", "route", "pass", 15, "المسار الافتراضي", "Default route",
                             f"يمر عبر نفق WireGuard ({v4})", f"Goes through WireGuard tunnel ({v4})"))
    elif anon_active:
        checks.append(_check("route", "route", "pass", 15, "المسار الافتراضي", "Default route",
                             "AnonSurf يعيد توجيه الحركة عبر Tor", "AnonSurf redirects traffic through Tor"))
    else:
        checks.append(_check("route", "route", "warn", 15, "المسار الافتراضي", "Default route",
                             f"المسار الافتراضي عبر {v4 or 'غير معروف'} (خارج النفق)",
                             f"Default route goes via {v4 or 'unknown'} (outside the tunnel)"))

    # 4) IPv6 leak
    v6 = route["v6_default"]
    if v6 and not anon_active and v6 not in wg_names:
        checks.append(_check("ipv6", "ipv6", "warn", 10, "تسريب IPv6", "IPv6 leak",
                             f"يوجد مسار IPv6 افتراضي عبر {v6} — أغلقه لتقليل التسريب",
                             f"An IPv6 default route exists via {v6} — disable it to reduce leaks"))
    else:
        checks.append(_check("ipv6", "ipv6", "pass", 10, "تسريب IPv6", "IPv6 leak",
                             "لا مسار IPv6 افتراضي مكشوف", "No exposed IPv6 default route"))

    # 5) MAC randomization
    connectors = mac.connections()
    active_conn = next((c for c in connectors if c.get("device")), None)
    cloned = None
    if active_conn and active_conn["type"] in ("802-11-wireless", "wifi", "802-3-ethernet", "ethernet"):
        cloned = mac.cloned_mac(active_conn["name"]) or ""
    if cloned in ("random", "stable"):
        checks.append(_check("mac", "mac", "pass", 15, "عشوائية MAC", "MAC randomization",
                             f"الاتصال {active_conn['name'] if active_conn else ''} يستخدم policy={cloned}",
                             f"Connection {active_conn['name'] if active_conn else ''} uses policy={cloned}"))
    elif active_conn:
        checks.append(_check("mac", "mac", "warn", 15, "عشوائية MAC", "MAC randomization",
                             "MAC الحالي ثابت/دائم — فعّل random أو stable من وحدة الهوية",
                             "Current MAC is permanent — enable random or stable in the Identity page"))
    else:
        checks.append(_check("mac", "mac", "info", 15, "عشوائية MAC", "MAC randomization",
                             "لا اتصال شبكة نشط معروف", "No active network connection known"))

    # 6) kill-switch / leak protection
    if ks:
        checks.append(_check("killswitch", "firewall", "pass", 10, "حماية التسريب (kill-switch)", "Leak protection (kill-switch)",
                             "قاعدة nftables الخاصة بـ cloak-panel فعّالة",
                             "cloak-panel nftables kill-switch is active"))
    elif anon_active:
        checks.append(_check("killswitch", "firewall", "pass", 10, "حماية التسريب (kill-switch)", "Leak protection (kill-switch)",
                             "AnonSurf يطبّق قواعد iptables", "AnonSurf enforces iptables rules"))
    else:
        checks.append(_check("killswitch", "firewall", "warn", 10, "حماية التسريب (kill-switch)", "Leak protection (kill-switch)",
                             "kill-switch غير مفعّل", "Kill-switch is not enabled"))

    # 7) swap encryption
    swap = _swap_info()
    if not swap["devices"]:
        checks.append(_check("swap", "disk", "info", 5, "تشفير swap", "Swap encryption",
                             "لا يوجد swap مفعّل", "No swap is active"))
    elif swap["encrypted"]:
        checks.append(_check("swap", "disk", "pass", 5, "تشفير swap", "Swap encryption",
                             "swap مشفّر أو zram", "Swap is encrypted or zram"))
    else:
        checks.append(_check("swap", "disk", "warn", 5, "تشفير swap", "Swap encryption",
                             f"swap غير مشفّر: {', '.join(swap['devices'])} — قد تحفظ بيانات حساسة",
                             f"Swap is unencrypted: {', '.join(swap['devices'])} — may retain sensitive data"))

    # 8) disk encryption
    roots = _root_encrypted()
    if all(v["encrypted"] for v in roots.values()):
        checks.append(_check("disk", "disk", "pass", 5, "تشفير الأقراص", "Disk encryption",
                             "الأقسام مشفّرة", "Partitions are encrypted"))
    else:
        plain = [mp for mp, v in roots.items() if not v["encrypted"]]
        checks.append(_check("disk", "disk", "warn", 5, "تشفير الأقراص", "Disk encryption",
                             f"أقسام غير مشفّرة: {', '.join(plain)} — الإخفاء لا يمحو البيانات بأمان",
                             f"Unencrypted partitions: {', '.join(plain)} — concealment cannot erase data safely"))

    # 9) firejail
    import shutil
    if shutil.which("firejail"):
        checks.append(_check("firejail", "sandbox", "pass", 5, "عزل التطبيقات (firejail)", "App sandboxing (firejail)",
                             "firejail مثبّت", "firejail is installed"))
    else:
        checks.append(_check("firejail", "sandbox", "warn", 5, "عزل التطبيقات (firejail)", "App sandboxing (firejail)",
                             "firejail غير مثبّت — شغّل المرحلة 10 من التنصيب",
                             "firejail is not installed — run install phase 10"))

    return checks


def _read_resolv() -> str:
    try:
        return config.RESOLV_CONF.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _killswitch_active() -> bool:
    from . import killswitch
    return bool(killswitch.status().get("active"))


def assess(lang: str = "ar") -> dict[str, Any]:
    checks = local_checks()
    total = sum(c["weight"] for c in checks if c["status"] in ("pass", "warn", "fail"))
    earned = sum(c["weight"] for c in checks if c["status"] == "pass")
    score = round(100.0 * earned / total, 1) if total else 0.0
    level = _level(score)
    band = _BAND[level]
    en = lang == "en"
    if any(c["status"] == "fail" for c in checks) or level in ("exposed", "critical"):
        verdict = "exposed"
    elif any(c["status"] == "warn" for c in checks):
        verdict = "partial"
    else:
        verdict = "protected"
    out_checks = []
    for c in checks:
        d = dict(c)
        if en:
            d["title"], d["detail"], d["fix"] = c["title_en"], c["detail_en"], c["fix_en"]
        out_checks.append(d)
    return {"score": score, "band": band, "level": level, "verdict": verdict,
            "earned_weight": earned, "max_weight": total,
            "checks": out_checks, "time": db.now_iso(), "lang": lang}


def online_check(lang: str = "ar") -> dict[str, Any]:
    """Explicit optional IP echo check (only when the user asks)."""
    rc, out, err = exec_safe.run(
        ["curl", "-fsSL", "-m", "8", "-H", "Accept: application/json", "https://ipinfo.io/json"],
        timeout=12,
    )
    en = lang == "en"
    if rc != 0:
        return {"ok": False, "detail": (err or "request failed").strip()[:200] if en else "فشل الطلب — تحقق من الاتصال"}
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        return {"ok": False, "detail": "Malformed response" if en else "استجابة غير صالحة"}
    ip = str(data.get("ip") or "")
    if not _IPV4_RE.match(ip) and ":" not in ip:
        return {"ok": False, "detail": "Malformed IP" if en else "عنوان IP غير صالح"}
    result = {
        "ok": True, "ip": ip, "city": str(data.get("city") or ""),
        "region": str(data.get("region") or ""), "country": str(data.get("country") or ""),
        "org": str(data.get("org") or ""), "timezone": str(data.get("timezone") or ""),
        "time": db.now_iso(),
    }
    db.append_audit("opsec.online", f"ip={ip}")
    return result
