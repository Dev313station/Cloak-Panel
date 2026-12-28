"""AnonSurf/Tor + proxychains status and lifecycle with WireGuard conflict guard."""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from . import db, exec_safe

PROXYCHAINS_CONFIGS = ("/etc/proxychains4.conf", "/etc/proxychains.conf")


def _parse_status(text: str) -> dict[str, Any]:
    vals: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if ":" in line:
            k, _, v = line.partition(":")
            vals[k.strip().lower()] = v.strip()
    return {
        "anonsurf": vals.get("anonsurf", "").lower() == "active",
        "tor": vals.get("tor", "").lower() == "active",
        "dns": vals.get("dns", ""),
        "servers": vals.get("servers", ""),
    }


def anonsurf_status() -> dict[str, Any]:
    installed = bool(shutil.which("anonsurf"))
    if not installed:
        return {"installed": False, "anonsurf": False, "tor": False, "dns": "", "servers": "", "detail": "anonsurf not installed"}
    rc, out, err = exec_safe.run(["anonsurf", "status"], timeout=10)
    parsed = _parse_status(out)
    return {"installed": True, **parsed, "detail": (err or "").strip()[:200] if rc != 0 else ""}


def can_start_anonymity(lang: str = "ar") -> tuple[bool, str, str]:
    """Refuse AnonSurf while WireGuard, the kill-switch, or encrypted DNS is active.

    Returns (allowed, message, conflict_code).
    """
    from . import dns, killswitch, wireguard
    en = lang == "en"
    if wireguard.status().get("active"):
        msg = ("WireGuard is active — stop it before starting AnonSurf" if en
               else "WireGuard نشط — أوقفه قبل تشغيل AnonSurf")
        return False, msg, "wireguard"
    if killswitch.status().get("active"):
        msg = ("Kill-switch is active — disable it before starting AnonSurf" if en
               else "kill-switch نشط — عطّله قبل تشغيل AnonSurf")
        return False, msg, "killswitch"
    if dns.service_active():
        msg = ("Encrypted DNS (dnscrypt-proxy) is active — stop it before starting AnonSurf" if en
               else "DNS المشفّر (dnscrypt-proxy) نشط — أوقفه قبل تشغيل AnonSurf")
        return False, msg, "dnscrypt"
    return True, "", ""


def start_anonsurf(lang: str = "ar") -> dict[str, Any]:
    en = lang == "en"
    st = anonsurf_status()
    if not st["installed"]:
        return {"ok": False, "detail": "AnonSurf is not installed" if en else "AnonSurf غير مثبّت"}
    allowed, msg, conflict = can_start_anonymity(lang)
    if not allowed:
        return {"ok": False, "conflict": conflict, "detail": msg}
    rc, out, err = exec_safe.run(["anonsurf", "start"], timeout=90)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "anonsurf start failed").strip()[:300]}
    db.append_audit("anonsurf.start", "")
    return {"ok": True, "status": anonsurf_status()}


def stop_anonsurf() -> dict[str, Any]:
    rc, out, err = exec_safe.run(["anonsurf", "stop"], timeout=90)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "anonsurf stop failed").strip()[:300]}
    db.append_audit("anonsurf.stop", "")
    return {"ok": True, "status": anonsurf_status()}


def proxychains_status() -> dict[str, Any]:
    path = next((Path(p) for p in PROXYCHAINS_CONFIGS if Path(p).is_file()), None)
    installed = bool(shutil.which("proxychains4") or shutil.which("proxychains"))
    info: dict[str, Any] = {"installed": installed, "config_path": str(path) if path else None,
                            "chain": None, "proxies": [], "tor_socks_configured": False}
    if not path:
        return info
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return info
    in_proxies = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_proxies = line.strip("[]").lower() == "proxylist"
            continue
        if in_proxies:
            info["proxies"].append(line)
        elif line.split()[0] in ("strict_chain", "dynamic_chain", "random_chain"):
            info["chain"] = line.split()[0]
    info["tor_socks_configured"] = any(
        ("9050" in p and ("socks5" in p or "socks4" in p)) for p in info["proxies"]
    )
    return info
