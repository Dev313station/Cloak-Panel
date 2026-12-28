"""Read and control a fixed whitelist of systemd units (no user input reaches argv)."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

SERVICES: list[dict[str, str]] = [
    {"id": "cloak-panel-api", "unit": "cloak-panel-api.service",
     "label": "واجهة لوحة الإخفاء (API)", "purpose": "يخدم هذه الصفحة على 127.0.0.1:8788",
     "label_en": "Cloak Panel API", "purpose_en": "Serves this page on 127.0.0.1:8788"},
    {"id": "tor", "unit": "tor.service",
     "label": "Tor", "purpose": "شبكة Tor (SOCKS5 على 9050) وتستخدمها AnonSurf",
     "label_en": "Tor", "purpose_en": "Tor network (SOCKS5 on 9050), used by AnonSurf"},
    {"id": "dnscrypt-proxy", "unit": "dnscrypt-proxy.service",
     "label": "dnscrypt-proxy", "purpose": "DNS مشفّر محلياً على 127.0.0.1:53",
     "label_en": "dnscrypt-proxy", "purpose_en": "Encrypted local DNS on 127.0.0.1:53"},
]
BY_ID = {s["id"]: s for s in SERVICES}
ACTIONS = ("start", "stop", "restart")
_UNIT_RE = re.compile(r"^[a-z0-9][a-z0-9@._-]*\.service$")
_PROPS = ("LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID", "MemoryCurrent", "NRestarts")


def _systemctl(*args: str, timeout: float = 20) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, cp.stdout.strip(), cp.stderr.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def _parse_props(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            props[k.strip()] = v.strip()
    return props


def _opt_int(value: str | None) -> int | None:
    return int(value) if value and value.isdigit() and int(value) > 0 else None


def describe(spec: dict[str, str], lang: str = "ar") -> dict[str, Any]:
    unit = spec["unit"]
    label = spec["label_en"] if lang == "en" else spec["label"]
    purpose = spec["purpose_en"] if lang == "en" else spec["purpose"]
    rc, out, err = _systemctl("show", *[f"--property={p}" for p in _PROPS], unit)
    props = _parse_props(out)
    load_state = props.get("LoadState", "")
    active = props.get("ActiveState", "")
    unit_file_state = props.get("UnitFileState", "")
    if load_state == "not-found":
        state = "not-installed"
    elif active == "active":
        state = "running"
    elif active == "failed":
        state = "failed"
    elif active in ("inactive", "deactivating"):
        state = "stopped"
    else:
        state = "unknown"
    return {
        "id": spec["id"], "unit": unit, "label": label, "purpose": purpose,
        "state": state, "active": active or "unknown", "sub_state": props.get("SubState", ""),
        "load_state": load_state, "enabled": unit_file_state == "enabled",
        "unit_file_state": unit_file_state, "pid": _opt_int(props.get("MainPID")),
        "memory_bytes": _opt_int(props.get("MemoryCurrent")),
        "restarts": int(props.get("NRestarts") or 0) if (props.get("NRestarts") or "").isdigit() else 0,
        "error": err or None,
    }


def list_services(lang: str = "ar") -> list[dict[str, Any]]:
    return [describe(spec, lang) for spec in SERVICES]


def layers_payload(lang: str = "ar") -> dict[str, Any]:
    """Status of the concealment layers (not systemd units) + conflict flag."""
    from . import anonymity, dns, killswitch, wireguard
    en = lang == "en"
    wg = wireguard.status()
    ifaces = wg.get("interfaces", [])
    names = [i["name"] for i in ifaces]
    fresh = any(i.get("handshake_fresh") for i in ifaces)
    anon = anonymity.anonsurf_status()
    anon_active = bool(anon.get("anonsurf"))
    ks = killswitch.status()
    ks_active = bool(ks.get("active"))
    dns_st = dns.status()

    def pick(ar: str, en_text: str) -> str:
        return en_text if en else ar

    wg_detail = (
        pick(f"النفق: {', '.join(names)}" + (" — مصافحة حديثة" if fresh else " — بلا مصافحة حديثة"),
             f"Tunnel: {', '.join(names)}" + (" — fresh handshake" if fresh else " — no fresh handshake"))
        if names else pick("لا نفق نشط", "No active tunnel")
    )
    ks_iface = ks.get("wg_iface")
    ks_detail = (
        pick(f"الواجهة المحمية: {ks_iface}", f"Protected interface: {ks_iface}") if ks_iface
        else pick("بلا واجهة — كل الحركة محجوبة عدا loopback وDHCP والمختبر",
                  "No interface — everything blocked except loopback, DHCP and labs")
    ) if ks_active else pick("غير مفعّل", "Disabled")
    dns_names = ", ".join(dns_st.get("resolv_nameservers") or []) or pick("غير معروف", "unknown")

    layers = [
        {"id": "wireguard", "label": "WireGuard", "state": "running" if names else "stopped",
         "detail": wg_detail, "page": "/wireguard"},
        {"id": "anonsurf", "label": "AnonSurf / Tor",
         "state": "running" if anon_active else ("stopped" if anon.get("installed") else "not-installed"),
         "detail": pick("Tor نشط عبر AnonSurf", "Tor active via AnonSurf") if anon_active
         else pick("AnonSurf غير نشط", "AnonSurf is not active"), "page": "/anonymity"},
        {"id": "killswitch", "label": pick("kill-switch", "kill-switch"),
         "state": "running" if ks_active else "stopped", "detail": ks_detail, "page": "/wireguard"},
        {"id": "dns", "label": pick("DNS مشفّر", "Encrypted DNS"),
         "state": "running" if dns_st.get("service_active") else "stopped",
         "detail": pick(f"resolv.conf: {dns_names}", f"resolv.conf: {dns_names}"), "page": "/dns"},
    ]
    return {"layers": layers, "layer_conflict": bool(names) and anon_active}


def act(service_id: str, action: str, lang: str = "ar") -> dict[str, Any]:
    spec = BY_ID[service_id]
    if not _UNIT_RE.match(spec["unit"]):
        raise ValueError(f"bad unit: {spec['unit']}")
    rc, out, err = _systemctl(action, spec["unit"], timeout=30)
    detail = (err or out or "").strip()[:300]
    return {"ok": rc == 0, "action": action, "detail": detail, "service": describe(spec, lang)}
