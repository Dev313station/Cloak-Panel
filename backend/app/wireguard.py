"""WireGuard inspection and lifecycle (never reveals keys)."""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from pathlib import Path
from typing import Any

from . import config, db, exec_safe, killswitch

NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_HANDSHAKE_FRESH = 180
DEFAULT_ENDPOINT_PORT = 51820


def _is_true(val: str) -> bool:
    return val.strip().lower() in ("true", "yes", "1", "on")


def parse_config(text: str) -> dict[str, Any]:
    """Sanitized summary of a wg-quick .conf — secrets never leave this function."""
    section = ""
    iface: dict[str, Any] = {"address": [], "dns": [], "listen_port": None, "private_key_present": False, "mtu": None}
    peers: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip().lower()
            if section == "peer":
                cur = {"endpoint": None, "allowed_ips": [], "public_key_present": False,
                       "preshared_key_present": False, "persistent_keepalive": None}
                peers.append(cur)
            continue
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip().lower()
        val = val.strip()
        if section == "interface":
            if key == "privatekey":
                iface["private_key_present"] = bool(val)
            elif key == "address":
                iface["address"] = [v.strip() for v in val.split(",") if v.strip()]
            elif key == "dns":
                iface["dns"] = [v.strip() for v in val.split(",") if v.strip()]
            elif key == "listenport":
                iface["listen_port"] = int(val) if val.isdigit() else None
            elif key == "mtu":
                iface["mtu"] = int(val) if val.isdigit() else None
        elif section == "peer" and cur is not None:
            if key == "endpoint":
                cur["endpoint"] = val or None
            elif key == "allowedips":
                cur["allowed_ips"] = [v.strip() for v in val.split(",") if v.strip()]
            elif key == "publickey":
                cur["public_key_present"] = bool(val)
            elif key == "presharedkey":
                cur["preshared_key_present"] = bool(val)
            elif key == "persistentkeepalive":
                cur["persistent_keepalive"] = int(val) if val.isdigit() else None
    iface["peers"] = peers
    iface["endpoints"] = [p["endpoint"] for p in peers if p.get("endpoint")]
    iface["full_tunnel"] = any("0.0.0.0/0" in p["allowed_ips"] or "::/0" in p["allowed_ips"] for p in peers)
    return iface


def list_configs() -> list[dict[str, Any]]:
    """All wg-quick configs in WG_DIR with sanitized metadata."""
    out: list[dict[str, Any]] = []
    try:
        files = sorted(config.WG_DIR.glob("*.conf"))
    except OSError:
        return out
    active = {i["name"] for i in status()["interfaces"]}
    for path in files:
        name = path.stem
        if not NAME_RE.match(name) or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        meta = parse_config(text)
        out.append({
            "name": name, "file": str(path), "active": name in active,
            "address": meta["address"], "dns": meta["dns"],
            "endpoints": meta["endpoints"], "full_tunnel": meta["full_tunnel"],
            "private_key_present": meta["private_key_present"], "peers": len(meta["peers"]),
        })
    return out


def _parse_dump(text: str) -> list[dict[str, Any]]:
    ifaces: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("\t") if "\t" in line else line.split()
        if len(parts) == 5:  # interface: name priv pub port fwmark
            name = parts[0]
            ifaces[name] = {"name": name, "listen_port": int(parts[3]) if parts[3].isdigit() else None, "peers": []}
            order.append(name)
        elif len(parts) >= 8:  # peer: iface pub psk endpoint allowed-ips hs rx tx keepalive
            name = parts[0]
            if name not in ifaces:
                ifaces[name] = {"name": name, "listen_port": None, "peers": []}
                order.append(name)
            endpoint = parts[3] if parts[3] not in ("(none)", "") else None
            allowed = [a for a in parts[4].split(",") if a and a != "(none)"]
            hs = int(parts[5]) if parts[5].isdigit() else 0
            age = max(0, int(time.time()) - hs) if hs > 0 else None
            ifaces[name]["peers"].append({
                "endpoint": endpoint, "allowed_ips": allowed,
                "latest_handshake": hs or None, "handshake_age": age,
                "rx_bytes": int(parts[6]) if parts[6].isdigit() else 0,
                "tx_bytes": int(parts[7]) if parts[7].isdigit() else 0,
            })
    out = []
    for name in order:
        info = ifaces[name]
        full = any("0.0.0.0/0" in p["allowed_ips"] or "::/0" in p["allowed_ips"] for p in info["peers"])
        fresh = any(p["handshake_age"] is not None and p["handshake_age"] <= _HANDSHAKE_FRESH for p in info["peers"])
        info["full_tunnel"] = full
        info["handshake_fresh"] = fresh
        out.append(info)
    return out


def status() -> dict[str, Any]:
    rc, out, err = exec_safe.run(["wg", "show", "all", "dump"])
    if rc != 0:
        return {"available": False, "interfaces": [], "active": False, "detail": (err or "").strip()[:300]}
    ifaces = _parse_dump(out)
    return {"available": True, "interfaces": ifaces, "active": bool(ifaces), "detail": ""}


def _split_endpoint(raw: str) -> tuple[str, int | None]:
    """Split an Endpoint value into (host, port).

    Port is None when no port was given, and -1 when an explicit port is invalid.
    """
    text = (raw or "").strip()
    if not text:
        return "", None
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep:
            return "", None
        if rest.startswith(":"):
            port_s = rest[1:]
            return host, (int(port_s) if port_s.isdigit() else -1)
        return host, None
    if text.count(":") == 1:
        host, _, port_s = text.partition(":")
        return host, (int(port_s) if port_s.isdigit() else -1)
    return text, None


def _resolve_host(host: str, port: int) -> list[str]:
    if not host or "%" in host:
        return []
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    if not _HOST_RE.match(host):
        return []
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except OSError:
        return []
    out: list[str] = []
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            continue
        if addr not in out:
            out.append(addr)
    return out


def endpoints_for(name: str) -> list[tuple[str, int]]:
    """Resolved (ip, port) endpoint targets of one config for the kill-switch exemption."""
    if not NAME_RE.match(name or ""):
        return []
    path = config.WG_DIR / f"{name}.conf"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    meta = parse_config(text)
    out: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for raw in meta.get("endpoints", []):
        host, port = _split_endpoint(raw)
        if not host:
            continue
        if port is None:
            port = DEFAULT_ENDPOINT_PORT
        if not (1 <= port <= 65535):
            continue
        for ip in _resolve_host(host, port):
            key = (ip, port)
            if key not in seen:
                seen.add(key)
                out.append(key)
    return out


def _has_endpoint(name: str) -> bool:
    if not NAME_RE.match(name or ""):
        return False
    try:
        text = (config.WG_DIR / f"{name}.conf").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(parse_config(text).get("endpoints"))


def _anonsurf_active() -> bool:
    from . import anonymity
    return bool(anonymity.anonsurf_status().get("anonsurf"))


def up(name: str, use_killswitch: bool = True, lang: str = "ar") -> dict[str, Any]:
    en = lang == "en"
    if not NAME_RE.match(name or ""):
        return {"ok": False, "detail": "Invalid WireGuard name" if en else "اسم WireGuard غير صالح"}
    if not (config.WG_DIR / f"{name}.conf").is_file():
        return {"ok": False, "detail": "Config file not found" if en else "ملف الإعداد غير موجود"}
    if _anonsurf_active():
        return {"ok": False, "conflict": "anonsurf",
                "detail": ("AnonSurf/Tor is active — stop it before starting WireGuard" if en
                           else "AnonSurf/Tor نشط — أوقفه قبل تشغيل WireGuard")}
    rc, out, err = exec_safe.run(["wg-quick", "up", name], timeout=30)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "wg-quick up failed").strip()[:300]}
    ks: dict[str, Any] | None = None
    if use_killswitch:
        targets = endpoints_for(name)
        if not targets and _has_endpoint(name):
            exec_safe.run(["wg-quick", "down", name], timeout=30)
            return {"ok": False, "detail": (
                "WireGuard endpoint could not be resolved to an IP — the kill-switch cannot exempt it, tunnel rolled back"
                if en else
                "تعذّر تحويل عنوان خادم WireGuard إلى IP — kill-switch لا يستطيع السماح به، تم إيقاف النفق")}
        ks = killswitch.apply(name, allowed_targets=targets)
        if not ks.get("ok"):
            exec_safe.run(["wg-quick", "down", name], timeout=30)
            return {"ok": False, "detail": ("WireGuard started but kill-switch failed, rolled back: "
                                            if en else "بدأ WireGuard لكن kill-switch فشل، تم التراجع: ")
                                            + str(ks.get("detail") or "")}
    db.append_audit("wireguard.up", f"name={name} killswitch={bool(use_killswitch)}")
    return {"ok": True, "name": name, "killswitch": ks, "status": status()}


def down(name: str) -> dict[str, Any]:
    if not NAME_RE.match(name or ""):
        return {"ok": False, "detail": "Invalid WireGuard name"}
    # Fail-closed: the kill-switch stays installed when the tunnel goes down.
    # The user (or the layer-switch flow for AnonSurf) disables it explicitly.
    rc, out, err = exec_safe.run(["wg-quick", "down", name], timeout=30)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "wg-quick down failed").strip()[:300]}
    db.append_audit("wireguard.down", f"name={name}")
    return {"ok": True, "name": name, "status": status()}
