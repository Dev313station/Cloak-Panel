"""MAC address identity: NetworkManager cloned-mac-address + macchanger (safe read/change)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import db, exec_safe

POLICIES = ("", "permanent", "preserve", "random", "stable")
_WIFI_PROP = "802-11-wireless.cloned-mac-address"
_ETH_PROP = "802-3-ethernet.cloned-mac-address"


def _split_nmcli(line: str) -> list[str]:
    out: list[str] = []
    cur = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur += line[i + 1]
            i += 2
            continue
        if ch == ":":
            out.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    out.append(cur)
    return out


def interfaces() -> list[dict[str, Any]]:
    base = Path("/sys/class/net")
    try:
        names = sorted(p.name for p in base.iterdir())
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for name in names:
        if name == "lo":
            continue
        d = base / name
        try:
            addr = (d / "address").read_text(encoding="utf-8").strip()
            state = (d / "operstate").read_text(encoding="utf-8").strip()
        except OSError:
            continue
        out.append({
            "name": name, "mac": addr, "state": state,
            "wireless": (d / "wireless").exists(),
        })
    return out


def connections() -> list[dict[str, Any]]:
    rc, out, _ = exec_safe.run(["nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "connection", "show"])
    if rc != 0:
        return []
    result: list[dict[str, Any]] = []
    for raw in (out or "").splitlines():
        if not raw.strip():
            continue
        parts = _split_nmcli(raw)
        name = parts[0] if len(parts) > 0 else ""
        ctype = parts[1] if len(parts) > 1 else ""
        device = parts[2] if len(parts) > 2 else ""
        if not name or ctype == "loopback":
            continue
        result.append({"name": name, "type": ctype, "device": device})
    return result


def cloned_mac(conn_name: str) -> str:
    rc, out, _ = exec_safe.run(["nmcli", "-g", f"{_WIFI_PROP},{_ETH_PROP}", "connection", "show", conn_name])
    if rc != 0:
        return ""
    for part in (out or "").splitlines():
        val = part.strip()
        if val:
            return val
    return ""


def info(refresh: bool = True) -> dict[str, Any]:
    ifaces = interfaces()
    conns = connections()
    if refresh:
        for c in conns:
            if c["type"] in ("802-11-wireless", "802-3-ethernet", "wifi", "ethernet"):
                c["cloned_mac"] = cloned_mac(c["name"])
                c["randomized"] = c["cloned_mac"] in ("random", "stable")
    return {"interfaces": ifaces, "connections": conns,
            "policies": list(POLICIES), "macchanger_available": Path("/usr/bin/macchanger").exists()}


def set_policy(conn_name: str, policy: str, reactivate: bool = False) -> dict[str, Any]:
    if policy not in POLICIES:
        return {"ok": False, "detail": f"Unsupported policy: {policy}"}
    conns = connections()
    match = next((c for c in conns if c["name"] == conn_name), None)
    if not match:
        return {"ok": False, "detail": "Connection not found"}
    if match["type"] in ("802-11-wireless", "wifi"):
        prop = _WIFI_PROP
    elif match["type"] in ("802-3-ethernet", "ethernet"):
        prop = _ETH_PROP
    else:
        return {"ok": False, "detail": f"Unsupported connection type: {match['type']}"}
    rc, out, err = exec_safe.run(["nmcli", "connection", "modify", conn_name, prop, policy], timeout=20)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "nmcli modify failed").strip()[:300]}
    if reactivate and match.get("device"):
        exec_safe.run(["nmcli", "connection", "up", conn_name], timeout=30)
    db.append_audit("mac.policy", f"connection={conn_name} policy={policy or 'default'}")
    return {"ok": True, "connection": conn_name, "policy": policy, "info": info()}


def macchanger(iface: str, mode: str = "show") -> dict[str, Any]:
    valid = {i["name"]: i for i in interfaces()}
    if iface not in valid:
        return {"ok": False, "detail": "Unknown interface"}
    if mode == "show":
        rc, out, err = exec_safe.run(["macchanger", "-s", iface], timeout=10)
        if rc != 0:
            return {"ok": False, "detail": (err or out or "macchanger failed").strip()[:300]}
        cur = permanent = "unknown"
        for line in out.splitlines():
            if "Current MAC" in line:
                cur = line.split(":", 1)[1].split("(")[0].strip()
            elif "Permanent MAC" in line:
                permanent = line.split(":", 1)[1].split("(")[0].strip()
        return {"ok": True, "mode": "show", "interface": iface, "current_mac": cur, "permanent_mac": permanent}
    if mode not in ("random", "permanent"):
        return {"ok": False, "detail": "Unsupported mode (show/random/permanent)"}
    if valid[iface]["state"] == "up":
        return {"ok": False, "detail": "Interface is up — disconnect it first, then change the MAC"}
    flag = "-r" if mode == "random" else "-p"
    rc, out, err = exec_safe.run(["macchanger", flag, iface], timeout=15)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "macchanger failed").strip()[:300]}
    db.append_audit("mac.macchanger", f"iface={iface} mode={mode}")
    return {"ok": True, "mode": mode, "interface": iface, "output": out.strip()[:500], "info": info()}
