"""nftables kill-switch: drop outbound traffic except WireGuard + loopback + lab networks."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import config, db, exec_safe

TABLE = "inet cloak_killswitch"


def _default_iface() -> str | None:
    rc, out, _ = exec_safe.run(["ip", "-4", "route", "show", "default"])
    if rc != 0:
        return None
    tokens = out.split()
    for i, tok in enumerate(tokens):
        if tok == "dev" and i + 1 < len(tokens):
            return tokens[i + 1]
    return None


def lab_interfaces() -> list[str]:
    base = Path("/sys/class/net")
    try:
        names = sorted(p.name for p in base.iterdir())
    except OSError:
        return []
    return [n for n in names if any(n.startswith(pref) for pref in config.LAB_IFACE_PREFIXES)]


def build_ruleset(wg_iface: str, lan_iface: str | None = None) -> str:
    """Build an idempotent nft script. Only our own table is touched."""
    lines = [
        f"add table {TABLE}",
        f"delete table {TABLE}",
        f"add table {TABLE}",
        f"add chain {TABLE} out {{ type filter hook output priority 0; policy drop; }}",
        f"add rule {TABLE} out oifname \"lo\" accept",
        f"add rule {TABLE} out oifname \"{wg_iface}\" accept",
        # DHCP renewal on the physical uplink (does not leak user traffic)
        f"add rule {TABLE} out udp sport 68 udp dport 67 accept",
    ]
    for iface in lab_interfaces():
        if iface != wg_iface:
            lines.append(f"add rule {TABLE} out oifname \"{iface}\" accept")
    for cidr in config.LAB_CIDRS:
        fam = "ip6" if ":" in cidr else "ip"
        lines.append(f"add rule {TABLE} out {fam} daddr {cidr} accept")
    return "\n".join(lines) + "\n"


def status() -> dict[str, Any]:
    rc, out, err = exec_safe.run(["nft", "list", "table", TABLE])
    active = rc == 0
    state = db.kv_get("killswitch") or {}
    return {
        "active": active,
        "wg_iface": state.get("wg_iface"),
        "applied_at": state.get("applied_at"),
        "rules_output": out.strip()[:4000] if active else "",
        "detail": (err or "").strip()[:300] if not active else "",
    }


def apply(wg_iface: str, lan_iface: str | None = None) -> dict[str, Any]:
    """Install the kill-switch for one WireGuard interface."""
    if not wg_iface or not wg_iface.replace("_", "").replace("-", "").isalnum():
        return {"ok": False, "detail": "invalid interface name"}
    ruleset = build_ruleset(wg_iface, lan_iface or _default_iface())
    rc, out, err = exec_safe.run(["nft", "-f", "-"], timeout=15, input_text=ruleset)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "nft failed").strip()[:300]}
    try:
        config.NFT_STATE.parent.mkdir(parents=True, exist_ok=True)
        config.NFT_STATE.write_text(ruleset, encoding="utf-8")
    except OSError:
        pass
    db.kv_set("killswitch", {"wg_iface": wg_iface, "applied_at": db.now_iso()})
    db.append_audit("killswitch.on", f"wg_iface={wg_iface}")
    return {"ok": True, "wg_iface": wg_iface, "status": status()}


def remove() -> dict[str, Any]:
    rc, out, err = exec_safe.run(["nft", "delete", "table", TABLE])
    try:
        config.NFT_STATE.unlink()
    except OSError:
        pass
    db.kv_delete("killswitch")
    if rc == 0 or "No such file or directory" in (err or "") or "No such file" in (err or ""):
        db.append_audit("killswitch.off", "")
        return {"ok": True, "status": status()}
    return {"ok": False, "detail": (err or out or "nft delete failed").strip()[:300]}
