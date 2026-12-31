"""nftables kill-switch: drop outbound traffic except WireGuard + loopback + lab networks."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from . import config, db, exec_safe

TABLE = "inet cloak_killswitch"
_IFACE_RE = re.compile(r"^[A-Za-z0-9_-]{1,15}$")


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


def _endpoint_rules(allowed_targets: list[tuple[str, int]] | None) -> list[str]:
    """Explicit UDP exemptions for the WireGuard endpoint(s) only.

    The encrypted WireGuard packets leave via the physical uplink (oifname is
    not the tunnel), so without these rules the output drop policy would kill
    the tunnel's own handshake. Only validated IP + port pairs are emitted.
    """
    rules: list[str] = []
    seen: set[tuple[str, int]] = set()
    for target in allowed_targets or ():
        try:
            raw_ip, raw_port = target
            addr = ipaddress.ip_address(str(raw_ip))
            port = int(raw_port)
        except (TypeError, ValueError):
            continue
        if (not (1 <= port <= 65535) or addr.is_unspecified or addr.is_multicast
                or "%" in str(addr) or getattr(addr, "scope_id", None)):
            continue
        key = (str(addr), port)
        if key in seen:
            continue
        seen.add(key)
        fam = "ip6" if addr.version == 6 else "ip"
        rules.append(f"add rule {TABLE} out {fam} daddr {addr} udp dport {port} accept")
    return rules


def build_ruleset(wg_iface: str | None, lan_iface: str | None = None,
                  allowed_targets: list[tuple[str, int]] | None = None) -> str:
    """Build an idempotent nft script. Only our own table is touched.

    ``wg_iface`` may be None (standalone mode): then only loopback, DHCP and
    lab interfaces/CIDRs are allowed and every other outbound packet is dropped.
    ``allowed_targets`` adds narrow UDP exemptions for WireGuard endpoints.
    """
    lines = [
        f"add table {TABLE}",
        f"delete table {TABLE}",
        f"add table {TABLE}",
        f"add chain {TABLE} out {{ type filter hook output priority 0; policy drop; }}",
        f"add rule {TABLE} out oifname \"lo\" accept",
    ]
    if wg_iface:
        lines.append(f"add rule {TABLE} out oifname \"{wg_iface}\" accept")
    lines.extend(_endpoint_rules(allowed_targets))
    # DHCP renewal on the physical uplink (does not leak user traffic)
    lines.append(f"add rule {TABLE} out udp sport 68 udp dport 67 accept")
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


def apply(wg_iface: str | None, lan_iface: str | None = None,
          allowed_targets: list[tuple[str, int]] | None = None) -> dict[str, Any]:
    """Install the kill-switch, optionally allowing one WireGuard interface.

    With ``wg_iface=None`` this is standalone mode: all outbound traffic except
    loopback, DHCP and lab interfaces/CIDRs is dropped.
    """
    if wg_iface is not None:
        if not isinstance(wg_iface, str) or not _IFACE_RE.match(wg_iface):
            return {"ok": False, "detail": "invalid interface name"}
        iface: str | None = wg_iface
    else:
        iface = None
    ruleset = build_ruleset(iface, lan_iface or _default_iface(), allowed_targets)
    rc, out, err = exec_safe.run(["nft", "-f", "-"], timeout=15, input_text=ruleset)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "nft failed").strip()[:300]}
    try:
        config.NFT_STATE.parent.mkdir(parents=True, exist_ok=True)
        config.NFT_STATE.write_text(ruleset, encoding="utf-8")
    except OSError:
        pass
    db.kv_set("killswitch", {"wg_iface": iface, "applied_at": db.now_iso()})
    db.append_audit("killswitch.on", f"wg_iface={iface or 'none'}")
    return {"ok": True, "wg_iface": iface, "status": status()}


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
