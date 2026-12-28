"""Runtime settings for cloak-panel.

All paths default to the installed layout; tests override via CP_* env vars.
"""
from __future__ import annotations

import os
from pathlib import Path

LOG_DIR = Path(os.environ.get("CP_LOG_DIR", "/var/log/cloak-panel"))
STATE_DIR = Path(os.environ.get("CP_STATE_DIR", "/var/lib/cloak-panel"))
CONF_DIR = Path(os.environ.get("CP_CONF_DIR", "/etc/cloak-panel"))
TOKEN_FILE = Path(os.environ.get("CP_TOKEN_FILE", str(CONF_DIR / "token")))
DB_FILE = Path(os.environ.get("CP_DB_FILE", str(STATE_DIR / "panel.db")))
EVIDENCE_DIR = Path(os.environ.get("CP_EVIDENCE_DIR", str(STATE_DIR / "evidence")))
WG_DIR = Path(os.environ.get("CP_WG_DIR", "/etc/wireguard"))
PROFILES_DIR = Path(os.environ.get("CP_PROFILES_DIR", str(CONF_DIR / "profiles")))
DNSCRYPT_TOML = Path(os.environ.get("CP_DNSCRYPT_TOML", "/etc/dnscrypt-proxy/dnscrypt-proxy.toml"))
RESOLV_CONF = Path(os.environ.get("CP_RESOLV_CONF", "/etc/resolv.conf"))
NFT_STATE = Path(os.environ.get("CP_NFT_STATE", str(STATE_DIR / "killswitch.nft")))
SESSIONS_DIR = Path(os.environ.get("CP_SESSIONS_DIR", str(STATE_DIR / "sessions")))
DESK_USER = os.environ.get("CP_DESK_USER", "station313")

HOST = os.environ.get("CP_HOST", "127.0.0.1")
PORT = int(os.environ.get("CP_PORT", "8788"))
APPROVAL_TTL_SECONDS = int(os.environ.get("CP_APPROVAL_TTL", "900"))
NOTIFY_DESKTOP = os.environ.get("CP_NOTIFY_DESKTOP", "1") != "0"
NOTIFY_COOLDOWN_SECONDS = int(os.environ.get("CP_NOTIFY_COOLDOWN", "21600"))

# Never touched by the trace eraser (defense evidence + panel state).
PROTECTED_PREFIXES = (
    "/var/log/defense-panel",
    "/var/lib/defense-panel",
    "/var/log/cloak-panel",
    "/var/lib/cloak-panel",
    "/opt/defense-panel",
    "/opt/cloak-panel",
    "/etc/defense-panel",
    "/etc/cloak-panel",
)

# Lab networks/interfaces exempt from the kill-switch.
LAB_IFACE_PREFIXES = tuple(
    p.strip() for p in os.environ.get("CP_LAB_IFACE_PREFIXES", "aitools-lab,vboxnet,virbr,docker,podman").split(",") if p.strip()
)
LAB_CIDRS = tuple(
    p.strip() for p in os.environ.get("CP_LAB_CIDRS", "10.90.0.0/24,192.168.56.0/24").split(",") if p.strip()
)
