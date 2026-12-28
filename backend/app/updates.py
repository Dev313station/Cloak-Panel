"""Read-only update watch for cloak-panel tools + panel release metadata."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, version

TOOL_PACKAGES: dict[str, str] = {
    "wireguard-tools": "WireGuard tools",
    "dnscrypt-proxy": "dnscrypt-proxy",
    "firejail": "firejail",
    "proxychains4": "proxychains4",
    "anonsurf": "AnonSurf",
    "tor": "Tor",
    "macchanger": "macchanger",
    "network-manager": "NetworkManager",
    "bleachbit": "BleachBit",
    "libimage-exiftool-perl": "ExifTool",
    "mat2": "mat2",
    "nftables": "nftables",
}
PANEL_LATEST_URL = f"https://api.github.com/repos/{version.REPO_SLUG}/releases/latest"
_APT_LINE = re.compile(r"^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from:\s*([^\]]+)\])?")
_VER_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


def _run(cmd: list[str], timeout: float = 30) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, cp.stdout, cp.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def state_path() -> Path:
    return config.STATE_DIR / "updates.json"


def parse_apt_upgradable(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in (text or "").splitlines():
        m = _APT_LINE.match(raw.strip())
        if not m:
            continue
        pkg, repo, cand, _arch, inst = m.groups()
        out.append({"package": pkg, "repo": repo, "candidate": cand,
                    "installed": (inst or "").strip(), "security": "security" in repo.lower()})
    return out


def installed_versions(run=_run) -> dict[str, str]:
    versions: dict[str, str] = {}
    pkgs = sorted(TOOL_PACKAGES)
    _rc, out, _err = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\n", *pkgs], timeout=15)
    for line in (out or "").splitlines():
        if "\t" in line:
            name, _, ver = line.partition("\t")
            name, ver = name.strip(), ver.strip()
            if name and ver and name in TOOL_PACKAGES:
                versions[name] = ver
    return versions


def panel_check_enabled() -> bool:
    return os.environ.get("CP_PANEL_UPDATE_CHECK", "1") != "0"


def panel_defaults() -> dict[str, Any]:
    return {"current": version.VERSION, "latest": None, "url": version.RELEASES_URL,
            "update_available": False, "checked": False}


def _ver_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", v or "")[:4])


def panel_latest(run=_run) -> dict[str, Any] | None:
    rc, out, _err = run(
        ["curl", "-fsSL", "-m", "8", "-H", "Accept: application/vnd.github+json", PANEL_LATEST_URL],
        timeout=12,
    )
    if rc != 0:
        return None
    try:
        obj = json.loads(out)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    tag = str(obj.get("tag_name") or "").strip().lstrip("vV")
    if not tag:
        return None
    return {"latest": tag, "url": str(obj.get("html_url") or version.RELEASES_URL),
            "published_at": obj.get("published_at"),
            "update_available": _ver_tuple(tag) > _ver_tuple(version.VERSION)}


def current_state() -> dict[str, Any]:
    try:
        data = json.loads(state_path().read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("panel", panel_defaults())
            return data
    except (OSError, ValueError):
        pass
    return {
        "checked_at": None,
        "panel": panel_defaults(),
        "tools": [{"package": pkg, "label": label, "installed": None, "candidate": None,
                   "upgradable": False, "security": False} for pkg, label in sorted(TOOL_PACKAGES.items())],
        "upgradable_count": 0,
    }


def run_check(run=_run) -> dict[str, Any]:
    installed = installed_versions(run)
    rc, apt_out, _err = run(["apt", "list", "--upgradable"], timeout=30)
    upgradable = parse_apt_upgradable(apt_out) if rc == 0 else []
    up_by_pkg = {u["package"]: u for u in upgradable}
    tools = []
    for pkg, label in sorted(TOOL_PACKAGES.items()):
        u = up_by_pkg.get(pkg)
        tools.append({
            "package": pkg, "label": label, "installed": installed.get(pkg),
            "candidate": u["candidate"] if u else None,
            "upgradable": bool(u), "security": bool(u and u["security"]),
        })
    panel = panel_defaults()
    if panel_check_enabled():
        latest = panel_latest(run)
        if latest:
            panel = {**panel, **latest, "checked": True}
    state = {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "panel": panel, "tools": tools,
        "upgradable_count": sum(1 for t in tools if t["upgradable"]),
        "security_count": sum(1 for t in tools if t["security"]),
    }
    try:
        state_path().parent.mkdir(parents=True, exist_ok=True)
        state_path().write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass
    return state


def main() -> int:
    state = run_check()
    print(f"cloak-panel updates: {state['upgradable_count']} upgradable "
          f"({state['security_count']} security); panel {state['panel']['current']} -> "
          f"{state['panel'].get('latest') or 'unknown'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
