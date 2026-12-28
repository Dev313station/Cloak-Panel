"""Browser detection + firejail profile/profiles and launch command preview."""
from __future__ import annotations

import os
import pwd
import shutil
from pathlib import Path
from typing import Any

from . import config

BROWSERS: list[dict[str, Any]] = [
    {"id": "firefox", "label": "Firefox", "bins": ["firefox"],
     "paths": [], "profile": "firefox.profile"},
    {"id": "mullvad", "label": "Mullvad Browser",
     "bins": ["mullvad-browser", "mullvad-browser-bin", "start-mullvad-browser"],
     "paths": ["~/mullvad-browser", "~/Downloads/mullvad-browser", "/opt/mullvad-browser"],
     "profile": "mullvad-browser.profile"},
    {"id": "tor", "label": "Tor Browser",
     "bins": ["tor-browser", "tor-browser-bin", "start-tor-browser"],
     "paths": ["~/tor-browser", "~/Downloads/tor-browser", "/opt/tor-browser"],
     "profile": "tor-browser.profile"},
]
BY_ID = {b["id"]: b for b in BROWSERS}

REQUIRED_PROFILE_LINES = ("private-tmp", "seccomp", "quiet")


def home_dir() -> Path:
    env = os.environ.get("CP_HOME")
    if env:
        return Path(env)
    for lookup in (lambda: pwd.getpwnam(config.DESK_USER), lambda: pwd.getpwuid(1000)):
        try:
            return Path(lookup().pw_dir)
        except KeyError:
            continue
    return Path.home()


def _resolve_binary(spec: dict[str, Any]) -> str | None:
    for b in spec["bins"]:
        found = shutil.which(b)
        if found:
            return found
    home = home_dir()
    for p in spec["paths"]:
        cand = Path(p.replace("~", str(home)))
        if cand.is_dir():
            for b in spec["bins"]:
                exe = cand / b
                if exe.is_file() and os.access(exe, os.X_OK):
                    return str(exe)
    return None


def profile_status(spec: dict[str, Any]) -> dict[str, Any]:
    path = config.PROFILES_DIR / spec["profile"]
    if not path.is_file():
        return {"path": str(path), "exists": False, "valid": False, "missing": list(REQUIRED_PROFILE_LINES)}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    missing = [ln for ln in REQUIRED_PROFILE_LINES if ln not in text]
    return {"path": str(path), "exists": True, "valid": not missing, "missing": missing}


def detect() -> list[dict[str, Any]]:
    firejail = bool(shutil.which("firejail"))
    out = []
    for spec in BROWSERS:
        binary = _resolve_binary(spec)
        out.append({
            "id": spec["id"], "label": spec["label"], "installed": bool(binary),
            "binary": binary, "firejail_profile": profile_status(spec),
        })
    return out


def preview(kind: str, firejail: bool = True, private_profile: str | None = None) -> dict[str, Any]:
    spec = BY_ID.get(kind)
    if not spec:
        return {"ok": False, "detail": "Unknown browser"}
    binary = _resolve_binary(spec)
    if not binary:
        return {"ok": False, "detail": "Browser is not installed", "install_hint": _install_hint(kind)}
    pstat = profile_status(spec)
    use_jail = firejail and bool(shutil.which("firejail"))
    argv = ["firejail", f"--profile={pstat['path']}"] if use_jail else []
    if private_profile:
        argv += [f"--private={private_profile}"]
    argv.append(binary)
    return {"ok": True, "browser": kind, "argv": argv, "command": " ".join(
        (f"'{a}'" if " " in a else a) for a in argv), "firejail": use_jail, "profile": pstat}


def _install_hint(kind: str) -> str:
    if kind == "mullvad":
        return "Download from https://mullvad.net/en/browser and extract to ~/mullvad-browser"
    if kind == "tor":
        return "sudo apt install torbrowser-launcher   # or download from https://www.torproject.org/download/"
    return "sudo apt install firefox"
