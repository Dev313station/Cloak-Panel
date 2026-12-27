"""No-trace session: tmpfs workspace + clean teardown + post-session verification."""
from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
from typing import Any

from . import browsers, config, db, exec_safe

DEFAULT_SIZE_MB = 512


def current() -> dict[str, Any]:
    s = db.kv_get("session")
    if not s:
        return {"active": False}
    return {**s, "active": True}


def start(browser: str | None = None, size_mb: int = DEFAULT_SIZE_MB, firejail: bool = True,
          lang: str = "ar") -> dict[str, Any]:
    en = lang == "en"
    if current().get("active"):
        return {"ok": False, "error": "session_active",
                "detail": "A session is already active — stop it first" if en else "توجد جلسة نشطة — أوقفها أولاً"}
    if browser and browser not in browsers.BY_ID:
        return {"ok": False, "detail": "Unknown browser" if en else "متصفح غير معروف"}
    try:
        size_mb = int(size_mb)
    except (TypeError, ValueError):
        size_mb = DEFAULT_SIZE_MB
    size_mb = max(64, min(size_mb, 4096))
    sid = "s-" + time.strftime("%Y%m%d-%H%M%S") + "-" + os.urandom(2).hex()
    sdir = config.SESSIONS_DIR / sid
    workdir = sdir / "work"
    try:
        workdir.mkdir(parents=True, exist_ok=True)
        os.chmod(workdir, 0o700)
    except OSError as exc:
        return {"ok": False, "detail": f"cannot create workspace: {exc}"}
    rc, out, err = exec_safe.run(
        ["mount", "-t", "tmpfs", "-o", f"size={size_mb}M,mode=0700", "tmpfs", str(workdir)], timeout=15,
    )
    if rc != 0:
        shutil.rmtree(sdir, ignore_errors=True)
        return {"ok": False, "detail": (err or out or "tmpfs mount failed").strip()[:300]}
    preview = None
    if browser:
        preview = browsers.preview(browser, firejail=firejail, private_profile=str(workdir / "profile"))
    session = {
        "id": sid, "started_at": db.now_iso(), "workdir": str(workdir), "size_mb": size_mb,
        "browser": browser, "firejail": bool(firejail), "mounted": True,
        "command": (preview or {}).get("command") if preview and preview.get("ok") else None,
    }
    db.kv_set("session", session)
    db.append_audit("session.start", f"id={sid} browser={browser or 'none'} size_mb={size_mb}")
    return {"ok": True, "session": {**session, "active": True}, "browser_command": (preview or {}).get("command")}


def stop(reset_swap: bool = False, trim: bool = False, lang: str = "ar") -> dict[str, Any]:
    en = lang == "en"
    s = db.kv_get("session")
    if not s:
        return {"ok": False, "error": "no_session",
                "detail": "No active session" if en else "لا توجد جلسة نشطة"}
    workdir = Path(str(s.get("workdir") or ""))
    sdir = workdir.parent
    detail = ""
    if s.get("mounted") and workdir.exists():
        rc, out, err = exec_safe.run(["umount", str(workdir)], timeout=20)
        if rc != 0:
            rc2, out2, err2 = exec_safe.run(["umount", "-l", str(workdir)], timeout=20)
            if rc2 != 0:
                detail = (err2 or err or "umount failed").strip()[:200]
    shutil.rmtree(sdir, ignore_errors=True)
    db.kv_delete("session")
    db.append_audit("session.stop", f"id={s.get('id')} unmount_detail={detail[:80]}")
    extra: dict[str, Any] = {}
    from . import trace
    if reset_swap:
        extra["swap_reset"] = trace.reset_swap()
    if trim:
        extra["trim"] = trace.trim()
    return {"ok": not detail, "detail": detail, "verify": trace.post_verify(), **extra}
