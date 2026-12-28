"""Trace eraser: scan, human-approved cleaning with before/after evidence, post-verify.

System logs and journald require an explicit single-use human approval token
bound to (run_id, category). Defense Panel evidence and cloak-panel state are
always protected and never touched.
"""
from __future__ import annotations

import glob as globmod
import hashlib
import os
import shutil
import time
from pathlib import Path
from typing import Any

from . import browsers, config, db, exec_safe

CONFIRM_PHRASE = "CLEAN-SYSTEM-LOGS"
MAX_HASH_BYTES = 2 * 1024 * 1024
PLAN_TTL_SECONDS = 1800

CATEGORIES: list[dict[str, Any]] = [
    {"id": "shell_history", "ar": "تاريخ الطرفيات", "en": "Shell history", "approval": False, "mode": "truncate"},
    {"id": "recent_files", "ar": "الملفات الحديثة", "en": "Recent files", "approval": False, "mode": "delete"},
    {"id": "temp", "ar": "ملفات مؤقتة", "en": "Temporary files", "approval": False, "mode": "delete"},
    {"id": "browser", "ar": "بيانات المتصفحات", "en": "Browser data", "approval": False, "mode": "delete"},
    {"id": "thumbnails", "ar": "المصغرات", "en": "Thumbnails", "approval": False, "mode": "delete"},
    {"id": "crash", "ar": "تقارير الأعطال", "en": "Crash reports", "approval": False, "mode": "delete"},
    {"id": "journal", "ar": "سجل journald", "en": "journald logs", "approval": True, "mode": "journal"},
    {"id": "system_logs", "ar": "سجلات النظام", "en": "System logs", "approval": True, "mode": "truncate"},
]
BY_ID = {c["id"]: c for c in CATEGORIES}
APPROVAL_CATEGORIES = tuple(c["id"] for c in CATEGORIES if c["approval"])

SYSTEM_LOG_NAMES = (
    "/var/log/syslog", "/var/log/auth.log", "/var/log/kern.log", "/var/log/messages",
    "/var/log/daemon.log", "/var/log/user.log", "/var/log/dpkg.log",
    "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog",
    "/var/log/apt/history.log", "/var/log/apt/term.log",
)
JOURNAL_DIR = Path("/var/log/journal")
JOURNAL_USE_COMMAND = True
TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
CRASH_DIRS = ("/var/crash", "/var/lib/systemd/coredump")
MAX_TEMP_AGE_SECONDS = 0


def _home() -> Path:
    return browsers.home_dir()


def _is_protected(path: Path | str) -> bool:
    candidates = {str(path), str(Path(path).absolute())}
    try:
        candidates.add(str(Path(path).resolve(strict=False)))
    except OSError:
        pass
    return any(c == p or c.startswith(p + "/") for c in candidates for p in config.PROTECTED_PREFIXES)


def _targets(cat_id: str) -> list[str]:
    home = str(_home())
    if cat_id == "shell_history":
        return [f"{home}/{n}" for n in (
            ".bash_history", ".zsh_history", ".python_history", ".lesshst", ".viminfo",
            ".mysql_history", ".sqlite_history", ".node_repl_history",
        )]
    if cat_id == "recent_files":
        return [f"{home}/.local/share/recently-used.xbel", f"{home}/.local/share/RecentDocuments"]
    if cat_id == "thumbnails":
        return [f"{home}/.cache/thumbnails", f"{home}/.thumbnails"]
    if cat_id == "temp":
        return list(TMP_DIRS)
    if cat_id == "crash":
        return [*CRASH_DIRS, f"{home}/.local/share/systemd/coredump"]
    if cat_id == "browser":
        pats = []
        for base in (".mozilla/firefox", ".config/mullvad-browser/Profiles", ".config/tor-browser/Profiles"):
            for sub in ("cache2", "cookies.sqlite", "places.sqlite", "formhistory.sqlite", "sessionstore-backups"):
                pats.append(f"{home}/{base}/*/{sub}")
        pats += [f"{home}/.cache/mozilla/firefox/*/cache2", f"{home}/snap/firefox/common/.mozilla/firefox/*/cache2"]
        return pats
    if cat_id == "journal":
        return [str(JOURNAL_DIR)]
    if cat_id == "system_logs":
        return list(SYSTEM_LOG_NAMES)
    return []


def _temp_uid() -> int | None:
    """Desktop user's uid; falls back to the first regular login user (1000)."""
    try:
        import pwd
    except ImportError:
        return None
    try:
        return pwd.getpwnam(config.DESK_USER).pw_uid
    except KeyError:
        pass
    try:
        return pwd.getpwuid(1000).pw_uid
    except KeyError:
        return None


def _collect(cat_id: str) -> list[Path]:
    files: list[Path] = []
    seen: set[str] = set()
    uid = _temp_uid() if cat_id == "temp" else None
    truncate_mode = (BY_ID.get(cat_id) or {}).get("mode") == "truncate"
    for pattern in _targets(cat_id):
        matches = globmod.glob(pattern) if any(ch in pattern for ch in "*?[") else (
            [pattern] if Path(pattern).exists() else []
        )
        for m in matches:
            p = Path(m)
            if _is_protected(p):
                continue
            if p.is_symlink():
                if cat_id != "journal":
                    files.append(p)
                continue
            if p.is_file():
                if truncate_mode:
                    try:
                        if p.lstat().st_size == 0:
                            continue
                    except OSError:
                        continue
                if cat_id == "temp" and uid is not None:
                    try:
                        st = p.lstat()
                        if st.st_uid != uid:
                            continue
                        if MAX_TEMP_AGE_SECONDS and time.time() - st.st_mtime < MAX_TEMP_AGE_SECONDS:
                            continue
                    except OSError:
                        continue
                key = str(p)
                if key not in seen:
                    seen.add(key)
                    files.append(p)
            elif p.is_dir():
                for root, _dirs, names in os.walk(p):
                    for name in names:
                        fp = Path(root) / name
                        if _is_protected(fp) or fp.is_symlink():
                            continue
                        if cat_id == "temp" and uid is not None:
                            try:
                                if fp.lstat().st_uid != uid:
                                    continue
                            except OSError:
                                continue
                        key = str(fp)
                        if key not in seen:
                            seen.add(key)
                            files.append(fp)
    return files


def _size(paths: list[Path]) -> int:
    total = 0
    for p in paths:
        try:
            total += p.lstat().st_size
        except OSError:
            pass
    return total


def _sha256_file(path: Path) -> str | None:
    try:
        st = path.lstat()
        if st.st_size > MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def scan() -> dict[str, Any]:
    cats: list[dict[str, Any]] = []
    total_bytes = 0
    for cat in CATEGORIES:
        files = _collect(cat["id"])
        size = _size(files)
        total_bytes += size
        cats.append({
            "id": cat["id"], "label": cat["ar"], "label_en": cat["en"],
            "requires_approval": cat["approval"], "mode": cat["mode"],
            "files": len(files), "bytes": size,
            "sample": [str(p) for p in files[:8]],
            "available": bool(files),
        })
    return {"categories": cats, "total_bytes": total_bytes, "time": db.now_iso(), "home": str(_home())}


# ---- plans + approvals ----

def _plans_dir() -> Path:
    return config.STATE_DIR / "plans"


def create_plan() -> dict[str, Any]:
    scan_res = scan()
    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + os.urandom(3).hex()
    plan = {"run_id": run_id, "created": time.time(), "scan": scan_res}
    d = _plans_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{run_id}.json").write_text(_json(plan), encoding="utf-8")
    return plan


def _json(obj: Any) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False, indent=2)


def load_plan(run_id: str) -> dict[str, Any] | None:
    if not run_id or not run_id.replace("-", "").isalnum():
        return None
    path = _plans_dir() / f"{run_id}.json"
    if not path.is_file():
        return None
    try:
        import json
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if time.time() - float(plan.get("created", 0)) > PLAN_TTL_SECONDS:
        return None
    return plan


def request_approval(run_id: str, category: str, reason: str, confirm: str) -> dict[str, Any]:
    en = reason == "__en__"  # internal marker never used; kept simple
    if category not in APPROVAL_CATEGORIES:
        return {"ok": False, "error": "not_restricted", "detail": "This category does not need human approval"}
    if not load_plan(run_id):
        return {"ok": False, "error": "plan_expired", "detail": "Plan not found or expired — scan again"}
    if (confirm or "").strip() != CONFIRM_PHRASE:
        return {"ok": False, "error": "confirm_mismatch",
                "detail": f'Type the exact phrase "{CONFIRM_PHRASE}" to approve cleaning {category}'}
    ap = db.create_approval(run_id, category, (reason or "").strip()[:300])
    db.append_audit("trace.approve", f"run_id={run_id} category={category}")
    return {"ok": True, **ap, "confirm_phrase": CONFIRM_PHRASE}


# ---- evidence ----

def _snapshot(run_id: str, phase: str, categories: list[str]) -> dict[str, Any]:
    d = config.EVIDENCE_DIR / run_id
    d.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {"run_id": run_id, "phase": phase, "time": db.now_iso(), "categories": {}}
    for cid in categories:
        items = []
        for p in _collect(cid):
            try:
                st = p.lstat()
                items.append({"path": str(p), "size": st.st_size,
                              "sha256": _sha256_file(p) if p.is_file() else None})
            except OSError:
                continue
        data["categories"][cid] = {"files": len(items), "bytes": sum(i["size"] for i in items), "items": items}
    path = d / f"{phase}.json"
    path.write_text(_json(data), encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    db.add_evidence(run_id, f"snapshot.{phase}", str(path), digest,
                    note="before cleaning" if phase == "before" else "after cleaning")
    return {"path": str(path), "sha256": digest, "files": sum(v["files"] for v in data["categories"].values()),
            "bytes": sum(v["bytes"] for v in data["categories"].values())}


def _clean_file(path: Path, mode: str, shred: bool) -> tuple[int, int]:
    """Returns (files_removed, bytes_freed)."""
    if _is_protected(path):
        return 0, 0
    try:
        st = path.lstat()
        size = st.st_size
        if mode == "truncate":
            if path.is_symlink():
                return 0, 0
            with path.open("wb"):
                pass
            return 1, size
        if path.is_symlink() or path.is_file():
            if shred and not path.is_symlink():
                exec_safe.run(["shred", "-u", "-z", "-n", "1", str(path)], timeout=20)
            if path.exists() or path.is_symlink():
                path.unlink()
            return 1, size
    except OSError:
        return 0, 0
    return 0, 0


def _clean_journal() -> dict[str, Any]:
    files = _collect("journal")
    size = _size(files)
    if JOURNAL_USE_COMMAND:
        rc1, out1, err1 = exec_safe.run(["journalctl", "--rotate"], timeout=30)
        rc2, out2, err2 = exec_safe.run(["journalctl", "--vacuum-time=1s"], timeout=30)
        if rc1 == 0 and rc2 == 0:
            return {"files": len(files), "bytes": size, "method": "journalctl"}
        detail = (err2 or err1 or out2 or "").strip()[:200]
    else:
        detail = ""
    removed = 0
    freed = 0
    for p in files:
        r, b = _clean_file(p, "delete", False)
        removed += r
        freed += b
    return {"files": len(files), "bytes": size, "removed": removed, "freed": freed,
            "method": "delete", "detail": detail}


def run_plan(run_id: str, categories: list[str], approvals: dict[str, str] | None = None,
             shred: bool = False) -> dict[str, Any]:
    """Execute a plan. Restricted categories need a valid approval token, checked up-front."""
    plan = load_plan(run_id)
    if not plan:
        return {"ok": False, "error": "plan_expired", "detail": "Plan not found or expired — scan again"}
    cats = [c for c in (categories or []) if isinstance(c, str)]
    if not cats:
        return {"ok": False, "error": "no_categories", "detail": "Select at least one category"}
    unknown = [c for c in cats if c not in BY_ID]
    if unknown:
        return {"ok": False, "error": "unknown_category", "detail": f"Unknown category: {', '.join(unknown)}"}
    approvals = approvals or {}
    # Validate ALL approvals before touching anything (atomic decision).
    for cid in cats:
        if BY_ID[cid]["approval"] and not db.consume_approval(approvals.get(cid, ""), run_id, cid):
            return {"ok": False, "error": "approval_required", "category": cid,
                    "detail": f"Cleaning {cid} requires a valid human approval token for this run"}
    before = _snapshot(run_id, "before", cats)
    results: list[dict[str, Any]] = []
    for cid in cats:
        mode = BY_ID[cid]["mode"]
        if mode == "journal":
            res = _clean_journal()
            res["id"] = cid
            results.append(res)
            continue
        files = _collect(cid)
        removed = freed = 0
        for p in files:
            r, b = _clean_file(p, mode, shred)
            removed += r
            freed += b
        results.append({"id": cid, "files": len(files), "removed": removed, "freed": freed, "method": mode})
    after = _snapshot(run_id, "after", cats)
    db.append_audit("trace.run", f"run_id={run_id} categories={','.join(cats)} shred={shred} "
                                 f"before_bytes={before['bytes']} after_bytes={after['bytes']}")
    try:
        (_plans_dir() / f"{run_id}.json").unlink()
    except OSError:
        pass
    return {"ok": True, "run_id": run_id, "shred": shred, "results": results,
            "evidence": {"before": before, "after": after}, "verify": post_verify()}


def post_verify() -> dict[str, Any]:
    res = scan()
    residuals = [
        {"id": c["id"], "label": c["label"], "label_en": c["label_en"], "files": c["files"], "bytes": c["bytes"]}
        for c in res["categories"] if c["available"]
    ]
    from . import opsec
    swap = opsec._swap_info()
    rc, out, _ = exec_safe.run(["swapon", "--show", "--noheadings", "--raw"])
    used = 0
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                try:
                    used += _parse_size(parts[2])
                except (ValueError, IndexError):
                    pass
    return {"clean": not residuals, "residuals": residuals, "swap": {**swap, "used_bytes": used},
            "time": db.now_iso()}


def _parse_size(text: str) -> int:
    units = {"B": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}
    text = text.strip()
    if not text:
        return 0
    if text[-1].upper() in units:
        return int(float(text[:-1]) * units[text[-1].upper()])
    return int(text)


def reset_swap() -> dict[str, Any]:
    rc1, out1, err1 = exec_safe.run(["swapoff", "-a"], timeout=60)
    if rc1 != 0:
        return {"ok": False, "detail": (err1 or out1 or "swapoff failed").strip()[:300]}
    rc2, out2, err2 = exec_safe.run(["swapon", "-a"], timeout=60)
    if rc2 != 0:
        return {"ok": False, "detail": (err2 or out2 or "swapon failed").strip()[:300]}
    db.append_audit("trace.reset_swap", "")
    return {"ok": True, "verify": post_verify()}


def trim() -> dict[str, Any]:
    rc, out, err = exec_safe.run(["fstrim", "-av"], timeout=120)
    if rc != 0:
        return {"ok": False, "detail": (err or out or "fstrim failed").strip()[:300]}
    db.append_audit("trace.fstrim", out.strip()[:200])
    return {"ok": True, "output": out.strip()[:1000]}


def list_evidence_runs() -> list[dict[str, Any]]:
    base = config.EVIDENCE_DIR
    if not base.is_dir():
        return []
    out = []
    for d in sorted(base.iterdir(), reverse=True):
        if not d.is_dir() or not (d / "before.json").is_file():
            continue
        after = (d / "after.json").is_file()
        out.append({"run_id": d.name, "has_before": True, "has_after": after})
    return out


def evidence_detail(run_id: str) -> dict[str, Any] | None:
    if not run_id.replace("-", "").isalnum():
        return None
    d = config.EVIDENCE_DIR / run_id
    if not d.is_dir():
        return None
    import json
    out: dict[str, Any] = {"run_id": run_id}
    for phase in ("before", "after"):
        p = d / f"{phase}.json"
        if p.is_file():
            try:
                out[phase] = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                out[phase] = None
        else:
            out[phase] = None
    return out
