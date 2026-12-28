"""SQLite state for cloak-panel: hash-chained audit, kv, evidence, approvals."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any

from . import config

_lock = threading.Lock()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    config.DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(config.DB_FILE, timeout=15)
    con.row_factory = sqlite3.Row
    return con


def init_db() -> None:
    with _lock:
        con = connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kv (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    path TEXT NOT NULL,
                    sha256 TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS approval (
                    token TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    used_at TEXT
                );
                CREATE TABLE IF NOT EXISTS notification (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    title_en TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL DEFAULT '',
                    detail_en TEXT NOT NULL DEFAULT '',
                    fix TEXT NOT NULL DEFAULT '',
                    fix_en TEXT NOT NULL DEFAULT '',
                    page TEXT NOT NULL DEFAULT '',
                    action_json TEXT NOT NULL DEFAULT '',
                    desktop_sent INTEGER NOT NULL DEFAULT 0,
                    read INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            con.commit()
        finally:
            con.close()


_GENESIS = "0" * 64


def _hash_row(prev_hash: str, ts: str, actor: str, action: str, detail: str) -> str:
    payload = f"{prev_hash}|{ts}|{actor}|{action}|{detail}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_audit(action: str, detail: str = "", actor: str = "api") -> dict[str, Any]:
    """Append one hash-chained audit row and return it."""
    ts = now_iso()
    with _lock:
        con = connect()
        try:
            row = con.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else _GENESIS
            digest = _hash_row(prev, ts, actor, action, detail)
            cur = con.execute(
                "INSERT INTO audit (ts, actor, action, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)",
                (ts, actor, action, detail, prev, digest),
            )
            con.commit()
            return {"id": cur.lastrowid, "ts": ts, "actor": actor, "action": action,
                    "detail": detail, "prev_hash": prev, "hash": digest}
        finally:
            con.close()


def list_audit(limit: int = 200) -> list[dict[str, Any]]:
    with _lock:
        con = connect()
        try:
            rows = con.execute(
                "SELECT id, ts, actor, action, detail, prev_hash, hash FROM audit ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 2000)),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()


def verify_chain() -> dict[str, Any]:
    """Recompute the whole audit chain; report the first broken row if any."""
    with _lock:
        con = connect()
        try:
            rows = con.execute("SELECT id, ts, actor, action, detail, prev_hash, hash FROM audit ORDER BY id ASC").fetchall()
        finally:
            con.close()
    prev = _GENESIS
    count = 0
    for r in rows:
        count += 1
        if r["prev_hash"] != prev or r["hash"] != _hash_row(prev, r["ts"], r["actor"], r["action"], r["detail"]):
            return {"ok": False, "count": count, "broken_at": r["id"]}
        prev = r["hash"]
    return {"ok": True, "count": count, "broken_at": None}


def kv_get(key: str, default: Any = None) -> Any:
    with _lock:
        con = connect()
        try:
            row = con.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        finally:
            con.close()
    if not row:
        return default
    try:
        return json.loads(row["value"])
    except (ValueError, TypeError):
        return default


def kv_set(key: str, value: Any) -> None:
    with _lock:
        con = connect()
        try:
            con.execute(
                "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value, ensure_ascii=False)),
            )
            con.commit()
        finally:
            con.close()


def kv_delete(key: str) -> None:
    with _lock:
        con = connect()
        try:
            con.execute("DELETE FROM kv WHERE key = ?", (key,))
            con.commit()
        finally:
            con.close()


def add_evidence(run_id: str, action: str, path: str, sha256: str = "", note: str = "") -> dict[str, Any]:
    ts = now_iso()
    with _lock:
        con = connect()
        try:
            cur = con.execute(
                "INSERT INTO evidence (ts, run_id, action, path, sha256, note) VALUES (?, ?, ?, ?, ?, ?)",
                (ts, run_id, action, path, sha256, note),
            )
            con.commit()
            return {"id": cur.lastrowid, "ts": ts, "run_id": run_id, "action": action,
                    "path": path, "sha256": sha256, "note": note}
        finally:
            con.close()


def list_evidence(run_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    with _lock:
        con = connect()
        try:
            if run_id:
                rows = con.execute(
                    "SELECT id, ts, run_id, action, path, sha256, note FROM evidence WHERE run_id = ? ORDER BY id DESC LIMIT ?",
                    (run_id, max(1, min(int(limit), 2000))),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT id, ts, run_id, action, path, sha256, note FROM evidence ORDER BY id DESC LIMIT ?",
                    (max(1, min(int(limit), 2000)),),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()


_NOTIFY_COLS = ("id, ts, dedupe_key, severity, title, title_en, detail, detail_en, "
                "fix, fix_en, page, action_json, desktop_sent, read")
_NOTIFY_MAX = 500


def add_notification(row: dict[str, Any]) -> dict[str, Any]:
    """Persist one danger notification and drop the oldest rows past 500."""
    ts = now_iso()
    fields = {
        "ts": ts,
        "dedupe_key": str(row.get("dedupe_key") or ""),
        "severity": str(row.get("severity") or "info"),
        "title": str(row.get("title") or ""),
        "title_en": str(row.get("title_en") or ""),
        "detail": str(row.get("detail") or ""),
        "detail_en": str(row.get("detail_en") or ""),
        "fix": str(row.get("fix") or ""),
        "fix_en": str(row.get("fix_en") or ""),
        "page": str(row.get("page") or ""),
        "action_json": str(row.get("action_json") or ""),
        "desktop_sent": int(row.get("desktop_sent") or 0),
    }
    with _lock:
        con = connect()
        try:
            cur = con.execute(
                "INSERT INTO notification (ts, dedupe_key, severity, title, title_en, detail, detail_en, "
                "fix, fix_en, page, action_json, desktop_sent, read) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                (fields["ts"], fields["dedupe_key"], fields["severity"], fields["title"], fields["title_en"],
                 fields["detail"], fields["detail_en"], fields["fix"], fields["fix_en"], fields["page"],
                 fields["action_json"], fields["desktop_sent"]),
            )
            con.execute(
                "DELETE FROM notification WHERE id NOT IN "
                "(SELECT id FROM notification ORDER BY id DESC LIMIT ?)",
                (_NOTIFY_MAX,),
            )
            con.commit()
            return {"id": cur.lastrowid, **fields, "read": 0}
        finally:
            con.close()


def list_notifications(limit: int = 100) -> list[dict[str, Any]]:
    with _lock:
        con = connect()
        try:
            rows = con.execute(
                f"SELECT {_NOTIFY_COLS} FROM notification ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), _NOTIFY_MAX)),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()


def unread_notifications() -> int:
    with _lock:
        con = connect()
        try:
            row = con.execute("SELECT COUNT(*) AS n FROM notification WHERE read = 0").fetchone()
            return int(row["n"]) if row else 0
        finally:
            con.close()


def mark_notification_read(nid: int) -> bool:
    with _lock:
        con = connect()
        try:
            cur = con.execute("UPDATE notification SET read = 1 WHERE id = ?", (int(nid),))
            con.commit()
            return cur.rowcount > 0
        finally:
            con.close()


def mark_all_notifications_read() -> int:
    with _lock:
        con = connect()
        try:
            cur = con.execute("UPDATE notification SET read = 1 WHERE read = 0")
            con.commit()
            return int(cur.rowcount or 0)
        finally:
            con.close()


def create_approval(run_id: str, action: str, reason: str = "", ttl_seconds: int | None = None) -> dict[str, Any]:
    """Issue a single-use, time-limited human approval token bound to a run + action."""
    ttl = int(ttl_seconds if ttl_seconds is not None else config.APPROVAL_TTL_SECONDS)
    token = secrets.token_urlsafe(24)
    now = time.time()
    expires = now + max(1, ttl)
    with _lock:
        con = connect()
        try:
            con.execute(
                "INSERT INTO approval (token, run_id, action, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                (token, run_id, action, reason, now, expires),
            )
            con.commit()
        finally:
            con.close()
    return {"token": token, "run_id": run_id, "action": action, "reason": reason,
            "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat(timespec="seconds")}


def consume_approval(token: str, run_id: str, action: str) -> bool:
    """Validate and mark an approval token as used (single use)."""
    if not token or not isinstance(token, str):
        return False
    with _lock:
        con = connect()
        try:
            row = con.execute("SELECT * FROM approval WHERE token = ?", (token,)).fetchone()
            if not row:
                return False
            if row["used"] or row["run_id"] != run_id or row["action"] != action:
                return False
            if time.time() > float(row["expires_at"]):
                return False
            con.execute("UPDATE approval SET used = 1, used_at = ? WHERE token = ?", (now_iso(), token))
            con.commit()
            return True
        finally:
            con.close()
