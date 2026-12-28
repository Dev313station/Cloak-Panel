"""Danger notifications: persist critical/high advisor notices and alert the desktop.

Run by ``cloak-panel-notify.timer`` (every 60s): ``python -m app.notify``.
"""
from __future__ import annotations

import json
import os
import pwd
import time
from typing import Any

from . import advisor, config, db, exec_safe

DANGER = advisor.DANGER
URGENCY = {"critical": "critical", "high": "normal"}


def _desktop_user() -> tuple[str, int] | None:
    for lookup in (lambda: pwd.getpwnam(config.DESK_USER), lambda: pwd.getpwuid(1000)):
        try:
            pw = lookup()
            return pw.pw_name, pw.pw_uid
        except KeyError:
            continue
    return None


def desktop_send(title: str, body: str, urgency: str = "normal") -> bool:
    """Send one desktop notification to the desktop user via notify-send."""
    if not config.NOTIFY_DESKTOP:
        return False
    info = _desktop_user()
    if not info:
        return False
    user, uid = info
    bus = f"/run/user/{uid}/bus"
    if not os.path.exists(bus):
        return False
    argv = [
        "runuser", "-u", user, "--",
        "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
        "notify-send", "-a", "Cloak Panel", "-i", "dialog-warning",
        "-u", urgency if urgency in ("low", "normal", "critical") else "normal",
        "--", title[:120], body[:400],
    ]
    rc, _, _ = exec_safe.run(argv, timeout=8)
    return rc == 0


def evaluate() -> dict[str, Any]:
    """Create notifications for active danger notices and fire desktop alerts."""
    notes = advisor.notices()
    danger = {n["id"]: n for n in notes if n.get("severity") in DANGER}
    raw_prev = db.kv_get("notify_state")
    prev: dict[str, Any] = raw_prev if isinstance(raw_prev, dict) else {}
    original = dict(prev)
    now = time.time()
    created: list[dict[str, Any]] = []

    for nid, n in danger.items():
        last = prev.get(nid)
        try:
            recent = last is not None and (now - float(last)) < config.NOTIFY_COOLDOWN_SECONDS
        except (TypeError, ValueError):
            recent = False
        if recent:
            continue
        action = n.get("action") or None
        title = n["title"]
        body = f"{n['detail']} — {n.get('fix', '')}".strip(" —")
        sent = desktop_send(title, body, URGENCY.get(n["severity"], "normal"))
        row = db.add_notification({
            "dedupe_key": nid,
            "severity": n["severity"],
            "title": n["title"],
            "title_en": n.get("title_en", ""),
            "detail": n["detail"],
            "detail_en": n.get("detail_en", ""),
            "fix": n.get("fix", ""),
            "fix_en": n.get("fix_en", ""),
            "page": n.get("page", ""),
            "action_json": json.dumps(action, ensure_ascii=False) if action else "",
            "desktop_sent": 1 if sent else 0,
        })
        db.append_audit("notify.danger", f"id={nid} severity={n['severity']} desktop={int(sent)}")
        prev[nid] = now
        created.append(row)

    # Forget resolved conditions so a recurring danger notifies again.
    new_state = {nid: prev[nid] for nid in danger if nid in prev}
    if new_state != original:
        db.kv_set("notify_state", new_state)
    return {"ok": True, "notified": len(created), "active": sorted(danger), "time": db.now_iso()}


def main() -> int:
    try:
        res = evaluate()
    except Exception as exc:  # pragma: no cover - defensive for the oneshot unit
        print(f"notify failed: {exc}")
        return 1
    print(f"notify: {res['notified']} new, {len(res['active'])} active danger notice(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
