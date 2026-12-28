import importlib
import sqlite3

from app import config, db


def test_audit_chain_valid_and_detects_tampering():
    db.append_audit("one", "a")
    db.append_audit("two", "b")
    db.append_audit("three", "c")
    res = db.verify_chain()
    assert res == {"ok": True, "count": 3, "broken_at": None}
    con = sqlite3.connect(config.DB_FILE)
    con.execute("UPDATE audit SET detail = 'tampered' WHERE action = 'two'")
    con.commit()
    con.close()
    bad = db.verify_chain()
    assert bad["ok"] is False
    assert bad["broken_at"] is not None


def test_list_audit_order():
    first = db.append_audit("a")
    second = db.append_audit("b")
    rows = db.list_audit(10)
    assert rows[0]["id"] == second["id"]
    assert rows[1]["id"] == first["id"]


def test_kv_roundtrip():
    db.kv_set("x", {"n": 1})
    assert db.kv_get("x") == {"n": 1}
    assert db.kv_get("missing", "d") == "d"
    db.kv_delete("x")
    assert db.kv_get("x") is None


def test_approval_single_use_and_binding():
    ap = db.create_approval("run-1", "system_logs", "incident evidence", ttl_seconds=60)
    assert db.consume_approval(ap["token"], "run-2", "system_logs") is False
    assert db.consume_approval(ap["token"], "run-1", "journal") is False
    assert db.consume_approval(ap["token"], "run-1", "system_logs") is True
    assert db.consume_approval(ap["token"], "run-1", "system_logs") is False


def test_approval_expiry():
    ap = db.create_approval("run-1", "journal", "", ttl_seconds=60)
    con = sqlite3.connect(config.DB_FILE)
    con.execute("UPDATE approval SET expires_at = 1 WHERE token = ?", (ap["token"],))
    con.commit()
    con.close()
    assert db.consume_approval(ap["token"], "run-1", "journal") is False


def test_notifications_crud_and_prune():
    r1 = db.add_notification({
        "dedupe_key": "check.anonymity", "severity": "critical", "title": "عنوان",
        "title_en": "title", "detail": "تفاصيل", "detail_en": "detail", "fix": "إصلاح",
        "fix_en": "fix", "page": "/wireguard", "action_json": "", "desktop_sent": 1,
    })
    assert db.unread_notifications() == 1
    rows = db.list_notifications(10)
    assert rows[0]["id"] == r1["id"] and rows[0]["read"] == 0 and rows[0]["desktop_sent"] == 1
    assert db.mark_notification_read(r1["id"]) is True
    assert db.unread_notifications() == 0
    assert db.mark_notification_read(99999) is False
    db.add_notification({"dedupe_key": "x", "severity": "high", "title": "t2"})
    db.add_notification({"dedupe_key": "y", "severity": "high", "title": "t3"})
    assert db.unread_notifications() == 2
    assert db.mark_all_notifications_read() == 2
    assert db.unread_notifications() == 0
    for i in range(505):
        db.add_notification({"dedupe_key": f"k{i}", "severity": "high", "title": "t"})
    assert len(db.list_notifications(1000)) == 500


def test_evidence_rows():
    row = db.add_evidence("run-1", "snapshot.before", "/tmp/before.json", "abc", note="n")
    rows = db.list_evidence("run-1")
    assert len(rows) == 1 and rows[0]["id"] == row["id"]
    assert db.list_evidence("other") == []
