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


def test_evidence_rows():
    row = db.add_evidence("run-1", "snapshot.before", "/tmp/before.json", "abc", note="n")
    rows = db.list_evidence("run-1")
    assert len(rows) == 1 and rows[0]["id"] == row["id"]
    assert db.list_evidence("other") == []
