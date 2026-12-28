import json
import os
import time
from pathlib import Path

import pytest

from app import config, db, trace


def _home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".mozilla/firefox/abc.default/cache2").mkdir(parents=True)
    (home / ".local/share").mkdir(parents=True)
    (home / ".bash_history").write_text("nmap target\n", encoding="utf-8")
    (home / ".local/share/recently-used.xbel").write_text("<xbel/>", encoding="utf-8")
    (home / ".mozilla/firefox/abc.default/cache2/entry").write_bytes(b"cache-bytes")
    monkeypatch.setenv("CP_HOME", str(home))
    monkeypatch.setattr(trace, "_temp_uid", lambda: os.getuid())
    monkeypatch.setattr(trace, "TMP_DIRS", (str(tmp_path / "tmp"),))
    (tmp_path / "tmp").mkdir()
    (tmp_path / "tmp" / "note.txt").write_text("temp", encoding="utf-8")
    monkeypatch.setattr(trace, "JOURNAL_DIR", tmp_path / "journal")
    (tmp_path / "journal").mkdir()
    (tmp_path / "journal" / "system.journal").write_bytes(b"journal")
    monkeypatch.setattr(trace, "JOURNAL_USE_COMMAND", False)
    syslog = tmp_path / "syslog"
    syslog.write_text("line1\nline2\n", encoding="utf-8")
    monkeypatch.setattr(trace, "SYSTEM_LOG_NAMES", (str(syslog),))
    crash_dir = tmp_path / "crash"
    crash_dir.mkdir()
    monkeypatch.setattr(trace, "CRASH_DIRS", (str(crash_dir),))
    return home, syslog


def test_scan_discovers_categories(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    res = trace.scan()
    by = {c["id"]: c for c in res["categories"]}
    assert by["shell_history"]["files"] == 1
    assert by["recent_files"]["files"] == 1
    assert by["browser"]["files"] == 1
    assert by["temp"]["files"] == 1
    assert by["journal"]["files"] == 1
    assert by["journal"]["requires_approval"] is True
    assert by["system_logs"]["files"] == 1
    assert by["system_logs"]["requires_approval"] is True
    assert by["shell_history"]["requires_approval"] is False


def test_protected_prefixes_never_touched(tmp_path, monkeypatch):
    home, _syslog = _home(tmp_path, monkeypatch)
    protected = tmp_path / "protected"
    protected.mkdir()
    secret = protected / "keep.log"
    secret.write_text("defense evidence", encoding="utf-8")
    normal = tmp_path / "normal.log"
    normal.write_text("x", encoding="utf-8")
    monkeypatch.setattr(config, "PROTECTED_PREFIXES", (str(protected),))
    monkeypatch.setattr(trace, "SYSTEM_LOG_NAMES", (str(secret), str(normal)))
    plan = trace.create_plan()
    ap = trace.request_approval(plan["run_id"], "system_logs", "test", trace.CONFIRM_PHRASE)
    assert ap["ok"] is True
    res = trace.run_plan(plan["run_id"], ["system_logs"], approvals={"system_logs": ap["token"]})
    assert res["ok"] is True
    assert secret.read_text(encoding="utf-8") == "defense evidence"
    assert normal.read_text(encoding="utf-8") == ""


def test_approval_flow_required_for_system_logs(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    plan = trace.create_plan()
    rid = plan["run_id"]
    # no approval -> refused and files untouched
    res = trace.run_plan(rid, ["system_logs"])
    assert res["ok"] is False and res["error"] == "approval_required"
    assert Path(syslog_path(tmp_path)).read_text(encoding="utf-8") != ""
    # wrong confirm phrase
    bad = trace.request_approval(rid, "system_logs", "doc", "yes")
    assert bad["ok"] is False and bad["error"] == "confirm_mismatch"
    # non-restricted category needs no approval
    assert trace.request_approval(rid, "shell_history", "", trace.CONFIRM_PHRASE)["error"] == "not_restricted"
    ap = trace.request_approval(rid, "system_logs", "evidence pack", trace.CONFIRM_PHRASE)
    assert ap["ok"] is True and ap["token"]
    res2 = trace.run_plan(rid, ["system_logs"], approvals={"system_logs": ap["token"]})
    assert res2["ok"] is True
    assert Path(syslog_path(tmp_path)).read_text(encoding="utf-8") == ""
    # token is single-use and plan is gone
    assert trace.run_plan(rid, ["system_logs"], approvals={"system_logs": ap["token"]})["ok"] is False


def syslog_path(tmp_path):
    return tmp_path / "syslog"


def test_run_creates_before_after_evidence(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    plan = trace.create_plan()
    rid = plan["run_id"]
    ap_j = trace.request_approval(rid, "journal", "", trace.CONFIRM_PHRASE)
    ap_s = trace.request_approval(rid, "system_logs", "", trace.CONFIRM_PHRASE)
    res = trace.run_plan(
        rid, ["shell_history", "recent_files", "browser", "temp", "journal", "system_logs"],
        approvals={"journal": ap_j["token"], "system_logs": ap_s["token"]},
    )
    assert res["ok"] is True
    ev = res["evidence"]
    assert ev["before"]["files"] >= 5
    assert ev["after"]["files"] == 0
    ev_dir = config.EVIDENCE_DIR / rid
    before = json.loads((ev_dir / "before.json").read_text(encoding="utf-8"))
    after = json.loads((ev_dir / "after.json").read_text(encoding="utf-8"))
    assert before["categories"]["shell_history"]["files"] == 1
    assert after["categories"]["shell_history"]["files"] == 0
    assert before["categories"]["shell_history"]["items"][0]["sha256"]
    rows = db.list_evidence(rid)
    assert any(r["action"] == "snapshot.before" for r in rows)
    assert any(r["action"] == "snapshot.after" for r in rows)
    assert res["verify"]["clean"] is True
    assert db.list_audit()[0]["action"] == "trace.run"
    assert trace.list_evidence_runs()[0]["run_id"] == rid
    detail = trace.evidence_detail(rid)
    assert detail["before"]["run_id"] == rid


def test_plan_expiry_and_unknown_category(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    plan = trace.create_plan()
    assert trace.run_plan(plan["run_id"], ["bogus"])["error"] == "unknown_category"
    assert trace.run_plan(plan["run_id"], [])["error"] == "no_categories"
    plan_file = config.STATE_DIR / "plans" / f"{plan['run_id']}.json"
    data = json.loads(plan_file.read_text(encoding="utf-8"))
    data["created"] = time.time() - trace.PLAN_TTL_SECONDS - 5
    plan_file.write_text(json.dumps(data), encoding="utf-8")
    assert trace.run_plan(plan["run_id"], ["shell_history"])["error"] == "plan_expired"


def test_reset_swap_and_trim_and_clipboard(fake_run, tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    res = trace.reset_swap()
    assert res["ok"] is True
    assert [c["argv"] for c in fake_run["calls"]][:2] == [["swapoff", "-a"], ["swapon", "-a"]]
    res2 = trace.trim()
    assert res2["ok"] is True
    assert db.list_audit()[0]["action"] == "trace.fstrim"


def test_parse_size():
    assert trace._parse_size("1024") == 1024
    assert trace._parse_size("1.5M") == int(1.5 * 1024 ** 2)
    assert trace._parse_size("2G") == 2 * 1024 ** 3


def test_is_protected():
    assert trace._is_protected("/var/log/defense-panel/events.log") is True
    assert trace._is_protected("/var/lib/cloak-panel/panel.db") is True
    assert trace._is_protected("/home/someuser/.bash_history") is False


@pytest.mark.parametrize("desk_user", ["", "no-such-user-xyz"])
def test_temp_uid_falls_back_to_uid_1000(monkeypatch, desk_user):
    import pwd as _pwd

    monkeypatch.setattr(config, "DESK_USER", desk_user)

    class Fake:
        pw_uid = 1000

    def fake_getpwnam(name):
        raise KeyError(name)

    def fake_getpwuid(uid):
        if uid == 1000:
            return Fake()
        raise KeyError(uid)

    monkeypatch.setattr(_pwd, "getpwnam", fake_getpwnam)
    monkeypatch.setattr(_pwd, "getpwuid", fake_getpwuid)
    assert trace._temp_uid() == 1000
