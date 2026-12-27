from app import config, db, session


def test_start_and_stop_session(fake_run, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SESSIONS_DIR", tmp_path / "sessions")
    res = session.start(browser=None)
    assert res["ok"] is True
    sid = res["session"]["id"]
    workdir = tmp_path = config.SESSIONS_DIR / sid / "work"
    assert workdir.is_dir()
    assert session.current()["active"] is True
    assert db.list_audit()[0]["action"] == "session.start"
    # second start refused
    assert session.start()["error"] == "session_active"
    res2 = session.stop()
    assert res2["ok"] is True
    assert session.current()["active"] is False
    assert not (config.SESSIONS_DIR / sid).exists()
    assert db.list_audit()[0]["action"] == "session.stop"
    assert "verify" in res2


def test_start_mount_failure_cleans_up(fake_run, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SESSIONS_DIR", tmp_path / "sessions")
    fake_run["set"](["mount", "-t"], (1, "", "mount denied"))
    res = session.start()
    assert res["ok"] is False
    assert session.current()["active"] is False
    assert list((tmp_path / "sessions").iterdir()) == []


def test_start_with_browser_preview(fake_run, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SESSIONS_DIR", tmp_path / "sessions")
    from app import browsers
    monkeypatch.setattr(browsers, "preview", lambda kind, firejail=True, private_profile=None: {
        "ok": True, "command": f"firejail firefox --private={private_profile}"})
    res = session.start(browser="firefox")
    assert res["ok"] is True
    assert "private=" in res["browser_command"]
    assert session.start(browser="bogus")["ok"] is False
    session.stop()


def test_stop_without_session(fake_run):
    res = session.stop()
    assert res["ok"] is False and res["error"] == "no_session"


def test_stop_with_swap_and_trim_flags(fake_run, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SESSIONS_DIR", tmp_path / "sessions")
    session.start()
    res = session.stop(reset_swap=True, trim=True)
    assert res["ok"] is True
    calls = [c["argv"] for c in fake_run["calls"]]
    assert ["swapoff", "-a"] in calls
    assert ["swapon", "-a"] in calls
    assert any(a[:1] == ["fstrim"] for a in calls)
