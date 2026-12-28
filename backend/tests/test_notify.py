import json

from app import advisor, config, db, notify


def _notice(nid, severity):
    return {"id": nid, "severity": severity, "title": f"عنوان {nid}", "title_en": f"title {nid}",
            "detail": f"تفاصيل {nid}", "detail_en": f"detail {nid}",
            "fix": f"إصلاح {nid}", "fix_en": f"fix {nid}", "page": "/wireguard",
            "action": {"label": "عطّل", "label_en": "Disable", "method": "POST",
                       "path": "/api/wireguard/killswitch/off", "confirm": "؟", "confirm_en": "?"}}


def test_evaluate_creates_only_danger_notifications(monkeypatch):
    monkeypatch.setattr(advisor, "notices", lambda assessment=None: [
        _notice("conflict.layers", "critical"),
        _notice("wireguard.stale", "high"),
        _notice("check.mac", "medium"),
        _notice("killswitch.standalone", "info"),
    ])
    monkeypatch.setattr(notify, "desktop_send", lambda t, b, u="normal": True)
    res = notify.evaluate()
    assert res["ok"] is True and res["notified"] == 2
    assert res["active"] == ["conflict.layers", "wireguard.stale"]
    rows = db.list_notifications(10)
    assert {r["dedupe_key"] for r in rows} == {"conflict.layers", "wireguard.stale"}
    crit = [r for r in rows if r["dedupe_key"] == "conflict.layers"][0]
    assert crit["severity"] == "critical" and crit["desktop_sent"] == 1
    action = json.loads(crit["action_json"])
    assert action["path"] == "/api/wireguard/killswitch/off"
    audit = [a for a in db.list_audit() if a["action"] == "notify.danger"]
    assert len(audit) == 2
    state = db.kv_get("notify_state")
    assert set(state) == {"conflict.layers", "wireguard.stale"}


def test_cooldown_blocks_repeat_then_resets_when_resolved(monkeypatch):
    monkeypatch.setattr(advisor, "notices", lambda assessment=None: [
        _notice("wireguard.stale", "high")])
    monkeypatch.setattr(notify, "desktop_send", lambda t, b, u="normal": True)
    assert notify.evaluate()["notified"] == 1
    # same danger inside cooldown -> no new row
    assert notify.evaluate()["notified"] == 0
    assert len(db.list_notifications(10)) == 1
    # condition disappears -> state cleared
    monkeypatch.setattr(advisor, "notices", lambda assessment=None: [])
    assert notify.evaluate()["notified"] == 0
    assert db.kv_get("notify_state") == {}
    # condition returns immediately -> notifies again (no stale cooldown)
    monkeypatch.setattr(advisor, "notices", lambda assessment=None: [
        _notice("wireguard.stale", "high")])
    assert notify.evaluate()["notified"] == 1
    assert len(db.list_notifications(10)) == 2


def test_cooldown_expires(fake_run, monkeypatch):
    monkeypatch.setattr(advisor, "notices", lambda assessment=None: [
        _notice("wireguard.stale", "high")])
    monkeypatch.setattr(notify, "desktop_send", lambda t, b, u="normal": False)
    assert notify.evaluate()["notified"] == 1
    state = db.kv_get("notify_state")
    state["wireguard.stale"] = 1.0  # long ago
    db.kv_set("notify_state", state)
    assert notify.evaluate()["notified"] == 1
    rows = db.list_notifications(10)
    assert len(rows) == 2 and rows[0]["desktop_sent"] == 0


def test_desktop_send_disabled_and_missing_bus(monkeypatch):
    monkeypatch.setattr(config, "NOTIFY_DESKTOP", False)
    assert notify.desktop_send("t", "b") is False
    monkeypatch.setattr(config, "NOTIFY_DESKTOP", True)
    monkeypatch.setattr(notify, "_desktop_user", lambda: ("station", 4242))
    monkeypatch.setattr(notify.os.path, "exists", lambda p: False)
    assert notify.desktop_send("t", "b") is False


def test_desktop_send_argv_is_safe(fake_run, monkeypatch):
    monkeypatch.setattr(config, "NOTIFY_DESKTOP", True)
    monkeypatch.setattr(notify, "_desktop_user", lambda: ("station", 4242))
    monkeypatch.setattr(notify.os.path, "exists", lambda p: p == "/run/user/4242/bus")
    assert notify.desktop_send("عنوان; rm -rf /", "نص", "critical") is True
    argv = fake_run["calls"][0]["argv"]
    assert argv[:4] == ["runuser", "-u", "station", "--"]
    assert argv[4:6] == ["env", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/4242/bus"]
    assert argv[6:9] == ["notify-send", "-a", "Cloak Panel"]
    ns = argv[argv.index("notify-send"):]
    assert ns[0] == "notify-send" and ns[ns.index("-u") + 1] == "critical"
    assert ns[ns.index("-i") + 1] == "dialog-warning"
    # title is a single argv element, never a shell string
    assert argv[-2] == "عنوان; rm -rf /" and argv[-1] == "نص"
    assert argv[-3] == "--"


def test_desktop_send_failure_returns_false(fake_run, monkeypatch):
    monkeypatch.setattr(config, "NOTIFY_DESKTOP", True)
    monkeypatch.setattr(notify, "_desktop_user", lambda: ("station", 4242))
    monkeypatch.setattr(notify.os.path, "exists", lambda p: True)
    fake_run["set"](["runuser"], (1, "", "cannot find user"))
    assert notify.desktop_send("t", "b") is False


def test_main_returns_zero_and_one(monkeypatch, capsys):
    monkeypatch.setattr(notify, "evaluate", lambda: {"ok": True, "notified": 2, "active": ["a", "b"]})
    assert notify.main() == 0
    assert "2 new" in capsys.readouterr().out

    def boom():
        raise RuntimeError("db locked")
    monkeypatch.setattr(notify, "evaluate", boom)
    assert notify.main() == 1
    assert "notify failed" in capsys.readouterr().out
