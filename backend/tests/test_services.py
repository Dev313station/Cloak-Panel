from app import services


def test_whitelist_shape():
    assert [s["id"] for s in services.SERVICES] == ["cloak-panel-api", "tor", "dnscrypt-proxy"]
    assert all(services._UNIT_RE.match(s["unit"]) for s in services.SERVICES)
    assert services.ACTIONS == ("start", "stop", "restart")


def test_describe_states(monkeypatch):
    props = (
        "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"
        "MainPID=123\nMemoryCurrent=4096\nNRestarts=1\n"
    )
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (0, props, ""))
    d = services.describe(services.SERVICES[0])
    assert d["state"] == "running" and d["enabled"] is True and d["pid"] == 123
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (0, "LoadState=not-found\n", ""))
    d2 = services.describe(services.SERVICES[1])
    assert d2["state"] == "not-installed"


def test_act_ok_and_failure(monkeypatch):
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (0, "", ""))
    res = services.act("tor", "restart")
    assert res["ok"] is True and res["action"] == "restart"
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (1, "", "permission denied"))
    res2 = services.act("tor", "stop")
    assert res2["ok"] is False and "permission denied" in res2["detail"]
