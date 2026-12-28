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


def test_layers_payload_and_conflict(monkeypatch):
    from app import anonymity, dns, killswitch, wireguard
    monkeypatch.setattr(wireguard, "status", lambda: {
        "active": True, "interfaces": [{"name": "wg0", "handshake_fresh": True}]})
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {"installed": True, "anonsurf": True})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": True, "wg_iface": "wg0"})
    monkeypatch.setattr(dns, "status", lambda: {"service_active": True, "resolv_nameservers": ["127.0.0.1"]})
    out = services.layers_payload("ar")
    assert [l["id"] for l in out["layers"]] == ["wireguard", "anonsurf", "killswitch", "dns"]
    assert all(l["state"] == "running" for l in out["layers"])
    assert out["layer_conflict"] is True
    en = services.layers_payload("en")
    assert en["layers"][2]["detail"].startswith("Protected interface")
    assert en["layers"][0]["detail"].startswith("Tunnel: wg0")

    monkeypatch.setattr(wireguard, "status", lambda: {"active": False, "interfaces": []})
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {"installed": True, "anonsurf": False})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": True, "wg_iface": None})
    out2 = services.layers_payload("ar")
    assert out2["layer_conflict"] is False
    assert out2["layers"][1]["state"] == "stopped"
    assert out2["layers"][2]["state"] == "running"
    assert "بلا واجهة" in out2["layers"][2]["detail"]


def test_act_ok_and_failure(monkeypatch):
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (0, "", ""))
    res = services.act("tor", "restart")
    assert res["ok"] is True and res["action"] == "restart"
    monkeypatch.setattr(services, "_systemctl", lambda *a, **k: (1, "", "permission denied"))
    res2 = services.act("tor", "stop")
    assert res2["ok"] is False and "permission denied" in res2["detail"]
