from app import db, mac


def test_split_nmcli_escaped_colon():
    assert mac._split_nmcli("My\\:Wifi:802-11-wireless:wlp3s0") == ["My:Wifi", "802-11-wireless", "wlp3s0"]
    assert mac._split_nmcli("eth0:802-3-ethernet:eth0") == ["eth0", "802-3-ethernet", "eth0"]


def test_connections_parsing(fake_run):
    fake_run["set"](
        ["nmcli", "-t"],
        (0, "BLITE2676:802-11-wireless:wlp3s0\nlo:loopback:lo\nWired\\:1:802-3-ethernet:eth0\n", ""),
    )
    conns = mac.connections()
    assert [c["name"] for c in conns] == ["BLITE2676", "Wired:1"]
    assert conns[0]["type"] == "802-11-wireless"


def test_set_policy_wifi(fake_run):
    fake_run["set"](["nmcli", "-t"], (0, "BLITE2676:802-11-wireless:wlp3s0\n", ""))
    res = mac.set_policy("BLITE2676", "random")
    assert res["ok"] is True
    calls = [c["argv"] for c in fake_run["calls"]]
    assert any(a[:5] == ["nmcli", "connection", "modify", "BLITE2676", "802-11-wireless.cloned-mac-address"] and a[5] == "random" for a in calls)
    assert db.list_audit()[0]["action"] == "mac.policy"


def test_set_policy_validation(fake_run):
    fake_run["set"](["nmcli", "-t"], (0, "BLITE2676:802-11-wireless:wlp3s0\n", ""))
    assert mac.set_policy("BLITE2676", "bogus")["ok"] is False
    assert mac.set_policy("unknown", "random")["ok"] is False
    assert mac.set_policy("BLITE2676", "permanent")["ok"] is True


def test_set_policy_ethernet_property(fake_run):
    fake_run["set"](["nmcli", "-t"], (0, "Wired:802-3-ethernet:eth0\n", ""))
    res = mac.set_policy("Wired", "stable")
    assert res["ok"] is True
    assert any("802-3-ethernet.cloned-mac-address" in c["argv"] for c in fake_run["calls"])


def test_macchanger_show_parses(fake_run, monkeypatch):
    monkeypatch.setattr(mac, "interfaces", lambda: [{"name": "wlp3s0", "state": "up", "mac": "aa", "wireless": True}])
    fake_run["set"](
        ["macchanger", "-s"],
        (0, "Current MAC:   aa:bb:cc:dd:ee:ff (unknown)\nPermanent MAC: 11:22:33:44:55:66 (intel)\n", ""),
    )
    res = mac.macchanger("wlp3s0", "show")
    assert res["ok"] is True
    assert res["current_mac"] == "aa:bb:cc:dd:ee:ff"
    assert res["permanent_mac"] == "11:22:33:44:55:66"


def test_macchanger_random_refused_when_up(fake_run, monkeypatch):
    monkeypatch.setattr(mac, "interfaces", lambda: [{"name": "wlp3s0", "state": "up", "mac": "aa", "wireless": True}])
    res = mac.macchanger("wlp3s0", "random")
    assert res["ok"] is False
    assert "up" in res["detail"]
    assert not any(c["argv"][:2] == ["macchanger", "-r"] for c in fake_run["calls"])


def test_macchanger_random_allowed_when_down(fake_run, monkeypatch):
    monkeypatch.setattr(mac, "interfaces", lambda: [{"name": "wlp3s0", "state": "down", "mac": "aa", "wireless": True}])
    res = mac.macchanger("wlp3s0", "random")
    assert res["ok"] is True
    assert any(c["argv"] == ["macchanger", "-r", "wlp3s0"] for c in fake_run["calls"])
    assert db.list_audit()[0]["action"] == "mac.macchanger"


def test_macchanger_unknown_iface_and_mode(fake_run, monkeypatch):
    monkeypatch.setattr(mac, "interfaces", lambda: [])
    assert mac.macchanger("nope", "show")["ok"] is False
    monkeypatch.setattr(mac, "interfaces", lambda: [{"name": "wlp3s0", "state": "down", "mac": "aa", "wireless": True}])
    assert mac.macchanger("wlp3s0", "weird")["ok"] is False
