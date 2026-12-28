from app import anonymity, db

STATUS_ACTIVE = """AnonSurf status
  AnonSurf: active
  Tor:      active
  DNS:      Tor DNS
  Servers:  127.0.0.1
"""


def test_parse_status():
    parsed = anonymity._parse_status(STATUS_ACTIVE)
    assert parsed["anonsurf"] is True
    assert parsed["tor"] is True
    assert parsed["dns"] == "Tor DNS"


def test_status_inactive(fake_run, monkeypatch):
    monkeypatch.setattr(anonymity.shutil, "which", lambda b: "/usr/bin/anonsurf")
    fake_run["set"](["anonsurf", "status"], (0, "AnonSurf: inactive\nTor: inactive\nDNS: clearnet DNS\n", ""))
    st = anonymity.anonsurf_status()
    assert st["installed"] is True and st["anonsurf"] is False and st["dns"] == "clearnet DNS"


def test_start_conflicts_with_wireguard(fake_run, monkeypatch):
    from app import wireguard
    monkeypatch.setattr(anonymity.shutil, "which", lambda b: "/usr/bin/anonsurf")
    fake_run["set"](["anonsurf", "status"], (0, "AnonSurf: inactive\nTor: inactive\n", ""))
    monkeypatch.setattr(wireguard, "status", lambda: {"active": True, "interfaces": [{"name": "wg0"}]})
    res = anonymity.start_anonsurf()
    assert res["ok"] is False and res["conflict"] == "wireguard"
    assert not any(c["argv"] == ["anonsurf", "start"] for c in fake_run["calls"])


def test_start_conflicts_with_killswitch(fake_run, monkeypatch):
    from app import killswitch, wireguard
    monkeypatch.setattr(anonymity.shutil, "which", lambda b: "/usr/bin/anonsurf")
    monkeypatch.setattr(wireguard, "status", lambda: {"active": False, "interfaces": []})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": True})
    fake_run["set"](["anonsurf", "status"], (0, "AnonSurf: inactive\nTor: inactive\n", ""))
    res = anonymity.start_anonsurf()
    assert res["ok"] is False and res["conflict"] == "killswitch"
    assert not any(c["argv"] == ["anonsurf", "start"] for c in fake_run["calls"])


def test_start_conflicts_with_dnscrypt(fake_run, monkeypatch):
    from app import dns, killswitch, wireguard
    monkeypatch.setattr(anonymity.shutil, "which", lambda b: "/usr/bin/anonsurf")
    monkeypatch.setattr(wireguard, "status", lambda: {"active": False, "interfaces": []})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": False})
    monkeypatch.setattr(dns, "service_active", lambda: True)
    fake_run["set"](["anonsurf", "status"], (0, "AnonSurf: inactive\nTor: inactive\n", ""))
    res = anonymity.start_anonsurf()
    assert res["ok"] is False and res["conflict"] == "dnscrypt"
    assert not any(c["argv"] == ["anonsurf", "start"] for c in fake_run["calls"])
    allowed, msg, conflict = anonymity.can_start_anonymity("en")
    assert allowed is False and conflict == "dnscrypt" and "dnscrypt" in msg
    allowed_ar, msg_ar, conflict_ar = anonymity.can_start_anonymity("ar")
    assert allowed_ar is False and conflict_ar == "dnscrypt" and "dnscrypt" in msg_ar


def test_start_and_stop(fake_run, monkeypatch):
    from app import killswitch, wireguard
    monkeypatch.setattr(anonymity.shutil, "which", lambda b: "/usr/bin/anonsurf")
    monkeypatch.setattr(wireguard, "status", lambda: {"active": False, "interfaces": []})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": False})
    fake_run["set"](["anonsurf", "status"], (0, "AnonSurf: inactive\nTor: inactive\n", ""))
    res = anonymity.start_anonsurf()
    assert res["ok"] is True
    assert db.list_audit()[0]["action"] == "anonsurf.start"
    res2 = anonymity.stop_anonsurf()
    assert res2["ok"] is True
    assert db.list_audit()[0]["action"] == "anonsurf.stop"


def test_start_failure(fake_run, monkeypatch):
    from app import killswitch, wireguard
    monkeypatch.setattr(anonymity.shutil, "which", lambda b: "/usr/bin/anonsurf")
    monkeypatch.setattr(wireguard, "status", lambda: {"active": False, "interfaces": []})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": False})
    fake_run["set"](["anonsurf", "status"], (0, "AnonSurf: inactive\n", ""))
    fake_run["set"](["anonsurf", "start"], (1, "", "iptables failed"))
    res = anonymity.start_anonsurf()
    assert res["ok"] is False
    assert "iptables failed" in res["detail"]


def test_proxychains_status_parses_config(tmp_path, monkeypatch):
    conf = tmp_path / "proxychains.conf"
    conf.write_text(
        "# comment\ndynamic_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 9050\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(anonymity, "PROXYCHAINS_CONFIGS", (str(conf),))
    monkeypatch.setattr(anonymity.shutil, "which", lambda b: "/usr/bin/proxychains4")
    st = anonymity.proxychains_status()
    assert st["installed"] is True
    assert st["chain"] == "dynamic_chain"
    assert st["tor_socks_configured"] is True
    assert st["config_path"] == str(conf)


def test_proxychains_missing(monkeypatch):
    monkeypatch.setattr(anonymity, "PROXYCHAINS_CONFIGS", ("/nonexistent/px.conf",))
    st = anonymity.proxychains_status()
    assert st["config_path"] is None and st["tor_socks_configured"] is False
