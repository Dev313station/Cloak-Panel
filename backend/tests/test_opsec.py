import json

from app import anonymity, db, mac, opsec, wireguard


def _patch_common(monkeypatch, *, wg_active=True, wg_fresh=True, tor=False, resolv="nameserver 127.0.0.1\n",
                  route="wlp3s0", v6=None, cloned="random", ks=True, swap_enc=False,
                  root_enc=False, firejail=True):
    monkeypatch.setattr(wireguard, "status", lambda: {
        "available": True, "active": wg_active,
        "interfaces": ([{"name": "wg0", "handshake_fresh": wg_fresh}] if wg_active else []),
        "detail": "",
    })
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {
        "installed": True, "anonsurf": tor, "tor": tor,
        "dns": "Tor DNS" if tor else "clearnet DNS", "servers": "", "detail": "",
    })
    monkeypatch.setattr(opsec, "_read_resolv", lambda: resolv)
    monkeypatch.setattr(opsec, "_routing", lambda: {"v4_default": route, "v6_default": v6})
    monkeypatch.setattr(mac, "connections", lambda: [{"name": "BLITE2676", "type": "802-11-wireless", "device": "wlp3s0"}])
    monkeypatch.setattr(mac, "cloned_mac", lambda conn: cloned)
    monkeypatch.setattr(opsec, "_killswitch_active", lambda: ks)
    monkeypatch.setattr(opsec, "_swap_info", lambda: {"devices": ["/dev/nvme0n1p2"], "encrypted": swap_enc})
    monkeypatch.setattr(opsec, "_root_encrypted", lambda: {
        "/": {"source": "/dev/mapper/root" if root_enc else "/dev/nvme0n1p3", "encrypted": root_enc},
        "/home": {"source": "/dev/mapper/home" if root_enc else "/dev/nvme0n1p4", "encrypted": root_enc},
    })
    import shutil
    monkeypatch.setattr(shutil, "which", lambda b: "/usr/bin/firejail" if (b == "firejail" and firejail) else None)


def test_fully_hardened_scores_good(monkeypatch):
    _patch_common(monkeypatch, root_enc=True, swap_enc=True, route="wg0")
    res = opsec.assess()
    assert res["score"] >= 80
    assert res["band"] == "good"
    by = {c["id"]: c for c in res["checks"]}
    assert by["anonymity"]["status"] == "pass"
    assert by["route"]["status"] == "pass"
    assert by["dns"]["status"] == "pass"
    assert by["mac"]["status"] == "pass"


def test_exposed_machine_scores_bad(monkeypatch):
    _patch_common(monkeypatch, wg_active=False, tor=False, resolv="nameserver 192.168.1.254\n",
                  route="wlp3s0", cloned="permanent", ks=False, swap_enc=False, root_enc=False, firejail=False)
    res = opsec.assess()
    assert res["band"] == "bad"
    by = {c["id"]: c for c in res["checks"]}
    assert by["anonymity"]["status"] == "fail"
    assert by["mac"]["status"] == "warn"
    assert by["killswitch"]["status"] == "warn"


def test_tor_mode_and_ipv6_warn(monkeypatch):
    _patch_common(monkeypatch, wg_active=False, tor=True, resolv="nameserver 192.168.1.254\n",
                  route="wlp3s0", v6="wlp3s0", ks=False)
    res = opsec.assess()
    by = {c["id"]: c for c in res["checks"]}
    assert by["anonymity"]["status"] == "pass"
    assert by["dns"]["status"] == "pass"
    assert by["route"]["status"] == "pass"
    # AnonSurf disables IPv6 itself, so a v6 route while Tor is active is not flagged
    assert by["ipv6"]["status"] == "pass"


def test_assess_english_labels(monkeypatch):
    _patch_common(monkeypatch)
    res = opsec.assess("en")
    assert res["checks"][0]["title"] == "Anonymity layer"


def test_wireguard_without_recent_handshake_warns(monkeypatch):
    _patch_common(monkeypatch, wg_fresh=False)
    by = {c["id"]: c for c in opsec.assess()["checks"]}
    assert by["anonymity"]["status"] == "warn"


def test_level_and_weights(monkeypatch):
    _patch_common(monkeypatch, root_enc=True, swap_enc=True, route="wg0")
    res = opsec.assess()
    assert res["level"] == "protected" and res["verdict"] == "protected"
    assert res["max_weight"] > 0 and 0 <= res["earned_weight"] <= res["max_weight"]


def test_level_thresholds():
    assert opsec._level(100) == "protected"
    assert opsec._level(80) == "protected"
    assert opsec._level(79.9) == "partial"
    assert opsec._level(50) == "partial"
    assert opsec._level(49.9) == "exposed"
    assert opsec._level(20) == "exposed"
    assert opsec._level(19.9) == "critical"


def test_exposed_verdict_and_level(monkeypatch):
    _patch_common(monkeypatch, wg_active=False, tor=False, resolv="nameserver 192.168.1.254\n",
                  route="wlp3s0", cloned="permanent", ks=False, swap_enc=False, root_enc=False, firejail=False)
    res = opsec.assess()
    assert res["verdict"] == "exposed"
    assert res["level"] in ("exposed", "critical")
    assert res["earned_weight"] < res["max_weight"]


def test_partial_verdict(monkeypatch):
    _patch_common(monkeypatch, root_enc=True, swap_enc=True, route="wg0", cloned="permanent")
    res = opsec.assess()
    assert any(c["status"] == "warn" for c in res["checks"])
    assert res["verdict"] == "partial"


def test_every_check_has_fix_and_page(monkeypatch):
    _patch_common(monkeypatch)
    res = opsec.assess()
    for c in res["checks"]:
        assert c["fix"], c["id"]
        assert c["page"].startswith("/"), c["id"]
    en = opsec.assess("en")
    for c in en["checks"]:
        assert c["fix"], c["id"]
        assert not any("\u0600" <= ch <= "\u06ff" for ch in c["fix"]), c["id"]


def test_online_check(fake_run, monkeypatch):
    payload = json.dumps({"ip": "203.0.113.9", "city": "Amsterdam", "country": "NL", "org": "AS60068 Example"})
    fake_run["set"](["curl"], (0, payload, ""))
    res = opsec.online_check()
    assert res["ok"] is True and res["ip"] == "203.0.113.9" and res["country"] == "NL"
    assert db.list_audit()[0]["action"] == "opsec.online"


def test_online_check_errors(fake_run):
    fake_run["set"](["curl"], (28, "", "timeout"))
    assert opsec.online_check()["ok"] is False
    fake_run["responses"] = []
    fake_run["set"](["curl"], (0, "not json", ""))
    assert opsec.online_check()["ok"] is False
    fake_run["responses"] = []
    fake_run["set"](["curl"], (0, json.dumps({"ip": "bad"}), ""))
    assert opsec.online_check()["ok"] is False
