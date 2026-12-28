import json
from types import SimpleNamespace

import pytest

from app import advisor, anonymity, browsers, compatibility, db, dns, killswitch, mac, session, wireguard

IDS = ["wireguard", "killswitch", "anonsurf", "dns", "mac", "proxychains", "firejail", "session"]


@pytest.fixture
def env(monkeypatch):
    """Default: nothing active, everything installed."""
    state = {"wg": [], "ks": False, "anon": False, "dns": False,
             "browsers": [{"id": "firefox", "installed": True,
                           "firejail_profile": {"exists": True, "valid": True}}],
             "session": False, "notices": []}
    monkeypatch.setattr(wireguard, "status", lambda: {
        "available": True, "active": bool(state["wg"]),
        "interfaces": [{"name": n, "handshake_fresh": True} for n in state["wg"]], "detail": ""})
    monkeypatch.setattr(killswitch, "status", lambda: (
        {"active": True, "wg_iface": "wg0"} if state["ks"] else {"active": False}))
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {
        "installed": True, "anonsurf": state["anon"], "tor": state["anon"], "dns": "", "servers": ""})
    monkeypatch.setattr(anonymity, "proxychains_status", lambda: {
        "installed": True, "chain": "dynamic_chain", "proxies": ["socks5 127.0.0.1 9050"],
        "tor_socks_configured": True})
    monkeypatch.setattr(dns, "status", lambda: {
        "dnscrypt_installed": True, "service_active": state["dns"],
        "resolv_nameservers": ["127.0.0.1"] if state["dns"] else ["9.9.9.9"]})
    monkeypatch.setattr(mac, "info", lambda refresh=False: {
        "interfaces": [{"name": "eth0", "mac": "00:11:22:33:44:55", "state": "up", "wireless": False}],
        "connections": [{"name": "Wired", "type": "802-3-ethernet", "device": "eth0",
                         "randomized": True}],
        "macchanger_available": True})
    monkeypatch.setattr(browsers, "detect", lambda: state["browsers"])
    monkeypatch.setattr(session, "current", lambda: {"active": state["session"], "id": "s-1"})
    monkeypatch.setattr(advisor, "notices", lambda assessment=None: state["notices"])
    monkeypatch.setattr(compatibility, "shutil", SimpleNamespace(which=lambda b: f"/usr/bin/{b}"))
    return state


def _layer(payload, lid):
    return next(x for x in payload["layers"] if x["id"] == lid)


def test_catalog_covers_all_layers(env):
    p = compatibility.payload("ar")
    assert [x["id"] for x in p["layers"]] == IDS
    for layer in p["layers"]:
        for key in ("id", "label", "summary", "tip", "page", "state", "active",
                    "detail", "compatible_with", "conflicts_with"):
            assert key in layer, (layer["id"], key)
        assert layer["label"] and layer["summary"] and layer["tip"] and layer["page"].startswith("/")
    p_en = compatibility.payload("en")
    assert _layer(p_en, "wireguard")["summary"] != _layer(p, "wireguard")["summary"]


def test_conflicts_are_known_and_symmetric(env):
    for a, b in compatibility.CONFLICTS:
        assert a in IDS and b in IDS and a != b
    p = compatibility.payload("ar")
    expected = {("wireguard", "anonsurf"), ("killswitch", "anonsurf"), ("anonsurf", "dns")}
    assert set(compatibility.CONFLICTS) == expected
    for lid in IDS:
        layer = _layer(p, lid)
        assert lid not in layer["compatible_with"] and lid not in layer["conflicts_with"]
        assert set(layer["compatible_with"]) | set(layer["conflicts_with"]) == set(IDS) - {lid}
    assert set(_layer(p, "anonsurf")["conflicts_with"]) == {"wireguard", "killswitch", "dns"}
    assert set(_layer(p, "wireguard")["conflicts_with"]) == {"anonsurf"}


def test_live_states(env):
    p = compatibility.payload("ar")
    assert _layer(p, "wireguard")["state"] == "inactive"
    assert _layer(p, "killswitch")["state"] == "inactive"
    assert _layer(p, "anonsurf")["state"] == "inactive"
    assert _layer(p, "dns")["state"] == "inactive"
    assert _layer(p, "mac")["state"] == "active"
    assert _layer(p, "proxychains")["state"] == "ready"
    assert _layer(p, "firejail")["state"] == "ready"
    assert _layer(p, "session")["state"] == "ready"

    env["wg"] = ["wg0"]
    env["ks"] = True
    env["anon"] = True
    env["dns"] = True
    env["session"] = True
    p = compatibility.payload("ar")
    for lid in ("wireguard", "killswitch", "anonsurf", "dns", "session"):
        assert _layer(p, lid)["state"] == "active", lid
        assert _layer(p, lid)["active"] is True
    assert "wg0" in _layer(p, "wireguard")["detail"]


def test_unavailable_layers(env, monkeypatch):
    monkeypatch.setattr(wireguard, "status", lambda: {"available": False, "active": False, "interfaces": []})
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {"installed": False, "anonsurf": False})
    monkeypatch.setattr(dns, "status", lambda: {"dnscrypt_installed": False, "service_active": False})
    monkeypatch.setattr(anonymity, "proxychains_status", lambda: {"installed": False, "proxies": []})
    monkeypatch.setattr(mac, "info", lambda refresh=False: {"interfaces": [], "connections": []})
    monkeypatch.setattr(browsers, "detect", lambda: [])
    monkeypatch.setattr(compatibility, "shutil", SimpleNamespace(which=lambda b: None))
    p = compatibility.payload("ar")
    for lid in ("wireguard", "anonsurf", "dns", "proxychains", "mac", "firejail"):
        assert _layer(p, lid)["state"] == "unavailable", lid
        assert _layer(p, lid)["active"] is False


def test_active_conflicts_come_from_advisor(env):
    notice = {"id": "conflict.dns", "severity": "high",
              "title": "AnonSurf و DNS المشفّر معاً", "title_en": "AnonSurf and encrypted DNS are both active",
              "detail": "تفاصيل", "detail_en": "Detail", "fix": "إصلاح", "fix_en": "Fix",
              "page": "/dns",
              "action": {"label": "أوقف dnscrypt-proxy", "label_en": "Stop dnscrypt-proxy",
                         "confirm": "؟", "confirm_en": "?", "method": "POST", "path": "/api/dns/disable"}}
    other = {"id": "check.mac", "severity": "medium", "title": "x", "title_en": "x",
             "detail": "d", "detail_en": "d", "fix": "f", "fix_en": "f", "page": "/identity"}
    env["notices"] = [notice, other]
    ar = compatibility.payload("ar")
    assert len(ar["active_conflicts"]) == 1
    c = ar["active_conflicts"][0]
    assert c["id"] == "conflict.dns" and c["title"] == "AnonSurf و DNS المشفّر معاً"
    assert c["action"] == {"label": "أوقف dnscrypt-proxy", "confirm": "؟",
                           "method": "POST", "path": "/api/dns/disable"}
    en = compatibility.payload("en")
    ce = en["active_conflicts"][0]
    assert ce["title"] == "AnonSurf and encrypted DNS are both active"
    assert ce["fix"] == "Fix" and ce["action"]["label"] == "Stop dnscrypt-proxy"
    assert "title_en" not in ce and "label_en" not in ce["action"]


def test_payload_never_raises_when_state_collection_fails(env, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("no systemd")
    monkeypatch.setattr(wireguard, "status", boom)
    p = compatibility.payload("ar")
    assert len(p["layers"]) == len(IDS)
    assert _layer(p, "wireguard")["state"] in ("unavailable", "inactive", "ready")
    assert p["time"]
