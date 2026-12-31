import pytest
from fastapi.testclient import TestClient

from app import (anonymity, dns, killswitch, layerlock, main, presets, services, session,
                 wireguard)

client = TestClient(main.app)


def test_hold_acquires_and_releases():
    assert layerlock.is_locked() is False
    with layerlock.hold() as got:
        assert got is True
        assert layerlock.is_locked() is True
        with layerlock.hold() as inner:
            assert inner is False
    assert layerlock.is_locked() is False


def test_presets_use_the_shared_lock():
    assert presets._LOCK is layerlock.LOCK


def test_busy_preset_apply_returns_409_when_layer_lock_held(token_headers):
    assert layerlock.try_acquire()
    try:
        r = client.post("/api/presets/tunnel/apply", headers=token_headers)
    finally:
        layerlock.release()
    assert r.status_code == 409
    assert r.json()["error"] == "busy"


@pytest.fixture
def fakes(monkeypatch):
    monkeypatch.setattr(wireguard, "up", lambda name, use_killswitch=True, lang="ar": {"ok": True, "name": name})
    monkeypatch.setattr(wireguard, "down", lambda name: {"ok": True, "name": name})
    monkeypatch.setattr(wireguard, "endpoints_for", lambda name: [])
    monkeypatch.setattr(killswitch, "apply", lambda iface, lan_iface=None, allowed_targets=None: {"ok": True, "wg_iface": iface})
    monkeypatch.setattr(killswitch, "remove", lambda: {"ok": True})
    monkeypatch.setattr(anonymity, "start_anonsurf", lambda lang="ar": {"ok": True})
    monkeypatch.setattr(anonymity, "stop_anonsurf", lambda: {"ok": True})
    monkeypatch.setattr(dns, "enable", lambda lang="ar": {"ok": True})
    monkeypatch.setattr(dns, "disable", lambda: {"ok": True})
    monkeypatch.setattr(session, "start", lambda **kw: {"ok": True})
    monkeypatch.setattr(session, "stop", lambda **kw: {"ok": True})
    monkeypatch.setattr(services, "act", lambda sid, action, lang="ar": {"ok": True})
    return monkeypatch


def _routes():
    sid = next(iter(services.BY_ID))
    return [
        ("/api/wireguard/wg0/up", {"killswitch": False}),
        ("/api/wireguard/wg0/down", None),
        ("/api/wireguard/killswitch/on", {"iface": "wg0"}),
        ("/api/wireguard/killswitch/off", {}),
        ("/api/anonymity/anonsurf/start", None),
        ("/api/anonymity/anonsurf/stop", None),
        ("/api/dns/enable", None),
        ("/api/dns/disable", None),
        ("/api/session/start", {}),
        ("/api/session/stop", {}),
        (f"/api/services/{sid}/restart", None),
    ]


def test_direct_layer_routes_refuse_while_lock_held(token_headers, fakes):
    assert layerlock.try_acquire()
    try:
        for path, body in _routes():
            r = client.post(path, headers=token_headers, json=body) if body is not None else client.post(path, headers=token_headers)
            assert r.status_code == 409, (path, r.status_code, r.text)
    finally:
        layerlock.release()
    assert layerlock.is_locked() is False


def test_direct_layer_routes_work_and_release_lock(token_headers, fakes):
    for path, body in _routes():
        r = client.post(path, headers=token_headers, json=body) if body is not None else client.post(path, headers=token_headers)
        assert r.status_code == 200, (path, r.status_code, r.text)
        assert layerlock.is_locked() is False, path


def test_lock_released_when_layer_route_fails(token_headers, fakes):
    fakes.setattr(dns, "enable", lambda lang="ar": {"ok": False, "error": "conflict", "detail": "busy conflict"})
    r = client.post("/api/dns/enable", headers=token_headers)
    assert r.status_code == 409
    assert layerlock.is_locked() is False
    assert layerlock.try_acquire()
    layerlock.release()
