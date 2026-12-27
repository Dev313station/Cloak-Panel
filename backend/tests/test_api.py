import json

import pytest
from fastapi.testclient import TestClient

from app import (anonymity, config, db, dns, killswitch, main, opsec, services, session,
                 trace, updates, version, wireguard)

client = TestClient(main.app)


def test_health_and_meta_public():
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["app"] == "cloak-panel" and body["version"] == version.VERSION
    m = client.get("/api/meta").json()
    assert m["repo_url"].endswith("Cloak-Panel")
    assert m["version"] == version.VERSION


def test_security_headers_present():
    r = client.get("/api/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]


@pytest.mark.parametrize("path", [
    "/api/overview", "/api/wireguard", "/api/anonymity", "/api/mac", "/api/dns",
    "/api/browsers", "/api/opsec", "/api/trace/scan", "/api/session", "/api/services",
    "/api/updates", "/api/audit",
])
def test_protected_endpoints_require_token(path):
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_x_cp_token_header_accepted(token_headers):
    r = client.get("/api/updates", headers={"X-CP-Token": "test-token-123"})
    assert r.status_code == 200


def test_overview_shape(token_headers, monkeypatch):
    monkeypatch.setattr(wireguard, "status", lambda: {"available": True, "active": False, "interfaces": [], "detail": ""})
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {"installed": True, "anonsurf": False, "tor": False, "dns": "", "servers": ""})
    monkeypatch.setattr(anonymity, "proxychains_status", lambda: {"installed": True, "tor_socks_configured": True})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": False})
    monkeypatch.setattr(dns, "status", lambda: {"service_active": False})
    monkeypatch.setattr(opsec, "assess", lambda lang="ar": {"score": 50.0, "band": "warn", "checks": []})
    monkeypatch.setattr(session, "current", lambda: {"active": False})
    monkeypatch.setattr(updates, "current_state", lambda: {"panel": {"current": version.VERSION}})
    r = client.get("/api/overview", headers=token_headers)
    assert r.status_code == 200
    body = r.json()
    for key in ("wireguard", "anonymity", "killswitch", "dns", "opsec", "session", "audit", "updates"):
        assert key in body
    assert body["audit"]["ok"] is True


def test_wireguard_invalid_name_rejected(token_headers):
    r = client.post("/api/wireguard/bad%20name/up", headers=token_headers, json={})
    assert r.status_code == 422
    r2 = client.post("/api/wireguard/missing/up", headers=token_headers, json={})
    assert r2.status_code == 409


def test_killswitch_bad_action(token_headers):
    r = client.post("/api/wireguard/killswitch/bogus", headers=token_headers, json={})
    assert r.status_code == 422


def test_services_validation(token_headers):
    assert client.post("/api/services/unknown/restart", headers=token_headers).status_code == 404
    assert client.post("/api/services/tor/explode", headers=token_headers).status_code == 422


def test_services_action_audited(token_headers, monkeypatch):
    monkeypatch.setattr(services, "act", lambda sid, action, lang="ar": {
        "ok": True, "action": action, "detail": "", "service": {"id": sid}})
    r = client.post("/api/services/tor/restart", headers=token_headers)
    assert r.status_code == 200
    assert db.list_audit()[0]["action"] == "service.restart"


def test_dns_bad_action(token_headers):
    assert client.post("/api/dns/bogus", headers=token_headers).status_code == 422


def _trace_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".local/share").mkdir(parents=True)
    (home / ".bash_history").write_text("secret\n", encoding="utf-8")
    (home / ".local/share/recently-used.xbel").write_text("<xbel/>", encoding="utf-8")
    monkeypatch.setenv("CP_HOME", str(home))
    monkeypatch.setattr(trace, "TMP_DIRS", (str(tmp_path / "tmp"),))
    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(trace, "JOURNAL_DIR", tmp_path / "journal")
    (tmp_path / "journal").mkdir()
    monkeypatch.setattr(trace, "JOURNAL_USE_COMMAND", False)
    syslog = tmp_path / "syslog"
    syslog.write_text("logline\n", encoding="utf-8")
    monkeypatch.setattr(trace, "SYSTEM_LOG_NAMES", (str(syslog),))
    crash_dir = tmp_path / "crash"
    crash_dir.mkdir()
    monkeypatch.setattr(trace, "CRASH_DIRS", (str(crash_dir),))
    return home, syslog


def test_trace_api_full_approval_flow(token_headers, tmp_path, monkeypatch):
    _home, syslog = _trace_env(tmp_path, monkeypatch)
    scan = client.get("/api/trace/scan", headers=token_headers)
    assert scan.status_code == 200
    assert scan.json()["confirm_phrase"] == trace.CONFIRM_PHRASE
    plan = client.post("/api/trace/plan", headers=token_headers).json()
    rid = plan["run_id"]
    # run system_logs without approval -> 403 and untouched
    r0 = client.post("/api/trace/run", headers=token_headers,
                     json={"run_id": rid, "categories": ["system_logs"]})
    assert r0.status_code == 403
    assert syslog.read_text(encoding="utf-8") == "logline\n"
    # wrong confirm phrase -> 403
    r1 = client.post("/api/trace/approve", headers=token_headers,
                     json={"run_id": rid, "category": "system_logs", "reason": "docs", "confirm": "yes"})
    assert r1.status_code == 403
    # correct phrase -> token
    r2 = client.post("/api/trace/approve", headers=token_headers,
                     json={"run_id": rid, "category": "system_logs", "reason": "docs",
                           "confirm": trace.CONFIRM_PHRASE})
    assert r2.status_code == 200
    token = r2.json()["token"]
    # run with approval
    r3 = client.post("/api/trace/run", headers=token_headers, json={
        "run_id": rid, "categories": ["shell_history", "recent_files", "system_logs"],
        "approvals": {"system_logs": token},
    })
    assert r3.status_code == 200
    body = r3.json()
    assert body["ok"] is True and body["verify"]["clean"] is True
    assert syslog.read_text(encoding="utf-8") == ""
    # evidence endpoint
    runs = client.get("/api/trace/evidence", headers=token_headers).json()
    assert runs["runs"][0]["run_id"] == rid
    detail = client.get(f"/api/trace/evidence/{rid}", headers=token_headers).json()
    assert detail["before"]["run_id"] == rid and detail["after"]["run_id"] == rid
    assert client.get("/api/trace/evidence/does-not-exist", headers=token_headers).status_code == 404
    # audit chain grew and is valid
    audit = client.get("/api/audit", headers=token_headers).json()
    assert audit["chain"]["ok"] is True
    actions = [e["action"] for e in audit["entries"]]
    assert "trace.approve" in actions and "trace.run" in actions


def test_trace_verify_endpoint(token_headers, tmp_path, monkeypatch):
    _trace_env(tmp_path, monkeypatch)
    r = client.get("/api/trace/verify", headers=token_headers)
    assert r.status_code == 200
    assert r.json()["clean"] is False


def test_opsec_online_endpoint(token_headers, monkeypatch):
    monkeypatch.setattr(opsec, "online_check", lambda lang="ar": {"ok": True, "ip": "203.0.113.9"})
    r = client.post("/api/opsec/online", headers=token_headers)
    assert r.status_code == 200 and r.json()["ip"] == "203.0.113.9"
    monkeypatch.setattr(opsec, "online_check", lambda lang="ar": {"ok": False, "detail": "offline"})
    r2 = client.post("/api/opsec/online", headers=token_headers)
    assert r2.status_code == 502


def test_session_endpoints(token_headers, monkeypatch):
    captured = {}

    def fake_start(browser=None, size_mb=512, firejail=True, lang="ar"):
        captured.update(browser=browser, size_mb=size_mb, firejail=firejail)
        return {"ok": True, "session": {"active": True, "id": "s-1"}}

    monkeypatch.setattr(session, "start", fake_start)
    r = client.post("/api/session/start", headers=token_headers, json={"browser": "firefox", "size_mb": 256})
    assert r.status_code == 200
    assert captured == {"browser": "firefox", "size_mb": 256, "firejail": True}
    monkeypatch.setattr(session, "start", lambda **kw: {"ok": False, "error": "session_active"})
    r2 = client.post("/api/session/start", headers=token_headers, json={})
    assert r2.status_code == 409
    monkeypatch.setattr(session, "stop", lambda reset_swap=False, trim=False, lang="ar": {"ok": True, "verify": {}})
    r3 = client.post("/api/session/stop", headers=token_headers, json={"reset_swap": True})
    assert r3.status_code == 200


def test_updates_refresh_endpoint(token_headers, monkeypatch):
    monkeypatch.setattr(updates, "run_check", lambda: {"checked_at": "now", "upgradable_count": 2, "panel": {}})
    r = client.post("/api/updates/refresh", headers=token_headers)
    assert r.status_code == 200 and r.json()["upgradable_count"] == 2


def test_spa_fallback_and_unknown_api():
    assert client.get("/api/does-not-exist").status_code == 404
    r = client.get("/some/page")
    assert r.status_code in (200, 404)
