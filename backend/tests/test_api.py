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
    "/api/updates", "/api/audit", "/api/advisor", "/api/notifications", "/api/compatibility",
    "/api/presets",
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
    # old opsec shape (no level/verdict/weights) must not break the overview
    assert body["opsec"]["level"] is None and body["opsec"]["verdict"] is None


def test_wireguard_and_anonymity_layer_payloads(token_headers, monkeypatch):
    monkeypatch.setattr(wireguard, "status", lambda: {
        "available": True, "active": True, "interfaces": [{"name": "wg0", "handshake_fresh": True}], "detail": ""})
    monkeypatch.setattr(wireguard, "list_configs", lambda: [])
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {"installed": True, "anonsurf": True, "tor": True})
    monkeypatch.setattr(anonymity, "proxychains_status", lambda: {"installed": True})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": True, "wg_iface": "wg0"})
    monkeypatch.setattr(dns, "status", lambda: {"service_active": True})
    wg = client.get("/api/wireguard", headers=token_headers).json()
    assert wg["anonymity"] == {"anonsurf": True, "tor": True}
    an = client.get("/api/anonymity", headers=token_headers).json()
    assert an["wireguard_interfaces"] == ["wg0"]
    assert an["killswitch_active"] is True
    assert an["dnscrypt_active"] is True


def test_compatibility_endpoint(token_headers, monkeypatch):
    from app import advisor, browsers, mac, session
    monkeypatch.setattr(wireguard, "status", lambda: {"available": True, "active": False, "interfaces": []})
    monkeypatch.setattr(killswitch, "status", lambda: {"active": False})
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {"installed": True, "anonsurf": False, "tor": False})
    monkeypatch.setattr(anonymity, "proxychains_status", lambda: {"installed": True})
    monkeypatch.setattr(dns, "status", lambda: {"dnscrypt_installed": True, "service_active": False, "resolv_nameservers": []})
    monkeypatch.setattr(mac, "info", lambda refresh=False: {"interfaces": [], "connections": []})
    monkeypatch.setattr(browsers, "detect", lambda: [])
    monkeypatch.setattr(session, "current", lambda: {"active": False})
    monkeypatch.setattr(advisor, "notices", lambda assessment=None: [])
    r = client.get("/api/compatibility", headers=token_headers)
    assert r.status_code == 200
    body = r.json()
    assert len(body["layers"]) == 8
    assert body["active_conflicts"] == []
    en = client.get("/api/compatibility", headers={**token_headers, "Accept-Language": "en"}).json()
    assert next(x for x in en["layers"] if x["id"] == "wireguard")["label"] == "WireGuard"
    assert en["layers"] != body["layers"]


def test_anonsurf_start_dnscrypt_conflict_409(token_headers, monkeypatch):
    monkeypatch.setattr(anonymity, "start_anonsurf",
                        lambda lang="ar": {"ok": False, "conflict": "dnscrypt", "detail": "x"})
    r = client.post("/api/anonymity/anonsurf/start", headers=token_headers)
    assert r.status_code == 409
    assert r.json()["detail"]


def test_services_includes_layers(token_headers, monkeypatch):
    monkeypatch.setattr(services, "list_services", lambda lang="ar": [])
    monkeypatch.setattr(services, "layers_payload", lambda lang="ar": {
        "layers": [{"id": "wireguard", "label": "WireGuard", "state": "stopped",
                    "detail": "", "page": "/wireguard"}],
        "layer_conflict": False,
    })
    body = client.get("/api/services", headers=token_headers).json()
    assert body["services"] == []
    assert body["layers"][0]["id"] == "wireguard"
    assert body["layer_conflict"] is False


def test_killswitch_without_tunnel_uses_first_config(token_headers, monkeypatch):
    captured = {}

    def fake_apply(iface, lan_iface=None, allowed_targets=None):
        captured["iface"] = iface
        captured["targets"] = allowed_targets
        return {"ok": True, "wg_iface": iface}

    monkeypatch.setattr(killswitch, "apply", fake_apply)
    monkeypatch.setattr(wireguard, "status", lambda: {"active": False, "interfaces": []})
    monkeypatch.setattr(wireguard, "list_configs", lambda: [{"name": "wg1"}])
    r = client.post("/api/wireguard/killswitch/on", headers=token_headers, json={})
    assert r.status_code == 200 and captured["iface"] == "wg1"
    # nothing configured -> standalone mode (None)
    monkeypatch.setattr(wireguard, "list_configs", lambda: [])
    r2 = client.post("/api/wireguard/killswitch/on", headers=token_headers, json={})
    assert r2.status_code == 200 and captured["iface"] is None
    # explicit iface wins
    r3 = client.post("/api/wireguard/killswitch/on", headers=token_headers, json={"iface": "wg9"})
    assert r3.status_code == 200 and captured["iface"] == "wg9"


def test_presets_endpoints_and_error_mapping(token_headers, monkeypatch):
    from app import presets
    payload = {"time": "now", "lang": "ar", "current": None, "wireguard_configs": ["wg0"],
               "presets": [{"id": "tunnel", "label": "نفق موثوق", "status": "ready"}]}
    monkeypatch.setattr(presets, "payload",
                        lambda lang="ar": {**json.loads(json.dumps(payload)), "lang": lang})
    r = client.get("/api/presets", headers=token_headers)
    assert r.status_code == 200
    assert r.json()["presets"][0]["id"] == "tunnel"
    en = client.get("/api/presets", headers={**token_headers, "Accept-Language": "en"}).json()
    assert en["lang"] == "en"

    captured = {}

    def fake_apply(preset_id, name=None, lang="ar"):
        captured.update(preset_id=preset_id, name=name, lang=lang)
        return {"ok": True, "preset": preset_id, "steps": [], "preset_state": {}}

    monkeypatch.setattr(presets, "apply", fake_apply)
    r = client.post("/api/presets/tunnel/apply", headers=token_headers, json={"name": "wg1"})
    assert r.status_code == 200
    assert captured == {"preset_id": "tunnel", "name": "wg1", "lang": "ar"}
    r = client.post("/api/presets/tunnel/apply", headers=token_headers)
    assert r.status_code == 200 and captured["name"] is None

    monkeypatch.setattr(presets, "apply",
                        lambda preset_id, name=None, lang="ar": {"ok": False, "error": "busy", "detail": "busy"})
    assert client.post("/api/presets/tunnel/apply", headers=token_headers).status_code == 409
    monkeypatch.setattr(presets, "apply",
                        lambda preset_id, name=None, lang="ar": {"ok": False, "error": "unknown_preset", "detail": "?"})
    assert client.post("/api/presets/nope/apply", headers=token_headers).status_code == 422
    monkeypatch.setattr(presets, "apply", lambda preset_id, name=None, lang="ar": {
        "ok": False, "error": "verify_failed", "detail": "x", "preset": "tunnel",
        "steps": [{"layer": "wireguard", "action": "up", "ok": False, "detail": "", "label": "WireGuard"}],
        "rollback": [{"layer": "killswitch", "action": "remove", "ok": True, "detail": ""}]})
    r = client.post("/api/presets/tunnel/apply", headers=token_headers)
    assert r.status_code == 409
    body = r.json()
    assert body["ok"] is False and body["detail"] == "x"
    assert body["steps"][0]["layer"] == "wireguard"
    assert body["rollback"][0]["layer"] == "killswitch"

    monkeypatch.setattr(presets, "stop",
                        lambda preset_id, lang="ar": {"ok": True, "preset": preset_id, "steps": []})
    r = client.post("/api/presets/tor/stop", headers=token_headers)
    assert r.status_code == 200 and r.json()["preset"] == "tor"
    monkeypatch.setattr(presets, "stop",
                        lambda preset_id, lang="ar": {"ok": False, "error": "busy", "detail": "busy"})
    assert client.post("/api/presets/tor/stop", headers=token_headers).status_code == 409
    monkeypatch.setattr(presets, "stop",
                        lambda preset_id, lang="ar": {"ok": False, "error": "unknown_preset", "detail": "?"})
    assert client.post("/api/presets/nope/stop", headers=token_headers).status_code == 422


def test_advisor_endpoint_translates(token_headers, monkeypatch):
    from app import advisor
    notice = {"id": "check.mac", "severity": "medium", "title": "عنوان", "title_en": "Title",
              "detail": "تفاصيل", "detail_en": "Detail", "fix": "إصلاح", "fix_en": "Fix",
              "page": "/identity",
              "action": {"label": "زر", "label_en": "Button", "confirm": "؟", "confirm_en": "?",
                         "method": "POST", "path": "/api/x"}}
    payload = {"time": "now", "lang": "ar", "score": 50.0, "band": "warn", "level": "partial",
               "verdict": "partial", "earned_weight": 50, "max_weight": 100,
               "counts": {"critical": 0, "high": 0, "medium": 1, "info": 0}, "notices": [notice]}
    monkeypatch.setattr(advisor, "payload", lambda lang="ar": json.loads(json.dumps(payload)))
    ar = client.get("/api/advisor", headers=token_headers).json()
    assert ar["notices"][0]["title"] == "عنوان"
    assert ar["notices"][0]["action"]["label"] == "زر"
    assert "title_en" not in ar["notices"][0]
    en = client.get("/api/advisor", headers={**token_headers, "Accept-Language": "en"}).json()
    assert en["notices"][0]["title"] == "Title"
    assert en["notices"][0]["fix"] == "Fix"
    assert en["notices"][0]["action"]["label"] == "Button"


def test_notifications_endpoints(token_headers, monkeypatch):
    r0 = client.get("/api/notifications", headers=token_headers).json()
    assert r0["unread"] == 0 and r0["items"] == []
    row = db.add_notification({
        "dedupe_key": "conflict.layers", "severity": "critical", "title": "عنوان",
        "title_en": "Title", "detail": "تفاصيل", "detail_en": "Detail", "fix": "إصلاح",
        "fix_en": "Fix", "page": "/anonymity", "desktop_sent": 1,
        "action_json": json.dumps({"label": "زر", "label_en": "Button", "confirm": "؟",
                                   "confirm_en": "?", "method": "POST", "path": "/api/y"}),
    })
    body = client.get("/api/notifications", headers=token_headers).json()
    assert body["unread"] == 1
    item = body["items"][0]
    assert item["id"] == row["id"] and item["read"] is False and item["desktop_sent"] is True
    assert item["action"] == {"label": "زر", "confirm": "؟", "method": "POST", "path": "/api/y"}
    en = client.get("/api/notifications", headers={**token_headers, "Accept-Language": "en"}).json()
    assert en["items"][0]["title"] == "Title"
    assert en["items"][0]["action"]["label"] == "Button"
    r1 = client.post(f"/api/notifications/{row['id']}/read", headers=token_headers)
    assert r1.status_code == 200 and r1.json()["unread"] == 0
    assert client.post("/api/notifications/99999/read", headers=token_headers).status_code == 404
    db.add_notification({"dedupe_key": "a", "severity": "high", "title": "a"})
    db.add_notification({"dedupe_key": "b", "severity": "high", "title": "b"})
    r2 = client.post("/api/notifications/read-all", headers=token_headers).json()
    assert r2["marked"] == 2 and r2["unread"] == 0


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
