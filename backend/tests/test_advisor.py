from app import advisor, anonymity, dns, killswitch, opsec, services, wireguard


def _assess(checks, score=100.0, level="protected", verdict="protected"):
    return {"score": score, "band": "good", "level": level, "verdict": verdict,
            "earned_weight": 100, "max_weight": 100, "checks": checks}


def _patch(monkeypatch, *, wg=(), wg_fresh=True, tor=False, ks=False, dns_active=False,
           checks=(), failed=()):
    ifaces = [{"name": n, "handshake_fresh": wg_fresh} for n in wg]
    monkeypatch.setattr(wireguard, "status", lambda: {
        "available": True, "active": bool(ifaces), "interfaces": ifaces, "detail": ""})
    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {
        "installed": True, "anonsurf": tor, "tor": tor, "dns": "", "servers": "", "detail": ""})
    monkeypatch.setattr(killswitch, "status", lambda: {
        "active": ks, "wg_iface": "wg0" if ks else None})
    monkeypatch.setattr(dns, "status", lambda: {"service_active": dns_active, "resolv_nameservers": []})
    monkeypatch.setattr(opsec, "assess", lambda lang="ar": _assess(list(checks)))
    monkeypatch.setattr(services, "list_services", lambda lang="ar": [
        {"id": s["id"], "label": s["label"], "label_en": s["label_en"],
         "state": "failed" if s["id"] in failed else "running"} for s in services.SERVICES])


def _check(cid, status):
    return {"id": cid, "status": status, "title": f"عنوان {cid}", "title_en": f"title {cid}",
            "detail": f"تفاصيل {cid}", "detail_en": f"detail {cid}",
            "fix": f"إصلاح {cid}", "fix_en": f"fix {cid}", "page": f"/{cid}"}


def test_healthy_machine_has_no_notices(monkeypatch):
    _patch(monkeypatch)
    assert advisor.notices() == []


def test_check_severity_and_remediation(monkeypatch):
    _patch(monkeypatch, checks=[_check("anonymity", "fail"), _check("mac", "warn"),
                                _check("dns", "pass")])
    notes = {n["id"]: n for n in advisor.notices()}
    assert notes["check.anonymity"]["severity"] == "critical"
    assert notes["check.anonymity"]["fix"] == "إصلاح anonymity"
    assert notes["check.anonymity"]["page"] == "/anonymity"
    assert notes["check.mac"]["severity"] == "medium"
    assert "check.dns" not in notes


def test_layer_conflict_is_critical_with_action(monkeypatch):
    _patch(monkeypatch, wg=["wg0"], tor=True, dns_active=True, checks=[_check("anonymity", "pass")])
    notes = {n["id"]: n for n in advisor.notices()}
    n = notes["conflict.layers"]
    assert n["severity"] == "critical"
    assert n["action"]["path"] == "/api/anonymity/anonsurf/stop"
    assert n["action"]["method"] == "POST"
    # AnonSurf + encrypted DNS also fires
    assert notes["conflict.dns"]["severity"] == "high"


def test_dns_conflict_action(monkeypatch):
    _patch(monkeypatch, tor=True, dns_active=True)
    notes = {n["id"]: n for n in advisor.notices()}
    assert notes["conflict.dns"]["action"]["path"] == "/api/services/dnscrypt-proxy/stop"


def test_killswitch_conflict_with_anonsurf(monkeypatch):
    _patch(monkeypatch, tor=True, ks=True)
    notes = {n["id"]: n for n in advisor.notices()}
    n = notes["conflict.killswitch"]
    assert n["severity"] == "high"
    assert n["page"] == "/wireguard"
    assert n["action"]["path"] == "/api/wireguard/killswitch/off"
    # no false positive when AnonSurf is off
    _patch(monkeypatch, tor=False, ks=True)
    assert "conflict.killswitch" not in {x["id"] for x in advisor.notices()}


def test_stale_tunnel_and_standalone_killswitch(monkeypatch):
    _patch(monkeypatch, wg=["wg0"], wg_fresh=False)
    notes = {n["id"]: n for n in advisor.notices()}
    assert notes["wireguard.stale"]["severity"] == "high"
    assert "killswitch.standalone" not in notes
    _patch(monkeypatch, ks=True)
    notes2 = {n["id"]: n for n in advisor.notices()}
    ks = notes2["killswitch.standalone"]
    assert ks["severity"] == "info"
    assert ks["action"]["path"] == "/api/wireguard/killswitch/off"


def test_failed_service_notice_with_restart_action(monkeypatch):
    _patch(monkeypatch, failed=["tor"])
    notes = {n["id"]: n for n in advisor.notices()}
    n = notes["service.tor.failed"]
    assert n["severity"] == "high"
    assert n["page"] == "/services"
    assert n["action"]["path"] == "/api/services/tor/restart"
    assert "Failed service" in n["title_en"]


def test_notices_are_sorted_by_severity(monkeypatch):
    _patch(monkeypatch, wg=["wg0"], wg_fresh=False, ks=False, tor=True, dns_active=True,
           checks=[_check("mac", "warn")], failed=["tor"])
    sevs = [n["severity"] for n in advisor.notices()]
    order = [advisor.SEVERITY_ORDER[s] for s in sevs]
    assert order == sorted(order)
    assert sevs[0] == "critical"


def test_payload_shape_and_counts(monkeypatch):
    from app import db
    _patch(monkeypatch, checks=[_check("anonymity", "fail"), _check("mac", "warn")])
    out = advisor.payload("en")
    assert out["lang"] == "en"
    assert set(out["counts"]) == {"critical", "high", "medium", "info"}
    assert out["counts"]["critical"] == 1 and out["counts"]["medium"] == 1
    assert sum(out["counts"].values()) == len(out["notices"])
    assert out["level"] == "protected" and out["verdict"] == "protected"
    assert out["earned_weight"] == 100 and out["max_weight"] == 100
    assert isinstance(db.now_iso(), str)
