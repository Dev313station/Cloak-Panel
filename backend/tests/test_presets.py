import pytest

from app import anonymity, compatibility, db, dns, killswitch, presets, session, wireguard


def _cfg(name="wg0", full_tunnel=True):
    return {"name": name, "active": False, "address": [], "dns": [], "endpoints": ["198.51.100.7:51820"],
            "full_tunnel": full_tunnel, "private_key_present": True, "peers": 1,
            "file": f"/etc/wireguard/{name}.conf"}


@pytest.fixture
def env(monkeypatch):
    state = {
        "wg": [], "ks": None, "anon": False, "anon_installed": True,
        "dns": False, "dns_installed": True, "session": False,
        "configs": [_cfg()],
        "calls": [], "fail": set(),
    }

    def rec(*item):
        state["calls"].append(item)

    monkeypatch.setattr(wireguard, "status", lambda: {
        "available": True, "active": bool(state["wg"]),
        "interfaces": [{"name": n, "handshake_fresh": True} for n in state["wg"]], "detail": ""})
    monkeypatch.setattr(wireguard, "list_configs", lambda: [dict(c) for c in state["configs"]])
    monkeypatch.setattr(wireguard, "endpoints_for", lambda name: [("198.51.100.7", 51820)])

    def wg_up(name, use_killswitch=True, lang="ar"):
        rec("wireguard", "up", name)
        if "wireguard.up" in state["fail"]:
            return {"ok": False, "detail": "wg-quick up failed"}
        if name not in state["wg"]:
            state["wg"].append(name)
        if use_killswitch:
            state["ks"] = name
        return {"ok": True}

    def wg_down(name):
        rec("wireguard", "down", name)
        if "wireguard.down" in state["fail"]:
            return {"ok": False, "detail": "wg-quick down failed"}
        if name in state["wg"]:
            state["wg"].remove(name)
        return {"ok": True}

    monkeypatch.setattr(wireguard, "up", wg_up)
    monkeypatch.setattr(wireguard, "down", wg_down)

    monkeypatch.setattr(killswitch, "status", lambda: {
        "active": state["ks"] is not None, "wg_iface": state["ks"] if state["ks"] else None})

    def ks_apply(iface, lan_iface=None, allowed_targets=None):
        rec("killswitch", "on", iface)
        if "killswitch.apply" in state["fail"]:
            return {"ok": False, "detail": "nft failed"}
        state["ks"] = iface if iface else ""
        return {"ok": True}

    def ks_remove():
        rec("killswitch", "remove")
        if "killswitch.remove" in state["fail"]:
            return {"ok": False, "detail": "nft delete failed"}
        state["ks"] = None
        return {"ok": True}

    monkeypatch.setattr(killswitch, "apply", ks_apply)
    monkeypatch.setattr(killswitch, "remove", ks_remove)

    monkeypatch.setattr(anonymity, "anonsurf_status", lambda: {
        "installed": state["anon_installed"], "anonsurf": state["anon"], "tor": state["anon"],
        "dns": "", "servers": ""})

    def an_start(lang="ar"):
        rec("anonsurf", "start")
        if "anonsurf.start" in state["fail"]:
            return {"ok": False, "detail": "anonsurf start failed"}
        if state["wg"] or state["ks"] is not None or state["dns"]:
            return {"ok": False, "conflict": "wireguard", "detail": "conflict"}
        state["anon"] = True
        return {"ok": True}

    def an_stop():
        rec("anonsurf", "stop")
        if "anonsurf.stop" in state["fail"]:
            return {"ok": False, "detail": "anonsurf stop failed"}
        state["anon"] = False
        return {"ok": True}

    monkeypatch.setattr(anonymity, "start_anonsurf", an_start)
    monkeypatch.setattr(anonymity, "stop_anonsurf", an_stop)

    monkeypatch.setattr(dns, "status", lambda: {
        "dnscrypt_installed": state["dns_installed"], "service_active": state["dns"],
        "resolv_nameservers": []})

    def dns_enable(lang="ar"):
        rec("dns", "enable")
        if "dns.enable" in state["fail"]:
            return {"ok": False, "detail": "systemctl start failed"}
        if state["anon"]:
            return {"ok": False, "conflict": "anonsurf", "detail": "conflict"}
        state["dns"] = True
        return {"ok": True}

    def dns_disable():
        rec("dns", "disable")
        if "dns.disable" in state["fail"]:
            return {"ok": False, "detail": "systemctl stop failed"}
        state["dns"] = False
        return {"ok": True}

    monkeypatch.setattr(dns, "enable", dns_enable)
    monkeypatch.setattr(dns, "disable", dns_disable)

    monkeypatch.setattr(session, "current", lambda: {"active": state["session"], "id": "s-1"})

    def s_start(browser=None, size_mb=512, firejail=True, lang="ar"):
        rec("session", "start")
        if "session.start" in state["fail"]:
            return {"ok": False, "detail": "tmpfs mount failed"}
        if state["session"]:
            return {"ok": False, "error": "session_active", "detail": "exists"}
        state["session"] = True
        return {"ok": True}

    def s_stop(reset_swap=False, trim=False, lang="ar"):
        rec("session", "stop")
        if "session.stop_warn" in state["fail"]:
            state["session"] = False
            return {"ok": False, "detail": "umount warning"}
        if "session.stop" in state["fail"]:
            return {"ok": False, "detail": "stop failed"}
        state["session"] = False
        return {"ok": True}

    monkeypatch.setattr(session, "start", s_start)
    monkeypatch.setattr(session, "stop", s_stop)
    return state


def _view(payload, pid):
    return next(x for x in payload["presets"] if x["id"] == pid)


def test_catalog_is_internally_compatible():
    ids = [p["id"] for p in presets.PRESETS]
    assert ids == ["tunnel", "tor", "lockdown", "session"]
    assert len(set(ids)) == len(ids)
    catalog_ids = {spec["id"] for spec in compatibility.CATALOG}
    for p in presets.PRESETS:
        layers = set(p["layers"])
        assert layers <= catalog_ids, p["id"]
        assert set(p.get("companions", ())) <= catalog_ids, p["id"]
        for a, b in compatibility.CONFLICTS:
            assert not (a in layers and b in layers), (p["id"], a, b)
        assert p["label"] and p["label_en"] and p["label"] != p["label_en"]
        assert p["desc"] and p["desc_en"] and p["desc"] != p["desc_en"]
        assert p["pros"] and p["cons"] and p["pros_en"] and p["cons_en"]
        for pair in zip(p["pros"], p["pros_en"]):
            assert pair[0] != pair[1]


def test_payload_ready_states(env):
    p = presets.payload("ar")
    assert p["current"] is None
    assert [x["id"] for x in p["presets"]] == ["tunnel", "tor", "lockdown", "session"]
    assert p["wireguard_configs"] == ["wg0"]
    for item in p["presets"]:
        assert item["status"] == "ready", (item["id"], item["status"], item["reason"])
        assert item["can_apply"] is True
        assert item["plan"]["start"]
        assert item["plan"]["stop"] == []
    assert _view(p, "tunnel")["plan"]["wireguard_config"] == "wg0"


def test_payload_blocked_reasons(env):
    env["configs"] = []
    env["anon_installed"] = False
    p = presets.payload("ar")
    assert _view(p, "tunnel")["status"] == "blocked"
    assert _view(p, "tunnel")["reason"]
    assert _view(p, "tunnel")["can_apply"] is False
    assert _view(p, "tor")["status"] == "blocked"
    assert _view(p, "lockdown")["status"] == "ready"
    assert _view(p, "session")["status"] == "ready"
    en = presets.payload("en")
    assert _view(en, "tunnel")["reason"] != _view(p, "tunnel")["reason"]
    assert _view(en, "tunnel")["label"] == "Trusted tunnel"


def test_states_active_partial_and_current(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    p = presets.payload("ar")
    assert _view(p, "tunnel")["status"] == "active"
    assert p["current"] == "tunnel"
    assert _view(p, "lockdown")["status"] == "partial"
    env["dns"] = False
    p = presets.payload("ar")
    assert _view(p, "tunnel")["status"] == "partial"
    assert p["current"] is None
    env.update({"wg": [], "ks": "", "dns": False})
    p = presets.payload("ar")
    assert _view(p, "lockdown")["status"] == "active"
    assert p["current"] == "lockdown"
    env.update({"ks": None, "anon": True})
    p = presets.payload("ar")
    assert _view(p, "tor")["status"] == "active"
    assert p["current"] == "tor"


def test_plan_preview_lists_stop_and_start(env):
    env["anon"] = True
    p = presets.payload("ar")
    t = _view(p, "tunnel")
    assert [x["layer"] for x in t["plan"]["stop"]] == ["anonsurf"]
    assert [x["layer"] for x in t["plan"]["start"]] == ["wireguard", "killswitch", "dns"]
    env.update({"anon": False, "wg": ["wg0"], "ks": "wg0", "dns": True})
    p = presets.payload("ar")
    tor = _view(p, "tor")
    assert [x["layer"] for x in tor["plan"]["stop"]] == ["wireguard", "killswitch", "dns"]
    assert [x["layer"] for x in tor["plan"]["start"]] == ["anonsurf"]
    lock = _view(p, "lockdown")
    assert [x["layer"] for x in lock["plan"]["stop"]] == ["wireguard"]
    assert [x["layer"] for x in lock["plan"]["start"]] == ["killswitch"]


def test_tunnel_warnings(env):
    env["dns_installed"] = False
    w = _view(presets.payload("ar"), "tunnel")["plan"]["warnings"]
    assert any("dnscrypt" in x for x in w)
    env["dns_installed"] = True
    env["configs"] = [_cfg(full_tunnel=False)]
    w = _view(presets.payload("ar"), "tunnel")["plan"]["warnings"]
    assert any("full-tunnel" in x for x in w)
    env["configs"] = [_cfg()]
    env["ks"] = ""
    w = _view(presets.payload("ar"), "tunnel")["plan"]["warnings"]
    assert any("kill-switch" in x for x in w)


def test_apply_tunnel_from_scratch(env):
    res = presets.apply("tunnel")
    assert res["ok"] is True, res
    assert env["calls"] == [("wireguard", "up", "wg0"), ("dns", "enable")]
    assert env["wg"] == ["wg0"] and env["ks"] == "wg0" and env["dns"] is True
    assert res["preset_state"]["status"] == "active"
    assert db.list_audit()[0]["action"] == "presets.apply"
    assert res["steps"] and all(s["ok"] for s in res["steps"])
    env["calls"].clear()
    again = presets.apply("tunnel")
    assert again["ok"] is True and again.get("already_active") is True
    assert env["calls"] == []


def test_apply_tunnel_stops_anonsurf_first(env):
    env["anon"] = True
    res = presets.apply("tunnel")
    assert res["ok"] is True, res
    assert env["calls"][0] == ("anonsurf", "stop")
    assert ("wireguard", "up", "wg0") in env["calls"]
    assert env["anon"] is False
    order = [c[:2] for c in env["calls"]]
    assert order.index(("anonsurf", "stop")) < order.index(("wireguard", "up"))
    assert order.index(("wireguard", "up")) < order.index(("dns", "enable"))


def test_apply_tunnel_lifts_standalone_killswitch(env):
    env["ks"] = ""
    res = presets.apply("tunnel")
    assert res["ok"] is True, res
    assert env["calls"][0] == ("killswitch", "remove")
    assert ("wireguard", "up", "wg0") in env["calls"]
    assert env["ks"] == "wg0"
    assert res["preset_state"]["status"] == "active"


def test_apply_tunnel_when_tunnel_up_but_killswitch_missing(env):
    env["wg"] = ["wg0"]
    res = presets.apply("tunnel")
    assert res["ok"] is True, res
    assert ("wireguard", "up", "wg0") not in env["calls"]
    assert ("killswitch", "on", "wg0") in env["calls"]
    assert env["ks"] == "wg0" and env["dns"] is True


def test_apply_tunnel_optional_dns_missing(env):
    env["dns_installed"] = False
    res = presets.apply("tunnel")
    assert res["ok"] is True, res
    assert ("dns", "enable") not in env["calls"]
    assert env["wg"] == ["wg0"] and env["ks"] == "wg0"
    assert res["preset_state"]["status"] == "active"


def test_apply_tunnel_rolls_back_on_dns_failure(env):
    env["fail"].add("dns.enable")
    res = presets.apply("tunnel")
    assert res["ok"] is False
    assert res["error"] == "step_failed"
    assert env["wg"] == [] and env["ks"] is None and env["dns"] is False
    assert res["rollback"] and res["rollback"][0]["ok"] is True
    assert res["steps"][-1]["layer"] == "dns" and res["steps"][-1]["ok"] is False
    audit = db.list_audit()[0]
    assert audit["action"] == "presets.apply" and "ok=False" in audit["detail"]


def test_apply_tunnel_rolls_back_when_wg_verify_fails(env, monkeypatch):
    monkeypatch.setattr(wireguard, "up", lambda name, use_killswitch=True, lang="ar": {"ok": True})
    res = presets.apply("tunnel")
    assert res["ok"] is False
    assert res["error"] == "verify_failed"
    assert env["wg"] == []


def test_apply_tor_stops_layers_in_order(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    res = presets.apply("tor")
    assert res["ok"] is True, res
    assert env["calls"] == [("wireguard", "down", "wg0"), ("killswitch", "remove"),
                            ("dns", "disable"), ("anonsurf", "start")]
    assert env["anon"] is True and env["wg"] == [] and env["ks"] is None and env["dns"] is False
    assert res["preset_state"]["status"] == "active"


def test_apply_tor_rolls_back_start_failure(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    env["fail"].add("anonsurf.start")
    res = presets.apply("tor")
    assert res["ok"] is False
    assert env["anon"] is False
    assert res["steps"][-1]["action"] == "start" and res["steps"][-1]["ok"] is False


def test_apply_lockdown_stops_tunnel_and_anonsurf_first(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "anon": True})
    res = presets.apply("lockdown")
    assert res["ok"] is True, res
    assert env["calls"][0] == ("anonsurf", "stop")
    assert ("wireguard", "down", "wg0") in env["calls"]
    assert env["calls"][-1] == ("killswitch", "on", None)
    assert env["ks"] == "" and env["wg"] == [] and env["anon"] is False
    assert res["preset_state"]["status"] == "active"


def test_apply_session_idempotent(env):
    res = presets.apply("session")
    assert res["ok"] is True, res
    assert env["session"] is True
    assert env["calls"] == [("session", "start")]
    again = presets.apply("session")
    assert again["ok"] is True and again.get("already_active") is True


def test_apply_blocked_and_unknown(env):
    env["configs"] = []
    res = presets.apply("tunnel")
    assert res["ok"] is False and res["error"] == "blocked" and res["detail"]
    assert env["calls"] == []
    res = presets.apply("nope")
    assert res["ok"] is False and res["error"] == "unknown_preset"


def test_apply_busy_refuses_concurrent_run(env):
    assert presets._LOCK.acquire(blocking=False)
    try:
        res = presets.apply("tunnel")
        assert res["ok"] is False and res["error"] == "busy"
        res2 = presets.stop("tunnel")
        assert res2["ok"] is False and res2["error"] == "busy"
        assert env["calls"] == []
    finally:
        presets._LOCK.release()


def test_apply_conflict_after_apply_triggers_rollback(env, monkeypatch):
    orig = dns.enable

    def sneaky(lang="ar"):
        res = orig(lang)
        if res.get("ok"):
            env["anon"] = True
        return res

    monkeypatch.setattr(dns, "enable", sneaky)
    res = presets.apply("tunnel")
    assert res["ok"] is False
    assert res["error"] == "conflict_after_apply"
    assert res["rollback"]
    assert env["wg"] == [] and env["ks"] is None


def test_apply_tunnel_selects_named_config(env):
    env["configs"] = [_cfg("wg0"), _cfg("wg1")]
    res = presets.apply("tunnel", name="wg1")
    assert res["ok"] is True, res
    assert ("wireguard", "up", "wg1") in env["calls"]
    assert env["wg"] == ["wg1"]
    bad = presets.apply("tunnel", name="nope")
    assert bad["ok"] is False and bad["error"] == "blocked" and "nope" in bad["detail"]


def test_apply_tunnel_switches_config_when_another_active(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    env["configs"] = [_cfg("wg0"), _cfg("wg1")]
    res = presets.apply("tunnel", name="wg1")
    assert res["ok"] is True, res
    assert ("wireguard", "up", "wg1") in env["calls"]
    assert env["wg"] == ["wg1"] and env["ks"] == "wg1"


def test_stop_tunnel_order_and_state(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    res = presets.stop("tunnel")
    assert res["ok"] is True, res
    assert [c[:2] for c in env["calls"]] == [("dns", "disable"), ("wireguard", "down"), ("killswitch", "remove")]
    assert env["wg"] == [] and env["ks"] is None and env["dns"] is False
    assert res["preset_state"]["status"] == "ready"
    assert db.list_audit()[0]["action"] == "presets.stop"
    env["calls"].clear()
    again = presets.stop("tunnel")
    assert again["ok"] is True and again["steps"] == [] and env["calls"] == []


def test_stop_tor_lockdown_session(env):
    env["anon"] = True
    res = presets.stop("tor")
    assert res["ok"] is True and env["anon"] is False
    env["ks"] = ""
    res = presets.stop("lockdown")
    assert res["ok"] is True and env["ks"] is None
    env["session"] = True
    res = presets.stop("session")
    assert res["ok"] is True and env["session"] is False
    env["session"] = True
    env["fail"].add("session.stop_warn")
    res = presets.stop("session")
    assert res["ok"] is True
    assert env["session"] is False
    assert res["steps"][0]["detail"].startswith("umount")


def test_stop_reports_failure_and_continues(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    env["fail"].add("dns.disable")
    res = presets.stop("tunnel")
    assert res["ok"] is False
    assert res["error"] == "step_failed"
    assert env["wg"] == [] and env["ks"] is None
    assert [s["ok"] for s in res["steps"]] == [False, True, True]


def test_tunnel_partial_when_killswitch_bound_elsewhere(env):
    env.update({"wg": ["wg0"], "ks": "wg1", "dns": True})
    p = presets.payload("ar")
    assert _view(p, "tunnel")["status"] == "partial"
    assert p["current"] is None
    env["ks"] = "wg0"
    p = presets.payload("ar")
    assert _view(p, "tunnel")["status"] == "active"
    assert p["current"] == "tunnel"


def test_validate_target_requires_killswitch_on_tunnel():
    after = {"wg_ifaces": ["wg0"], "ks_active": True, "ks_iface": "wg1",
             "dns_installed": False, "dns_active": False, "anon_active": False, "session_active": False}
    err = presets._validate_target("tunnel", after, "wg0", "en")
    assert "bound" in err
    after["ks_iface"] = "wg0"
    assert presets._validate_target("tunnel", after, "wg0", "en") == ""


def test_apply_tor_failure_restores_previous_tunnel(env):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    env["fail"].add("anonsurf.start")
    res = presets.apply("tor")
    assert res["ok"] is False
    assert env["wg"] == ["wg0"] and env["ks"] == "wg0" and env["dns"] is True
    assert env["anon"] is False
    assert any(r["layer"] == "wireguard" and r["action"] == "up" and r["ok"] for r in res["rollback"])
    assert any(r["layer"] == "killswitch" and r["action"] == "on" and r["ok"] for r in res["rollback"])
    assert any(r["layer"] == "dns" and r["action"] == "enable" and r["ok"] for r in res["rollback"])


def test_apply_tunnel_from_anonsurf_failure_restores_anonsurf(env):
    env["anon"] = True
    env["fail"].add("dns.enable")
    res = presets.apply("tunnel")
    assert res["ok"] is False
    assert env["anon"] is True and env["wg"] == [] and env["ks"] is None
    assert any(r["layer"] == "anonsurf" and r["action"] == "start" and r["ok"] for r in res["rollback"])


def test_apply_tunnel_switch_failure_restores_previous_tunnel(env, monkeypatch):
    env.update({"wg": ["wg0"], "ks": "wg0", "dns": True})
    env["configs"] = [_cfg("wg0"), _cfg("wg1")]

    def wg_up(name, use_killswitch=True, lang="ar"):
        env["calls"].append(("wireguard", "up", name))
        if name == "wg1":
            return {"ok": False, "detail": "wg-quick up failed"}
        if name not in env["wg"]:
            env["wg"].append(name)
        if use_killswitch:
            env["ks"] = name
        return {"ok": True}

    monkeypatch.setattr(wireguard, "up", wg_up)
    res = presets.apply("tunnel", name="wg1")
    assert res["ok"] is False
    assert env["wg"] == ["wg0"] and env["ks"] == "wg0" and env["dns"] is True
    assert any(r["layer"] == "wireguard" and r["action"] == "up" and r["ok"] for r in res["rollback"])


def test_payload_english_differs(env):
    ar = presets.payload("ar")
    en = presets.payload("en")
    assert _view(ar, "tunnel")["label"] != _view(en, "tunnel")["label"]
    assert _view(ar, "tunnel")["pros"] != _view(en, "tunnel")["pros"]
    assert _view(en, "tunnel")["cons"]
