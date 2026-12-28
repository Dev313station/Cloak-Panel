from app import config, db, killswitch


def test_build_ruleset_has_lab_exemptions_and_no_flush(monkeypatch):
    monkeypatch.setattr(killswitch, "lab_interfaces", lambda: ["aitools-lab0", "vboxnet0"])
    rules = killswitch.build_ruleset("wg0")
    assert "add table inet cloak_killswitch" in rules
    assert "oifname \"wg0\" accept" in rules
    assert "oifname \"lo\" accept" in rules
    assert "oifname \"aitools-lab0\" accept" in rules
    assert "oifname \"vboxnet0\" accept" in rules
    assert "daddr 10.90.0.0/24 accept" in rules
    assert "flush ruleset" not in rules
    assert "policy drop" in rules


def test_apply_writes_state_and_audit(fake_run):
    fake_run["set"](["nft", "list"], (0, "table inet cloak_killswitch {}", ""))
    res = killswitch.apply("wg0")
    assert res["ok"] is True
    assert db.kv_get("killswitch")["wg_iface"] == "wg0"
    assert config.NFT_STATE.is_file()
    assert db.list_audit()[0]["action"] == "killswitch.on"
    assert any(c["argv"][:2] == ["nft", "-f"] for c in fake_run["calls"])


def test_apply_failure_leaves_no_state(fake_run):
    fake_run["set"](["nft", "-f"], (1, "", "syntax error"))
    res = killswitch.apply("wg0")
    assert res["ok"] is False
    assert db.kv_get("killswitch") is None


def test_remove_tolerates_missing_table(fake_run):
    fake_run["set"](["nft", "delete"], (1, "", "Error: No such file or directory"))
    res = killswitch.remove()
    assert res["ok"] is True
    assert db.kv_get("killswitch") is None


def test_standalone_ruleset_without_tunnel(monkeypatch):
    monkeypatch.setattr(killswitch, "lab_interfaces", lambda: ["vboxnet0"])
    rules = killswitch.build_ruleset(None)
    assert "oifname \"lo\" accept" in rules
    assert "oifname \"vboxnet0\" accept" in rules
    assert "udp sport 68 udp dport 67 accept" in rules
    assert "policy drop" in rules
    assert "oifname \"wg0\"" not in rules


def test_apply_standalone_without_iface(fake_run):
    fake_run["set"](["nft", "list"], (0, "table inet cloak_killswitch {}", ""))
    res = killswitch.apply(None)
    assert res["ok"] is True and res["wg_iface"] is None
    assert db.kv_get("killswitch")["wg_iface"] is None
    assert db.list_audit()[0]["action"] == "killswitch.on"
    assert db.list_audit()[0]["detail"] == "wg_iface=none"
    script = [c["input"] for c in fake_run["calls"] if c["argv"][:2] == ["nft", "-f"]][0]
    assert "oifname \"wg0\"" not in script


def test_apply_rejects_bad_iface(fake_run):
    res = killswitch.apply("wg0; rm -rf /")
    assert res["ok"] is False
    assert killswitch.apply("a" * 16)["ok"] is False
