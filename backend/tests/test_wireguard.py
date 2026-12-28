import json

from app import config, db, wireguard

CONF = """[Interface]
PrivateKey = SECRETPRIVATEKEY123=
Address = 10.77.0.2/32, fd00::2/128
DNS = 10.77.0.1
ListenPort = 51820

[Peer]
PublicKey = PEERPUBKEY456=
PresharedKey = PRESHARED789=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = se.example.net:51820
PersistentKeepalive = 25
"""


def test_parse_config_never_exposes_secrets():
    meta = wireguard.parse_config(CONF)
    blob = json.dumps(meta)
    assert "SECRETPRIVATEKEY" not in blob
    assert "PRESHARED789" not in blob
    assert meta["private_key_present"] is True
    assert meta["peers"][0]["preshared_key_present"] is True
    assert meta["endpoints"] == ["se.example.net:51820"]
    assert meta["full_tunnel"] is True
    assert meta["dns"] == ["10.77.0.1"]


def test_list_configs_skips_bad_names_and_reports_active(fake_run, tmp_path, monkeypatch):
    (config.WG_DIR / "wg0.conf").write_text(CONF, encoding="utf-8")
    (config.WG_DIR / "bad name.conf").write_text(CONF, encoding="utf-8")
    fake_run["set"](["wg", "show", "all", "dump"], (0, "wg0\tPRIV\tPUB\t51820\toff\n", ""))
    items = wireguard.list_configs()
    assert [c["name"] for c in items] == ["wg0"]
    assert items[0]["active"] is True
    assert "PRIV" not in json.dumps(items)


def test_status_parse_dump_hides_private_key(fake_run):
    dump = (
        "wg0\tSUPERPRIVATEKEY=\tPUBKEY\t51820\toff\n"
        "wg0\tPEERPUB\t(none)\t1.2.3.4:51820\t0.0.0.0/0\t{hs}\t100\t200\t25\n"
    )
    import time
    hs = int(time.time()) - 30
    fake_run["set"](["wg", "show", "all", "dump"], (0, dump.format(hs=hs), ""))
    st = wireguard.status()
    assert st["available"] is True
    assert st["active"] is True
    iface = st["interfaces"][0]
    assert iface["name"] == "wg0"
    assert iface["peers"][0]["endpoint"] == "1.2.3.4:51820"
    assert iface["full_tunnel"] is True
    assert iface["handshake_fresh"] is True
    assert "SUPERPRIVATEKEY" not in json.dumps(st)


def test_status_unavailable(fake_run):
    fake_run["set"](["wg", "show"], (127, "", "wg: not found"))
    st = wireguard.status()
    assert st["available"] is False and st["active"] is False


def test_up_conflict_with_anonsurf(fake_run, monkeypatch):
    (config.WG_DIR / "wg0.conf").write_text(CONF, encoding="utf-8")
    monkeypatch.setattr(wireguard, "_anonsurf_active", lambda: True)
    res = wireguard.up("wg0")
    assert res["ok"] is False and res["conflict"] == "anonsurf"
    assert not any(c["argv"][:2] == ["wg-quick", "up"] for c in fake_run["calls"])


def test_up_with_killswitch_and_rollback(fake_run):
    (config.WG_DIR / "wg0.conf").write_text(CONF, encoding="utf-8")
    res = wireguard.up("wg0", use_killswitch=True)
    assert res["ok"] is True
    assert db.list_audit()[0]["action"] == "wireguard.up"
    calls = [c["argv"] for c in fake_run["calls"]]
    assert ["wg-quick", "up", "wg0"] in calls
    assert any(a[:2] == ["nft", "-f"] for a in calls)
    # failure path: nft fails -> wg-quick down called
    fake_run["calls"].clear()
    fake_run["responses"] = []
    fake_run["set"](["nft", "-f"], (1, "", "nft error"))
    res2 = wireguard.up("wg0", use_killswitch=True)
    assert res2["ok"] is False
    assert ["wg-quick", "down", "wg0"] in [c["argv"] for c in fake_run["calls"]]


def test_up_missing_config_and_bad_name(fake_run):
    assert wireguard.up("nope")["ok"] is False
    assert wireguard.up("bad;name")["ok"] is False


def test_down_keeps_killswitch_fail_closed(fake_run):
    db.kv_set("killswitch", {"wg_iface": "wg0"})
    res = wireguard.down("wg0")
    assert res["ok"] is True
    assert db.kv_get("killswitch") == {"wg_iface": "wg0"}
    assert not any(c["argv"][:2] == ["nft", "delete"] for c in fake_run["calls"])
    assert db.list_audit()[0]["action"] == "wireguard.down"
