import json
from pathlib import Path

from app import config, updates, version


def test_parse_apt_upgradable():
    text = (
        "WARNING: apt does not have a stable CLI interface.\n"
        "tor/parrot 0.4.9.18-1~bpo13+1 amd64 [upgradable from: 0.4.9.15-0+deb13u1]\n"
        "firejail/parrot-security 0.9.74-2 amd64 [upgradable from: 0.9.74-1]\n"
        "garbage line\n"
    )
    parsed = updates.parse_apt_upgradable(text)
    assert len(parsed) == 2
    assert parsed[0]["package"] == "tor"
    assert parsed[0]["installed"] == "0.4.9.15-0+deb13u1"
    assert parsed[1]["security"] is True


def test_installed_versions():
    def fake_run(cmd, timeout=30):
        return 0, "wireguard-tools\t1.0.20210914-3\nother\t1.0\n", ""
    versions = updates.installed_versions(fake_run)
    assert versions == {"wireguard-tools": "1.0.20210914-3"}


def test_panel_latest_compare():
    def fake_run(cmd, timeout=30):
        return 0, json.dumps({"tag_name": "v1.2.0", "html_url": "https://x/releases/tag/v1.2.0"}), ""
    latest = updates.panel_latest(fake_run)
    assert latest["latest"] == "1.2.0"
    assert latest["update_available"] is True


def test_panel_latest_same_version():
    def fake_run(cmd, timeout=30):
        return 0, json.dumps({"tag_name": "v" + version.VERSION}), ""
    assert updates.panel_latest(fake_run)["update_available"] is False


def test_panel_latest_network_error():
    assert updates.panel_latest(lambda cmd, timeout=30: (28, "", "timeout")) is None


def test_run_check_writes_state(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_DIR", tmp_path)
    monkeypatch.setenv("CP_PANEL_UPDATE_CHECK", "0")

    def fake_run(cmd, timeout=30):
        if cmd[0] == "dpkg-query":
            return 0, "tor\t0.4.9.15\nanonsurf\t6.0.1\n", ""
        if cmd[0] == "apt":
            return 0, "tor/parrot 0.4.9.18 amd64 [upgradable from: 0.4.9.15]\n", ""
        return 0, "", ""

    state = updates.run_check(fake_run)
    assert state["upgradable_count"] == 1
    assert state["panel"]["current"] == version.VERSION
    assert state["panel"]["checked"] is False
    saved = json.loads((tmp_path / "updates.json").read_text(encoding="utf-8"))
    assert saved["upgradable_count"] == 1
    tools = {t["package"]: t for t in saved["tools"]}
    assert tools["tor"]["upgradable"] is True
    assert tools["wireguard-tools"]["installed"] is None


def test_current_state_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_DIR", tmp_path / "empty")
    st = updates.current_state()
    assert st["checked_at"] is None
    assert st["panel"]["current"] == version.VERSION
    assert st["upgradable_count"] == 0
    assert any(t["package"] == "wireguard-tools" for t in st["tools"])


def test_every_tracked_package_is_installed_or_present_in_phase_10():
    """The update watch and the installer package list must not drift apart."""
    script = (Path(__file__).resolve().parents[2] / "install" / "10-tools.sh").read_text(encoding="utf-8")
    for pkg in updates.TOOL_PACKAGES:
        assert pkg in script, f"{pkg} is tracked by updates.py but phase 10 never installs it"
    for pkg in ("nftables", "libimage-exiftool-perl", "network-manager"):
        assert pkg in updates.TOOL_PACKAGES
