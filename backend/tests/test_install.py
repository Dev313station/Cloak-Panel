"""Static + helper checks for the installer scripts and shipped files."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / "install"
FILES = INSTALL / "files"
PROFILES = FILES / "profiles"

from app import browsers  # noqa: E402


def _sh(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", *args], capture_output=True, text=True, check=False)


def test_shell_scripts_pass_bash_n():
    scripts = sorted(INSTALL.glob("*.sh"))
    assert scripts, "no install scripts found"
    for script in scripts:
        cp = _sh("-n", str(script))
        assert cp.returncode == 0, f"{script.name}: {cp.stderr}"


def test_patcher_compiles():
    src = (INSTALL / "patcher.py").read_text(encoding="utf-8")
    compile(src, str(INSTALL / "patcher.py"), "exec")


def test_required_install_files_exist():
    expected = [
        "install.sh",
        "lib.sh",
        "10-tools.sh",
        "70-backend.sh",
        "80-api-ui.sh",
        "85-updates-watch.sh",
        "90-verify.sh",
        "bundle.sh",
        "uninstall.sh",
        "patcher.py",
        "files/cloak-panel",
        "files/cloak-panel-api.service",
        "files/cloak-panel-updates.service",
        "files/cloak-panel-updates.timer",
        "files/cloak-panel.desktop",
        "files/profiles/firefox.profile",
        "files/profiles/mullvad-browser.profile",
        "files/profiles/tor-browser.profile",
    ]
    missing = [p for p in expected if not (INSTALL / p).is_file()]
    assert not missing, f"missing install files: {missing}"


def test_install_entrypoint_lists_every_phase_script():
    text = (INSTALL / "install.sh").read_text(encoding="utf-8")
    for phase in ("10", "70", "80", "85", "90"):
        assert list(INSTALL.glob(f"{phase}-*.sh")), f"missing phase {phase} script"
        assert phase in text


def test_profiles_match_backend_expectations():
    for spec in browsers.BROWSERS:
        path = PROFILES / spec["profile"]
        assert path.is_file(), f"missing profile for {spec['id']}: {spec['profile']}"
        lines = {ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()}
        for required in browsers.REQUIRED_PROFILE_LINES:
            assert required in lines, f"{path.name} lacks '{required}'"


def test_profiles_install_root_owned_0644():
    text = (INSTALL / "10-tools.sh").read_text(encoding="utf-8")
    assert 'install -m 0644 "$src" "$CONF_DIR/profiles/${name}.profile"' in text


def test_patcher_token_format_and_uniqueness():
    one = subprocess.run([sys.executable, str(INSTALL / "patcher.py"), "token"],
                         capture_output=True, text=True, check=True).stdout.strip()
    two = subprocess.run([sys.executable, str(INSTALL / "patcher.py"), "token"],
                         capture_output=True, text=True, check=True).stdout.strip()
    for tok in (one, two):
        assert tok.startswith("cp-")
        assert len(tok) >= 30
    assert one != two


def test_patcher_proxychains_rewrites_to_tor(tmp_path):
    conf = tmp_path / "proxychains4.conf"
    original = (
        "# sample\n"
        "dynamic_chain\n"
        "#proxy_dns\n"
        "tcp_read_time_out 15000\n"
        "\n"
        "[ProxyList]\n"
        "socks4 127.0.0.1 9050\n"
        "http 10.0.0.1 8080\n"
    )
    conf.write_text(original, encoding="utf-8")
    cp = subprocess.run([sys.executable, str(INSTALL / "patcher.py"), "proxychains", str(conf)],
                        capture_output=True, text=True, check=False)
    assert cp.returncode == 0, cp.stderr
    text = conf.read_text(encoding="utf-8")
    assert "socks5 127.0.0.1 9050" in text
    assert "http 10.0.0.1 8080" not in text
    assert "socks4 127.0.0.1 9050" not in text
    assert "proxy_dns" in text.splitlines()
    assert "dynamic_chain" in text
    assert "strict_chain" not in text
    assert "tcp_read_time_out 15000" in text
    backup = tmp_path / "proxychains4.conf.cp-orig"
    assert backup.read_text(encoding="utf-8") == original

    # second run keeps the original backup and adds nothing twice
    subprocess.run([sys.executable, str(INSTALL / "patcher.py"), "proxychains", str(conf)],
                   capture_output=True, text=True, check=True)
    again = conf.read_text(encoding="utf-8")
    assert again.count("socks5 127.0.0.1 9050") == 1
    assert backup.read_text(encoding="utf-8") == original


def test_patcher_proxychains_adds_chain_when_missing(tmp_path):
    conf = tmp_path / "proxychains.conf"
    conf.write_text("# nothing set\n\n[ProxyList]\n\n", encoding="utf-8")
    subprocess.run([sys.executable, str(INSTALL / "patcher.py"), "proxychains", str(conf)],
                   capture_output=True, text=True, check=True)
    lines = conf.read_text(encoding="utf-8").splitlines()
    assert "strict_chain" in lines
    assert "proxy_dns" in lines
    assert "socks5 127.0.0.1 9050" in lines


def test_api_service_unit_contract():
    unit = (FILES / "cloak-panel-api.service").read_text(encoding="utf-8")
    assert "WorkingDirectory=/opt/cloak-panel/backend" in unit
    assert "app.main:app --host 127.0.0.1 --port 8788" in unit
    assert "EnvironmentFile=-/etc/cloak-panel/api.env" in unit
    assert "Restart=always" in unit
    # host-state management must not be sandboxed away
    for forbidden in ("ProtectSystem=strict", "ProtectHome=read-only", "PrivateTmp=yes"):
        assert forbidden not in unit


def test_updates_units_contract():
    svc = (FILES / "cloak-panel-updates.service").read_text(encoding="utf-8")
    timer = (FILES / "cloak-panel-updates.timer").read_text(encoding="utf-8")
    assert "-m app.updates" in svc
    assert "Type=oneshot" in svc
    assert "ReadWritePaths=/var/lib/cloak-panel" in svc
    assert "OnCalendar=" in timer
    assert "Persistent=true" in timer


def test_desktop_entry_contract():
    desktop = (FILES / "cloak-panel.desktop").read_text(encoding="utf-8")
    assert "Exec=/usr/local/bin/cloak-panel open" in desktop
    assert "Name[ar]=لوحة الإخفاء والأثر" in desktop
    assert "Terminal=false" in desktop


def test_cli_help_and_unknown_command():
    cp = _sh(str(FILES / "cloak-panel"), "--help")
    assert cp.returncode == 0
    for word in ("cloak-panel open", "cloak-panel status", "cloak-panel update-check"):
        assert word in cp.stdout
    bad = _sh(str(FILES / "cloak-panel"), "nope-not-a-command")
    assert bad.returncode == 2


def test_cli_uses_panel_port_and_token_path():
    cli = (FILES / "cloak-panel").read_text(encoding="utf-8")
    assert "http://127.0.0.1:8788" in cli
    assert "/etc/cloak-panel/token" in cli
    assert "cloak-panel-api" in cli


def test_verify_is_read_only_on_sensitive_endpoints():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    for forbidden in ("/api/dns/enable", "/api/dns/disable", "/api/anonsurf/",
                      "/api/wireguard/", "killswitch/on", "killswitch/off",
                      "/api/mac/", "/api/session/start", "/api/session/stop",
                      "/api/trace/reset-swap", "/api/trace/fstrim", "/api/trace/clipboard",
                      "/api/updates/refresh", "/api/services/cloak-panel-api/stop"):
        assert forbidden not in text, f"verify must stay read-only: {forbidden}"


def test_verify_checks_the_human_approval_gate():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    assert "CLEAN-SYSTEM-LOGS" in text
    assert "/api/trace/approve" in text
    assert "trace run without categories rejected (422)" in text


def test_uninstall_targets_all_units_and_keeps_state_by_default():
    text = (INSTALL / "uninstall.sh").read_text(encoding="utf-8")
    for unit in ("cloak-panel-api", "cloak-panel-updates.timer", "cloak-panel-updates.service"):
        assert unit in text
    assert "PURGE_STATE" in text
    assert "cp-orig" in text


def test_minimal_privilege_in_backend_copy():
    """Phase 70 must not copy the test suite or venv into /opt."""
    text = (INSTALL / "70-backend.sh").read_text(encoding="utf-8")
    assert 'cp -a "$REPO_DIR/backend/app" "$OPT_DIR/backend/app"' in text
    assert "backend/tests" not in text
    assert "chmod 0600" in text


def test_lib_paths_match_runtime_defaults():
    lib = (INSTALL / "lib.sh").read_text(encoding="utf-8")
    for literal in ('LOG_DIR="/var/log/cloak-panel"', 'STATE_DIR="/var/lib/cloak-panel"',
                    'CONF_DIR="/etc/cloak-panel"', 'OPT_DIR="/opt/cloak-panel"'):
        assert literal in lib


@pytest.mark.parametrize("script", ["10-tools.sh", "70-backend.sh", "80-api-ui.sh",
                                    "85-updates-watch.sh", "90-verify.sh"])
def test_phase_scripts_are_root_guarded(script):
    text = (INSTALL / script).read_text(encoding="utf-8")
    assert "need_root" in text
    assert '. "$(dirname "$0")/lib.sh"' in text
