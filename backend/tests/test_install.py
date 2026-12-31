"""Static + helper checks for the installer scripts and shipped files."""
from __future__ import annotations

import os
import stat
import subprocess
import sys
import tarfile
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
        "files/cloak-panel-notify.service",
        "files/cloak-panel-notify.timer",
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
    assert "for n in 10 70 80 85 90" in text
    assert "--phase" in text
    assert "missing value for --phase" in text


def test_lib_does_not_force_set_e():
    """90-verify and uninstall need `set -uo pipefail` without -e."""
    lib = (INSTALL / "lib.sh").read_text(encoding="utf-8")
    active = [ln for ln in lib.splitlines() if ln.strip().startswith("set ")]
    assert active == ["set -uo pipefail"]
    for script in ("10-tools.sh", "70-backend.sh", "80-api-ui.sh", "85-updates-watch.sh",
                   "install.sh"):
        head = (INSTALL / script).read_text(encoding="utf-8").splitlines()[:8]
        assert any(ln.strip() == "set -euo pipefail" for ln in head), script
    for script in ("90-verify.sh", "uninstall.sh"):
        head = (INSTALL / script).read_text(encoding="utf-8").splitlines()[:8]
        assert any(ln.strip() == "set -uo pipefail" for ln in head), script
        assert not any(ln.strip() == "set -euo pipefail" for ln in head), script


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
    os.chmod(conf, 0o640)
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
    assert stat.S_IMODE(conf.stat().st_mode) == 0o640
    backup = tmp_path / "proxychains4.conf.cp-orig"
    assert backup.read_text(encoding="utf-8") == original

    # second run keeps the original backup and adds nothing twice
    subprocess.run([sys.executable, str(INSTALL / "patcher.py"), "proxychains", str(conf)],
                   capture_output=True, text=True, check=True)
    again = conf.read_text(encoding="utf-8")
    assert again.count("socks5 127.0.0.1 9050") == 1
    assert backup.read_text(encoding="utf-8") == original


def test_patcher_proxychains_follows_symlink(tmp_path):
    real = tmp_path / "real.conf"
    real.write_text("[ProxyList]\n\n", encoding="utf-8")
    link = tmp_path / "link.conf"
    link.symlink_to(real)
    subprocess.run([sys.executable, str(INSTALL / "patcher.py"), "proxychains", str(link)],
                   capture_output=True, text=True, check=True)
    assert link.is_symlink()
    assert "socks5 127.0.0.1 9050" in real.read_text(encoding="utf-8")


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
    assert "WorkingDirectory=/opt/cloak-panel/backend" in svc
    assert "-m app.updates" in svc
    assert "Type=oneshot" in svc
    assert "EnvironmentFile=-/etc/cloak-panel/api.env" in svc
    assert "ReadWritePaths=/var/lib/cloak-panel" in svc
    assert "OnCalendar=" in timer
    assert "Persistent=true" in timer


def test_notify_units_contract():
    svc = (FILES / "cloak-panel-notify.service").read_text(encoding="utf-8")
    timer = (FILES / "cloak-panel-notify.timer").read_text(encoding="utf-8")
    assert "WorkingDirectory=/opt/cloak-panel/backend" in svc
    assert "-m app.notify" in svc
    assert "Type=oneshot" in svc
    assert "EnvironmentFile=-/etc/cloak-panel/api.env" in svc
    assert "ReadWritePaths=/var/lib/cloak-panel" in svc
    assert "NoNewPrivileges=yes" in svc
    assert "OnBootSec=45s" in timer
    assert "OnUnitActiveSec=60s" in timer
    assert "WantedBy=timers.target" in timer
    p85 = (INSTALL / "85-updates-watch.sh").read_text(encoding="utf-8")
    assert "systemctl enable --now cloak-panel-notify.timer" in p85
    assert "app/notify.py" in p85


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


def test_cli_stop_expects_unit_to_be_inactive():
    cli = (FILES / "cloak-panel").read_text(encoding="utf-8")
    assert 'if [ "$cmd" = "stop" ]; then' in cli
    assert 'systemctl is-active --quiet "$u" && rc=1' in cli
    # update-check must propagate the systemctl exit code
    assert 'rc=$?' in cli and 'exit "$rc"' in cli


def test_verify_is_read_only_on_sensitive_endpoints():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    for forbidden in ("/api/dns/enable", "/api/dns/disable", "/api/anonymity/",
                      "/api/anonsurf/", "/api/wireguard/", "killswitch",
                      "/api/mac/", "/api/session/", "/api/trace/plan",
                      "/api/trace/reset-swap", "/api/trace/fstrim", "/api/trace/clipboard",
                      "/api/updates/refresh", "/api/services/", "/api/opsec/online"):
        assert forbidden not in text, f"verify must stay read-only: {forbidden}"


def test_verify_post_probes_are_only_the_rejected_trace_calls():
    lines = (INSTALL / "90-verify.sh").read_text(encoding="utf-8").splitlines()
    posts = [ln for ln in lines if "-X POST" in ln or "/api/trace/run" in ln or "/api/trace/approve" in ln]
    assert any("/api/trace/run" in ln and "422" in ln for ln in lines)
    assert any("/api/trace/approve" in ln and "422" in ln for ln in lines)
    # only the two helper lines may mention -X POST
    direct_posts = [ln for ln in lines if "-X POST" in ln]
    assert len(direct_posts) == 1  # inside post_reject()


def test_verify_checks_the_human_approval_gate():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    assert "CLEAN-SYSTEM-LOGS" in text
    assert "trace approve without a plan rejected (422)" in text
    assert "trace run without a plan rejected (422)" in text


def test_verify_has_no_eval_and_bounded_curl():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    assert "eval " not in text
    assert "AUTH_OK" not in text
    assert "[[ \"$TOK\" =~ ^[A-Za-z0-9_-]{20,}$ ]]" in text
    curl_lines = [ln for ln in text.splitlines() if "curl " in ln]
    assert curl_lines
    for ln in curl_lines:
        assert " -m " in ln, f"curl without timeout: {ln.strip()}"


def test_verify_skips_parrot_only_tools():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    assert 'warnf "tool present: anonsurf (Parrot only)" command -v anonsurf' in text
    assert "SKIP" in text


def test_verify_checks_advisor_and_notifications_read_only():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    assert 'expect "advisor API with token (200)" 200 code_auth /api/advisor' in text
    assert 'expect "notifications API with token (200)" 200 code_auth /api/notifications' in text
    assert "timer active: cloak-panel-notify.timer" in text
    assert "/api/notifications/read" not in text


def test_verify_checks_compatibility_read_only():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    assert 'expect "compatibility API requires token (401)" 401 code_noauth /api/compatibility' in text
    assert 'expect "compatibility API with token (200)" 200 code_auth /api/compatibility' in text
    assert 'has "compatibility API returns layers" \'"layers"\' api_get /api/compatibility' in text
    assert "/api/compatibility/" not in text


def test_verify_checks_ownership_and_modes():
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    assert 'okf "state dir mode 700" mode_is "$STATE_DIR" 700' in text
    assert 'okf "/opt/cloak-panel root-owned and not group/other writable" opt_owned' in text


def test_verify_opt_owned_ignores_symlinks(tmp_path):
    """venv symlinks (bin/python, lib64) have lstat mode 0777 and are not a bug."""
    text = (INSTALL / "90-verify.sh").read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if "-perm /022" in ln)
    assert "! -type l" in line

    root = tmp_path / "opt"
    root.mkdir()
    os.chmod(root, 0o755)  # the check is about the tree, not the test umask
    regular = root / "file"
    regular.write_text("x", encoding="utf-8")
    os.chmod(regular, 0o644)
    (root / "link").symlink_to("file")

    def offenders(path: Path) -> str:
        cp = subprocess.run(
            ["find", str(path), "-perm", "/022", "!", "-type", "l", "-print", "-quit"],
            capture_output=True, text=True, check=False,
        )
        assert cp.returncode == 0, cp.stderr
        return cp.stdout.strip()

    assert offenders(root) == ""
    os.chmod(regular, 0o664)
    assert offenders(root) == str(regular)


def test_deploy_ownership_and_token_handling():
    p70 = (INSTALL / "70-backend.sh").read_text(encoding="utf-8")
    p80 = (INSTALL / "80-api-ui.sh").read_text(encoding="utf-8")
    lib = (INSTALL / "lib.sh").read_text(encoding="utf-8")
    assert 'chown -R root:root "$OPT_DIR"' in p70
    assert 'chmod -R go-w "$OPT_DIR"' in p70
    assert 'chown -R root:root "$OPT_DIR/frontend"' in p80
    assert 'chmod -R go-w "$OPT_DIR/frontend"' in p80
    # the token must never be written with default umask directly into /etc
    assert '> "$CONF_DIR/token"' not in p70
    assert "umask 077" in p70
    assert 'install -m 0600 -o root -g root "$TOKEN_TMP" "$CONF_DIR/token"' in p70
    assert 'install -d -m 0700 "$STATE_DIR"' in lib
    assert 'chmod 0700 "$STATE_DIR"' in lib


def test_phase_80_desktop_dirs_are_chowned():
    text = (INSTALL / "80-api-ui.sh").read_text(encoding="utf-8")
    assert 'chown "$DESK_USER:" "$d"' in text
    assert "cannot determine the desktop user" in text
    assert "api.env" in text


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
    assert 'MANIFEST_DIR="${STATE_DIR}/manifests"' in lib
    assert "API_PORT=\"8788\"" in lib
    assert 'API_PORT="${API_PORT' not in lib


def test_uninstall_targets_all_units_and_keeps_state_by_default():
    text = (INSTALL / "uninstall.sh").read_text(encoding="utf-8")
    for unit in ("cloak-panel-api", "cloak-panel-updates.timer", "cloak-panel-updates.service",
                 "cloak-panel-notify.timer", "cloak-panel-notify.service"):
        assert unit in text
    assert "PURGE_STATE" in text
    assert "cp-orig" in text
    assert "umount" in text
    assert "systemctl daemon-reload || true" in text


def test_bundle_contains_installer_and_built_ui(tmp_path):
    cp = _sh(str(INSTALL / "bundle.sh"), str(tmp_path))
    assert cp.returncode == 0, cp.stderr
    tarballs = list(tmp_path.glob("cloak-panel-*.tar.gz"))
    assert len(tarballs) == 1
    assert (tmp_path / (tarballs[0].name + ".sha256")).is_file()
    with tarfile.open(tarballs[0]) as tf:
        names = tf.getnames()
    root = names[0].split("/")[0]
    for rel in ("install/install.sh", "install/lib.sh", "install/90-verify.sh",
                "install/patcher.py", "install/files/cloak-panel",
                "install/files/cloak-panel-api.service",
                "install/files/cloak-panel-updates.service",
                "install/files/cloak-panel-updates.timer",
                "install/files/cloak-panel-notify.service",
                "install/files/cloak-panel-notify.timer",
                "install/files/cloak-panel.desktop",
                "install/files/profiles/firefox.profile",
                "install/files/profiles/mullvad-browser.profile",
                "install/files/profiles/tor-browser.profile",
                "frontend/dist/index.html", "backend/app/main.py",
                "backend/requirements.txt", "Makefile",
                ".github/workflows/ci.yml", "README.ar.md", "SECURITY.md"):
        assert f"{root}/{rel}" in names, f"bundle missing {rel}"
    assert not any("node_modules" in n or "/.venv/" in n or "__pycache__" in n for n in names)


@pytest.mark.parametrize("script", ["10-tools.sh", "70-backend.sh", "80-api-ui.sh",
                                    "85-updates-watch.sh", "90-verify.sh"])
def test_phase_scripts_are_root_guarded(script):
    text = (INSTALL / script).read_text(encoding="utf-8")
    assert "need_root" in text
    assert '. "$(dirname "$0")/lib.sh"' in text
