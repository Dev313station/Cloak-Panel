from app import browsers, config


def test_profile_status_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROFILES_DIR", tmp_path)
    st = browsers.profile_status({"profile": "firefox.profile"})
    assert st["exists"] is False and st["valid"] is False
    assert "private-tmp" in st["missing"]


def test_profile_status_valid(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROFILES_DIR", tmp_path)
    (tmp_path / "firefox.profile").write_text("quiet\nprivate-tmp\nseccomp\n", encoding="utf-8")
    st = browsers.profile_status({"profile": "firefox.profile"})
    assert st["exists"] is True and st["valid"] is True and st["missing"] == []


def test_detect_and_preview(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROFILES_DIR", tmp_path)
    (tmp_path / "firefox.profile").write_text("quiet\nprivate-tmp\nseccomp\n", encoding="utf-8")
    monkeypatch.setattr(browsers.shutil, "which", lambda b: "/usr/bin/firefox" if b == "firefox" else ("/usr/bin/firejail" if b == "firejail" else None))
    items = browsers.detect()
    by = {b["id"]: b for b in items}
    assert by["firefox"]["installed"] is True
    assert by["mullvad"]["installed"] is False
    res = browsers.preview("firefox", firejail=True)
    assert res["ok"] is True
    assert res["argv"][0] == "firejail"
    assert res["argv"][-1] == "/usr/bin/firefox"
    assert any(a.startswith("--profile=") for a in res["argv"])
    res2 = browsers.preview("firefox", firejail=False)
    assert res2["argv"] == ["/usr/bin/firefox"]
    res3 = browsers.preview("mullvad")
    assert res3["ok"] is False and "mullvad" in res3["install_hint"]


def test_preview_unknown_browser():
    assert browsers.preview("netscape")["ok"] is False


def test_home_dir_falls_back_to_uid_1000(monkeypatch):
    monkeypatch.delenv("CP_HOME", raising=False)
    monkeypatch.setattr(config, "DESK_USER", "no-such-user-xyz")

    class Fake:
        pw_dir = "/home/fallback"

    def fake_getpwuid(uid):
        if uid == 1000:
            return Fake()
        raise KeyError(uid)

    def fake_getpwnam(name):
        raise KeyError(name)

    monkeypatch.setattr(browsers.pwd, "getpwnam", fake_getpwnam)
    monkeypatch.setattr(browsers.pwd, "getpwuid", fake_getpwuid)
    assert str(browsers.home_dir()) == "/home/fallback"
