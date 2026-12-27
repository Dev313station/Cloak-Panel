from app import i18n, version


def test_version_metadata():
    assert version.VERSION == "1.0.0"
    assert version.REPO_SLUG == "Dev313station/Cloak-Panel"
    assert version.REPO_URL.endswith("Dev313station/Cloak-Panel")


def test_normalize_lang():
    assert i18n.normalize_lang(None) == "ar"
    assert i18n.normalize_lang("") == "ar"
    assert i18n.normalize_lang("en-US,en;q=0.9") == "en"
    assert i18n.normalize_lang("fr-FR,ar;q=0.8") == "ar"
    assert i18n.normalize_lang("de") == "ar"
