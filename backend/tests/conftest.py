import os
import sys
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="cp-tests-"))
_DIRS = {
    "CP_LOG_DIR": _TMP / "log",
    "CP_STATE_DIR": _TMP / "state",
    "CP_CONF_DIR": _TMP / "conf",
    "CP_EVIDENCE_DIR": _TMP / "state" / "evidence",
    "CP_WG_DIR": _TMP / "wg",
    "CP_PROFILES_DIR": _TMP / "conf" / "profiles",
    "CP_SESSIONS_DIR": _TMP / "state" / "sessions",
    "CP_HOME": _TMP / "home",
}
_FILES = {
    "CP_DB_FILE": _TMP / "state" / "panel.db",
    "CP_TOKEN_FILE": _TMP / "conf" / "token",
    "CP_DNSCRYPT_TOML": _TMP / "dnscrypt-proxy.toml",
    "CP_RESOLV_CONF": _TMP / "resolv.conf",
    "CP_NFT_STATE": _TMP / "state" / "killswitch.nft",
}
for _k, _v in {**_DIRS, **_FILES}.items():
    os.environ[_k] = str(_v)
for _v in _DIRS.values():
    Path(str(_v)).mkdir(parents=True, exist_ok=True)
os.environ["CP_PANEL_UPDATE_CHECK"] = "0"
Path(os.environ["CP_CONF_DIR"]).mkdir(parents=True, exist_ok=True)
Path(os.environ["CP_TOKEN_FILE"]).write_text("test-token-123\n", encoding="utf-8")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config, db  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_db():
    db.init_db()
    with db._lock:
        con = db.connect()
        for table in ("audit", "kv", "evidence", "approval", "notification"):
            con.execute(f"DELETE FROM {table}")
        con.commit()
        con.close()
    import shutil
    for sub in ("evidence", "plans", "sessions"):
        shutil.rmtree(config.STATE_DIR / sub, ignore_errors=True)
    yield


@pytest.fixture
def token_headers():
    return {"Authorization": "Bearer test-token-123"}


@pytest.fixture
def fake_run(monkeypatch):
    """Install a programmable fake for app.exec_safe.run."""
    from app import exec_safe

    state = {"calls": [], "responses": []}

    def set_response(argv_prefix, result):
        state["responses"].append((list(argv_prefix), result))

    def runner(argv, timeout=15, input_text=None):
        state["calls"].append({"argv": list(argv), "input": input_text})
        for prefix, result in state["responses"]:
            if list(argv[:len(prefix)]) == prefix:
                return result
        return (0, "", "")

    state["set"] = set_response
    monkeypatch.setattr(exec_safe, "run", runner)
    return state
