import asyncio, json, os, sqlite3
import httpx, pytest
from cryptography.fernet import Fernet, InvalidToken
import app


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("KEYTEST_SECRET_KEY", "KEYTEST_PASSWORD", "KEYTEST_CRON", "TZ"):
        monkeypatch.delenv(name, raising=False)


# --- Task 1: storage, settings, encryption ---

def test_enc_dec_roundtrip(tmp_path):
    app.init(tmp_path)
    t = app.enc("sk-secret-123")
    assert t != "sk-secret-123" and app.dec(t) == "sk-secret-123"
    assert app.enc("") == "" and app.dec("") == ""

def test_master_key_file_fallback(tmp_path, monkeypatch):
    monkeypatch.delenv("KEYTEST_SECRET_KEY", raising=False)
    app.init(tmp_path)
    assert app.KEY_FROM_FILE and (tmp_path / "secret.key").exists()

def test_env_key_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode())
    app.init(tmp_path)
    assert not app.KEY_FROM_FILE and not (tmp_path / "secret.key").exists()

def test_wrong_master_key_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode())
    app.init(tmp_path); t = app.enc("x")
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode())
    app.init(tmp_path)
    with pytest.raises(InvalidToken): app.dec(t)

def test_blank_env_key_means_unset(tmp_path, monkeypatch):      # Review Focus 1
    monkeypatch.setenv("KEYTEST_SECRET_KEY", "")
    app.init(tmp_path)
    assert app.KEY_FROM_FILE and (tmp_path / "secret.key").exists()

def test_env_key_added_later_keeps_old_secrets(tmp_path, monkeypatch):   # Review Focus 2
    app.init(tmp_path); old = app.enc("sk-old")               # file key
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode())
    app.init(tmp_path)
    assert not app.KEY_FROM_FILE and app.dec(old) == "sk-old"

def test_mask():
    assert app.mask("") == "" and app.mask("short") == "•••"
    assert app.mask("sk-abcdefghij1234") == "sk-…1234"

def test_settings_seeded_and_secret_encrypted(tmp_path):
    app.init(tmp_path)
    assert app.get_setting("max_tokens") == "64" and app.get_setting("alert_policy") == "changes"
    app.set_setting("smtp_password", "hunter2")
    raw = sqlite3.connect(tmp_path / "keytest.db").execute(
        "select value from settings where key='smtp_password'").fetchone()[0]
    assert raw != "hunter2" and app.get_setting("smtp_password") == "hunter2"
    app.init(tmp_path)                                          # restart must not re-seed over it
    assert app.get_setting("smtp_password") == "hunter2"

def test_read_secret_after_master_key_change(tmp_path, monkeypatch):   # interrogate 6
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode())
    app.init(tmp_path); app.set_setting("smtp_password", "hunter2")
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode())
    app.init(tmp_path)
    assert app.read_secret("smtp_password") is None

def test_unknown_tz_falls_back_to_utc(tmp_path, monkeypatch):          # interrogate 10
    monkeypatch.setenv("TZ", "Eastern Standard Time")
    app.init(tmp_path)
    assert str(app.local_tz()) == "UTC" and "Eastern Standard Time" in app.TZ_ERROR
    monkeypatch.setenv("TZ", "Asia/Shanghai"); app.init(tmp_path)
    assert str(app.local_tz()) == "Asia/Shanghai" and app.TZ_ERROR is None

def test_init_aborts_running_runs(tmp_path):
    app.init(tmp_path)
    with app.db() as c:
        c.execute("insert into runs(trigger,state,started_at,total,ok_count) values('manual','running',?,0,0)", (app.now_iso(),))
    app.init(tmp_path)
    with app.db() as c:
        assert c.execute("select state from runs").fetchone()[0] == "aborted"
