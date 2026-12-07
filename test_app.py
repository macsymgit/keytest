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


# --- Task 2: failure classifier ---

CASES = [  # (http_status, body, expected) — bodies modeled on documented provider formats
    (200, "", "ok"),
    (401, '{"error":{"message":"Incorrect API key provided: sk-ab***yz.","code":"invalid_api_key"}}', "invalid_key"),
    (429, '{"error":{"message":"You exceeded your current quota, please check your plan and billing details.","type":"insufficient_quota","code":"insufficient_quota"}}', "no_credit"),
    (429, '{"error":{"message":"Rate limit reached for gpt-4o on tokens per min (TPM)","code":"rate_limit_exceeded"}}', "rate_limited"),
    (429, '[{"error":{"code":429,"message":"You exceeded your current quota, please check your plan and billing details.","status":"RESOURCE_EXHAUSTED"}}]', "rate_limited"),
    (400, '[{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT"}}]', "invalid_key"),
    (400, '{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API."}}', "no_credit"),
    (402, '{"error":{"message":"Insufficient Balance"}}', "no_credit"),
    (403, '{"error":{"code":"unsupported_country_region_territory","message":"Country, region, or territory not supported"}}', "region_blocked"),
    (403, '{"error":{"message":"You have insufficient permissions for this operation."}}', "invalid_key"),
    (404, "", "model_not_found"),
    (400, '{"error":{"message":"The model `gpt-9` does not exist","type":"invalid_request_error","code":"model_not_found"}}', "model_not_found"),
    (500, "", "provider_down"), (529, "overloaded", "provider_down"),
    (None, "", "provider_down"),
    (418, "", "error"),
    # interrogate 7: full OpenAI envelopes carry "type":"invalid_request_error"; must not read as model_not_found
    (400, '{"error": {"message": "This model\'s maximum context length is 16385 tokens. However, your messages resulted in 20000 tokens. Please reduce the length of the messages.", "type": "invalid_request_error", "param": "messages", "code": "context_length_exceeded"}}', "error"),
    (400, '{"error": {"message": "max_tokens is too large: 100000. This model supports at most 16384 completion tokens, whereas you provided 100000.", "type": "invalid_request_error", "param": "max_tokens", "code": "invalid_value"}}', "error"),
    (400, '{"error": {"message": "Unsupported value: \'temperature\' does not support 0.7 with this model. Only the default (1) value is supported.", "type": "invalid_request_error", "param": "temperature", "code": "unsupported_value"}}', "error"),
    (400, '[{"error":{"code":400,"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}]', "region_blocked"),
    (429, '{"error":{"message":"Rate limit exceeded: free-models-per-day. Add 10 credits to unlock 1000 free model requests per day","code":429}}', "rate_limited"),
]

@pytest.mark.parametrize("code,body,want", CASES)
def test_classify(code, body, want):
    assert app.classify(code, body) == want

def test_every_failure_status_has_hint():
    assert set(app.HINTS) == set(app.STATUS_ORDER)
