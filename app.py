"""keytest: check which LLM API keys still work. Spec: docs/superpowers/specs/2026-12-07-keytest-design.md"""
import logging
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

log = logging.getLogger("keytest")

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH: Path = DATA_DIR / "keytest.db"
KEY_FROM_FILE = False
TZ_ERROR: str | None = None
_CIPHER: MultiFernet | None = None
_TZ: ZoneInfo = ZoneInfo("UTC")

SECRET_SETTINGS = {"alert_targets", "smtp_password"}
DEFAULT_SETTINGS = {
    "cron": "0 * * * *",  # overridden by KEYTEST_CRON at seed time
    "schedule_enabled": "1",
    "prompt_mode": "builtin",
    "prompt_provider_id": "",
    "max_tokens": "64",
    "timeout_s": "60",
    "concurrency": "10",
    "retention_days": "90",
    "alert_policy": "changes",
    "alert_targets": "[]",
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_to": "",
    "last_alert_result": "[]",
}

SCHEMA = """
create table if not exists providers(
  id integer primary key, name text unique not null, kind text not null, base_url text not null,
  api_key_enc text not null default '', model text not null default '', enabled integer not null default 1,
  last_alerted_status text, created_at text not null, updated_at text not null);
create table if not exists runs(
  id integer primary key, trigger text not null, state text not null, prompt text, prompt_source text,
  started_at text not null, finished_at text, total integer not null default 0, ok_count integer not null default 0);
create table if not exists results(
  id integer primary key, run_id integer not null, provider_id integer, provider_name text not null,
  model text, status text not null, http_status integer, latency_ms integer, input_tokens integer,
  output_tokens integer, response_text text, error_text text, created_at text not null);
create index if not exists results_provider on results(provider_id, created_at);
create table if not exists settings(key text primary key, value text not null);
"""


def env(name: str, default: str = "") -> str:
    """Env var where an empty string counts as unset (compose passes `X=` as "")."""
    return os.environ.get(name) or default


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def local_tz() -> ZoneInfo:
    return _TZ


def load_cipher(data_dir: Path) -> tuple[MultiFernet, bool]:
    key_file = data_dir / "secret.key"
    env_key = env("KEYTEST_SECRET_KEY")
    if env_key:
        try:
            keys = [Fernet(env_key.encode())]
        except ValueError:
            raise SystemExit("KEYTEST_SECRET_KEY is not a valid Fernet key")
        if key_file.exists():
            keys.append(Fernet(key_file.read_bytes().strip()))
        return MultiFernet(keys), False
    if not key_file.exists():
        key_file.write_bytes(Fernet.generate_key())
        os.chmod(key_file, 0o600)
        log.warning("KEYTEST_SECRET_KEY not set: master key stored in %s next to the DB", key_file)
    return MultiFernet([Fernet(key_file.read_bytes().strip())]), True


def _resolve_tz() -> tuple[ZoneInfo, str | None]:
    name = env("TZ", "UTC")
    try:
        return ZoneInfo(name), None
    except (ZoneInfoNotFoundError, ValueError):
        msg = f"unknown TZ '{name}', using UTC"
        log.error(msg)
        return ZoneInfo("UTC"), msg


@contextmanager
def db():
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def enc(s: str) -> str:
    return _CIPHER.encrypt(s.encode()).decode() if s else ""


def dec(s: str) -> str:
    return _CIPHER.decrypt(s.encode()).decode() if s else ""


def mask(s: str) -> str:
    if not s:
        return ""
    if len(s) < 12:
        return "•••"
    return s[:3] + "…" + s[-4:]


def get_setting(key: str) -> str:
    with db() as c:
        row = c.execute("select value from settings where key=?", (key,)).fetchone()
    value = row["value"] if row else DEFAULT_SETTINGS[key]
    return dec(value) if key in SECRET_SETTINGS else value


def set_setting(key: str, value: str) -> None:
    stored = enc(value) if key in SECRET_SETTINGS else value
    with db() as c:
        c.execute("insert into settings(key,value) values(?,?) on conflict(key) do update set value=excluded.value",
                  (key, stored))


def read_secret(key: str) -> str | None:
    try:
        return get_setting(key)
    except InvalidToken:
        return None


def init(data_dir: Path) -> None:
    global DB_PATH, KEY_FROM_FILE, TZ_ERROR, _CIPHER, _TZ
    data_dir.mkdir(parents=True, exist_ok=True)
    _CIPHER, KEY_FROM_FILE = load_cipher(data_dir)
    _TZ, TZ_ERROR = _resolve_tz()
    DB_PATH = data_dir / "keytest.db"
    with db() as c:
        c.execute("pragma journal_mode=wal")
        c.executescript(SCHEMA)
        defaults = dict(DEFAULT_SETTINGS, cron=env("KEYTEST_CRON", DEFAULT_SETTINGS["cron"]))
        for key, value in defaults.items():
            c.execute("insert or ignore into settings(key,value) values(?,?)",
                      (key, enc(value) if key in SECRET_SETTINGS else value))
        c.execute("update runs set state='aborted', finished_at=? where state='running'", (now_iso(),))


# --- failure classification (spec: "Failure classification") ---

STATUS_ORDER = ["invalid_key", "no_credit", "region_blocked", "model_not_found", "rate_limited", "provider_down", "error"]
HINTS = {
    "invalid_key": "Key rejected. Check it was copied whole, is not revoked, and belongs to this provider.",
    "no_credit": "Out of credit or quota. Top up or check the billing page.",
    "region_blocked": "The provider refuses requests from this location. Use another region or a proxy.",
    "model_not_found": "Model name wrong, or base URL wrong.",
    "rate_limited": "Rate limited. Usually clears by itself; lower concurrency if it persists.",
    "provider_down": "Provider unreachable, timed out or returned 5xx. Usually temporary.",
    "error": "Unexpected response. Read the error text.",
}


def _has(pattern: str, body: str) -> bool:
    return re.search(pattern, body, re.I) is not None


def classify(http_status: int | None, body: str = "") -> str:
    """First matching rule wins; order follows the spec table."""
    code = http_status
    if code is None:
        return "provider_down"
    if 200 <= code < 300:
        return "ok"
    if code == 402:
        return "no_credit"
    if code in (400, 403) and _has(r"insufficient_quota|insufficient.balance|credit|balance", body):
        return "no_credit"
    if code == 429 and _has(r"insufficient_quota", body):
        return "no_credit"
    if code in (400, 403) and _has(r"country|region|territory|location is not supported", body):
        return "region_blocked"
    if code in (401, 403):
        return "invalid_key"
    if code == 400 and _has(r"api.?key|unauthori[sz]ed|authentication", body):
        return "invalid_key"
    if code == 429:
        return "rate_limited"
    if code == 404:
        return "model_not_found"
    if code == 400 and _has(r'model[^"]{0,40}(not found|does not exist)|model_not_found|invalid model', body):
        return "model_not_found"
    if code >= 500:
        return "provider_down"
    return "error"
