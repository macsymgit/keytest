"""keytest: check which LLM API keys still work."""
import asyncio
import base64
import binascii
import json
import logging
import os
import random
import re
import secrets
import sys
import smtplib
import sqlite3
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import asdict, dataclass
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
from croniter import croniter
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

log = logging.getLogger("keytest")

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH: Path = DATA_DIR / "keytest.db"
KEY_FROM_FILE = False
TZ_ERROR: str | None = None
CRON_ERROR: str | None = None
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
    "jitter_min_s": "1",  # random pause before each provider call in a full run
    "jitter_max_s": "5",
    "retention_days": "15",
    "alert_policy": "changes",
    "alert_targets": "",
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
  last_alerted_status text, created_at text not null, updated_at text not null,
  max_tokens integer, reasoning_effort text, comments text not null default '', stream integer not null default 0);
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
    global DB_PATH, KEY_FROM_FILE, TZ_ERROR, CRON_ERROR, _CIPHER, _TZ
    data_dir.mkdir(parents=True, exist_ok=True)
    _CIPHER, KEY_FROM_FILE = load_cipher(data_dir)
    _TZ, TZ_ERROR = _resolve_tz()
    DB_PATH = data_dir / "keytest.db"
    with db() as c:
        c.execute("pragma journal_mode=wal")
        c.executescript(SCHEMA)
        have = {r[1] for r in c.execute("pragma table_info(providers)")}
        for col, typ in (("max_tokens", "integer"), ("reasoning_effort", "text"), ("comments", "text not null default ''"),
                         ("stream", "integer not null default 0")):  # columns added after release
            if col not in have:
                c.execute(f"alter table providers add column {col} {typ}")
        cron, CRON_ERROR = env("KEYTEST_CRON", DEFAULT_SETTINGS["cron"]), None
        try:
            validate_cron(cron)
        except ValueError as e:
            CRON_ERROR = f"KEYTEST_CRON ignored ({e}); using {DEFAULT_SETTINGS['cron']!r}. Fix it in .env or in Settings."
            log.warning(CRON_ERROR)
            cron = DEFAULT_SETTINGS["cron"]
        defaults = dict(DEFAULT_SETTINGS, cron=cron)
        for key, value in defaults.items():
            c.execute("insert or ignore into settings(key,value) values(?,?)",
                      (key, enc(value) if key in SECRET_SETTINGS else value))
        c.execute("update runs set state='aborted', finished_at=? where state='running'", (now_iso(),))


# --- failure classification ---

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
    """First matching rule wins; order matters."""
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
    if code == 404 and _has(r"unsupported_endpoint|only supports", body):
        return "error"  # a relay that serves only some API shapes; the model is fine
    if code == 404:
        return "model_not_found"
    if code == 400 and _has(r'model[^"]{0,40}(not found|does not exist)|model_not_found|invalid model', body):
        return "model_not_found"
    if code >= 500:
        return "provider_down"
    return "error"


# --- provider adapters ---

PRESETS = [
    {"name": "OpenAI", "kind": "openai", "base_url": "https://api.openai.com/v1"},
    {"name": "Anthropic", "kind": "anthropic", "base_url": "https://api.anthropic.com/v1"},
    {"name": "Gemini", "kind": "openai", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai"},
    {"name": "OpenRouter", "kind": "openai", "base_url": "https://openrouter.ai/api/v1"},
    {"name": "Groq", "kind": "openai", "base_url": "https://api.groq.com/openai/v1"},
    {"name": "DeepSeek", "kind": "openai", "base_url": "https://api.deepseek.com/v1"},
    {"name": "Mistral", "kind": "openai", "base_url": "https://api.mistral.ai/v1"},
    {"name": "Together", "kind": "openai", "base_url": "https://api.together.xyz/v1"},
    {"name": "xAI", "kind": "openai", "base_url": "https://api.x.ai/v1"},
    {"name": "Ollama", "kind": "openai", "base_url": "http://host.docker.internal:11434/v1"},
]
ANTHROPIC_VERSION = "2023-06-01"
HTTP_TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests swap in httpx.MockTransport


@dataclass
class CallResult:
    status: str
    http_status: int | None
    text: str
    input_tokens: int | None
    output_tokens: int | None
    latency_ms: int
    error: str
    streamed: bool = False  # the provider refused a plain request and a streaming retry worked

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def new_client(timeout_s: float) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout_s, transport=HTTP_TRANSPORT)


def scrub(text: str, key: str) -> str:
    if key:
        text = text.replace(key, mask(key))
    return text[:500]


def _headers(p: dict) -> dict:
    key = p["api_key"]
    if p["kind"] == "anthropic":
        h = {"anthropic-version": ANTHROPIC_VERSION}
        if key:
            h["x-api-key"] = key
        return h
    return {"Authorization": f"Bearer {key}"} if key else {}


def _parse_ok(kind: str, data: dict) -> tuple[str, int | None, int | None]:
    usage = data.get("usage") or {}
    if kind == "anthropic":
        text = "".join(b.get("text", "") for b in data.get("content") or [] if b.get("type") == "text")
        return text, usage.get("input_tokens"), usage.get("output_tokens")
    if kind == "openai-responses":
        text = "".join(c.get("text", "") for item in data.get("output") or [] if item.get("type") == "message"
                       for c in item.get("content") or [] if c.get("type") == "output_text")
        return text, usage.get("input_tokens"), usage.get("output_tokens")
    choices = data.get("choices") or [{}]
    text = (choices[0].get("message") or {}).get("content") or ""
    return text, usage.get("prompt_tokens"), usage.get("completion_tokens")


def _from_sse(kind: str, raw: str) -> dict:
    """Rebuild the non-streaming response body from a server-sent event stream."""
    events = [json.loads(d) for line in raw.splitlines()
              if line.startswith("data:") and (d := line[5:].strip()) and d != "[DONE]"]
    if kind == "openai-responses":  # completed, incomplete and failed events all carry the whole response
        return next(e["response"] for e in reversed(events) if isinstance(e.get("response"), dict))
    if kind == "anthropic":
        text, usage = "", {}
        for e in events:
            if e.get("type") == "message_start":
                usage |= e["message"].get("usage") or {}
            elif e.get("type") == "content_block_delta":
                text += e["delta"].get("text", "")
            elif e.get("type") == "message_delta":
                usage |= e.get("usage") or {}
        return {"content": [{"type": "text", "text": text}], "usage": usage}
    text = "".join(((e.get("choices") or [{}])[0].get("delta") or {}).get("content") or "" for e in events)
    usage = next((e["usage"] for e in reversed(events) if e.get("usage")), {})
    return {"choices": [{"message": {"content": text}}], "usage": usage}


async def call_provider(p: dict, prompt: str, max_tokens: int, timeout_s: float) -> CallResult:
    base, key, kind = p["base_url"].rstrip("/"), p["api_key"], p["kind"]
    messages = [{"role": "user", "content": prompt}]
    if kind == "anthropic":
        url, body = f"{base}/messages", {"model": p["model"], "max_tokens": max_tokens, "messages": messages}
    elif kind == "openai-responses":  # the Responses API rejects max_output_tokens below 16
        url, body = f"{base}/responses", {"model": p["model"], "input": prompt, "max_output_tokens": max(16, max_tokens)}
    else:
        url, body = f"{base}/chat/completions", {"model": p["model"], "max_tokens": max_tokens, "messages": messages}
    if p.get("stream"):
        body["stream"] = True
    if effort := p.get("reasoning_effort"):  # the Anthropic Messages API has no such field
        if kind == "openai":
            body["reasoning_effort"] = effort
        elif kind == "openai-responses":
            body["reasoning"] = {"effort": effort}
    start = time.perf_counter()
    try:
        async with new_client(timeout_s) as client:
            start = time.perf_counter()
            resp = await client.post(url, json=body, headers=_headers(p))
            if kind == "openai" and resp.status_code == 400 and "max_completion_tokens" in resp.text:
                body = {k: v for k, v in body.items() if k != "max_tokens"} | {"max_completion_tokens": max_tokens}
                start = time.perf_counter()
                resp = await client.post(url, json=body, headers=_headers(p))
            retried = resp.status_code == 400 and not body.get("stream") and _has(r"\bstream", resp.text)
            if retried:  # relays that accept only streaming
                body["stream"] = True
                start = time.perf_counter()
                resp = await client.post(url, json=body, headers=_headers(p))
    except httpx.TransportError as e:
        latency = int((time.perf_counter() - start) * 1000)
        return CallResult(classify(None), None, "", None, None, latency, scrub(f"{type(e).__name__}: {e}", key))
    except Exception as e:  # e.g. UnicodeEncodeError from a key pasted with a zero-width space
        latency = int((time.perf_counter() - start) * 1000)
        return CallResult("error", None, "", None, None, latency, scrub(f"{type(e).__name__}: {e}", key))
    latency = int((time.perf_counter() - start) * 1000)
    status = classify(resp.status_code, resp.text)
    if status != "ok":
        return CallResult(status, resp.status_code, "", None, None, latency, scrub(resp.text, key))
    try:
        text, tin, tout = _parse_ok(kind, _from_sse(kind, resp.text) if body.get("stream") else resp.json())
    except (ValueError, AttributeError, TypeError, IndexError, KeyError, StopIteration):
        return CallResult("error", resp.status_code, "", None, None, latency,
                          scrub("2xx response was not the expected JSON: " + resp.text, key))
    return CallResult("ok", resp.status_code, scrub(text, key), tin, tout, latency, "", retried)


async def list_models(p: dict, timeout_s: float = 15) -> list[str]:
    async with new_client(timeout_s) as client:
        resp = await client.get(f"{p['base_url'].rstrip('/')}/models", headers=_headers(p))
    resp.raise_for_status()
    return sorted(m["id"] for m in resp.json()["data"])


# --- check runner ---

BUILTIN_PROMPTS = [
    "What is the capital of Australia?", "Name a prime number between 50 and 60.",
    "What colour do you get by mixing blue and yellow?", "How many legs does a spider have?",
    "What is the boiling point of water in Fahrenheit?", "Who wrote 'Pride and Prejudice'?",
    "What is 17 times 3?", "Name one planet with rings.", "What is the chemical symbol for gold?",
    "Which ocean is the largest?", "What year did the first person walk on the Moon?",
    "Give a synonym for 'quick'.", "What is the square root of 144?", "Name a mammal that can fly.",
    "What language is spoken in Brazil?", "How many minutes are in a day?",
    "What is the tallest mountain on Earth?", "Name a famous painting by Leonardo da Vinci.",
    "What gas do plants absorb from the air?", "What is the freezing point of water in Celsius?",
    "Which planet is closest to the Sun?", "What is the plural of 'mouse'?",
    "How many sides does a hexagon have?", "Name a musical instrument with keys.",
    "What is the largest desert in the world?", "Who painted 'The Starry Night'?",
    "What is the main ingredient of guacamole?", "Name a country in South America.",
    "What is H2O commonly called?", "How many continents are there?",
]
GENERATE_INSTRUCTION = "Write one short, random, interesting question. Reply with the question only."
RUN_ACTIVE = False


def provider_secret(row) -> str | None:
    try:
        return dec(row["api_key_enc"])
    except InvalidToken:
        return None


def _provider_dict(row, key: str) -> dict:
    return {"kind": row["kind"], "base_url": row["base_url"], "api_key": key, "model": row["model"],
            "reasoning_effort": row["reasoning_effort"], "stream": bool(row["stream"])}


def begin_run(trigger: str) -> int | None:
    global RUN_ACTIVE
    if RUN_ACTIVE:
        return None
    with db() as c:
        total = c.execute("select count(*) from providers where enabled=1").fetchone()[0]
        rid = c.execute("insert into runs(trigger,state,started_at,total,ok_count) values(?,?,?,?,0)",
                        (trigger, "running", now_iso(), total)).lastrowid
    RUN_ACTIVE = True  # set after the insert: a DB error must not leave every later run refused
    return rid


def record_skipped(trigger: str) -> int:
    ts = now_iso()
    with db() as c:
        return c.execute("insert into runs(trigger,state,started_at,finished_at,total,ok_count) values(?,?,?,?,0,0)",
                         (trigger, "skipped", ts, ts)).lastrowid


async def pick_prompt() -> tuple[str, str]:
    if get_setting("prompt_mode") != "generate":
        return random.choice(BUILTIN_PROMPTS), "builtin"
    pid = get_setting("prompt_provider_id")
    with db() as c:
        row = c.execute("select * from providers where id=?", (pid,)).fetchone() if pid.isdigit() else None
    key = provider_secret(row) if row else None
    if key is not None:
        r = await call_provider(_provider_dict(row, key), GENERATE_INSTRUCTION,
                                row["max_tokens"] or int(get_setting("max_tokens")), float(get_setting("timeout_s")))
        if r.ok and r.text.strip():
            return r.text.strip()[:300], "generated"
    return random.choice(BUILTIN_PROMPTS), "fallback"


async def _check_one(row, prompt: str, max_tokens: int, timeout_s: float) -> CallResult:
    key = provider_secret(row)
    if key is None:
        return CallResult("error", None, "", None, None, 0, "cannot decrypt key, re-enter it")
    return await call_provider(_provider_dict(row, key), prompt, row["max_tokens"] or max_tokens, timeout_s)


def _save_result(run_id: int, row, r: CallResult) -> int:
    with db() as c:
        if r.streamed:  # remember, so later checks skip the refused plain request
            c.execute("update providers set stream=1 where id=?", (row["id"],))
        return c.execute(
            "insert into results(run_id,provider_id,provider_name,model,status,http_status,latency_ms,input_tokens,"
            "output_tokens,response_text,error_text,created_at) values(?,?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, row["id"], row["name"], row["model"], r.status, r.http_status, r.latency_ms, r.input_tokens,
             r.output_tokens, r.text[:500], r.error[:500], now_iso())).lastrowid


def _finish_run(run_id: int, state: str = "done") -> None:
    with db() as c:
        ok = c.execute("select count(*) from results where run_id=? and status='ok'", (run_id,)).fetchone()[0]
        c.execute("update runs set state=?, finished_at=?, ok_count=? where id=?", (state, now_iso(), ok, run_id))


def prune(retention_days: int) -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(timespec="seconds")
    with db() as c:
        c.execute("delete from results where created_at < ?", (cutoff,))
        c.execute("delete from runs where started_at < ?", (cutoff,))


async def execute_run(run_id: int) -> None:
    global RUN_ACTIVE
    try:
        max_tokens, timeout_s = int(get_setting("max_tokens")), float(get_setting("timeout_s"))
        sem = asyncio.Semaphore(int(get_setting("concurrency")))
        jitter = float(get_setting("jitter_min_s")), float(get_setting("jitter_max_s"))
        prompt, source = await pick_prompt()
        with db() as c:
            c.execute("update runs set prompt=?, prompt_source=? where id=?", (prompt, source, run_id))
            rows = c.execute("select * from providers where enabled=1 order by id").fetchall()

        async def one(row):
            async with sem:
                await asyncio.sleep(random.uniform(*jitter))
                r = await _check_one(row, prompt, max_tokens, timeout_s)
            _save_result(run_id, row, r)

        await asyncio.gather(*(one(row) for row in rows))
        _finish_run(run_id)
        prune(int(get_setting("retention_days")))
    except Exception:
        log.exception("run %s failed", run_id)
        _finish_run(run_id, "aborted")
    finally:
        RUN_ACTIVE = False


async def test_single(provider_id: int) -> dict:
    with db() as c:
        row = c.execute("select * from providers where id=?", (provider_id,)).fetchone()
    if row is None:
        raise KeyError(provider_id)
    prompt, source = await pick_prompt()
    with db() as c:
        run_id = c.execute("insert into runs(trigger,state,prompt,prompt_source,started_at,total,ok_count)"
                           " values('single','running',?,?,?,1,0)", (prompt, source, now_iso())).lastrowid
    r = await _check_one(row, prompt, int(get_setting("max_tokens")), float(get_setting("timeout_s")))
    result_id = _save_result(run_id, row, r)
    _finish_run(run_id)
    with db() as c:
        return dict(c.execute("select * from results where id=?", (result_id,)).fetchone())


# --- history and reports ---

def provider_stats() -> dict[int, dict]:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
    out = {}
    with db() as c:
        ids = [r["id"] for r in c.execute("select id from providers")]
        for pid in ids:
            rows = c.execute("select status, created_at from results where provider_id=? order by created_at desc, id desc",
                             (pid,)).fetchall()
            stats = {"status": None, "since": None, "uptime_30d": None}
            if rows:
                stats["status"] = rows[0]["status"]
                for r in rows:
                    if r["status"] != stats["status"]:
                        break
                    stats["since"] = r["created_at"]
                recent = [r["status"] for r in rows if r["created_at"] >= cutoff]
                if recent:
                    stats["uptime_30d"] = round(100 * recent.count("ok") / len(recent), 1)
            out[pid] = stats
    return out


def build_report(run_id: int) -> dict:
    with db() as c:
        run = c.execute("select * from runs where id=?", (run_id,)).fetchone()
        if run is None:
            raise KeyError(run_id)
        results = [dict(r) for r in c.execute("select * from results where run_id=? order by id", (run_id,))]
    groups = [{"status": s, "hint": HINTS[s], "results": [r for r in results if r["status"] == s]}
              for s in STATUS_ORDER]
    ok = sorted((r for r in results if r["status"] == "ok"), key=lambda r: r["latency_ms"] or 0)
    return {"run": dict(run), "groups": [g for g in groups if g["results"]], "ok": ok}


def report_markdown(run_id: int) -> str:
    rep = build_report(run_id)
    run = rep["run"]
    lines = [f"# keytest run {run['id']}", "",
             f"- Trigger: {run['trigger']} · State: {run['state']} · Started (UTC): {run['started_at']}",
             f"- OK: {run['ok_count']}/{run['total']}",
             f"- Prompt ({run['prompt_source']}): {run['prompt'] or ''}", ""]
    for g in rep["groups"]:
        lines += [f"## {g['status']} ({len(g['results'])})", "", g["hint"], ""]
        for r in g["results"]:
            lines.append(f"- **{r['provider_name']}** ({r['model']}) HTTP {r['http_status'] or '-'}: "
                         f"`{(r['error_text'] or '').replace('`', chr(39))[:200]}`")
        lines.append("")
    if rep["ok"]:
        lines += [f"## ok ({len(rep['ok'])})", "", "| Provider | Model | Latency ms | Tokens in/out | Reply |",
                  "|---|---|---|---|---|"]
        for r in rep["ok"]:
            reply = (r["response_text"] or "").replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(f"| {r['provider_name']} | {r['model']} | {r['latency_ms']} | "
                         f"{r['input_tokens'] or '-'}/{r['output_tokens'] or '-'} | {reply} |")
    return "\n".join(lines) + "\n"


# --- alerts ---

TRANSIENT = {"rate_limited", "provider_down"}
ALERT_TYPES = ("slack", "discord", "telegram", "webhook")


def alert_decision(last_alerted: str | None, recent: list[str]) -> tuple[bool, str | None]:
    new = recent[0]
    if new == last_alerted:
        return False, last_alerted
    if new in TRANSIENT and (len(recent) < 2 or recent[1] != new):
        return False, last_alerted
    if last_alerted is None and new == "ok":
        return False, "ok"
    return True, new


def _target_label(t: dict) -> str:
    return f"{t.get('type', '?')} {mask(t.get('url', ''))}"


async def deliver(target: dict, text: str, report: dict) -> str:
    """Returns "" on success, else an error string that never contains the URL (it holds the secret)."""
    kind, url = target.get("type"), target.get("url", "")
    if kind == "slack":
        post_url, payload = url, {"text": text}
    elif kind == "discord":
        post_url, payload = url, {"content": text}
    elif kind == "telegram":
        post_url, payload = url.rstrip("/") + "/sendMessage", {"chat_id": target.get("chat_id", ""), "text": text}
    elif kind == "webhook":
        post_url, payload = url, report
    else:
        return f"unknown target type {kind!r}"
    try:
        async with new_client(15) as client:
            resp = await client.post(post_url, json=payload)
    except Exception as e:
        log.warning("alert to %s failed: %s", _target_label(target), type(e).__name__)
        return type(e).__name__
    if 200 <= resp.status_code < 300:
        return ""
    err = f"HTTP {resp.status_code} {resp.reason_phrase}".strip()
    log.warning("alert to %s failed: %s", _target_label(target), err)
    return err


def send_email(text: str) -> None:
    host = get_setting("smtp_host")
    if not host:
        return
    password = read_secret("smtp_password")
    if password is None:
        raise RuntimeError("cannot decrypt SMTP password, re-enter it")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = "keytest alert", get_setting("smtp_from"), get_setting("smtp_to")
    msg.set_content(text)
    port = int(get_setting("smtp_port") or 587)
    smtp_cls = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP
    with smtp_cls(host, port, timeout=30) as s:
        if port != 465:
            s.starttls()
        user = get_setting("smtp_user")
        if user:
            s.login(user, password)
        s.send_message(msg)


async def _send_everywhere(text: str, report: dict) -> list[dict]:
    raw = read_secret("alert_targets")
    if raw is None:
        out = [{"target": "alert targets", "ok": False, "error": "cannot decrypt alert targets, re-enter them"}]
        targets = []
    else:
        out, targets = [], json.loads(raw or "[]")
    for t in targets:
        err = await deliver(t, text, report)
        out.append({"target": _target_label(t), "ok": not err, "error": err})
    if get_setting("smtp_host"):
        try:
            await asyncio.to_thread(send_email, text)
            out.append({"target": "email", "ok": True, "error": ""})
        except Exception as e:
            msg = str(e) if isinstance(e, RuntimeError) else type(e).__name__
            log.warning("alert email failed: %s", msg)
            out.append({"target": "email", "ok": False, "error": msg})
    set_setting("last_alert_result", json.dumps({"at": now_iso(), "results": out}))
    return out


async def send_alerts(run_id: int) -> list[dict]:
    report = build_report(run_id)
    with db() as c:
        rows = c.execute("select distinct r.provider_id, p.name, p.last_alerted_status from results r "
                         "join providers p on p.id = r.provider_id where r.run_id=?", (run_id,)).fetchall()
        recent = {r["provider_id"]: [x["status"] for x in c.execute(
            "select status from results where provider_id=? order by created_at desc, id desc limit 2",
            (r["provider_id"],))] for r in rows}
    if get_setting("alert_policy") == "every_failure":
        failed = [r for g in report["groups"] for r in g["results"]]
        if not failed:
            return []
        lines = [f"{r['provider_name']}: {r['status']}" for r in failed]
        return await _send_everywhere("keytest: failing keys\n" + "\n".join(lines), report)
    lines, updates = [], {}
    for r in rows:
        send, new_last = alert_decision(r["last_alerted_status"], recent[r["provider_id"]])
        if new_last != r["last_alerted_status"]:
            updates[r["provider_id"]] = new_last
        if send:
            lines.append(f"{r['name']} recovered (was {r['last_alerted_status']})" if new_last == "ok"
                         else f"{r['name']}: {r['last_alerted_status'] or 'new'} → {new_last}")
    out = []
    if lines:
        out = await _send_everywhere("keytest: status changes\n" + "\n".join(lines), report)
    delivered = not lines or not out or any(o["ok"] for o in out)
    if delivered:
        with db() as c:
            for pid, status in updates.items():
                c.execute("update providers set last_alerted_status=? where id=?", (status, pid))
    return out


async def send_test_alert() -> list[dict]:
    return await _send_everywhere("keytest test alert", {"test": True})


# --- scheduler ---

SCHED: dict = {"cron": None, "target": None}


def validate_cron(cron: str) -> None:
    if len(cron.split()) != 5:
        raise ValueError("cron must have exactly 5 fields: minute hour day month weekday")
    try:
        if not croniter.is_valid(cron):
            raise ValueError(f"invalid cron expression: {cron!r}")
        croniter(cron, datetime.now(timezone.utc)).get_next(datetime)
    except ValueError:
        raise
    except Exception as e:  # CroniterBadDateError etc.
        raise ValueError(f"cron expression never fires: {cron!r}") from e


def schedule_step(state: dict, now: datetime, cron: str, enabled: bool) -> bool:
    """Compare instants via .timestamp(): same-ZoneInfo datetimes compare by wall clock and ignore fold (DST)."""
    if not enabled:
        state["target"] = None
        return False
    if cron != state["cron"] or state["target"] is None:
        state["cron"] = cron
        state["target"] = croniter(cron, now).get_next(datetime)
        return False
    if now.timestamp() >= state["target"].timestamp():
        state["target"] = croniter(cron, now).get_next(datetime)
        return True
    return False


async def scheduler_loop() -> None:
    while True:
        try:
            now = datetime.now(local_tz())
            if schedule_step(SCHED, now, get_setting("cron"), get_setting("schedule_enabled") == "1"):
                rid = begin_run("schedule")
                if rid is None:
                    record_skipped("schedule")
                    log.warning("scheduled run skipped: another run is in progress")
                else:
                    await execute_run(rid)
                    await send_alerts(rid)
        except Exception:
            log.exception("scheduler pass failed")
        target = SCHED["target"]
        await asyncio.sleep(max(1, min(30, target.timestamp() - time.time())) if target else 30)


# --- HTTP API ---

PASSWORD = env("KEYTEST_PASSWORD")
LOCAL_HOSTS = {"localhost", "127.0.0.1"}
BG_TASKS: set = set()


@asynccontextmanager
async def lifespan(_app):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO line prints webhook URLs and bot tokens
    init(DATA_DIR)
    task = asyncio.create_task(scheduler_loop())
    yield
    task.cancel()


app = FastAPI(title="keytest", lifespan=lifespan)


def _basic_password(header: str) -> str | None:
    if not header.startswith("Basic "):
        return None
    try:
        return base64.b64decode(header[6:], validate=True).decode("utf-8").partition(":")[2]
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.method not in ("GET", "HEAD"):
        site, origin = request.headers.get("sec-fetch-site"), request.headers.get("origin")
        if site is not None:
            if site not in ("same-origin", "none"):
                return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        elif origin is not None and urlsplit(origin).netloc != request.headers.get("host", ""):
            return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
    if PASSWORD:
        given = _basic_password(request.headers.get("authorization", ""))
        if given is None or not secrets.compare_digest(given.encode(), PASSWORD.encode()):
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="keytest"'})
    elif request.url.hostname not in LOCAL_HOSTS:
        return JSONResponse({"detail": "only localhost is allowed without KEYTEST_PASSWORD"}, status_code=400)
    return await call_next(request)


class ProviderIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    kind: Literal["openai", "openai-responses", "anthropic"]
    base_url: str
    api_key: str = ""
    model: str = ""
    enabled: bool = True
    max_tokens: int | None = Field(None, ge=1, le=4096)  # None: use the max_tokens setting
    reasoning_effort: Literal["none", "minimal", "low", "medium", "high", "xhigh"] | None = None  # None: not sent
    comments: str = Field("", max_length=2000)
    stream: bool = False  # send "stream": true; set automatically when a provider requires it


class ModelsIn(BaseModel):
    kind: Literal["openai", "openai-responses", "anthropic"]
    base_url: str
    api_key: str = ""
    provider_id: int | None = None


class TryIn(ModelsIn):
    model: str = ""
    max_tokens: int | None = Field(None, ge=1, le=4096)
    reasoning_effort: Literal["none", "minimal", "low", "medium", "high", "xhigh"] | None = None
    stream: bool = False


class TargetIn(BaseModel):
    id: str | None = None
    type: Literal["slack", "discord", "telegram", "webhook"]
    url: str = ""
    chat_id: str = ""


class SettingsIn(BaseModel):
    cron: str | None = None
    schedule_enabled: bool | None = None
    prompt_mode: Literal["builtin", "generate"] | None = None
    prompt_provider_id: int | None = None
    max_tokens: int | None = Field(None, ge=1, le=4096)
    timeout_s: int | None = Field(None, ge=1, le=600)
    concurrency: int | None = Field(None, ge=1, le=50)
    jitter_min_s: int | None = Field(None, ge=0, le=60)
    jitter_max_s: int | None = Field(None, ge=0, le=60)
    retention_days: int | None = Field(None, ge=1, le=3650)
    alert_policy: Literal["changes", "every_failure"] | None = None
    alert_targets: list[TargetIn] | None = None
    smtp_host: str | None = None
    smtp_port: int | None = Field(None, ge=1, le=65535)
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_to: str | None = None


def _clean(p: ProviderIn) -> dict:
    return {"name": p.name.strip(), "kind": p.kind, "base_url": p.base_url.strip().rstrip("/"),
            "api_key": p.api_key.strip(), "model": p.model.strip(), "enabled": int(p.enabled),
            "max_tokens": p.max_tokens, "reasoning_effort": p.reasoning_effort, "comments": p.comments.strip(),
            "stream": int(p.stream)}


def _provider_row(pid: int):
    with db() as c:
        row = c.execute("select * from providers where id=?", (pid,)).fetchone()
    if row is None:
        raise HTTPException(404, "provider not found")
    return row


@app.get("/api/providers")
def list_providers():
    stats = provider_stats()
    out = []
    with db() as c:
        rows = c.execute("select * from providers order by name collate nocase").fetchall()
    for r in rows:
        key = provider_secret(r)
        out.append({"id": r["id"], "name": r["name"], "kind": r["kind"], "base_url": r["base_url"],
                    "model": r["model"], "enabled": bool(r["enabled"]), "max_tokens": r["max_tokens"],
                    "reasoning_effort": r["reasoning_effort"], "comments": r["comments"], "stream": bool(r["stream"]), "key_ok": key is not None,
                    "key_mask": mask(key) if key is not None else "cannot decrypt key, re-enter it",
                    **stats.get(r["id"], {})})
    return out


@app.post("/api/providers", status_code=201)
def create_provider(p: ProviderIn):
    d, ts = _clean(p), now_iso()
    try:
        with db() as c:
            pid = c.execute("insert into providers(name,kind,base_url,api_key_enc,model,enabled,max_tokens,reasoning_effort,comments,stream,created_at,updated_at)"
                            " values(?,?,?,?,?,?,?,?,?,?,?,?)", (d["name"], d["kind"], d["base_url"], enc(d["api_key"]),
                                                          d["model"], d["enabled"], d["max_tokens"],
                                                          d["reasoning_effort"], d["comments"], d["stream"], ts, ts)).lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(409, "a provider with this name exists")
    return {"id": pid}


@app.put("/api/providers/{pid}")
def update_provider(pid: int, p: ProviderIn):
    _provider_row(pid)
    d = _clean(p)
    try:
        with db() as c:
            c.execute("update providers set name=?, kind=?, base_url=?, model=?, enabled=?, max_tokens=?,"
                      " reasoning_effort=?, comments=?, stream=?, updated_at=? where id=?",
                      (d["name"], d["kind"], d["base_url"], d["model"], d["enabled"], d["max_tokens"],
                       d["reasoning_effort"], d["comments"], d["stream"], now_iso(), pid))
            if d["api_key"]:
                c.execute("update providers set api_key_enc=? where id=?", (enc(d["api_key"]), pid))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "a provider with this name exists")
    return {"id": pid}


@app.delete("/api/providers/{pid}", status_code=204)
def delete_provider(pid: int):
    with db() as c:
        c.execute("delete from providers where id=?", (pid,))
    return Response(status_code=204)


@app.post("/api/providers/{pid}/test")
async def test_provider(pid: int):
    _provider_row(pid)
    return await test_single(pid)


def _form_key(m: ModelsIn) -> str:
    """The key typed in the edit dialog, else the saved provider's key."""
    key = m.api_key.strip()
    if not key and m.provider_id is not None:
        key = provider_secret(_provider_row(m.provider_id))
        if key is None:
            raise HTTPException(400, "cannot decrypt the stored key, re-enter it")
    return key or ""


@app.post("/api/providers/try")
async def try_provider(t: TryIn):
    """Test the edit dialog's unsaved values; nothing is recorded."""
    key = _form_key(t)
    prompt, source = await pick_prompt()
    p = {"kind": t.kind, "base_url": t.base_url.strip(), "api_key": key, "model": t.model.strip(),
         "reasoning_effort": t.reasoning_effort, "stream": t.stream}
    r = await call_provider(p, prompt, t.max_tokens or int(get_setting("max_tokens")), float(get_setting("timeout_s")))
    return asdict(r) | {"prompt": prompt, "prompt_source": source}


@app.post("/api/models")
async def fetch_models(m: ModelsIn):
    key = _form_key(m)
    try:
        return await list_models({"kind": m.kind, "base_url": m.base_url.strip(), "api_key": key, "model": ""})
    except Exception as e:
        raise HTTPException(502, scrub(f"{type(e).__name__}: {e}", key))


@app.get("/api/presets")
def presets():
    return PRESETS


@app.post("/api/runs", status_code=202)
async def start_run():
    rid = begin_run("manual")
    if rid is None:
        raise HTTPException(409, "run in progress")
    task = asyncio.create_task(execute_run(rid))
    BG_TASKS.add(task)
    task.add_done_callback(BG_TASKS.discard)
    return {"id": rid}


@app.get("/api/runs")
def list_runs():
    with db() as c:
        return [dict(r) for r in c.execute("select * from runs order by id desc limit 200")]


@app.get("/api/runs/{rid}")
def get_run(rid: int):
    try:
        return build_report(rid)
    except KeyError:
        raise HTTPException(404, "run not found")


@app.get("/api/runs/{rid}/report.md")
def get_run_markdown(rid: int):
    try:
        md = report_markdown(rid)
    except KeyError:
        raise HTTPException(404, "run not found")
    return PlainTextResponse(md, media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": f"attachment; filename=keytest-run-{rid}.md"})


@app.get("/api/settings")
def get_settings():
    out = {k: get_setting(k) for k in DEFAULT_SETTINGS if k not in SECRET_SETTINGS and k != "last_alert_result"}
    pw = read_secret("smtp_password")
    out["smtp_password"] = mask(pw) if pw else ""
    if pw is None:
        out["smtp_password_error"] = "cannot decrypt, re-enter it"
    raw = read_secret("alert_targets")
    if raw is None:
        out["alert_targets"], out["targets_error"] = [], "cannot decrypt alert targets, re-enter them"
    else:
        out["alert_targets"] = [dict(t, url=mask(t.get("url", ""))) for t in json.loads(raw or "[]")]
    return out


@app.put("/api/settings")
def put_settings(s: SettingsIn):
    data = s.model_dump(exclude_none=True)
    if "cron" in data:
        data["cron"] = " ".join(data["cron"].split())
        try:
            validate_cron(data["cron"])
        except ValueError as e:
            raise HTTPException(422, str(e))
    lo = data.get("jitter_min_s", int(get_setting("jitter_min_s")))
    if lo > data.get("jitter_max_s", int(get_setting("jitter_max_s"))):
        raise HTTPException(422, "random wait: min must not exceed max")
    stored = read_secret("alert_targets")
    if "alert_targets" in data and stored is None and not data["alert_targets"]:
        del data["alert_targets"]  # GET showed [] because they are unreadable; keep them for when the right key returns
    if "alert_targets" in data:
        old = {t.get("id"): t for t in json.loads(stored or "[]")}
        targets = []
        for t in data["alert_targets"]:
            t["url"] = t["url"].strip()
            if not t["url"]:
                if t.get("id") not in old:
                    raise HTTPException(422, "alert target url is required")
                t["url"] = old[t["id"]]["url"]
            t["id"] = t.get("id") or secrets.token_hex(4)
            targets.append(t)
        data["alert_targets"] = json.dumps(targets)
    if data.get("smtp_password", None) == "":
        del data["smtp_password"]
    for key, value in data.items():
        if isinstance(value, bool):
            value = "1" if value else "0"
        set_setting(key, str(value))
    return get_settings()


@app.post("/api/alerts/test")
async def alerts_test():
    return await send_test_alert()


@app.get("/api/status")
def status():
    with db() as c:
        last = c.execute("select started_at, state from runs where trigger='schedule' order by id desc limit 1").fetchone()
    try:
        last_alert = json.loads(get_setting("last_alert_result"))
    except ValueError:
        last_alert = None
    target = SCHED["target"]
    return {"running": RUN_ACTIVE, "next_run": target.isoformat() if target else None,
            "last_scheduled": dict(last) if last else None, "key_from_file": KEY_FROM_FILE,
            "tz_error": TZ_ERROR, "cron_error": CRON_ERROR, "last_alert_result": last_alert}


@app.get("/api/export")
def export():
    with db() as c:
        rows = c.execute("select * from providers order by id").fetchall()
    return {"providers": [{"name": r["name"], "kind": r["kind"], "base_url": r["base_url"],
                           "api_key": provider_secret(r) or "", "model": r["model"], "enabled": bool(r["enabled"]),
                           "max_tokens": r["max_tokens"], "reasoning_effort": r["reasoning_effort"],
                           "comments": r["comments"], "stream": bool(r["stream"])}
                          for r in rows]}


class ImportIn(BaseModel):
    providers: list[ProviderIn]


@app.post("/api/import")
def import_providers(body: ImportIn):
    ts = now_iso()
    with db() as c:
        for p in body.providers:
            d = _clean(p)
            row = c.execute("select id from providers where name=?", (d["name"],)).fetchone()
            if row:
                c.execute("update providers set kind=?, base_url=?, model=?, enabled=?, max_tokens=?, reasoning_effort=?,"
                          " comments=?, stream=?, updated_at=? where id=?", (d["kind"], d["base_url"], d["model"], d["enabled"], d["max_tokens"],
                                                       d["reasoning_effort"], d["comments"], d["stream"], ts, row["id"]))
                if d["api_key"]:
                    c.execute("update providers set api_key_enc=? where id=?", (enc(d["api_key"]), row["id"]))
            else:
                c.execute("insert into providers(name,kind,base_url,api_key_enc,model,enabled,max_tokens,reasoning_effort,comments,stream,created_at,updated_at)"
                          " values(?,?,?,?,?,?,?,?,?,?,?,?)", (d["name"], d["kind"], d["base_url"], enc(d["api_key"]),
                                                        d["model"], d["enabled"], d["max_tokens"],
                                                          d["reasoning_effort"], d["comments"], d["stream"], ts, ts))
    return {"imported": len(body.providers)}


app.mount("/", StaticFiles(directory=Path(__file__).resolve().parent / "static", html=True), name="static")


# --- CLI ---

def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "serve"
    if cmd == "serve":
        import uvicorn
        # 127.0.0.1 by default: without a password the Host check is all that guards /api/export, and a non-browser
        # client can fake Host. The image sets KEYTEST_HOST=0.0.0.0; compose publishes the port on 127.0.0.1 only.
        uvicorn.run(app, host=env("KEYTEST_HOST", "127.0.0.1"), port=8000, workers=1)  # one worker, or the scheduler runs once per worker
        return 0
    if cmd == "check":
        logging.basicConfig(level=logging.WARNING)
        init(DATA_DIR)

        async def once() -> int:
            rid = begin_run("cli")
            await execute_run(rid)
            await send_alerts(rid)
            return rid

        rid = asyncio.run(once())
        print(report_markdown(rid))
        with db() as c:
            run = c.execute("select ok_count, total from runs where id=?", (rid,)).fetchone()
        return 1 if run["ok_count"] < run["total"] else 0
    print("usage: python app.py [serve|check]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
