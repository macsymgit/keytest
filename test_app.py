import asyncio, json, logging, os, sqlite3
import httpx, pytest
from cryptography.fernet import Fernet, InvalidToken
import app


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("KEYTEST_SECRET_KEY", "KEYTEST_PASSWORD", "KEYTEST_CRON", "TZ"):
        monkeypatch.delenv(name, raising=False)
    app.HTTP_TRANSPORT = None
    app.RUN_ACTIVE = False
    monkeypatch.setitem(app.DEFAULT_SETTINGS, "jitter_min_s", "0")
    monkeypatch.setitem(app.DEFAULT_SETTINGS, "jitter_max_s", "0")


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
    # a relay that serves only some API shapes answers 404 for the others; the model is fine
    (404, '{"error":{"message":"This service only supports Codex CLI, Claude Code and Gemini CLI.","type":"invalid_request_error","code":"unsupported_endpoint"}}', "error"),
    (404, '{"error":{"message":"The model `gpt-9` does not exist","code":"model_not_found"}}', "model_not_found"),
]

@pytest.mark.parametrize("code,body,want", CASES)
def test_classify(code, body, want):
    assert app.classify(code, body) == want

def test_every_failure_status_has_hint():
    assert set(app.HINTS) == set(app.STATUS_ORDER)


# --- Task 3: provider adapters ---

def run_call(handler, kind="openai", base="https://x.test/v1", key="sk-KEY-1234567890"):
    app.HTTP_TRANSPORT = httpx.MockTransport(handler)
    p = {"kind": kind, "base_url": base, "api_key": key, "model": "m"}
    return asyncio.run(app.call_provider(p, "hi?", 64, 5))

def test_openai_ok_parses_text_and_tokens():
    def h(req):
        assert req.url.path == "/v1/chat/completions"
        assert req.headers["authorization"] == "Bearer sk-KEY-1234567890"
        assert json.loads(req.content)["max_tokens"] == 64
        return httpx.Response(200, json={"choices":[{"message":{"content":"Paris"}}],
                                         "usage":{"prompt_tokens":7,"completion_tokens":1}})
    r = run_call(h)
    assert (r.status, r.text, r.input_tokens, r.output_tokens) == ("ok", "Paris", 7, 1)

def test_openai_empty_content_is_ok():
    r = run_call(lambda q: httpx.Response(200, json={"choices":[{"message":{"content":None}}]}))
    assert r.status == "ok" and r.text == ""

def test_openai_retries_with_max_completion_tokens():
    seen = []
    def h(req):
        body = json.loads(req.content); seen.append(body)
        if "max_tokens" in body:
            return httpx.Response(400, json={"error":{"message":"Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead."}})
        return httpx.Response(200, json={"choices":[{"message":{"content":"ok"}}]})
    assert run_call(h).status == "ok"
    assert len(seen) == 2 and seen[1]["max_completion_tokens"] == 64

STREAM_REQUIRED = {"error": {"code": "stream_required", "type": "invalid_request_error",
                             "message": "This site only accepts streaming requests; please set \"stream\": true."}}

def _sse(*events):
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"

@pytest.mark.parametrize("kind,stream", [
    ("openai", _sse({"choices": [{"delta": {"content": "Par"}}]}, {"choices": [{"delta": {"content": "is"}}]},
                    {"choices": [], "usage": {"prompt_tokens": 9, "completion_tokens": 3}})),
    ("openai-responses", _sse({"type": "response.output_text.delta", "delta": "Par"},
                              {"type": "response.completed", "response": {"output": [{"type": "message", "content": [
                                  {"type": "output_text", "text": "Paris"}]}], "usage": {"input_tokens": 9, "output_tokens": 3}}})),
    ("anthropic", _sse({"type": "message_start", "message": {"usage": {"input_tokens": 9, "output_tokens": 1}}},
                       {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Par"}},
                       {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "is"}},
                       {"type": "message_delta", "usage": {"output_tokens": 3}})),
])
def test_retries_with_stream_when_provider_requires_it(kind, stream):
    seen = []
    def h(req):
        body = json.loads(req.content); seen.append(body)
        if not body.get("stream"):
            return httpx.Response(400, json=STREAM_REQUIRED)
        return httpx.Response(200, text=stream, headers={"content-type": "text/event-stream"})
    r = run_call(h, kind=kind)
    assert (r.status, r.text, r.input_tokens, r.output_tokens) == ("ok", "Paris", 9, 3)
    assert len(seen) == 2 and seen[1]["stream"] is True

def test_upstream_400_does_not_retry_with_stream():
    seen = []
    def h(req):
        seen.append(req); return httpx.Response(400, json={"error": {"message": "upstream rejected the request"}})
    assert run_call(h).status == "error" and len(seen) == 1

def test_anthropic_ok():
    def h(req):
        assert req.url.path == "/v1/messages"
        assert req.headers["x-api-key"] == "sk-KEY-1234567890"
        assert req.headers["anthropic-version"] == "2023-06-01"
        return httpx.Response(200, json={"content":[{"type":"text","text":"Hi"}],
                                         "usage":{"input_tokens":5,"output_tokens":2}})
    r = run_call(h, kind="anthropic")
    assert (r.status, r.text, r.input_tokens, r.output_tokens) == ("ok", "Hi", 5, 2)

def test_responses_ok_parses_text_and_tokens():
    def h(req):
        assert req.url.path == "/v1/responses"
        assert req.headers["authorization"] == "Bearer sk-KEY-1234567890"
        body = json.loads(req.content)
        assert body["input"] == "hi?" and body["max_output_tokens"] == 64 and "max_tokens" not in body
        return httpx.Response(200, json={"status": "completed", "output": [
            {"type": "reasoning", "summary": []},
            {"type": "message", "content": [{"type": "output_text", "text": "Par"}, {"type": "output_text", "text": "is"}]}],
            "usage": {"input_tokens": 9, "output_tokens": 3}})
    r = run_call(h, kind="openai-responses")
    assert (r.status, r.text, r.input_tokens, r.output_tokens) == ("ok", "Paris", 9, 3)

def test_responses_max_output_tokens_floor():
    seen = []
    def h(req):
        seen.append(json.loads(req.content)["max_output_tokens"])
        return httpx.Response(200, json={"output": [], "usage": {}})
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    p = {"kind": "openai-responses", "base_url": "https://x.test/v1", "api_key": "k", "model": "m"}
    assert asyncio.run(app.call_provider(p, "hi?", 8, 5)).status == "ok"
    assert seen == [16]                         # the Responses API rejects values below 16

def _sent_bodies(kind, effort):
    seen = []
    def h(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"choices":[{"message":{"content":"x"}}], "content":[], "output":[]})
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    p = {"kind": kind, "base_url": "https://x.test/v1", "api_key": "k", "model": "m", "reasoning_effort": effort}
    assert asyncio.run(app.call_provider(p, "hi?", 64, 5)).status == "ok"
    return seen[0]

def test_reasoning_effort_sent_per_api_shape():
    assert _sent_bodies("openai", "low")["reasoning_effort"] == "low"
    assert _sent_bodies("openai-responses", "high")["reasoning"] == {"effort": "high"}
    for kind in ("openai", "openai-responses", "anthropic"):
        body = _sent_bodies(kind, None)
        assert "reasoning_effort" not in body and "reasoning" not in body
    body = _sent_bodies("anthropic", "low")          # the Messages API has no such field
    assert "reasoning_effort" not in body and "reasoning" not in body

def test_timeout_is_provider_down():
    def h(req): raise httpx.ReadTimeout("slow", request=req)
    r = run_call(h)
    assert r.status == "provider_down" and r.http_status is None

def test_error_text_scrubbed_of_key():
    r = run_call(lambda q: httpx.Response(401, text="bad key sk-KEY-1234567890"))
    assert r.status == "invalid_key" and "sk-KEY-1234567890" not in r.error and "sk-…7890" in r.error

def test_trailing_slash_base_url():               # Review Focus 3
    def h(req):
        assert req.url.path == "/v1/chat/completions"
        return httpx.Response(200, json={"choices":[{"message":{"content":"x"}}]})
    assert run_call(h, base="https://x.test/v1/").status == "ok"

def test_html_error_page():                      # Review Focus 4
    r = run_call(lambda q: httpx.Response(502, text="<html>" + "x" * 5000 + "</html>"))
    assert r.status == "provider_down" and len(r.error) <= 500

def test_list_models():
    app.HTTP_TRANSPORT = httpx.MockTransport(lambda q: httpx.Response(200, json={"data":[{"id":"b"},{"id":"a"}]}))
    p = {"kind": "openai", "base_url": "https://x.test/v1", "api_key": "k", "model": ""}
    assert asyncio.run(app.list_models(p)) == ["a", "b"]


# --- Task 4: check runner ---

def add_provider(name, key="sk-KEY-1234567890", enabled=1, kind="openai"):
    with app.db() as c:
        return c.execute("insert into providers(name,kind,base_url,api_key_enc,model,enabled,created_at,updated_at)"
                         " values(?,?,?,?,?,?,?,?)", (name, kind, "https://x.test/v1", app.enc(key), "m",
                         enabled, app.now_iso(), app.now_iso())).lastrowid

def ok_handler(req):
    if "bad" in req.headers.get("authorization", ""):
        return httpx.Response(401, text="nope")
    return httpx.Response(200, json={"choices":[{"message":{"content":"fine"}}]})

def test_run_saves_results_and_finishes(tmp_path):
    app.init(tmp_path); app.HTTP_TRANSPORT = httpx.MockTransport(ok_handler)
    add_provider("good"); add_provider("broken", key="bad-key-0000000"); add_provider("off", enabled=0)
    rid = app.begin_run("manual")
    asyncio.run(app.execute_run(rid))
    with app.db() as c:
        run = c.execute("select * from runs where id=?", (rid,)).fetchone()
        st = dict(c.execute("select provider_name,status from results where run_id=?", (rid,)).fetchall())
    assert run["state"] == "done" and run["total"] == 2 and run["ok_count"] == 1
    assert st == {"good": "ok", "broken": "invalid_key"} and run["prompt_source"] == "builtin"
    assert app.RUN_ACTIVE is False

def _budget_handler(seen):
    def h(req):
        seen[req.headers["authorization"]] = json.loads(req.content)["max_tokens"]
        return httpx.Response(200, json={"choices":[{"message":{"content":"x"}}]})
    return h

def test_provider_max_tokens_overrides_default(tmp_path):
    app.init(tmp_path); seen = {}; app.HTTP_TRANSPORT = httpx.MockTransport(_budget_handler(seen))
    c = client()
    own = c.post("/api/providers", json={"name":"own","kind":"openai","base_url":"https://x.test/v1","api_key":"k-own","model":"m","max_tokens":1024}).json()["id"]
    c.post("/api/providers", json={"name":"dflt","kind":"openai","base_url":"https://x.test/v1","api_key":"k-dflt","model":"m"})
    asyncio.run(app.execute_run(app.begin_run("manual")))
    assert seen == {"Bearer k-own": 1024, "Bearer k-dflt": 64}
    seen.clear(); assert c.post(f"/api/providers/{own}/test").json()["status"] == "ok"
    assert seen == {"Bearer k-own": 1024}
    by_name = {p["name"]: p["max_tokens"] for p in c.get("/api/providers").json()}
    assert by_name == {"own": 1024, "dflt": None}
    c.put(f"/api/providers/{own}", json={"name":"own","kind":"openai","base_url":"https://x.test/v1","model":"m","max_tokens":None})
    assert {p["name"]: p["max_tokens"] for p in c.get("/api/providers").json()}["own"] is None
    assert c.post("/api/providers", json={"name":"z","kind":"openai","base_url":"https://x.test/v1","max_tokens":0}).status_code == 422

def test_provider_max_tokens_survives_export_import(tmp_path):
    app.init(tmp_path); c = client()
    c.post("/api/providers", json={"name":"own","kind":"openai","base_url":"https://x.test/v1","api_key":"k","model":"m","max_tokens":700})
    exp = c.get("/api/export").json()
    assert exp["providers"][0]["max_tokens"] == 700
    app.init(tmp_path / "other"); c.post("/api/import", json=exp)
    assert c.get("/api/providers").json()[0]["max_tokens"] == 700

def test_provider_reasoning_effort_saved_and_sent(tmp_path):
    app.init(tmp_path); seen = []; c = client()
    def h(req):
        seen.append(json.loads(req.content)); return httpx.Response(200, json={"choices":[{"message":{"content":"x"}}]})
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    pid = c.post("/api/providers", json={"name":"r","kind":"openai","base_url":"https://x.test/v1","api_key":"k","model":"m",
                                         "reasoning_effort":"low"}).json()["id"]
    assert c.get("/api/providers").json()[0]["reasoning_effort"] == "low"
    assert c.post(f"/api/providers/{pid}/test").json()["status"] == "ok" and seen[-1]["reasoning_effort"] == "low"
    exp = c.get("/api/export").json(); assert exp["providers"][0]["reasoning_effort"] == "low"
    c.put(f"/api/providers/{pid}", json={"name":"r","kind":"openai","base_url":"https://x.test/v1","model":"m","reasoning_effort":None})
    assert c.get("/api/providers").json()[0]["reasoning_effort"] is None
    assert c.post("/api/providers", json={"name":"z","kind":"openai","base_url":"https://x.test/v1","reasoning_effort":"turbo"}).status_code == 422
    app.init(tmp_path / "other"); c.post("/api/import", json=exp)
    assert c.get("/api/providers").json()[0]["reasoning_effort"] == "low"

def test_stream_marked_after_retry_works_and_editable(tmp_path):
    app.init(tmp_path); seen = []; c = client()
    def h(req):
        body = json.loads(req.content); seen.append(body)
        if not body.get("stream"):
            return httpx.Response(400, json=STREAM_REQUIRED)
        return httpx.Response(200, text=_sse({"choices": [{"delta": {"content": "x"}}]}))
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    pid = c.post("/api/providers", json={"name":"s","kind":"openai","base_url":"https://x.test/v1","api_key":"k","model":"m"}).json()["id"]
    assert c.get("/api/providers").json()[0]["stream"] is False
    assert c.post(f"/api/providers/{pid}/test").json()["status"] == "ok" and len(seen) == 2
    assert c.get("/api/providers").json()[0]["stream"] is True
    assert c.post(f"/api/providers/{pid}/test").json()["status"] == "ok" and len(seen) == 3 and seen[2]["stream"] is True
    assert c.get("/api/export").json()["providers"][0]["stream"] is True
    c.put(f"/api/providers/{pid}", json={"name":"s","kind":"openai","base_url":"https://x.test/v1","model":"m","stream":False})
    assert c.get("/api/providers").json()[0]["stream"] is False

def test_stream_not_marked_when_retry_fails(tmp_path):
    app.init(tmp_path); c = client()
    app.HTTP_TRANSPORT = httpx.MockTransport(lambda q: httpx.Response(400, json=STREAM_REQUIRED))
    pid = c.post("/api/providers", json={"name":"s","kind":"openai","base_url":"https://x.test/v1","api_key":"k","model":"m"}).json()["id"]
    assert c.post(f"/api/providers/{pid}/test").json()["status"] == "error"
    assert c.get("/api/providers").json()[0]["stream"] is False

def test_try_reports_streamed():
    def h(req):
        if not json.loads(req.content).get("stream"):
            return httpx.Response(400, json=STREAM_REQUIRED)
        return httpx.Response(200, text=_sse({"choices": [{"delta": {"content": "x"}}]}))
    assert run_call(h).streamed is True
    assert run_call(lambda q: httpx.Response(200, json={"choices":[{"message":{"content":"x"}}]})).streamed is False

def test_provider_comments_saved_and_exported(tmp_path):
    app.init(tmp_path); c = client()
    pid = c.post("/api/providers", json={"name":"r","kind":"openai","base_url":"https://x.test/v1","comments":" team key, expires May "}).json()["id"]
    assert c.get("/api/providers").json()[0]["comments"] == "team key, expires May"
    exp = c.get("/api/export").json(); assert exp["providers"][0]["comments"] == "team key, expires May"
    c.put(f"/api/providers/{pid}", json={"name":"r","kind":"openai","base_url":"https://x.test/v1"})
    assert c.get("/api/providers").json()[0]["comments"] == ""
    assert c.post("/api/providers", json={"name":"z","kind":"openai","base_url":"https://x.test/v1","comments":"x"*2001}).status_code == 422
    app.init(tmp_path / "other"); c.post("/api/import", json=exp)
    assert c.get("/api/providers").json()[0]["comments"] == "team key, expires May"

def test_old_database_gains_max_tokens_column(tmp_path):
    con = sqlite3.connect(tmp_path / "keytest.db")   # providers table as created before per-provider max_tokens
    con.execute("create table providers(id integer primary key, name text unique not null, kind text not null,"
                " base_url text not null, api_key_enc text not null default '', model text not null default '',"
                " enabled integer not null default 1, last_alerted_status text, created_at text not null,"
                " updated_at text not null)")
    con.execute("insert into providers(name,kind,base_url,created_at,updated_at) values('old','openai','https://x.test/v1','t','t')")
    con.commit(); con.close()
    app.init(tmp_path); app.init(tmp_path)        # twice: the upgrade must be idempotent
    p = client().get("/api/providers").json()[0]
    assert p["max_tokens"] is None and p["reasoning_effort"] is None and p["comments"] == "" and p["stream"] is False

def test_second_begin_refused(tmp_path):
    app.init(tmp_path)
    assert app.begin_run("manual") is not None and app.begin_run("manual") is None

def test_undecryptable_key_is_error_without_http(tmp_path, monkeypatch):
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode())   # env key A, no key file
    app.init(tmp_path); add_provider("p")
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode()); app.init(tmp_path)
    app.HTTP_TRANSPORT = httpx.MockTransport(lambda q: pytest.fail("no HTTP call expected"))
    rid = app.begin_run("manual"); asyncio.run(app.execute_run(rid))
    with app.db() as c:
        r = c.execute("select status,error_text from results").fetchone()
    assert r["status"] == "error" and "cannot decrypt key" in r["error_text"]

def test_generate_prompt_falls_back(tmp_path):
    app.init(tmp_path); pid = add_provider("gen")
    app.set_setting("prompt_mode", "generate"); app.set_setting("prompt_provider_id", str(pid))
    app.HTTP_TRANSPORT = httpx.MockTransport(lambda q: httpx.Response(500))
    prompt, source = asyncio.run(app.pick_prompt())
    assert source == "fallback" and prompt in app.BUILTIN_PROMPTS

def test_zero_providers(tmp_path):
    app.init(tmp_path)
    rid = app.begin_run("manual"); asyncio.run(app.execute_run(rid))
    with app.db() as c:
        run = c.execute("select * from runs").fetchone()
    assert run["state"] == "done" and run["total"] == 0

def test_prune(tmp_path):
    app.init(tmp_path)
    with app.db() as c:
        c.execute("insert into runs(trigger,state,started_at,total,ok_count) values('manual','done','2000-01-01T00:00:00+00:00',0,0)")
    app.prune(90)
    with app.db() as c:
        assert c.execute("select count(*) from runs").fetchone()[0] == 0


# --- Task 5: history stats and reports ---

def add_result(run_id, pid, name, status, ts):
    with app.db() as c:
        c.execute("insert into results(run_id,provider_id,provider_name,model,status,created_at) values(?,?,?,?,?,?)",
                  (run_id, pid, name, "m", status, ts))

def test_stats_streak_and_uptime(tmp_path):
    app.init(tmp_path); pid = add_provider("p")
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    t = {h: (now - timedelta(hours=h)).isoformat(timespec="seconds") for h in (1, 2, 3, 4)}
    for h, s in [(4, "ok"), (3, "invalid_key"), (2, "invalid_key"), (1, "invalid_key")]:
        add_result(1, pid, "p", s, t[h])
    st = app.provider_stats()[pid]
    assert st["status"] == "invalid_key" and st["since"] == t[3] and st["uptime_30d"] == 25.0

def test_report_groups_failures_first(tmp_path):
    app.init(tmp_path); app.HTTP_TRANSPORT = httpx.MockTransport(ok_handler)
    add_provider("good"); add_provider("broken", key="bad-key-0000000")
    rid = app.begin_run("manual"); asyncio.run(app.execute_run(rid))
    rep = app.build_report(rid)
    assert [g["status"] for g in rep["groups"]] == ["invalid_key"]
    assert [r["provider_name"] for r in rep["ok"]] == ["good"]
    md = app.report_markdown(rid)
    assert "broken" in md and "good" in md and app.HINTS["invalid_key"] in md

def test_deleted_provider_report_survives(tmp_path):
    app.init(tmp_path); app.HTTP_TRANSPORT = httpx.MockTransport(ok_handler)
    pid = add_provider("gone")
    rid = app.begin_run("manual"); asyncio.run(app.execute_run(rid))
    with app.db() as c: c.execute("delete from providers where id=?", (pid,))
    assert app.build_report(rid)["ok"][0]["provider_name"] == "gone"
    assert pid not in app.provider_stats()


# --- Task 6: alerts ---

@pytest.mark.parametrize("last,recent,want", [
    (None, ["ok"], (False, "ok")),
    (None, ["invalid_key"], (True, "invalid_key")),
    ("ok", ["invalid_key", "ok"], (True, "invalid_key")),
    ("invalid_key", ["invalid_key", "invalid_key"], (False, "invalid_key")),
    ("invalid_key", ["ok", "invalid_key"], (True, "ok")),
    ("ok", ["provider_down", "ok"], (False, "ok")),
    ("ok", ["provider_down", "provider_down"], (True, "provider_down")),
    ("ok", ["rate_limited", "provider_down"], (False, "ok")),
])
def test_alert_decision(last, recent, want):
    assert app.alert_decision(last, recent) == want

def test_manual_run_does_not_swallow_change(tmp_path):
    app.init(tmp_path); pid = add_provider("p", key="bad-key-0000000")
    with app.db() as c: c.execute("update providers set last_alerted_status='ok' where id=?", (pid,))
    sent = []
    def h(req):
        if req.url.host == "hooks.test": sent.append(json.loads(req.content)); return httpx.Response(200)
        return ok_handler(req)
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    app.set_setting("alert_targets", json.dumps([{"id": "t1", "type": "slack", "url": "https://hooks.test/x"}]))
    r1 = app.begin_run("manual"); asyncio.run(app.execute_run(r1))   # manual: no alert
    r2 = app.begin_run("schedule"); asyncio.run(app.execute_run(r2))
    out = asyncio.run(app.send_alerts(r2))
    assert len(sent) == 1 and "invalid_key" in sent[0]["text"] and out[0]["ok"]

def test_failed_target_does_not_raise(tmp_path):
    app.init(tmp_path); add_provider("p", key="bad-key-0000000")
    def h(req):
        if req.url.host == "hooks.test": return httpx.Response(500)
        return ok_handler(req)
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    app.set_setting("alert_targets", json.dumps([{"id": "t1", "type": "discord", "url": "https://hooks.test/x"}]))
    rid = app.begin_run("schedule"); asyncio.run(app.execute_run(rid))
    out = asyncio.run(app.send_alerts(rid))
    assert out[0]["ok"] is False and out[0]["error"]

def test_alert_error_never_contains_url(tmp_path):                     # interrogate 4
    app.init(tmp_path); add_provider("p", key="bad-key-0000000")
    def h(req):
        if req.url.host == "hooks.test": return httpx.Response(404)
        return ok_handler(req)
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    app.set_setting("alert_targets", json.dumps([{"id": "t1", "type": "slack", "url": "https://hooks.test/T000/XXXXSECRET"}]))
    rid = app.begin_run("schedule"); asyncio.run(app.execute_run(rid))
    out = asyncio.run(app.send_alerts(rid))
    assert out[0]["error"] == "HTTP 404 Not Found"
    assert "XXXXSECRET" not in app.get_setting("last_alert_result")

def test_failed_delivery_is_retried_next_run(tmp_path):                # interrogate 8
    app.init(tmp_path); add_provider("p", key="bad-key-0000000")
    hook_status = [500]; sent = []
    def h(req):
        if req.url.host == "hooks.test":
            sent.append(1); return httpx.Response(hook_status[0])
        return ok_handler(req)
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    app.set_setting("alert_targets", json.dumps([{"id": "t1", "type": "slack", "url": "https://hooks.test/x"}]))
    for status in (500, 200, 200):                 # fails, then retried and delivered, then quiet
        hook_status[0] = status
        rid = app.begin_run("schedule"); asyncio.run(app.execute_run(rid)); asyncio.run(app.send_alerts(rid))
    assert len(sent) == 2


# --- Task 7: scheduler ---

def test_schedule_step_keeps_target_and_fires_once():
    from datetime import datetime, timedelta, timezone
    tz = timezone(timedelta(hours=8))
    s = {"cron": None, "target": None}
    t0 = datetime(2026, 12, 7, 13, 59, 0, tzinfo=tz)
    assert app.schedule_step(s, t0, "0 * * * *", True) is False
    assert s["target"] == datetime(2026, 12, 7, 14, 0, tzinfo=tz)
    assert app.schedule_step(s, t0 + timedelta(seconds=30), "0 * * * *", True) is False
    assert s["target"] == datetime(2026, 12, 7, 14, 0, tzinfo=tz)        # did not move
    assert app.schedule_step(s, t0 + timedelta(seconds=61), "0 * * * *", True) is True
    assert app.schedule_step(s, t0 + timedelta(seconds=62), "0 * * * *", True) is False
    assert s["target"] == datetime(2026, 12, 7, 15, 0, tzinfo=tz)

def test_schedule_step_cron_change_and_disable():
    from datetime import datetime, timezone
    s = {"cron": None, "target": None}; now = datetime(2026, 12, 7, 10, 0, 30, tzinfo=timezone.utc)
    app.schedule_step(s, now, "0 * * * *", True)
    app.schedule_step(s, now, "*/5 * * * *", True)
    assert s["target"].minute == 5
    assert app.schedule_step(s, now, "*/5 * * * *", False) is False and s["target"] is None

def test_schedule_step_dst_fall_back_fires_once_per_slot():            # interrogate 1
    from datetime import datetime, timedelta, timezone
    from zoneinfo import ZoneInfo
    ny = ZoneInfo("America/New_York")
    start = datetime(2026, 11, 1, 4, 58, tzinfo=timezone.utc)          # 00:58 EDT, 2 min before the repeated hour
    for cron, want in [("0 * * * *", 3), ("30 1 * * *", 2)]:           # 01:30 EDT and 01:30 EST are two real instants
        s = {"cron": None, "target": None}
        fires = sum(app.schedule_step(s, (start + timedelta(seconds=i)).astimezone(ny), cron, True)
                    for i in range(0, 3 * 3600, 30))
        assert fires == want, (cron, fires)

@pytest.mark.parametrize("cron,ok", [
    ("0 * * * *", True), ("*/5 9-17 * * 1-5", True),
    ("* * * * * *", False),                        # interrogate 3: 6 fields = every second
    ("0 0 30 2 *", False), ("0 0 31 2 *", False),  # interrogate 3: never fires
    ("not a cron", False),
])
def test_validate_cron(cron, ok):
    if ok: app.validate_cron(cron)
    else:
        with pytest.raises(ValueError): app.validate_cron(cron)


# --- Task 8: HTTP API and security ---

from fastapi.testclient import TestClient

def client(): return TestClient(app.app, base_url="http://localhost")   # no `with` → lifespan not run

def test_key_never_returned_and_blank_keeps(tmp_path):
    app.init(tmp_path); c = client()
    pid = c.post("/api/providers", json={"name":"o","kind":"openai","base_url":"https://x.test/v1/",
                                         "api_key":"  sk-KEY-1234567890\n","model":"m"}).json()["id"]
    body = c.get("/api/providers").text
    assert "sk-KEY-1234567890" not in body and "sk-…7890" in body
    c.put(f"/api/providers/{pid}", json={"name":"o","kind":"openai","base_url":"https://x.test/v1","api_key":"","model":"m2"})
    exp = c.get("/api/export").json()["providers"][0]
    assert exp["api_key"] == "sk-KEY-1234567890"        # Review Focus 5: stripped, and kept
    assert exp["base_url"] == "https://x.test/v1"

def test_responses_kind_saves_and_exports(tmp_path):
    app.init(tmp_path); c = client()
    r = c.post("/api/providers", json={"name":"r","kind":"openai-responses","base_url":"https://x.test/v1","api_key":"k","model":"m"})
    assert r.status_code == 201
    assert c.get("/api/export").json()["providers"][0]["kind"] == "openai-responses"

def test_try_uses_form_values_and_stored_key_without_recording(tmp_path):
    app.init(tmp_path); c = client(); seen = []
    def h(req): seen.append((req.headers["authorization"], json.loads(req.content)["model"])); return ok_handler(req)
    app.HTTP_TRANSPORT = httpx.MockTransport(h)
    pid = add_provider("p")
    r = c.post("/api/providers/try", json={"kind":"openai","base_url":"https://x.test/v1","provider_id":pid,"model":"unsaved"}).json()
    assert r["status"] == "ok" and r["text"] == "fine" and r["prompt"]
    assert seen == [("Bearer sk-KEY-1234567890", "unsaved")]
    r = c.post("/api/providers/try", json={"kind":"openai","base_url":"https://x.test/v1","api_key":"bad-key-00000","model":"m"}).json()
    assert r["status"] == "invalid_key" and "bad-key-00000" not in r["error"]
    with app.db() as d:
        assert d.execute("select count(*) from results").fetchone()[0] == 0

def test_run_conflict(tmp_path):
    app.init(tmp_path); app.RUN_ACTIVE = True
    assert client().post("/api/runs").status_code == 409

def test_foreign_host_blocked_without_password(tmp_path):
    app.init(tmp_path)
    assert TestClient(app.app, base_url="http://evil.test").get("/api/providers").status_code == 400

@pytest.mark.parametrize("pw", ["pw", "pässwort密码"])                 # interrogate 5: non-ASCII
def test_basic_auth(tmp_path, monkeypatch, pw):
    app.init(tmp_path); monkeypatch.setattr(app, "PASSWORD", pw)
    c = TestClient(app.app, base_url="http://evil.test")      # host rule off when a password is set
    assert c.get("/api/providers").status_code == 401
    assert c.get("/api/providers", auth=("any", "wrong")).status_code == 401
    assert c.get("/api/providers", auth=("any", pw)).status_code == 200

@pytest.mark.parametrize("headers", [{"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}])
def test_cross_site_post_refused(tmp_path, headers):                    # interrogate 2
    app.init(tmp_path); c = client()
    pid = add_provider("p")
    for path in ("/api/runs", f"/api/providers/{pid}/test", "/api/providers/try", "/api/alerts/test"):
        assert c.post(path, headers=headers).status_code == 403, path
    assert c.post("/api/models", headers=headers, content=b'{"kind":"openai","base_url":"https://attacker.example/v1","provider_id":1}').status_code == 403

def test_same_origin_post_allowed(tmp_path):
    app.init(tmp_path); c = client()
    r = c.post("/api/providers", headers={"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"},
               json={"name": "o", "kind": "openai", "base_url": "https://x.test/v1"})
    assert r.status_code == 201

def test_settings_masked_and_validated(tmp_path):                       # interrogate 9: check the save happened
    app.init(tmp_path); c = client()
    r = c.put("/api/settings", json={"smtp_password": "hunter2", "max_tokens": 32,
              "alert_targets": [{"type": "slack", "url": "https://hooks.slack.com/services/T000/B000/XXXXSECRET"}]})
    assert r.status_code == 200
    assert app.get_setting("smtp_password") == "hunter2" and app.get_setting("max_tokens") == "32"
    assert json.loads(app.get_setting("alert_targets"))[0]["url"].endswith("XXXXSECRET")
    s = c.get("/api/settings")
    assert s.json()["max_tokens"] == "32" and "hunter2" not in s.text and "XXXXSECRET" not in s.text
    for bad in ({"cron": "not a cron"}, {"cron": "* * * * * *"}, {"cron": "0 0 30 2 *"}, {"concurrency": 0},
                {"jitter_min_s": 9, "jitter_max_s": 3}, {"jitter_max_s": 61}):
        assert c.put("/api/settings", json=bad).status_code == 422, bad

def test_settings_after_master_key_change(tmp_path, monkeypatch):      # interrogate 6
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode()); app.init(tmp_path)
    app.set_setting("smtp_password", "hunter2")
    app.set_setting("alert_targets", json.dumps([{"id": "t1", "type": "slack", "url": "https://hooks.test/x"}]))
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode()); app.init(tmp_path)
    c = client()
    g = c.get("/api/settings")
    assert g.status_code == 200 and g.json()["smtp_password_error"] and g.json()["targets_error"]
    r = c.put("/api/settings", json={"alert_targets": [{"type": "slack", "url": "https://hooks.test/new"}]})
    assert r.status_code == 200 and json.loads(app.get_setting("alert_targets"))[0]["url"] == "https://hooks.test/new"

def test_import_export_roundtrip(tmp_path):
    app.init(tmp_path); c = client()
    data = {"providers": [{"name":"g","kind":"openai","base_url":"https://x.test/v1","api_key":"k-123456789012","model":"m","enabled":True}]}
    assert c.post("/api/import", json=data).json() == {"imported": 1}
    assert c.get("/api/export").json() == {"providers": [dict(data["providers"][0], max_tokens=None, reasoning_effort=None, comments="", stream=False)]}  # older exports lack max_tokens


def test_unconfigured_targets_survive_master_key_change(tmp_path, monkeypatch):   # found in Task 9 browser check
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode()); app.init(tmp_path)
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode()); app.init(tmp_path)
    s = client().get("/api/settings").json()
    assert "targets_error" not in s and s["alert_targets"] == []


# --- Task 10: CLI ---

def test_cli_check_exit_code(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(app, "DATA_DIR", tmp_path); app.init(tmp_path)
    app.HTTP_TRANSPORT = httpx.MockTransport(ok_handler)
    add_provider("good")
    assert app.main(["check"]) == 0
    add_provider("broken", key="bad-key-0000000")
    assert app.main(["check"]) == 1 and "broken" in capsys.readouterr().out


# --- final review fixes ---

def test_non_ascii_key_does_not_abort_run(tmp_path):                  # final review I1
    app.init(tmp_path); app.HTTP_TRANSPORT = httpx.MockTransport(ok_handler)
    add_provider("good"); zw = add_provider("zw", key="sk-​KEY-1234567890")
    rid = app.begin_run("schedule"); asyncio.run(app.execute_run(rid))
    with app.db() as c:
        run = c.execute("select state, ok_count, total from runs where id=?", (rid,)).fetchone()
        st = dict(c.execute("select provider_name, status from results where run_id=?", (rid,)).fetchall())
    assert tuple(run) == ("done", 1, 2) and st == {"good": "ok", "zw": "error"}
    assert asyncio.run(app.test_single(zw))["status"] == "error"
    app.set_setting("prompt_mode", "generate"); app.set_setting("prompt_provider_id", str(zw))
    assert asyncio.run(app.pick_prompt())[1] == "fallback"

def test_httpx_request_log_silenced_when_serving(tmp_path, monkeypatch, caplog):  # final review I2
    monkeypatch.setattr(app, "DATA_DIR", tmp_path)
    caplog.set_level(logging.INFO)                     # root at INFO, as under `serve`
    logging.getLogger("httpx").setLevel(logging.NOTSET)
    with TestClient(app.app, base_url="http://localhost"):
        assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING

def test_bad_env_cron_falls_back_and_is_reported(tmp_path, monkeypatch):  # final review M1 → Important
    monkeypatch.setenv("KEYTEST_CRON", "hourly"); app.init(tmp_path)
    assert app.get_setting("cron") == "0 * * * *"
    assert "KEYTEST_CRON" in client().get("/api/status").json()["cron_error"]

def test_begin_run_db_error_leaves_flag_clear(tmp_path, monkeypatch):   # final review M2 → Important
    app.init(tmp_path)
    def broken(): raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(app, "db", broken)
    with pytest.raises(sqlite3.OperationalError): app.begin_run("schedule")
    assert app.RUN_ACTIVE is False

def test_save_under_wrong_key_keeps_unreadable_targets(tmp_path, monkeypatch):  # final review M3 → Important
    key_a = Fernet.generate_key().decode()
    monkeypatch.setenv("KEYTEST_SECRET_KEY", key_a); app.init(tmp_path)
    app.set_setting("alert_targets", json.dumps([{"id": "t1", "type": "slack", "url": "https://hooks.test/x"}]))
    monkeypatch.setenv("KEYTEST_SECRET_KEY", Fernet.generate_key().decode()); app.init(tmp_path)
    assert client().put("/api/settings", json={"alert_targets": [], "max_tokens": 32}).status_code == 200
    monkeypatch.setenv("KEYTEST_SECRET_KEY", key_a); app.init(tmp_path)
    assert json.loads(app.get_setting("alert_targets"))[0]["url"] == "https://hooks.test/x"


def test_serve_binds_localhost_unless_told(monkeypatch):
    import uvicorn
    seen = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: seen.append(kw["host"]))
    monkeypatch.delenv("KEYTEST_HOST", raising=False)
    app.main(["serve"])
    monkeypatch.setenv("KEYTEST_HOST", "0.0.0.0")
    app.main(["serve"])
    assert seen == ["127.0.0.1", "0.0.0.0"]
