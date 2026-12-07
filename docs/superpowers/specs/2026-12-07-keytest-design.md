# keytest — LLM API key checker: design

## Intent
The user has many LLM provider API keys and wants to know **which ones still work**, and why the rest don't. They want this on demand from a GUI and automatically on a schedule, deployed with `docker compose`.

## Goals
1. GUI to add/edit/delete providers: name, kind (OpenAI-compatible or Anthropic), base URL, API key, model, enabled. Presets for common providers. "Fetch models" fills a model dropdown.
2. Test one provider on demand.
3. "Test all": send one random message to every enabled provider at the same time. The message comes from a built-in list, or a chosen provider generates it.
4. Report: failed providers first, grouped by **failure reason**, with latency, tokens, and the error snippet. View it in the GUI or download it as Markdown.
5. Scheduled checks with a cron expression set in the GUI. They run inside the container, so they survive reboots.
6. All data in one SQLite file on a Docker volume.
7. Extras (the user asked for all of them): latency and token tracking, alerts (Slack, Discord, Telegram, generic webhook, email), history (status streak and 30-day uptime %), JSON import/export, masked keys.

## Non-goals
- Multi-user accounts and roles. This is a single-user tool.
- Cost/price tracking in dollars, because price tables go stale. We store token counts only.
- Native adapters beyond OpenAI-compatible and Anthropic. Gemini, OpenRouter, Groq, DeepSeek, Mistral, Together, xAI and Ollama all use OpenAI-compatible endpoints. Azure OpenAI (it uses `api-key` headers and deployment URLs) is left out until someone needs it.
- Load testing and benchmarking quality of answers.

## Anti-goals (would be a failure even if it "works")
- Keys exposed: full keys returned by the API to the browser, printed in reports, or the GUI reachable from the network by default.
- Alert spam: a message every hour for the same dead key.
- Burning money: checks that use large completions.
- Scheduled runs that silently don't happen (wrong timezone, container not restarting, duplicate workers).

## Approaches considered
| | Approach | Trade-off |
|---|---|---|
| **A (picked)** | Python: FastAPI + SQLite (stdlib) + one plain HTML/JS page | Fewest files and dependencies. GUI and scheduler share one code path. The UI is plain. |
| B | Node/TS: Express + React (Vite) + SQLite | Nicer UI components, but it needs a build step and about 3× the files for the same features. |
| C | Python + Streamlit | Fastest GUI, but the rerun-per-click model makes live "test all" progress and the background scheduler awkward. It is also a heavy dependency. |

The user's requests are about outcomes, so A is Claude's pick. Docker suits it best: one container, one process, one file.

## Architecture
```
docker compose ─► container "keytest" (restart: unless-stopped, TZ set)
                   uvicorn --workers 1
                   ├─ FastAPI JSON API  (/api/...)
                   ├─ static/index.html (GUI, vanilla JS, no build)
                   ├─ scheduler task    (asyncio loop + croniter)
                   └─ SQLite            /app/data/keytest.db  ◄─ volume ./data
```

### Files
- `app.py`: everything on the backend: DB, adapters, error classifier, check runner, scheduler, alerts, API, CLI.
- `static/index.html`: the GUI.
- `test_app.py`: a runnable check of the classifier (fixtures are error bodies modeled on each provider's documented format; replace one with a captured body whenever a real response is seen), of the alert change detection, of `enc`/`dec` (round trip, and a wrong master key gives the "cannot decrypt" path), and of the runner against a mocked provider (httpx `MockTransport`).
- `requirements.txt`: `fastapi`, `uvicorn`, `httpx`, `croniter`, `tzdata`, `cryptography`. Nothing else. `tzdata` gives `zoneinfo.ZoneInfo(TZ)` its zone data even if the slim image has no `/usr/share/zoneinfo`; the scheduler reads `TZ` through `ZoneInfo`, not through the system clock. `cryptography` provides Fernet for encrypting secrets in the DB; the stdlib has no authenticated symmetric cipher. Email uses stdlib `smtplib`.
- `Dockerfile`, `docker-compose.yml`, `README.md`.

### CLI
- `python app.py serve`: the default and what the container runs (the Dockerfile `CMD`). It calls `uvicorn.run(app, host="0.0.0.0", port=8000, workers=1)`.
- `python app.py check`: one run. Prints the report and exits with code 1 if anything failed. Useful outside Docker or from an external cron.
  - Known limit: the run lock is in-process, so `check` does not see a run that the server is doing at the same time. Two overlapping runs can send duplicate alerts. Use `check` when the server is not running, or use the GUI or API when it is.

## Data model (SQLite, WAL mode)
Connections: open one `sqlite3` connection per operation (`with db() as c:`), with `check_same_thread=False`. Writes are tiny, so WAL plus short transactions are enough.

All timestamps are stored as UTC ISO-8601 strings. The GUI and reports convert them to local time.

- **providers**: `id, name UNIQUE, kind ('openai'|'anthropic'), base_url, api_key_enc, model, enabled, last_alerted_status, created_at, updated_at`. `api_key_enc` is the Fernet-encrypted key (see Encryption at rest). An empty key (Ollama) is stored as an empty string, not encrypted.
- **runs**: `id, trigger ('manual'|'schedule'|'single'|'cli'), state ('running'|'done'|'aborted'|'skipped'), prompt, prompt_source, started_at, finished_at, total, ok_count`
- **results**: `id, run_id, provider_id, provider_name, model, status, http_status, latency_ms, input_tokens, output_tokens, response_text (≤500 chars), error_text (≤500 chars), created_at`
- **settings**: a key/value table: `cron`, `schedule_enabled`, `prompt_mode` ('builtin'|'generate'), `prompt_provider_id`, `max_tokens` (default 64; the default for providers that set none), `timeout_s` (default 60), `concurrency` (default 10), `retention_days` (default 90), `alert_policy` ('changes'|'every_failure'), the alert targets (JSON list), and `smtp_*`.

On first start, `cron` is seeded from the env var `KEYTEST_CRON` (default `0 * * * *`, i.e. hourly).

## Provider adapters
Every adapter's base URL includes the version path.
- **openai**: `POST {base}/chat/completions` with the header `Authorization: Bearer`, and `GET {base}/models`. Some newer models reject `max_tokens`. If a 400 mentions `max_completion_tokens`, retry once with that field.
- **openai-responses**: `POST {base}/responses` with `input` and `max_output_tokens` (at least 16), Bearer auth, and the same `GET {base}/models`. Text is the `output_text` parts of the `message` items in `output`; tokens are `usage.input_tokens` and `usage.output_tokens`. For relays that serve only the Codex CLI request shape.
- A 404 whose body says `unsupported_endpoint` or "only supports" is `error`, not `model_not_found`: the endpoint is refused, the model is fine.
- **anthropic**: `POST {base}/messages` and `GET {base}/models`, with headers `x-api-key` and `anthropic-version: 2023-06-01`.

The result fields are `ok`, `http_status`, `text`, `input_tokens`, `output_tokens`, `latency_ms`, and `error`.

**Presets** (they fill the kind and base URL):

| Provider | Base URL |
|---|---|
| OpenAI | `https://api.openai.com/v1` |
| Anthropic | `https://api.anthropic.com/v1` |
| Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` |
| OpenRouter | `https://openrouter.ai/api/v1` |
| Groq | `https://api.groq.com/openai/v1` |
| DeepSeek | `https://api.deepseek.com/v1` |
| Mistral | `https://api.mistral.ai/v1` |
| Together | `https://api.together.xyz/v1` |
| xAI | `https://api.x.ai/v1` |
| Ollama | `http://host.docker.internal:11434/v1` |

**Fetch models** may fail, because some compatible servers don't serve `/models`. If it does, the GUI shows the error and the model field stays free-text. A failed fetch never blocks saving.

## Failure classification (the core logic)
Rules are checked top to bottom; the first match wins. Body patterns are case-insensitive.

| status | Rule |
|---|---|
| `ok` | 2xx. Empty reply text still counts as `ok` (a reasoning model can spend all 64 tokens thinking). |
| `no_credit` | 402; or 400/403 whose body matches `insufficient_quota|insufficient.balance|credit|balance`; or 429 whose body matches `insufficient_quota` |
| `region_blocked` | 400/403 whose body matches `country|region|territory|location is not supported` |
| `invalid_key` | 401, 403; or 400 whose body matches `api.?key|unauthori[sz]ed|authentication` |
| `rate_limited` | other 429 |
| `model_not_found` | 404; or 400 whose body matches `model[^"]{0,40}(not found|does not exist)|model_not_found|invalid model` |
| `provider_down` | 5xx, timeout, connection/DNS error |
| `error` | anything else |

Notes:
- `no_credit` is above `invalid_key` because some providers return a quota error as 403. It does not match `quota`, `billing` or `exceeded your current`, because Gemini uses those words for ordinary per-minute rate limits. OpenAI's quota error is still caught by its code `insufficient_quota`.
- On a 429, only `insufficient_quota` means `no_credit`. OpenRouter's free-tier daily cap says "Add 10 credits to unlock…" but resets daily, so it is `rate_limited` and gets the 2-in-a-row alert rule.
- `region_blocked` includes 400, because Gemini returns 400 FAILED_PRECONDITION "User location is not supported for the API use."
- The `model_not_found` pattern keeps "model" within 40 characters of "not found" or "does not exist", inside one JSON string. A looser pattern matched the `"type":"invalid_request_error"` field that every OpenAI 400 carries, so context-length and bad-parameter errors were mislabelled.
- The `invalid_key` 400 rule exists because Gemini's OpenAI-compatible endpoint returns 400 "API key not valid" for a bad key.
- A 404 is often a wrong base URL, not a missing model. The "what to do" hint says both.
- Verify every pattern against real responses. Save them as fixtures in `test_app.py`.

## Check runner
- A global `asyncio.Lock` allows one run at a time. A manual "test all" that starts while another run is going is refused with 409 "run in progress". A scheduled run that hits the lock is saved as a run with `state='skipped'` and logged, so the gap is visible.
- A single-provider test does not take the lock. It is cheap and does not conflict with a run.
- "Test all" inserts the run row (`state='running'`), starts the run as a background task, and returns the run id at once.
- Prompt:
  - `builtin` picks a random entry from about 30 short questions in `app.py`.
  - `generate` asks `prompt_provider_id` to "write one short, random, interesting question". If that fails, it falls back to `builtin`, and the run records `prompt_source`.
- All enabled providers are called with `asyncio.gather`, limited by a semaphore of size `concurrency`, with `timeout_s` per call.
- Each result is saved as soon as its call finishes. Before saving, the literal key string is replaced by its mask in `error_text` and `response_text`, because some error bodies repeat the key.
- At the end the run row gets `finished_at`, `ok_count` and `state='done'`, and data older than `retention_days` is deleted.
- On startup, any run still in `state='running'` is set to `'aborted'` (the process died mid-run).
- After a scheduled run (and on the CLI), alerts go out according to the policy.
- The GUI polls `/api/runs/{id}` to show live progress, filling in results as they are saved.

## Scheduler
A lifespan background task loops:
1. Read `cron` and `schedule_enabled` from settings.
2. Compute the next fire time with croniter from `datetime.now(ZoneInfo(TZ or "UTC"))`. `ZoneInfo` handles daylight-saving changes; `datetime.now().astimezone()` would give a fixed offset and fire an hour off after a DST change. Keep that target. Recompute it only after a run or when `cron` changes. Recomputing from "now" on every pass would push the target forward forever and the run would never fire.
3. Sleep in steps of at most 30 s so GUI edits take effect quickly. When the target time has passed, run.

Compare and subtract instants with `.timestamp()`, never the aware datetimes themselves. Python compares two datetimes that share one `ZoneInfo` by wall-clock time and ignores `fold`. In the repeated hour of a DST fall-back, `now >= target` then stays true for the whole hour and the sleep comes out negative, so an hourly cron fired 122 times in 4 hours instead of 3. A cron slot inside the repeated hour (such as `30 1 * * *`) runs at both real instants that night. That is accepted.

The body of each pass is wrapped in `try/except` that logs the exception and continues, so one error cannot kill the task. Fire times missed while the container was down are not caught up.

Cron validation on save: exactly 5 fields, `croniter.is_valid`, and one trial `get_next`. `is_valid` alone accepts 6 fields (`* * * * * *` runs every second) and dates that never come (`0 0 30 2 *`), which would make every scheduler pass fail.

`TZ`: an unknown zone name (such as `PST` or `Eastern Standard Time`) does not stop the scheduler. The app logs an error, uses UTC, and `/api/status` reports `tz_error`, which the GUI shows as a banner.

The GUI shows "Next run at …" and "Last scheduled run: … (done/skipped/aborted)", and shows cron validation errors on save.

## Alerts
- Targets are a list of `{type, url, chat_id?}` with type `slack | discord | telegram | webhook`, plus optional email over SMTP.
- Each type gets its own payload:
  - Slack: `{"text"}`.
  - Discord: `{"content"}`.
  - Telegram: `POST https://api.telegram.org/bot<token>/sendMessage` with `{chat_id, text}`; `url` holds the bot token URL.
  - Generic webhook: the full run summary as JSON.
- Policy `changes` (the default) compares each provider's new status with `providers.last_alerted_status`, not with its previous result. Manual and single tests save results but send no alerts, so comparing with the previous result would lose the change for good.
  - An alert goes out when the status differs from `last_alerted_status`, for example "OpenAI went ok → invalid_key" or "Groq recovered". Then `last_alerted_status` is updated.
  - First result for a provider (`last_alerted_status` is empty): a failure sends an alert; `ok` only sets the field.
  - Anti-flapping: `rate_limited` and `provider_down` alert only when the provider's last 2 results both have that status. Until then nothing is sent and `last_alerted_status` stays as it was.
- Policy `every_failure` sends an alert for every run that has failures.
- Delivery failure: `last_alerted_status` is updated only when at least one target (or email) accepted the alert, or when no target is configured. If every delivery failed, the next run sends the same alert again.
- A **"Send test alert"** button sends to every target and shows the result for each.
- Email is sent with `asyncio.to_thread`, because `smtplib` blocks.
- Alert failures are logged and shown in the GUI. They never fail the run. The stored and shown error is the HTTP status and reason (`HTTP 404 Not Found`) or the exception class name, never `str(exception)`: httpx puts the full URL in its messages, and the URL holds the Slack/Discord secret or the Telegram bot token.

## GUI (one page, three tabs)
```
[Providers] [Runs & Reports] [Settings]

Providers  [+ Add] [Test all] [Import] [Export]          Next run: 14:00
┌──────────┬─────────┬─────────────┬────────┬──────────────┬───────┬────────┐
│ Name     │ Model   │ Key         │ Status │ Since        │ 30d % │ Action │
│ OpenAI   │ gpt-4.1 │ sk-…a1b2    │ ✅ ok  │ 3 days       │ 99.1  │ Test ✎ │
│ Groq     │ llama…  │ gsk_…77c0   │ 🔑 bad │ 2h ago       │ 71.0  │ Test ✎ │
└──────────┴─────────┴─────────────┴────────┴──────────────┴───────┴────────┘
Edit dialog: preset ▾ | name | kind ▾ | base URL | key (blank = keep) | model ▾ [Fetch models] | enabled
```
- **Runs & Reports**: a list of runs (time, trigger, ok/total). Opening a run shows the report: failures first, grouped by status with a "what to do" hint, then OK providers with latency and tokens, and the prompt plus each reply. There is a "Download .md" button.
- **Provider max tokens**: each provider may set its own `max_tokens` (1–4096, blank = the setting). Reasoning models need more, because hidden reasoning counts toward the limit. Older databases gain the column on startup; exports carry it, and older exports without it import as blank.
- **Provider reasoning effort**: optional per provider (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`; blank = not sent). Sent as `reasoning_effort` on chat completions and as `reasoning.effort` on the Responses API; never sent to the Anthropic Messages API. Same upgrade, export and import rules as max tokens.
- **Settings**: cron + enabled, prompt mode and generator provider, default max_tokens, timeout, concurrency, retention, alert targets with "Send test alert", SMTP.

## Security
- The API never returns full keys, only a mask like `sk-…a1b2`. On edit, an empty key field means "keep the current key".
- The same masking applies to the other secrets in settings: webhook URLs, the Telegram bot token, and the SMTP password. An empty field on save means "keep".
- Reports and alerts show masked keys only. Keys are also removed from saved error and response text (see Check runner).
- Export includes full keys, because it's a backup. The button is labelled "contains API keys".
- Import takes a JSON request body, not a file upload. The browser reads the file and posts it. This needs no `python-multipart`.
- Cross-site requests: any web page the user visits can send a POST to `127.0.0.1:8000`, and the browser resends cached Basic credentials. The content-type check does not stop this. Endpoints with no body (`/test`, `/api/runs`, `/api/alerts/test`) accept such a POST. FastAPI 0.115 also accepts a JSON body sent with no Content-Type, which let a hostile page make "Fetch models" send the stored key to its own URL. So every non-GET request is checked. If `Sec-Fetch-Site` is present (all current browsers send it), the request is refused with 403 unless it is `same-origin` or `none`. Otherwise, if `Origin` is present, it is refused unless the Origin's host:port equals the `Host` header. Requests with neither header (curl, the CLI) are allowed. Behind a reverse proxy, keep the original `Host` header (the README says so). `requirements.txt` also sets `fastapi>=0.165`, the version checked to reject a body with no Content-Type.
- Compose binds `127.0.0.1:8000:8000` by default. Setting `KEYTEST_PASSWORD` turns on HTTP Basic auth for everything, checked with `secrets.compare_digest` on UTF-8 bytes (on `str` it raises for non-ASCII passwords). The README warns against exposing the port without it, and against Basic auth without TLS in front.
- DNS rebinding: without a password, a hostile website could rebind its domain to 127.0.0.1 and read `/api/export`. So when `KEYTEST_PASSWORD` is not set, `TrustedHostMiddleware` accepts only `localhost` and `127.0.0.1`.
### Encryption at rest
- All secrets in the DB are encrypted with Fernet (AES-128-CBC + HMAC-SHA256): provider API keys, webhook URLs, the Telegram bot token, and the SMTP password. Everything else stays plaintext.
- Two helpers in `app.py`, `enc(str) -> str` and `dec(str) -> str`, are the only place that touches the cipher. Secrets are decrypted only in memory, right before a provider call, an alert, masking, or export.
- Master key, in this order:
  1. `KEYTEST_SECRET_KEY` env var (a Fernet key; the README shows how to make one: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`).
  2. If unset (an empty value counts as unset): on first start, generate one and write it to `/app/data/secret.key` (file mode 600), and log a warning. The GUI shows a banner "master key stored next to the DB".
  - If both exist, the cipher is `MultiFernet([env key, file key])`: new secrets are encrypted with the env key, and secrets written under the file key still decrypt. So following the banner (set the env key, restart) loses nothing.
- What this protects: a copied or backed-up `keytest.db` alone reveals no secrets. What it does not protect: anyone who has both the DB and the master key. With the fallback key file on the same volume, a copy of the whole `./data` folder still reveals everything. The README says so and recommends setting `KEYTEST_SECRET_KEY` (in `.env`, outside `./data`).
- Wrong or lost master key: decryption fails with `InvalidToken`. The app still starts. Every read of a secret setting goes through one helper that returns "unreadable" instead of raising, so the settings page loads (marking the SMTP password and alert targets "cannot decrypt, re-enter"), saving new values works, and alerts skip what they cannot read. Affected providers show "cannot decrypt key, re-enter it" and are tested as status `error` with that message, and affected alert targets are skipped with an error in the GUI. Nothing crashes and nothing is deleted.
- Changing the master key: Export (plaintext backup), change `KEYTEST_SECRET_KEY`, delete the DB, Import. No built-in rotation command.
- Export stays plaintext so a backup can be imported into any instance, whatever its master key. The button is labelled "contains API keys".

## Docker
- `Dockerfile`: `python:3.12-slim`, `pip install -r requirements.txt`, `CMD ["python","app.py","serve"]`. `serve` starts uvicorn with one worker. The single worker is required, or the scheduler runs once per worker.
- `docker-compose.yml`:
  - service `keytest`, `build: .`, `restart: unless-stopped`
  - `ports: ["127.0.0.1:8000:8000"]`, `volumes: ["./data:/app/data"]`
  - `extra_hosts: ["host.docker.internal:host-gateway"]` so Ollama on the host can be reached, on Linux too
  - `environment`: `TZ`, `KEYTEST_CRON`, `KEYTEST_PASSWORD`, `KEYTEST_SECRET_KEY` (all read from a `.env` file next to the compose file; `.env` is in `.gitignore`)
- To check on Docker Desktop (Windows/macOS): SQLite WAL needs a shared-memory `-shm` file, which may not work on a bind mount like `./data`. Test it there first. If it fails, use a named volume instead.

## Left to the builder
The exact built-in prompt list, the HTML styling, the exact Markdown report layout, and log format.

## Claude's calls (check these)
- SQLite (stdlib) as the "file database".
- Default schedule hourly, `max_tokens` 64, timeout 60 s, concurrency 10, retention 90 days.
- Alert policy defaults to "on status change".
- Only two adapters (OpenAI-compatible and Anthropic); Azure is not covered.
- GUI bound to localhost by default; password optional.
- Transient failures (`rate_limited`, `provider_down`) alert only after 2 in a row.
- A single-provider test skips the run lock.
- The CLI `check` is not locked against a server run; this is documented instead of adding a DB lock.
- Secrets encrypted with Fernet (`cryptography`). The master key comes from `KEYTEST_SECRET_KEY`, or else an auto-generated `data/secret.key` with a warning. The fallback only protects a DB file copied on its own.
- Export stays plaintext; no key-rotation command.
- Non-GET requests from another site are refused (Origin / Sec-Fetch-Site check), and the FastAPI floor is 0.165.
- An alert is retried on the next run only when every delivery failed. A partial failure is not retried, to avoid duplicates on the targets that worked.
- A daily cron slot inside a DST repeated hour runs twice that night.
- An unknown `TZ` falls back to UTC with a visible error instead of stopping startup.
