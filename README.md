# keytest

keytest checks which of your LLM API keys still work, and why the rest don't. It sends one short prompt to every provider you add, on demand from a web page or on a cron schedule, and sorts the results by failure type. It keeps the history and can alert you when a key changes status.

Use it only with keys you own.

![The provider list](docs/screenshot.png)

It is one container with one SQLite file. It speaks the OpenAI-compatible API (OpenAI, Groq, DeepSeek, OpenRouter, Gemini's OpenAI endpoint, Ollama and others), the OpenAI Responses API, and the Anthropic API. Pick **OpenAI Responses API (Codex)** as the kind for relays that accept only Codex CLI traffic and answer chat requests with `unsupported_endpoint`.

## Quick start

```sh
cp .env.example .env
mkdir data   # on Linux, so the folder belongs to you and not root
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# paste the output after KEYTEST_SECRET_KEY= in .env, and set TZ to your time zone
docker compose up -d --build
```

Open <http://127.0.0.1:8000>. Click **+ Add**, pick a preset, paste the key, pick a model (**Fetch models** lists them when the provider supports it), and click **Test**.

The default schedule runs every hour. Change it under **Settings**.

Each test allows 64 output tokens by default (**Settings → Default max tokens**). A provider can set its own **Max tokens** in its edit dialog: reasoning models such as EXAONE spend tokens on hidden reasoning first and return an empty reply when the limit runs out, so give them 1024 or more, or set the provider's **Reasoning effort** to `low` so it thinks less. Reasoning effort is sent only when set, and only to the OpenAI-compatible and Responses API kinds.

The **Help** tab in the app lists each status and the common problems (relays that refuse chat requests, empty replies from reasoning models, unlisted models, port and time-zone issues, leaked keys) with how to fix them.

## What each status means

| Status | Meaning |
|---|---|
| `ok` | The provider answered. |
| `invalid_key` | Key rejected. Check it was copied whole, is not revoked, and belongs to this provider. |
| `no_credit` | Out of credit or quota. Top up or check the billing page. |
| `region_blocked` | The provider refuses requests from this location. Use another region or a proxy. |
| `model_not_found` | Model name wrong, or base URL wrong. |
| `rate_limited` | Rate limited. Usually clears by itself; lower concurrency if it persists. |
| `provider_down` | Provider unreachable, timed out or returned 5xx. Usually temporary. |
| `error` | Unexpected response. Read the error text. |

`rate_limited` and `provider_down` alert only after two failed results in a row, so one blip does not page you.

## Security

- **Local only by default.** Compose publishes the port on `127.0.0.1` only. Without a password, the app also refuses any `Host` header other than `localhost` or `127.0.0.1`, which stops a hostile web page from reading your keys through DNS rebinding.
- **Before exposing it** to a network, set `KEYTEST_PASSWORD` in `.env` (HTTP Basic auth, any username) and put a TLS reverse proxy in front. Basic auth without TLS sends the password in clear text. The proxy must pass the original `Host` header through, or every save and test returns 403.
- **Cross-site requests are refused.** A POST, PUT or DELETE whose `Origin` or `Sec-Fetch-Site` header shows it came from another site gets 403, with or without a password.
- **Export contains your API keys in plain text.** It has to, so a backup can be imported into any instance. Store the file like a password.
- **Encryption at rest.** API keys, webhook URLs, the Telegram bot token and the SMTP password are encrypted in `data/keytest.db` with `KEYTEST_SECRET_KEY`. A copy of the database alone reveals no secrets. Anyone with both the database and the master key can read everything.
- **If `KEYTEST_SECRET_KEY` is empty**, the app generates `data/secret.key` next to the database and shows a yellow banner. That key is in the same folder, so a copy of `./data` reveals everything. Set `KEYTEST_SECRET_KEY` in `.env` and restart; secrets saved under the file key stay readable.
- **Changing the master key:** Export, change `KEYTEST_SECRET_KEY`, stop the container, delete `data/keytest.db`, start it, Import. If the key is lost, the app still starts and marks each unreadable key "cannot decrypt key, re-enter it".

## Command line

```sh
python app.py check   # one run: prints the report, sends alerts, exits 1 if anything failed
python app.py serve   # the web app on 127.0.0.1:8000 (KEYTEST_HOST changes the address)
```

On Windows without Docker, `.\run.ps1` loads `.env` and runs the web app from `.venv` on `127.0.0.1:$KEYTEST_PORT` (create the venv first: `python -m venv .venv` then `.venv\Scripts\pip install -r requirements.txt`). Run it from PowerShell, not Git Bash, which drops `TZ` before Python starts. If scripts are blocked, use `powershell -ExecutionPolicy Bypass -File .\run.ps1`.

On Linux or macOS without Docker, `./run.sh` does the same (create the venv with `python3 -m venv .venv` then `.venv/bin/pip install -r requirements.txt`).

`check` uses the same `data/` folder. The run lock lives in the server process, so `check` does not see a run the server is doing at the same time, and two overlapping runs can send duplicate alerts. Run `check` when the server is stopped, or use the GUI or API when it is running.

The container runs as uid 1000. On Linux, if an older install left `./data` owned by root, run `sudo chown -R 1000:1000 data` once.

## Proxies

Outgoing calls honour the standard `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` variables. To use one in Docker, add it under `environment:` in `docker-compose.yml`, for example `HTTPS_PROXY: http://host.docker.internal:7890`.

## Ollama on the same machine

Use the Ollama preset. It points at `http://host.docker.internal:11434/v1`, which compose maps to the host, on Linux too. Leave the key empty.
