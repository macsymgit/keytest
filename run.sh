#!/usr/bin/env bash
# Runs keytest from .venv without Docker (Linux/macOS counterpart of run.ps1).
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -f .env ]; then echo "No .env file. Copy .env.example to .env first." >&2; exit 1; fi
# Parse KEY=value lines instead of sourcing, so a password with $ or spaces is taken literally.
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}
  if [[ $line =~ ^([A-Z_]+)=(.+)$ ]]; then export "${BASH_REMATCH[1]}=${BASH_REMATCH[2]}"; fi
done < .env
port=${KEYTEST_PORT:-8000}
echo "keytest on http://127.0.0.1:$port (Ctrl+C to stop)"
exec .venv/bin/python -m uvicorn app:app --host 127.0.0.1 --port "$port"
