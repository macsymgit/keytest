# Runs keytest from .venv without Docker. Use PowerShell: Git Bash drops TZ before Python starts.
Set-Location $PSScriptRoot
if (-not (Test-Path .env)) { Write-Error "No .env file. Copy .env.example to .env first."; exit 1 }
Get-Content .env | Where-Object { $_ -match '^([A-Z_]+)=(.+)$' } | ForEach-Object { Set-Item "env:$($Matches[1])" $Matches[2] }
$port = if ($env:KEYTEST_PORT) { $env:KEYTEST_PORT } else { "8000" }
Write-Host "keytest on http://127.0.0.1:$port (Ctrl+C to stop)"
& .venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port $port
