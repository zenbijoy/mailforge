<#
.SYNOPSIS
  Start MailForge Core (FastAPI + SQLite dev DB) and Dashboard (Vite) locally.
.DESCRIPTION
  Zero-cost local preview helper. Generates ephemeral dev keys into
  mailforge/core/.env.dev (gitignored) if not already present. Never use in prod.
#>
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$CoreDir = Join-Path $Root "core"
$DashDir = Join-Path $Root "dashboard"
$EnvDev = Join-Path $CoreDir ".env.dev"
$Python = Join-Path $CoreDir ".venv\Scripts\python.exe"
$Alembic = Join-Path $CoreDir ".venv\Scripts\alembic.exe"
$Uvicorn = Join-Path $CoreDir ".venv\Scripts\uvicorn.exe"

if (-not (Test-Path $Python)) {
  throw "Core venv missing at $Python. Run 'cd core; uv sync --extra dev' first."
}

if (-not (Test-Path $EnvDev)) {
  Write-Host "Generating local dev secrets in core\.env.dev (gitignored)..." -ForegroundColor Cyan
  $kek = & $Python -c "import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
  $hmac = & $Python -c "import secrets; print(secrets.token_hex(32))"
  @(
    "MF_APP_ENV=dev"
    "MF_DEBUG=false"
    "MF_DATABASE_URL=sqlite+aiosqlite:///./mailforge_dev.db"
    "MF_MANAGED_DOMAINS=mailforge.local,temp.mailforge.local"
    "MF_COOKIE_SECURE=false"
    'MF_ALLOWED_ORIGINS=["http://127.0.0.1:5173","http://localhost:5173"]'
    "MF_MAX_STORAGE_BYTES_PER_USER=52428800"
    "MF_MASTER_KEK_BASE64=$kek"
    "MF_INGEST_HMAC_SECRET=$hmac"
  ) | Set-Content -Path $EnvDev -Encoding UTF8
}

# Load .env.dev into current process env
Get-Content $EnvDev | ForEach-Object {
  $line = $_.Trim()
  if (-not $line -or $line.StartsWith("#")) { return }
  $parts = $line.Split("=", 2)
  if ($parts.Length -eq 2) {
    [Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), "Process")
  }
}

Write-Host "Running Alembic migrations against local SQLite dev DB..." -ForegroundColor Cyan
Push-Location $CoreDir
try {
  & $Alembic -c alembic.ini upgrade head
} finally {
  Pop-Location
}

Write-Host "Starting MailForge Core API on http://127.0.0.1:8000 ..." -ForegroundColor Green
Start-Process -FilePath $Uvicorn -ArgumentList "mailforge.main:create_app", "--factory", "--host", "127.0.0.1", "--port", "8000", "--reload" -WorkingDirectory $CoreDir

Write-Host "Starting MailForge Dashboard on http://127.0.0.1:5173 ..." -ForegroundColor Green
Start-Process -FilePath "pnpm.cmd" -ArgumentList "dev", "--host", "127.0.0.1", "--port", "5173" -WorkingDirectory $DashDir

Write-Host ""
Write-Host "MailForge local dev is starting:" -ForegroundColor Yellow
Write-Host "  Dashboard : http://127.0.0.1:5173"
Write-Host "  API docs  : http://127.0.0.1:8000/docs"
Write-Host "  Health    : http://127.0.0.1:8000/healthz"
