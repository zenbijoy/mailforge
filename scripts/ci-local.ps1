<#
.SYNOPSIS
  Run all local MailForge tests, lints, typechecks, and builds in one command.
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

function Step($name, $dir, [scriptblock]$cmd) {
  Write-Host "`n=== $name ===" -ForegroundColor Cyan
  Push-Location (Join-Path $Root $dir)
  try {
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$name failed (exit $LASTEXITCODE)" }
  } finally {
    Pop-Location
  }
}

Step "Core: ruff" "core" { .\.venv\Scripts\ruff.exe check src tests alembic }
Step "Core: pytest" "core" { .\.venv\Scripts\pytest.exe -q }
Step "Edge Worker: node test" "edge-worker" { node --test src/worker.test.mjs }
Step "Lite Worker: node test" "lite/worker" { node --test src/email/junk_mail_policy.test.mjs src/utils/address_policy.test.mjs }
Step "Dashboard: vitest" "dashboard" { pnpm.cmd test }
Step "Dashboard: typecheck" "dashboard" { pnpm.cmd typecheck }
Step "Dashboard: build" "dashboard" { pnpm.cmd build }
Step "Extension: node test" "extension" { node --test src/api.test.mjs }
Step "Extension: typecheck" "extension" { pnpm.cmd typecheck }
Step "Extension: build" "extension" { pnpm.cmd build }
Step "SDK TS: node test" "sdk/typescript" { node --test src/index.test.mjs }
Step "SDK Python: ruff" "sdk/python" { ..\..\core\.venv\Scripts\ruff.exe check src tests }
Step "SDK Python: pytest" "sdk/python" { ..\..\core\.venv\Scripts\pytest.exe -q }
Step "CLI: ruff" "cli" { ..\core\.venv\Scripts\ruff.exe check src tests }
Step "CLI: pytest" "cli" { ..\core\.venv\Scripts\pytest.exe -q }
Step "MCP: ruff" "mcp" { ..\core\.venv\Scripts\ruff.exe check src tests }
Step "MCP: pytest" "mcp" { ..\core\.venv\Scripts\pytest.exe -q }

Write-Host "`nALL LOCAL CHECKS PASSED!" -ForegroundColor Green
