#===============================================================================
# start-sdlc-demo.ps1
#-------------------------------------------------------------------------------
# Automates the Prerequisites for the /api/v1/incidents manual test case.
#
# What it does:
#   1. Verifies we are in the enterprise-rag-pgvector-rbac repo
#   2. Ensures git is on main and pulls latest
#   3. Sets dev-mode environment variables (SDLC_PUSH=true, GITHUB_TOKEN, etc.)
#   4. Starts uvicorn on http://localhost:8001
#   5. Polls /health until the service is ready
#
# Usage:
#   .\start-sdlc-demo.ps1
#===============================================================================
[CmdletBinding()]
param(
    # Port the FastAPI service listens on.
    [int]$Port = 8001,

    # Repo root directory (defaults to the script's own directory).
    [string]$RepoRoot = $PSScriptRoot,

    # Whether to start uvicorn in a new background window ($true) or inline ($false).
    [switch]$Background = $true,

    # Maximum seconds to wait for /health to return 200.
    [int]$HealthTimeoutSeconds = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Host "==============================================" -ForegroundColor Cyan
Write-Host " SDLC Demo Prerequisites Setup" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan

#-------------------------------------------------------------------------------
# 1. Validate repo root
#-------------------------------------------------------------------------------
if (!(Test-Path -Path $RepoRoot -PathType Container)) {
    Write-Error "Repo root not found: $RepoRoot"
    exit 1
}

# Confirm we are inside the expected repo by checking for app/main.py
$mainPy = Join-Path $RepoRoot "app\main.py"
if (!(Test-Path -Path $mainPy)) {
    Write-Error "Expected app/main.py not found in $RepoRoot. Are you in the right repo?"
    exit 1
}

Write-Host "Repo root: $RepoRoot" -ForegroundColor Green

#-------------------------------------------------------------------------------
# 2. Git: ensure main branch + pull latest
#-------------------------------------------------------------------------------
Write-Host "`n[1/5] Checking git status..." -ForegroundColor Yellow

try {
    $currentBranch = git -C $RepoRoot rev-parse --abbrev-ref HEAD 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Not a git repository at $RepoRoot"
        exit 1
    }

    if ($currentBranch -ne "main") {
        Write-Host "Current branch is '$currentBranch'. Switching to main..." -ForegroundColor Yellow
        git -C $RepoRoot checkout main
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Failed to checkout main branch."
            exit 1
        }
    } else {
        Write-Host "Already on branch 'main'." -ForegroundColor Green
    }

    Write-Host "Pulling latest from origin/main..." -ForegroundColor Yellow
    git -C $RepoRoot pull origin main
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "git pull failed (may be up to date or no remote). Continuing anyway."
    }
}
catch {
    Write-Error "Git operation failed: $_"
    exit 1
}

#-------------------------------------------------------------------------------
# 3. Set dev-mode environment variables
#-------------------------------------------------------------------------------
Write-Host "`n[2/5] Setting environment variables..." -ForegroundColor Yellow

$env:REQUIRE_GOOGLE_AUTH = "false"
$env:SDLC_PUSH = "true"                                    # enable push + PR creation
$env:SDLC_MAX_REPAIRS = "1"
$env:SDLC_TEST_COMMAND = "python -m pytest -q tests/test_utilities.py tests/test_rag.py"
$env:SDLC_TEST_TIMEOUT_SECONDS = "150"
$env:SDLC_WEBHOOK_TIMEOUT_SECONDS = "300"
$env:SDLC_DEFAULT_REPO = "Kenono2000/enterprise-rag-pgvector-rbac"

# GITHUB_TOKEN is required for GitHub PR creation. It must already be present in
# the environment (e.g. loaded from .env) before this script runs; otherwise PR
# creation will be skipped with a warning in the uvicorn logs.
if (-not $env:GITHUB_TOKEN) {
    Write-Warning "GITHUB_TOKEN is not set in this session. PR creation will be skipped."
    Write-Warning "Set it first (e.g. $env:GITHUB_TOKEN='<token>') or load it from .env before re-running."
} else {
    Write-Host "  GITHUB_TOKEN             = <set>" -ForegroundColor Gray
}

Write-Host "  REQUIRE_GOOGLE_AUTH      = $env:REQUIRE_GOOGLE_AUTH" -ForegroundColor Gray
Write-Host "  SDLC_PUSH                = $env:SDLC_PUSH" -ForegroundColor Gray
Write-Host "  SDLC_MAX_REPAIRS         = $env:SDLC_MAX_REPAIRS" -ForegroundColor Gray
Write-Host "  SDLC_TEST_COMMAND        = $env:SDLC_TEST_COMMAND" -ForegroundColor Gray
Write-Host "  SDLC_TEST_TIMEOUT_SECONDS = $env:SDLC_TEST_TIMEOUT_SECONDS" -ForegroundColor Gray
Write-Host "  SDLC_WEBHOOK_TIMEOUT_SECONDS = $env:SDLC_WEBHOOK_TIMEOUT_SECONDS" -ForegroundColor Gray
Write-Host "  SDLC_DEFAULT_REPO        = $env:SDLC_DEFAULT_REPO" -ForegroundColor Gray
Write-Host "NOTE: These env vars apply only to this PowerShell session." -ForegroundColor DarkGray

#-------------------------------------------------------------------------------
# 4. Start uvicorn on port 8001
#-------------------------------------------------------------------------------
Write-Host "`n[3/5] Starting uvicorn on http://localhost:$Port..." -ForegroundColor Yellow

$uvicornCommand = "$PSScriptRoot\.venv\Scripts\python.exe -m uvicorn app.main:app --port $Port"

if ($Background) {
    # Launch in a new PowerShell window so this script can continue to the health check.
    $startArgs = @{
        FilePath   = "powershell.exe"
        ArgumentList = "-NoExit", "-Command", "Set-Location '$RepoRoot'; `$env:REQUIRE_GOOGLE_AUTH='false'; `$env:SDLC_PUSH='true'; `$env:SDLC_MAX_REPAIRS='1'; `$env:SDLC_TEST_COMMAND='python -m pytest -q tests/test_utilities.py tests/test_rag.py'; `$env:SDLC_TEST_TIMEOUT_SECONDS='150'; `$env:SDLC_WEBHOOK_TIMEOUT_SECONDS='300'; `$env:SDLC_DEFAULT_REPO='Kenono2000/enterprise-rag-pgvector-rbac'; $uvicornCommand"
        WindowStyle = 'Normal'
        WorkingDirectory = $RepoRoot
    }
    Start-Process @startArgs
    Write-Host "Uvicorn launched in a new window." -ForegroundColor Green
    Write-Host "Watch that window for startup logs." -ForegroundColor DarkGray
}
else {
    Write-Host "Running uvicorn inline (this script will block until uvicorn exits)..." -ForegroundColor Yellow
    & $uvicornCommand
    # If we get here, uvicorn exited.
    exit $LASTEXITCODE
}

#-------------------------------------------------------------------------------
# 5. Poll /health until ready
#-------------------------------------------------------------------------------
Write-Host "`n[4/5] Waiting for /health at http://localhost:$Port/health ..." -ForegroundColor Yellow

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$healthUrl = "http://localhost:$Port/health"
$ready = $false

while ($stopwatch.Elapsed.TotalSeconds -lt $HealthTimeoutSeconds) {
    try {
        $response = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 3 -ErrorAction Stop
        if ($response) {
            $ready = $true
            break
        }
    }
    catch {
        # Service not up yet; keep polling.
    }
    Start-Sleep -Seconds 2
}
$stopwatch.Stop()

if (-not $ready) {
    Write-Warning "Service did not become healthy within $HealthTimeoutSeconds seconds."
    Write-Host "Check the uvicorn window for errors, then re-run this script." -ForegroundColor Yellow
    exit 1
}

Write-Host "Service is healthy on http://localhost:$Port`n" -ForegroundColor Green

#-------------------------------------------------------------------------------
# Summary / next steps
#-------------------------------------------------------------------------------
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host " Prerequisites complete!" -ForegroundColor Green
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host " Next steps (run in this or another PowerShell session):" -ForegroundColor Yellow
Write-Host "   1. Low-risk incident (auto-approve, pushes branch + creates PR):" -ForegroundColor Gray
Write-Host "      curl -s -X POST http://localhost:$Port/api/v1/incidents `"
Write-Host "        -H `"Content-Type: application/json`" `"
Write-Host "        -H `"X-User-Roles: [\"engineer\"]\" `"
Write-Host "        -d `"{`"type`":`"bug`",`"title`":`"Fix timeout`",`"description`":`"desc`",`"severity`":`"P2`"}`"" -ForegroundColor Gray
Write-Host ""
Write-Host "   2. High-risk incident (HITL pause), then approve via POST /api/v1/sdlc/approve" -ForegroundColor Gray
Write-Host ""
Write-Host "   3. Inspect: git log, git branch, .agent\skills\*, and check the uvicorn window for `" -ForegroundColor Gray
Write-Host "      'Pushed SDLC branch ...' and 'Created GitHub PR ...' log lines." -ForegroundColor Gray
Write-Host ""
