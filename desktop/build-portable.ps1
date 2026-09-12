<#
.SYNOPSIS
    Build the Astra-Scan portable executable via PyInstaller.

.DESCRIPTION
    Builds the Next.js frontend, then packages everything into a single
    Windows executable using PyInstaller.

    Output: dist\Astra-Scan-OneFile.exe  (onefile, default)
            dist\Astra-Scan\             (directory build, with -OneFile:$false)

.PARAMETER OneFile
    Build a single self-contained .exe (default: true).
    Pass -OneFile:$false for a directory-based build (faster startup).

.PARAMETER PyInstallerExe
    Path or name of the pyinstaller executable. Defaults to "pyinstaller"
    (resolved from PATH).

.PARAMETER SkipFrontend
    Skip the frontend npm build step.

.EXAMPLE
    # Default: onefile build
    .\desktop\build-portable.ps1

    # Directory build (faster app startup, same result as old default)
    .\desktop\build-portable.ps1 -OneFile:$false

    # Skip frontend rebuild when already built
    .\desktop\build-portable.ps1 -SkipFrontend
#>

param(
    [switch]$OneFile = $true,
    [string]$PyInstallerExe = "pyinstaller",
    [switch]$SkipFrontend
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Paths ─────────────────────────────────────────────────────────────────────
$Root         = Split-Path -Parent $MyInvocation.MyCommand.Path | Split-Path -Parent
$FrontendRoot = Join-Path $Root "frontend"
$SpecName     = if ($OneFile) { "Astra-Scan-onefile.spec" } else { "Astra-Scan.spec" }
$SpecFile     = Join-Path $Root "desktop\$SpecName"
$DistRoot     = Join-Path $Root "dist"

# ── Helper functions ──────────────────────────────────────────────────────────
function Write-Step([string]$msg) {
    Write-Host ""
    Write-Host "──────────────────────────────────────────" -ForegroundColor DarkCyan
    Write-Host "  $msg" -ForegroundColor Cyan
    Write-Host "──────────────────────────────────────────" -ForegroundColor DarkCyan
}
function Write-OK([string]$msg)   { Write-Host "  ✓ $msg" -ForegroundColor Green  }
function Write-Info([string]$msg) { Write-Host "  · $msg" -ForegroundColor Gray   }
function Write-Fail([string]$msg) { Write-Host "  ✗ $msg" -ForegroundColor Red; throw $msg }

# ── Verify prerequisites ──────────────────────────────────────────────────────
Write-Step "Checking prerequisites"

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) { $nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue }
if (-not $nodeCmd) {
    throw "Node.js is required. Install from https://nodejs.org and ensure 'node' is on PATH."
}
Write-OK "Node: $($nodeCmd.Source)"

$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) { $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $pyCmd) { throw "Python not found on PATH." }
Write-OK "Python: $($pyCmd.Source)"

# ── Build frontend ────────────────────────────────────────────────────────────
if (-not $SkipFrontend) {
    Write-Step "Building Next.js frontend (standalone output)"
    Push-Location $FrontendRoot
    try {
        if (-not (Test-Path "node_modules")) {
            Write-Info "Running npm install..."
            npm install
            if ($LASTEXITCODE -ne 0) { throw "npm install failed (exit $LASTEXITCODE)" }
        }
        Write-Info "Running npm run build..."
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "npm run build failed (exit $LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
    Write-OK "Frontend built."
} else {
    Write-Host "  · Skipping frontend build (-SkipFrontend)." -ForegroundColor Yellow
}

# ── Clean stale log files from previous runs ──────────────────────────────────
# Logs must never appear beside the packaged EXE — they go to %LOCALAPPDATA%.
Write-Step "Cleaning dist directory"
if (Test-Path $DistRoot) {
    $logFiles = Get-ChildItem -Path $DistRoot -Filter "*.log" -ErrorAction SilentlyContinue
    if ($logFiles) {
        foreach ($f in $logFiles) {
            Write-Info "Removing stale log: $($f.Name)"
            Remove-Item $f.FullName -Force
        }
        Write-OK "Stale logs removed."
    } else {
        Write-Info "No stale logs found."
    }
} else {
    Write-Info "dist/ not yet created."
}

# ── Run PyInstaller ───────────────────────────────────────────────────────────
Write-Step "Running PyInstaller ($SpecName)"
Write-Info "Spec: $SpecFile"

& $PyInstallerExe --noconfirm --clean $SpecFile
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed (exit $LASTEXITCODE)." }

# ── Final check: ensure no log files ended up in dist ────────────────────────
$strayLogs = Get-ChildItem -Path $DistRoot -Filter "*.log" -ErrorAction SilentlyContinue
if ($strayLogs) {
    foreach ($f in $strayLogs) {
        Write-Host "  · Removing stray log: $($f.Name)" -ForegroundColor Yellow
        Remove-Item $f.FullName -Force
    }
}

# ── Summary ───────────────────────────────────────────────────────────────────
Write-Step "Build complete"
Write-Host "  Output in: $DistRoot" -ForegroundColor Green

$exeFiles = Get-ChildItem -Path $DistRoot -Filter "*.exe" -Recurse -ErrorAction SilentlyContinue
foreach ($f in $exeFiles) {
    $sizeMB = [math]::Round($f.Length / 1MB, 1)
    Write-OK "$($f.FullName) ($sizeMB MB)"
}
Write-Host ""
