<#
.SYNOPSIS
    Full one-command build: frontend → PyInstaller onefile EXE → Inno Setup installer.

.DESCRIPTION
    Produces:
        installer\output\Astra-Scan-Enterprise-Setup-<version>.exe

.PARAMETER InnoCompiler
    Path to iscc.exe. Detected automatically if Inno Setup 6 is on PATH or
    installed to the default location.

.PARAMETER SkipFrontend
    Skip the `npm run build` step (useful when the frontend is already built).

.PARAMETER SkipPyInstaller
    Skip the PyInstaller step (useful when dist\Astra-Scan-OneFile.exe is fresh).

.EXAMPLE
    # Full build
    .\installer\build-installer.ps1

    # Skip frontend rebuild (frontend already built)
    .\installer\build-installer.ps1 -SkipFrontend

    # Skip both build steps, repackage only
    .\installer\build-installer.ps1 -SkipFrontend -SkipPyInstaller
#>

param(
    [string]$InnoCompiler  = "",
    [switch]$SkipFrontend,
    [switch]$SkipPyInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── Paths ─────────────────────────────────────────────────────────────────────
$ScriptDir      = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root           = Split-Path -Parent $ScriptDir
$FrontendRoot   = Join-Path $Root "frontend"
$SpecFile       = Join-Path $Root "desktop\Astra-Scan.spec"
$InstallerScript= Join-Path $Root "installer\Astra-Scan-Setup.iss"
$OneFileExe     = Join-Path $Root "dist\Astra-Scan\Astra-Scan.exe"
$OutputDir      = Join-Path $Root "installer\output"

# ── Helper: separator line ────────────────────────────────────────────────────
function Write-Step([string]$msg) {
    Write-Host ""
    Write-Host "------------------------------------------" -ForegroundColor DarkCyan
    Write-Host "  $msg" -ForegroundColor Cyan
    Write-Host "------------------------------------------" -ForegroundColor DarkCyan
}

function Write-OK([string]$msg)   { Write-Host "  [OK] $msg" -ForegroundColor Green }
function Write-Info([string]$msg) { Write-Host "  [INFO] $msg" -ForegroundColor Gray  }
function Write-Warn([string]$msg) { Write-Host "  [WARN] $msg" -ForegroundColor Yellow }
function Write-Fail([string]$msg) { Write-Host "  [FAIL] $msg" -ForegroundColor Red; throw $msg }

# ── Locate Inno Setup compiler ────────────────────────────────────────────────
Write-Step "Checking prerequisites"

if (-not $InnoCompiler) {
    $cmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $InnoCompiler = $cmd.Source
    } else {
        $candidates = @(
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
            "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe",
            "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
            "C:\Program Files\Inno Setup 6\ISCC.exe",
            "C:\Program Files (x86)\Inno Setup 7\ISCC.exe",
            "C:\Program Files\Inno Setup 7\ISCC.exe"
        )
        foreach ($c in $candidates) {
            if (Test-Path $c) { $InnoCompiler = $c; break }
        }
    }
}

if (-not $InnoCompiler -or -not (Test-Path $InnoCompiler)) {
    Write-Fail "Inno Setup compiler (iscc.exe) not found.`n  Install from https://jrsoftware.org/isinfo.php then rerun."
}
Write-OK "Inno Setup: $InnoCompiler"

# ── Verify Python ─────────────────────────────────────────────────────────────
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $python) { Write-Fail "Python not found on PATH." }
Write-OK "Python: $($python.Source)"

# ── Verify Node ───────────────────────────────────────────────────────────────
$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) { Write-Fail "Node.js not found on PATH." }
Write-OK "Node: $($node.Source)"

# ── Step 1: Build frontend ────────────────────────────────────────────────────
if (-not $SkipFrontend) {
    Write-Step "Building Next.js frontend (standalone output)"
    Push-Location $FrontendRoot
    try {
        if (-not (Test-Path "node_modules")) {
            Write-Info "Running npm install..."
            npm install
            if ($LASTEXITCODE -ne 0) { Write-Fail "npm install failed (exit $LASTEXITCODE)" }
        }
        Write-Info "Running npm run build..."
        npm run build
        if ($LASTEXITCODE -ne 0) { Write-Fail "npm run build failed (exit $LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
    Write-OK "Frontend built."
} else {
    Write-Warn "Skipping frontend build (-SkipFrontend)."
}

# ── Step 2: Build PyInstaller directory executable ────────────────────────────
if (-not $SkipPyInstaller) {
    Write-Step "Building PyInstaller directory executable"

    # Clean any stale log files from a previous dev run so they don't end up
    # beside the EXE in the dist/ output directory.
    $distDir = Join-Path $Root "dist"
    if (Test-Path $distDir) {
        Get-ChildItem -Path $distDir -Filter "*.log" | ForEach-Object {
            Write-Info "Removing stale log: $($_.Name)"
            Remove-Item $_.FullName -Force
        }
    }

    # Install/verify PyInstaller
    Write-Info "Verifying PyInstaller..."
    & $python.Source -m pip install --quiet pyinstaller
    if ($LASTEXITCODE -ne 0) { Write-Fail "Failed to install PyInstaller." }

    # Install backend dependencies into the build environment
    $reqFile = Join-Path $Root "backend\requirements.txt"
    if (Test-Path $reqFile) {
        Write-Info "Installing backend dependencies..."
        & $python.Source -m pip install --quiet -r $reqFile
        if ($LASTEXITCODE -ne 0) { Write-Fail "pip install -r requirements.txt failed." }
    }

    Write-Info "Running PyInstaller..."
    & $python.Source -m PyInstaller --noconfirm --clean $SpecFile
    if ($LASTEXITCODE -ne 0) { Write-Fail "PyInstaller failed (exit $LASTEXITCODE)." }

    if (-not (Test-Path $OneFileExe)) {
        Write-Fail "Expected executable not found: $OneFileExe"
    }
    $exeSize = [math]::Round((Get-Item $OneFileExe).Length / 1MB, 1)
    Write-OK "Executable: $OneFileExe ($exeSize MB)"
} else {
    Write-Warn "Skipping PyInstaller build (-SkipPyInstaller)."
    if (-not (Test-Path $OneFileExe)) {
        Write-Fail "No executable at $OneFileExe — cannot package installer without it."
    }
}

# ── Step 3: Compile Inno Setup installer ─────────────────────────────────────
Write-Step "Compiling Inno Setup installer"

# Ensure output directory exists
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

# Remove any previous installer build
Get-ChildItem -Path $OutputDir -Filter "*.exe" -ErrorAction SilentlyContinue |
    ForEach-Object { Remove-Item $_.FullName -Force }

Push-Location $Root
try {
    & $InnoCompiler $InstallerScript
    if ($LASTEXITCODE -ne 0) { Write-Fail "Inno Setup failed (exit $LASTEXITCODE)." }
} finally {
    Pop-Location
}

# ── Final summary ─────────────────────────────────────────────────────────────
Write-Step "Build complete"

$setupFiles = Get-ChildItem -Path $OutputDir -Filter "*.exe" -ErrorAction SilentlyContinue
if ($setupFiles) {
    foreach ($f in $setupFiles) {
        $sizeMB = [math]::Round($f.Length / 1MB, 1)
        Write-OK "Installer: $($f.FullName) ($sizeMB MB)"
    }
} else {
    Write-Warn "No .exe found in $OutputDir — check Inno Setup output above."
}

Write-Host ""
Write-Host "  +---------------------------------------------------------+" -ForegroundColor DarkGreen
Write-Host "  |   Astra-Scan Enterprise installer is ready to ship!     |" -ForegroundColor Green
Write-Host "  |                                                         |" -ForegroundColor DarkGreen
Write-Host "  |   Install path  : %LOCALAPPDATA%\Programs\Astra-Scan    |" -ForegroundColor DarkGreen
Write-Host "  |   Runtime logs  : %LOCALAPPDATA%\Astra-Scan Enterprise\ |" -ForegroundColor DarkGreen
Write-Host "  |   Requires      : Windows 10 (1809+), 64-bit            |" -ForegroundColor DarkGreen
Write-Host "  +---------------------------------------------------------+" -ForegroundColor DarkGreen
Write-Host ""
