<#
.SYNOPSIS
    Builds CodeAlphaPacketAnalyzer.exe for Windows x64 using a project-local virtual environment.
.DESCRIPTION
    Creates or reuses .venv, installs build dependencies, runs automated tests,
    and invokes PyInstaller with CodeAlphaPacketAnalyzer.spec.
    Use -OneDir for a one-directory troubleshooting build instead of the one-file release executable.
.AUTHOR
    Rajesh Jillella
#>

param(
    [switch]$OneDir,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$VenvDir = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    Write-Host "[1/4] Creating project-local virtual environment in .venv..." -ForegroundColor Cyan
    $PyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($PyLauncher) {
        & py -3 -m venv $VenvDir
    } else {
        & python -m venv $VenvDir
    }
} else {
    Write-Host "[1/4] Reusing existing virtual environment in .venv..." -ForegroundColor Cyan
}

Write-Host "[2/4] Installing build and runtime dependencies..." -ForegroundColor Cyan
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -r (Join-Path $ProjectRoot "requirements-build.txt")

if (-not $SkipTests) {
    Write-Host "[3/4] Running automated verification tests..." -ForegroundColor Cyan
    & $VenvPython -m pytest -v
} else {
    Write-Host "[3/4] Skipping tests (-SkipTests specified)." -ForegroundColor Yellow
}

if ($OneDir) {
    Write-Host "[4/4] Building one-directory troubleshooting package..." -ForegroundColor Cyan
    $env:CODEALPHA_ONEDIR = "1"
} else {
    Write-Host "[4/4] Building one-file release executable CodeAlphaPacketAnalyzer.exe..." -ForegroundColor Cyan
    $env:CODEALPHA_ONEDIR = "0"
}

& $VenvPython -m PyInstaller --noconfirm --clean (Join-Path $ProjectRoot "CodeAlphaPacketAnalyzer.spec")

if ($OneDir) {
    $OutExe = Join-Path $ProjectRoot "dist\CodeAlphaPacketAnalyzer\CodeAlphaPacketAnalyzer.exe"
} else {
    $OutExe = Join-Path $ProjectRoot "dist\CodeAlphaPacketAnalyzer.exe"
}

if (Test-Path $OutExe) {
    Write-Host ""
    Write-Host "Build succeeded: $OutExe" -ForegroundColor Green
} else {
    throw "PyInstaller completed without producing expected executable: $OutExe"
}
