#Requires -Version 5.1
<#
.SYNOPSIS
Build an unsigned PDFSigner Windows x64 bundle (zip + optional Inno Setup installer).

.DESCRIPTION
Builds dist\PDFSigner\PDFSigner.exe (GUI), dist\PDFSigner\PDFSignerCLI.exe
(console CLI/API), command wrappers and dist\PDFSigner-Windows-x64.zip.
Windows bundles cannot be cross-compiled; run this on Windows with uv installed.

.EXAMPLE
./scripts/build-windows.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
    Write-Error "Windows builds must run on Windows (this host is $([System.Environment]::OSVersion.Platform)). Use .github/workflows/build-windows.yml or run on Windows."
    exit 1
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $Root

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Error "uv is required. Install it from https://astral.sh/uv/install.ps1"
    exit 1
}

$Machine = & uv run --frozen --python 3.12 python -c "import platform; print(platform.machine())"
if ($LASTEXITCODE -ne 0) { throw "Could not inspect Python build architecture" }
$Machine = ($Machine | Select-Object -First 1).Trim()
if ($Machine -notin @("AMD64", "x86_64")) {
    throw "PDFSigner Windows builds target x64 only; this host reports $Machine."
}

$VersionMatch = Select-String -Path "pyproject.toml" -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $VersionMatch) { throw "Could not read version from pyproject.toml" }
$Version = $VersionMatch.Matches[0].Groups[1].Value

$BuildDir = Join-Path $Root "build\windows"
$WorkDir = Join-Path $BuildDir "work"
$SpecDir = Join-Path $BuildDir "spec"
$DistDir = Join-Path $Root "dist"
$BundleDir = Join-Path $DistDir "PDFSigner"
$ZipPath = Join-Path $DistDir "PDFSigner-Windows-x64.zip"
$InstallerPath = Join-Path $DistDir "PDFSigner-Windows-x64-setup.exe"

New-Item -ItemType Directory -Force -Path $BuildDir, $WorkDir, $SpecDir, $DistDir | Out-Null
foreach ($stale in @($BundleDir, $ZipPath, $InstallerPath)) {
    if (Test-Path $stale) {
        Remove-Item -Recurse -Force $stale
    }
}

Write-Host "[1/5] Syncing Python 3.12 build environment..."
$Venv = Join-Path $BuildDir "venv"
$env:UV_PROJECT_ENVIRONMENT = $Venv
# Skip unused heavy wheels/components in the build venv: the GUI only uses
# PySide6-Essentials (QtCore/QtGui/QtWidgets/QtSvg), and nltk/pdfminer are not
# imported by PDFSigner. Avoiding Addons/WebEngine also keeps PyInstaller from
# ever scanning their multi-hundred-MB DLLs on Windows.
$SkipPackages = @(
    "pyside6-webengine",
    "pyside6-addons",
    "pyside6-pdf",
    "nltk",
    "pdfminer-six"
)
$SyncArgs = @("sync", "--frozen", "--python", "3.12", "--no-dev")
foreach ($pkg in $SkipPackages) {
    $SyncArgs += @("--no-install-package", $pkg)
}
& uv @SyncArgs | Out-Null
if ($LASTEXITCODE -ne 0) { throw "uv sync failed" }
$Python = Join-Path $Venv "Scripts\python.exe"
# pefile 2024.8.26 forces gc.collect() in PE.close(), which turns PyInstaller's
# Windows binary classification/dependency analysis into a 30-45 minute stall
# (pyinstaller#8762, pyinstaller#8832, pefile#420). Pin around that release.
& uv pip install --python $Python pyinstaller "pefile!=2024.8.26" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Installing PyInstaller failed" }

Write-Host "[2/5] Generating Windows icon and version metadata..."
& $Python (Join-Path $Root "scripts\generate_windows_assets.py") `
    --icon-source (Join-Path $Root "src\pdfsigner\gui\resources\icon512.png") `
    --output-dir $BuildDir `
    --version $Version
if ($LASTEXITCODE -ne 0) { throw "Generating Windows assets failed" }

Write-Host "[3/5] Building PyInstaller bundle..."
Write-Host "      Started: $(Get-Date -Format o)"
$PyiLog = Join-Path $BuildDir "pyinstaller.log"
$env:PYTHONUNBUFFERED = "1"
# Stream PyInstaller output to the CI log while keeping a log file. Avoid
# silently redirecting all output to a file: on timeout there is otherwise no
# indication of which build phase was running.
$PreviousErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $Python -m PyInstaller --noconfirm --clean --log-level INFO `
    --distpath $DistDir `
    --workpath $WorkDir `
    (Join-Path $Root "scripts\PDFSigner.windows.spec") 2>&1 |
    Tee-Object -FilePath $PyiLog
$PyiExitCode = $LASTEXITCODE
$ErrorActionPreference = $PreviousErrorAction
if ($PyiExitCode -ne 0) {
    if (Test-Path $PyiLog) { Get-Content $PyiLog -Tail 100 }
    throw "PyInstaller build failed with exit code $PyiExitCode; see $PyiLog"
}
Write-Host "      Finished: $(Get-Date -Format o)"
$BundleStats = Get-ChildItem -Path $BundleDir -Recurse -File |
    Measure-Object -Property Length -Sum
Write-Host ("      Bundle: {0} files, {1:N1} MB" -f $BundleStats.Count, ($BundleStats.Sum / 1MB))

$GuiExe = Join-Path $BundleDir "PDFSigner.exe"
$CliExe = Join-Path $BundleDir "PDFSignerCLI.exe"
if (-not (Test-Path $GuiExe) -or -not (Test-Path $CliExe)) {
    throw "PyInstaller did not produce PDFSigner.exe and PDFSignerCLI.exe in $BundleDir"
}

Copy-Item (Join-Path $Root "scripts\windows\*.cmd") $BundleDir -Force

Write-Host "[4/5] Smoke-testing bundled CLI..."
$HelpOutput = & $CliExe --help 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    Write-Host $HelpOutput
    throw "Bundled CLI --help exited with $LASTEXITCODE"
}
if ($HelpOutput -notmatch "usage:") {
    Write-Host $HelpOutput
    throw "Bundled CLI --help did not print usage"
}

Write-Host "[5/5] Packaging zip and optional installer..."
Compress-Archive -Path $BundleDir -DestinationPath $ZipPath -Force

$IsccPath = $null
$IsccCommand = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
if ($IsccCommand) {
    $IsccPath = $IsccCommand.Path
} else {
    $Candidates = @(
        (Join-Path "C:\Program Files (x86)\Inno Setup 6" "ISCC.exe"),
        (Join-Path "C:\Program Files\Inno Setup 6" "ISCC.exe")
    )
    foreach ($candidate in $Candidates) {
        if (Test-Path $candidate) {
            $IsccPath = $candidate
            break
        }
    }
}
if ($IsccPath) {
    & $IsccPath "/DMyAppVersion=$Version" (Join-Path $Root "installers\windows\PDFSigner.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup installer build failed" }
} else {
    Write-Host "Inno Setup (ISCC.exe) not found; skipping installer (zip only)."
}

Write-Host ""
Write-Host "Built:"
Write-Host "  $GuiExe"
Write-Host "  $CliExe"
Write-Host "  $ZipPath"
if (Test-Path $InstallerPath) { Write-Host "  $InstallerPath" }
Write-Host ""
Write-Host "This is an unsigned build. Windows SmartScreen may warn on first launch:"
Write-Host "  More info -> Run anyway. For distribution, sign PDFSigner.exe, PDFSignerCLI.exe"
Write-Host "  and the installer with signtool.exe (SHA-256 + timestamp)."
