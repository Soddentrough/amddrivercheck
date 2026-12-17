<#
.SYNOPSIS
    Build Release Package for drivercheck
.DESCRIPTION
    Publishes the .NET 8 WPF + WebView2 desktop app (DriverCheck.exe) alongside
    the PowerShell diagnostic modules, scripts, CLI fallback, and documentation into
    a distributable portable ZIP (and Inno Setup installer if iscc.exe is installed).
.PARAMETER Version
    Release version tag (default: "5.0.0").
.PARAMETER SelfContained
    Publish DriverCheck.exe as a self-contained single-file win-x64 executable (default: $true).
.PARAMETER SkipAppBuild
    Skip building DriverCheck.exe and package PowerShell files only.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Version = "5.0.0",

    [Parameter(Mandatory = $false)]
    [bool]$SelfContained = $true,

    [Parameter(Mandatory = $false)]
    [switch]$SkipAppBuild
)

$OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$rootDir = $PSScriptRoot
$distDir = Join-Path $rootDir "dist"
$stageName = "drivercheck-v$Version"
$stageDir = Join-Path $distDir $stageName
$zipFile = Join-Path $distDir "$stageName.zip"

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  BUILDING DRIVERCHECK RELEASE PACKAGE (v$Version)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ""

# Clean previous build artifacts
if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
if (Test-Path $zipFile) { Remove-Item $zipFile -Force }
New-Item -Path $stageDir -ItemType Directory -Force | Out-Null

# Publish Desktop App (DriverCheck.exe)
if (-not $SkipAppBuild) {
    $dotnetExe = $null
    $cmdDotnet = Get-Command dotnet.exe -ErrorAction SilentlyContinue
    if ($cmdDotnet -and $cmdDotnet.Source) {
        $sdks = & $cmdDotnet.Source --list-sdks 2>$null
        if ($sdks) { $dotnetExe = $cmdDotnet.Source }
    }
    if (-not $dotnetExe) {
        $localDotnet = Join-Path $env:LOCALAPPDATA "Microsoft\dotnet\dotnet.exe"
        if (Test-Path $localDotnet) {
            $sdks = & $localDotnet --list-sdks 2>$null
            if ($sdks) { $dotnetExe = $localDotnet }
        }
    }

    if (-not $dotnetExe) {
        throw "Could not find a .NET 8 SDK (checked PATH and %LOCALAPPDATA%\Microsoft\dotnet). Pass -SkipAppBuild or install .NET 8 SDK."
    }

    $appProj = Join-Path $rootDir "app\DriverCheck.App\DriverCheck.App.csproj"
    $scFlag = if ($SelfContained) { "true" } else { "false" }
    Write-Host "Publishing DriverCheck Desktop App (SelfContained=$scFlag)..." -ForegroundColor Yellow
    & $dotnetExe publish $appProj `
        -c Release `
        -r win-x64 `
        --self-contained $scFlag `
        -p:PublishSingleFile=true `
        -p:Version=$Version `
        -o $stageDir
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet publish failed with exit code $LASTEXITCODE"
    }
    Get-ChildItem -Path $stageDir -Filter "*.pdb" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    Write-Host "  + Published: DriverCheck.exe" -ForegroundColor DarkGray
}

Write-Host "Staging runtime scripts and documentation..." -ForegroundColor Yellow

# Copy Root Files
$rootFiles = @(
    "Analyze-LatestCrash.ps1",
    "Get-GPUDriverDiagnostics.ps1",
    "Run-Diagnostics.bat",
    "README.md",
    "QUICKSTART.txt",
    "run.ps1"
)

foreach ($rf in $rootFiles) {
    $src = Join-Path $rootDir $rf
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $stageDir $rf) -Force
        Write-Host "  + Staged: $rf" -ForegroundColor DarkGray
    } else {
        Write-Host "  [!] Missing expected file: $rf" -ForegroundColor Red
    }
}

# Copy Scripts & Modules Directory (excluding internal Python verification/packaging helpers)
$destScripts = Join-Path $stageDir "scripts"
Copy-Item -Path (Join-Path $rootDir "scripts") -Destination $destScripts -Recurse -Force
Get-ChildItem -Path $destScripts -Recurse -Include "*.py", "*.pyc", "__pycache__" -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "  + Staged: scripts/ directory and modules" -ForegroundColor DarkGray

# Create Distributable ZIP
Write-Host "`nCompressing release archive..." -ForegroundColor Yellow
if (Test-Path $zipFile) { Remove-Item $zipFile -Force }
Compress-Archive -Path "$stageDir\*" -DestinationPath $zipFile -Force

# Optional Inno Setup Installer Build
$installerOut = $null
$issScript = Join-Path $rootDir "installer\DriverCheck.iss"
$iscc = Get-Command iscc.exe -ErrorAction SilentlyContinue
if (-not $iscc) {
    foreach ($cand in @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )) {
        if (Test-Path $cand) { $iscc = Get-Item $cand; break }
    }
}
if ($iscc -and (Test-Path $issScript) -and -not $SkipAppBuild) {
    $isccPath = if ($iscc.Source) { $iscc.Source } else { $iscc.FullName }
    Write-Host "`nBuilding Inno Setup Installer..." -ForegroundColor Yellow
    & $isccPath "/DMyAppVersion=$Version" "/DStageDir=$stageDir" "/DOutputDir=$distDir" $issScript
    if ($LASTEXITCODE -eq 0) {
        $candExe = Join-Path $distDir "DriverCheck-Setup-v$Version.exe"
        if (Test-Path $candExe) { $installerOut = $candExe }
    }
}

# Clean Staging Directory
Remove-Item $stageDir -Recurse -Force

# Calculate SHA256 Checksum
$hash = (Get-FileHash -Path $zipFile -Algorithm SHA256).Hash
$sizeKb = [math]::Round((Get-Item $zipFile).Length / 1KB, 2)

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  BUILD COMPLETE!" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  Package:   $zipFile" -ForegroundColor White
Write-Host "  Size:      $sizeKb KB" -ForegroundColor White
Write-Host "  SHA256:    $hash" -ForegroundColor Cyan
if ($installerOut) {
    $instHash = (Get-FileHash -Path $installerOut -Algorithm SHA256).Hash
    Write-Host "  Installer: $installerOut" -ForegroundColor White
    Write-Host "  SHA256:    $instHash" -ForegroundColor Cyan
}
Write-Host "========================================================================" -ForegroundColor Green
Write-Host ""
