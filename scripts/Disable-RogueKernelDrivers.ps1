<#
.SYNOPSIS
    Rogue & Legacy Kernel I/O Driver Audit & Remediation Tool
.DESCRIPTION
    Audits Windows for notorious third-party legacy kernel port I/O drivers (inpoutx64.sys,
    WinRing0x64.sys, ene.sys, AsrOmgDrv.sys, gdrv.sys) commonly left behind by RGB and hardware
    monitoring software. Safely disables their autostart services to eliminate INVALID_KERNEL_HANDLE
    (0x93) BSODs, anti-cheat collisions, and game freezes where audio continues playing.
.PARAMETER AuditOnly
    Audit and report detected legacy kernel I/O drivers without modifying service startup settings.
.PARAMETER Force
    Automatically disable all detected rogue kernel drivers without interactive confirmation.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [switch]$AuditOnly,

    [Parameter(Mandatory = $false)]
    [switch]$Force
)

$OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$modulesDir = Join-Path $PSScriptRoot "modules"
Import-Module (Join-Path $modulesDir "DcHardwareHealth.psm1") -Force
Import-Module (Join-Path $modulesDir "DcRemediation.psm1") -Force

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Magenta
Write-Host "  ROGUE & LEGACY KERNEL I/O DRIVER AUDIT & REMEDIATION" -ForegroundColor Magenta
Write-Host "========================================================================" -ForegroundColor Magenta
Write-Host ""

$report = Get-DcProblematicKernelDrivers

if ($report.PSObject.Properties['HardwareControlSuites'] -and @($report.HardwareControlSuites).Count -gt 0) {
    Write-Host "Active User-Mode Hardware Control / Monitoring Suites (Observed Only):" -ForegroundColor Cyan
    foreach ($suite in $report.HardwareControlSuites) {
        Write-Host "  * $($suite.Name) - $($suite.Note)" -ForegroundColor Gray
    }
    Write-Host "  (Note: These user-mode suites are listed for context and are NOT modified by this script.)" -ForegroundColor DarkGray
    Write-Host ""
}

if ($report.Drivers.Count -eq 0) {
    Write-Host "[OK] Clean system: No known rogue or legacy kernel port I/O drivers detected." -ForegroundColor Green
    Write-Host "No services matching inpoutx64, WinRing0, ENE, or related drivers found." -ForegroundColor DarkGray
    return
}

Write-Host "Detected Third-Party Kernel I/O Drivers:" -ForegroundColor Cyan
foreach ($d in $report.Drivers) {
    $statusColor = if ($d.IsDisabled) { [ConsoleColor]::Green } elseif ($d.IsActive) { [ConsoleColor]::Red } else { [ConsoleColor]::Yellow }
    $statusText = if ($d.IsDisabled) { "DISABLED (Safe)" } elseif ($d.IsActive) { "ACTIVE / AUTO-START (HAZARD)" } else { "PRESENT" }

    Write-Host "  * $($d.FileName) [Service: $($d.ServiceName)]" -ForegroundColor White
    Write-Host "    +- Status:    $statusText (StartType: $($d.StartType))" -ForegroundColor $statusColor
    Write-Host "    +- Software:  $($d.Software) ($($d.Vendor))" -ForegroundColor DarkGray
    Write-Host "    +- Risk:      $($d.RiskReason)" -ForegroundColor DarkYellow
}

$activeDrivers = $report.Drivers | Where-Object { $_.IsActive -and -not $_.IsDisabled }

if ($activeDrivers.Count -eq 0) {
    Write-Host "`n[OK] All detected legacy drivers are already DISABLED in Windows service manager." -ForegroundColor Green
    return
}

Write-Host "`n[!] $($activeDrivers.Count) driver(s) are actively configured to load on boot." -ForegroundColor Red
Write-Host "These drivers frequently conflict with modern anti-cheat systems and cause 0x93 BSODs or game freezes." -ForegroundColor Yellow

if ($AuditOnly) {
    Write-Host "`n[AUDIT ONLY] No services were modified. Re-run without -AuditOnly (as Administrator) to disable them." -ForegroundColor Cyan
    return
}

if (-not (Test-DcIsAdmin) -and -not $WhatIfPreference) {
    Write-Host "`n[ERROR] Administrator elevation is required to disable kernel driver services." -ForegroundColor Red
    Write-Host "Please re-run this tool in an elevated terminal (Run as Administrator) or run:" -ForegroundColor Yellow
    foreach ($ad in $activeDrivers) {
        Write-Host "  sc config $($ad.ServiceName) start= disabled" -ForegroundColor White
    }
    return
}

$spArgs = @{ WhatIf = [bool]$WhatIfPreference }
if ($Force) {
    $spArgs['Confirm'] = $false
} elseif ($PSBoundParameters.ContainsKey('Confirm')) {
    $spArgs['Confirm'] = [bool]$PSBoundParameters['Confirm']
}

Write-Host ""
foreach ($ad in $activeDrivers) {
    Write-Host "Disabling service '$($ad.ServiceName)' ($($ad.FileName))..." -ForegroundColor Yellow
    Disable-DcProblematicKernelDriver -DriverName $ad.ServiceName @spArgs
}

if (-not $WhatIfPreference) {
    Write-Host "`n[DONE] Kernel driver remediation routine complete. Please restart Windows to finalize changes." -ForegroundColor Green
}
