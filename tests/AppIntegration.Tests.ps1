$repoRoot = Split-Path -Parent $PSScriptRoot
$modulesDir = Join-Path $repoRoot "scripts\modules"
Import-Module (Join-Path $modulesDir "DriverCheck.psm1") -Force

$pesterMod = Get-Module Pester
if (-not $pesterMod) {
    $pesterMod = Import-Module Pester -PassThru -ErrorAction SilentlyContinue
}
if ($pesterMod -and $pesterMod.Version.Major -lt 5) {
    function Should {
        param(
            [Parameter(ValueFromPipeline = $true)]
            $ActualValue,
            [switch]$Not,
            [switch]$BeNullOrEmpty,
            [switch]$Be,
            [switch]$Match,
            [switch]$BeGreaterThan,
            [Parameter(Position = 0)]
            $ExpectedValue
        )
        begin { $items = [System.Collections.Generic.List[object]]::new() }
        process { $items.Add($ActualValue) }
        end {
            $val = if ($items.Count -eq 0) { $null } elseif ($items.Count -eq 1) { $items[0] } else { $items.ToArray() }
            if ($BeNullOrEmpty) {
                $isEmpty = ($null -eq $val) -or ($val -is [string] -and $val.Length -eq 0) -or ($val -is [System.Collections.ICollection] -and $val.Count -eq 0)
                if ($Not -and $isEmpty) { throw "Expected value not to be null or empty." }
                if (-not $Not -and -not $isEmpty) { throw "Expected null or empty, got '$val'." }
                return
            }
            if ($Be) {
                if ($Not) { if ($val -eq $ExpectedValue) { throw "Expected '$val' not to be '$ExpectedValue'." } }
                else { if ($val -ne $ExpectedValue) { throw "Expected '$ExpectedValue', got '$val'." } }
                return
            }
            if ($Match) {
                if ($Not) { if ([string]$val -match $ExpectedValue) { throw "Expected '$val' not to match '$ExpectedValue'." } }
                else { if ([string]$val -notmatch $ExpectedValue) { throw "Expected '$val' to match '$ExpectedValue'." } }
                return
            }
            if ($BeGreaterThan) {
                if (-not ($val -gt $ExpectedValue)) { throw "Expected '$val' to be greater than '$ExpectedValue'." }
                return
            }
        }
    }
}

Describe "DcCrashDump - Read-DcPagedu64Header" {
    It "Decodes synthetic PAGEDU64 kernel dump buffer and handles invalid buffers" {
        $buf = New-Object byte[] 4096
        [System.BitConverter]::GetBytes([uint32]0x45474150).CopyTo($buf, 0x0000) # PAGE
        [System.BitConverter]::GetBytes([uint32]0x34365544).CopyTo($buf, 0x0004) # DU64
        [System.BitConverter]::GetBytes([uint32]26100).CopyTo($buf, 0x000C)
        [System.BitConverter]::GetBytes([uint32]0x8664).CopyTo($buf, 0x0030)
        [System.BitConverter]::GetBytes([uint32]16).CopyTo($buf, 0x0034)
        [System.BitConverter]::GetBytes([uint32]0x00000116).CopyTo($buf, 0x0038)
        [System.BitConverter]::GetBytes([uint64]0x11223344).CopyTo($buf, 0x0040)
        [System.BitConverter]::GetBytes([uint64]0x2).CopyTo($buf, 0x0048)
        [System.BitConverter]::GetBytes([uint32]4).CopyTo($buf, 0x0F88)

        $dt = [datetime]::new(2026, 11, 20, 14, 30, 0, [System.DateTimeKind]::Utc)
        [System.BitConverter]::GetBytes($dt.ToFileTimeUtc()).CopyTo($buf, 0x0FA8)
        $upTicks = ([timespan]::FromHours(2) + [timespan]::FromMinutes(15)).Ticks
        [System.BitConverter]::GetBytes($upTicks).CopyTo($buf, 0x0FB8)

        $parsed = Read-DcPagedu64Header -Bytes $buf
        $parsed | Should -Not -BeNullOrEmpty
        $parsed.Signature | Should -Be "PAGEDU64"
        $parsed.BugCheckCode | Should -Be "0x00000116"
        $parsed.BugcheckArgs[0] | Should -Be "0x11223344"
        $parsed.BugcheckArgs[1] | Should -Be "0x2"
        $parsed.Architecture | Should -Be "64-bit (x64)"
        $parsed.DumpTypeName | Should -Be "Small Memory Dump (Minidump)"
        $parsed.OsBuild | Should -Be 26100
        $parsed.Uptime | Should -Match "0 days 2:15:00"

        $bad = New-Object byte[] 128
        (Read-DcPagedu64Header -Bytes $bad) | Should -BeNullOrEmpty
    }
}

Describe "DcRemediation - AppData & Effective User Profile Helpers" {
    It "Honors DRIVERCHECK_* override environment variables and stores backups under AppDataRoot\Backups" {
        $tmpBase = Join-Path $env:TEMP ("dc_ps_test_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
        $tmpUser = Join-Path $tmpBase "UserHome"
        $tmpLocal = Join-Path $tmpUser "AppData\Local"
        $tmpAppData = Join-Path $tmpBase "DriverCheckData"
        New-Item -Path $tmpLocal -ItemType Directory -Force | Out-Null

        $prevUser = $env:DRIVERCHECK_TARGET_USERPROFILE
        $prevLocal = $env:DRIVERCHECK_TARGET_LOCALAPPDATA
        $prevApp = $env:DRIVERCHECK_APPDATA_DIR
        try {
            $env:DRIVERCHECK_TARGET_USERPROFILE = $tmpUser
            $env:DRIVERCHECK_TARGET_LOCALAPPDATA = $tmpLocal
            $env:DRIVERCHECK_APPDATA_DIR = $tmpAppData

            (Get-DcEffectiveUserProfile) | Should -Be $tmpUser
            (Get-DcEffectiveLocalAppData) | Should -Be $tmpLocal
            (Get-DcAppDataRoot -Create) | Should -Be $tmpAppData

            $backupFile = Backup-DcRemediationState -ActionName "UnitTestSnapshot"
            $backupFile | Should -Not -BeNullOrEmpty
            (Split-Path $backupFile -Parent) | Should -Be (Join-Path $tmpAppData "Backups")

            $listed = @(Get-DcRemediationBackups)
            $listed.Count | Should -BeGreaterThan 0
            @($listed | Where-Object { $_.ActionName -eq "UnitTestSnapshot" }).Count | Should -BeGreaterThan 0
        } finally {
            $env:DRIVERCHECK_TARGET_USERPROFILE = $prevUser
            $env:DRIVERCHECK_TARGET_LOCALAPPDATA = $prevLocal
            $env:DRIVERCHECK_APPDATA_DIR = $prevApp
            if (Test-Path $tmpBase) { Remove-Item $tmpBase -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
}

Describe "DcReportGenerator - Get-DcDiscordSummaryText" {
    It "Generates redacted summary text without user profile paths" {
        $fakeReport = [PSCustomObject]@{
            RootCauseTitle       = "TEST STATUS"
            RootCauseSeverity    = "Healthy"
            RootCauseDescription = "Path was $($env:USERPROFILE)\Saved Games\Test"
            ScanMode             = "LatestIncidentClean"
            HoursScanned         = 24
            IncidentAnchor       = [PSCustomObject]@{ LookbackDays = 30 }
            SecondaryFindings    = @()
            Dumps                = @()
            SystemTelemetry      = $null
            HardwareHealth       = $null
        }
        $txt = Get-DcDiscordSummaryText -ReportData $fakeReport
        $txt | Should -Match "=== DriverCheck Diagnostic Summary ==="
        $txt | Should -Match "%USERPROFILE%"
        if ($env:USERPROFILE) {
            $txt | Should -Not -Match ([regex]::Escape($env:USERPROFILE))
        }
    }
}
