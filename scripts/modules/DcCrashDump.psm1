<#
.SYNOPSIS
    DriverCheck - Crash Dump & Minidump Inspector Module
.DESCRIPTION
    Parses Windows minidump (MDMP) binary streams across x86 and x64 processes.
    Discovers crash dumps from Windows BSOD (C:\Windows\Minidump), User-Mode WER,
    Steam, Unreal Engine, and Unity.
#>

function Get-DcDumpDirectories {
    [CmdletBinding()]
    param()

    $dirs = [System.Collections.Generic.List[string]]::new()

    # 0. Current working directory / workspace (for manually copied dumps)
    if ($PWD -and (Test-Path -LiteralPath $PWD)) {
        $dirs.Add((Get-Item -LiteralPath $PWD).FullName)
    }

    # 1. Windows Kernel BSOD Minidumps & LiveKernelReports (Non-BSOD GPU TDR Watchdog Dumps)
    $winMinidump = Join-Path $env:SystemRoot "Minidump"
    try { if (Test-Path $winMinidump -ErrorAction SilentlyContinue) { $dirs.Add($winMinidump) } } catch {}

    $liveKernelReports = Join-Path $env:SystemRoot "LiveKernelReports"
    try {
        if (Test-Path $liveKernelReports -ErrorAction SilentlyContinue) {
            $dirs.Add($liveKernelReports)
        } else {
            $liveWatchdog = Join-Path $env:SystemRoot "LiveKernelReports\WATCHDOG"
            if (Test-Path $liveWatchdog -ErrorAction SilentlyContinue) { $dirs.Add($liveWatchdog) }
        }
    } catch {}

    $effUserProfile = if ($env:DRIVERCHECK_TARGET_USERPROFILE -and (Test-Path -LiteralPath $env:DRIVERCHECK_TARGET_USERPROFILE -ErrorAction SilentlyContinue)) { $env:DRIVERCHECK_TARGET_USERPROFILE } else { $env:USERPROFILE }
    $effLocalAppData = if ($env:DRIVERCHECK_TARGET_LOCALAPPDATA -and (Test-Path -LiteralPath $env:DRIVERCHECK_TARGET_LOCALAPPDATA -ErrorAction SilentlyContinue)) {
        $env:DRIVERCHECK_TARGET_LOCALAPPDATA
    } elseif ($env:DRIVERCHECK_TARGET_USERPROFILE) {
        Join-Path $effUserProfile "AppData\Local"
    } else {
        $env:LOCALAPPDATA
    }

    # 2. Windows User-Mode WER Crash Dumps
    $werDumps = Join-Path $effLocalAppData "CrashDumps"
    if (Test-Path $werDumps -ErrorAction SilentlyContinue) { $dirs.Add($werDumps) }

    # 3. Steam Minidumps (Dynamic SteamPath lookup with fallback)
    $steamPath = $null
    if ($env:DRIVERCHECK_TARGET_STEAMPATH -and (Test-Path -LiteralPath $env:DRIVERCHECK_TARGET_STEAMPATH -ErrorAction SilentlyContinue)) {
        $steamPath = $env:DRIVERCHECK_TARGET_STEAMPATH
    }
    if (-not $steamPath) {
        $regVal = Get-ItemProperty -Path "HKCU:\Software\Valve\Steam" -Name "SteamPath" -ErrorAction SilentlyContinue
        if ($regVal -and $regVal.SteamPath) {
            $steamPath = $regVal.SteamPath.Replace('/', '\')
        } else {
            $regVal32 = Get-ItemProperty -Path "HKLM:\SOFTWARE\WOW6432Node\Valve\Steam" -Name "InstallPath" -ErrorAction SilentlyContinue
            if ($regVal32 -and $regVal32.InstallPath) { $steamPath = $regVal32.InstallPath }
        }
    }
    if (-not $steamPath -and (Test-Path "C:\Program Files (x86)\Steam")) {
        $steamPath = "C:\Program Files (x86)\Steam"
    }
    if ($steamPath) {
        $steamDumpDir = Join-Path $steamPath "dumps"
        if (Test-Path $steamDumpDir) { $dirs.Add($steamDumpDir) }
    }

    # 4. Unreal Engine Crash Dumps (Auto-discover in %LOCALAPPDATA%\*\Saved\Crashes)
    if ($effLocalAppData -and (Test-Path $effLocalAppData)) {
        $ueDirs = Get-ChildItem "$effLocalAppData" -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "Saved\Crashes" } |
            Where-Object { Test-Path $_ -ErrorAction SilentlyContinue }
        foreach ($d in $ueDirs) { $dirs.Add($d) }
    }

    # 5. Unity Crash Dumps (%LOCALAPPDATA%\Temp\*\Crashes)
    $tempDir = Join-Path $effLocalAppData "Temp"
    if (Test-Path $tempDir) {
        $unityDirs = Get-ChildItem $tempDir -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "Crashes" } |
            Where-Object { Test-Path $_ -ErrorAction SilentlyContinue }
        foreach ($d in $unityDirs) { $dirs.Add($d) }
    }

    # 6. Specific Popular Game AppData Dump Directories
    $knownGameDirs = @(
        "$effLocalAppData\Pearl Abyss\DumpCache",
        "$effLocalAppData\BeamNG.drive",
        "$effLocalAppData\Maine\Saved\Crashes",
        "$effLocalAppData\CD Projekt Red\Cyberpunk 2077\Crashes",
        "$effLocalAppData\Cyberpunk 2077\Crashes",
        (Join-Path $effUserProfile "Documents\My Games\Starfield\CrashDumps"),
        "$effLocalAppData\Starfield",
        "$effLocalAppData\CAPCOM",
        (Join-Path $effUserProfile "Documents\Battlefield 2042\CrashDumps")
    )
    foreach ($kd in $knownGameDirs) {
        if (Test-Path $kd -ErrorAction SilentlyContinue) { $dirs.Add($kd) }
    }

    return $dirs | Select-Object -Unique
}

function Get-DcCrashDumps {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [datetime]$Cutoff = (Get-Date).AddHours(-48),

        [Parameter(Mandatory = $false)]
        [datetime]$EndTime = (Get-Date),

        [Parameter(Mandatory = $false)]
        [switch]$LatestOnly,

        [Parameter(Mandatory = $false)]
        [string[]]$CustomDirectories
    )

    $searchDirs = if ($CustomDirectories) { $CustomDirectories } else { Get-DcDumpDirectories }
    $foundFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()

    foreach ($dir in $searchDirs) {
        if (Test-Path $dir) {
            $files = Get-ChildItem -Path $dir -Recurse -Include "*.dmp", "__sentry-event" -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge $Cutoff -and $_.LastWriteTime -le $EndTime }
            if ($files) {
                foreach ($f in $files) { $foundFiles.Add($f) }
            }
        }
    }

    # Also check C:\Windows\MEMORY.DMP if modified within window
    $memDump = Join-Path $env:SystemRoot "MEMORY.DMP"
    if (Test-Path $memDump) {
        $mf = Get-Item $memDump -ErrorAction SilentlyContinue
        if ($mf -and $mf.LastWriteTime -ge $Cutoff -and $mf.LastWriteTime -le $EndTime) {
            $foundFiles.Add($mf)
        }
    }

    # Deduplicate by canonical path, and deduplicate exact file copies (e.g. a minidump copied into $PWD),
    # preferring Windows system dump directories over local working-directory copies.
    $uniqueByPath = @{}
    foreach ($f in $foundFiles) {
        $canon = try { [System.IO.Path]::GetFullPath($f.FullName).ToLowerInvariant() } catch { $f.FullName.ToLowerInvariant() }
        if (-not $uniqueByPath.ContainsKey($canon)) { $uniqueByPath[$canon] = $f }
    }

    $winRootNorm = if ($env:SystemRoot) { $env:SystemRoot.ToLowerInvariant() } else { "c:\windows" }
    $uniqueByIdentity = @{}
    foreach ($f in $uniqueByPath.Values) {
        $idKey = "{0}|{1}|{2}" -f $f.Name.ToLowerInvariant(), $f.Length, $f.LastWriteTimeUtc.ToString("yyyyMMddHHmmss")
        if (-not $uniqueByIdentity.ContainsKey($idKey)) {
            $uniqueByIdentity[$idKey] = $f
        } else {
            $existing = $uniqueByIdentity[$idKey]
            $newIsSys = $f.FullName.ToLowerInvariant().StartsWith($winRootNorm)
            $oldIsSys = $existing.FullName.ToLowerInvariant().StartsWith($winRootNorm)
            if ($newIsSys -and -not $oldIsSys) {
                $uniqueByIdentity[$idKey] = $f
            }
        }
    }

    # Windows writes LiveKernelReports pairs with the same filename: a small triage dump in a component
    # subfolder (e.g. LiveKernelReports\NDIS\NDIS-*.dmp) and a multi-GB full dump in LiveKernelReports\NDIS-*.dmp.
    # Deduplicate by filename, preferring the subdirectory mini live dump over the root companion dump.
    $finalDumps = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
    $liveByName = @{}
    foreach ($f in $uniqueByIdentity.Values) {
        if ($f.FullName -match '(?i)(?:^|[\\/])LiveKernelReports(?:[\\/]|$)') {
            $lkKey = $f.Name.ToLowerInvariant()
            if (-not $liveByName.ContainsKey($lkKey)) {
                $liveByName[$lkKey] = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
            }
            $liveByName[$lkKey].Add($f)
        } else {
            $finalDumps.Add($f)
        }
    }
    foreach ($lkKey in $liveByName.Keys) {
        $group = @($liveByName[$lkKey])
        if ($group.Count -eq 1) {
            $finalDumps.Add($group[0])
        } else {
            $preferred = $group | Sort-Object `
                @{ Expression = { if ($_.DirectoryName -notmatch '(?i)[\\/]LiveKernelReports$') { 0 } else { 1 } }; Ascending = $true }, `
                @{ Expression = { if ($_.Length -gt 0) { $_.Length } else { [long]::MaxValue } }; Ascending = $true }, `
                @{ Expression = { $_.LastWriteTime }; Descending = $true } |
                Select-Object -First 1
            if ($preferred) { $finalDumps.Add($preferred) }
        }
    }

    $sorted = $finalDumps | Sort-Object LastWriteTime -Descending
    if ($LatestOnly -and $sorted) {
        return @($sorted | Select-Object -First 1)
    }
    return @($sorted)
}

function Test-DcLiveKernelReportFile {
    param($FileOrPath)
    $full = if ($FileOrPath -is [System.IO.FileInfo]) { $FileOrPath.FullName } else { [string]$FileOrPath }
    if (-not $full) { return $false }
    $name = [System.IO.Path]::GetFileName($full)
    return [bool](
        ($full -match '(?i)(?:^|[\\/])LiveKernelReports(?:[\\/]|$)') -or
        ($name -match '^(?i)(WATCHDOG|NDIS|USBHUB3|PDC|PoW32kWatchdog|win32kbase|AMD_WATCHDOG|AMD_REPORT_UM)-')
    )
}

function Get-DcLatestDumpFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$LookbackDays = 30,

        [Parameter(Mandatory = $false)]
        [string[]]$CustomDirectories,

        [Parameter(Mandatory = $false)]
        [switch]$ExcludeLiveKernelReports,

        [Parameter(Mandatory = $false)]
        [switch]$LiveKernelReportsOnly
    )

    $cutoff = (Get-Date).AddDays(-$LookbackDays)
    $dumps = @(Get-DcCrashDumps -Cutoff $cutoff -CustomDirectories $CustomDirectories)
    if ($ExcludeLiveKernelReports) {
        $dumps = @($dumps | Where-Object { -not (Test-DcLiveKernelReportFile $_) })
    } elseif ($LiveKernelReportsOnly) {
        $dumps = @($dumps | Where-Object { Test-DcLiveKernelReportFile $_ })
    }
    if ($dumps -and $dumps.Count -gt 0) {
        return ($dumps | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
    }
    return $null
}

function Get-DcExceptionMeaning {
    param([string]$CodeHex)

    switch ($CodeHex.ToUpper()) {
        "0xC0000005" { "STATUS_ACCESS_VIOLATION" }
        "0xC0000409" { "STATUS_STACK_BUFFER_OVERRUN (fast-fail)" }
        "0x80000003" { "STATUS_BREAKPOINT" }
        "0xC000001D" { "STATUS_ILLEGAL_INSTRUCTION" }
        "0xC00000FD" { "STATUS_STACK_OVERFLOW" }
        "0x887A0006" { "DXGI_ERROR_DEVICE_HUNG" }
        "0x887A0005" { "DXGI_ERROR_DEVICE_REMOVED" }
        "0x887A0001" { "DXGI_ERROR_INVALID_CALL" }
        "0x887A002B" { "DXGI_ERROR_DRIVER_INTERNAL_ERROR" }
        "0xE06D7363" { "C++ exception (0xE06D7363)" }
        "0x00000093" { "INVALID_KERNEL_HANDLE" }
        "0x00000141" { "LiveKernelEvent 0x141 (VIDEO_ENGINE_TDR_TIMEOUT)" }
        "0x00000117" { "LiveKernelEvent 0x117 (VIDEO_TDR_TIMEOUT_DETECTED)" }
        "0x00000193" { "LiveKernelEvent 0x193 (VIDEO_DXGKRNL_LIVEDUMP)" }
        "0x0000015E" { "LiveKernelEvent 0x15E (BUGCODE_NDIS_DRIVER_LIVE_DUMP - Non-Fatal Network Recovery)" }
        "0xA1000001" { "LiveKernelEvent 0xA1000001 (AMD_WATCHDOG)" }
        "0xA2000002" { "LiveKernelEvent 0xA2000002 (AMD_REPORT_UM)" }
        "0x000001B8" { "LiveKernelEvent 0x1B8 (VIDEO_DXGKRNL_BLACK_SCREEN_LIVEDUMP)" }
        "0x000001A8" { "LiveKernelEvent 0x1A8 (VIDEO_DXGKRNL_SYSMM_FATAL_ERROR)" }
        "0x00000000" { "exit code 0 recorded by crash handler" }
        "ASSERTION"  { "Assertion recorded" }
        "SENTRY_FATAL" { "Sentry Native Crashpad Fatal Crash Event" }
        default      { "Unhandled Exception" }
    }
}

$script:CachedCdbPath = $null
$script:CachedPnpEntities = $null

function Resolve-DcHardwareIdName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$HardwareId,

        [Parameter(Mandatory = $false)]
        [object[]]$PnpEntities = $null
    )

    if ([string]::IsNullOrWhiteSpace($HardwareId)) { return $null }
    $cleanId = $HardwareId.Trim()

    $entities = $PnpEntities
    if ($null -eq $entities) {
        if ($null -eq $script:CachedPnpEntities) {
            try {
                $script:CachedPnpEntities = @(Get-CimInstance -ClassName Win32_PnPEntity -Property Name, Caption, Description, PNPDeviceID, HardwareID -ErrorAction SilentlyContinue)
            } catch {
                $script:CachedPnpEntities = @()
            }
        }
        $entities = $script:CachedPnpEntities
    }

    $ven = $null
    $dev = $null
    $subsys = $null
    if ($cleanId -match '(?i)VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})(?:&SUBSYS_([0-9A-Fa-f]{8}))?') {
        $ven = $Matches[1].ToUpperInvariant()
        $dev = $Matches[2].ToUpperInvariant()
        if ($Matches[3]) { $subsys = $Matches[3].ToUpperInvariant() }
    } elseif ($cleanId -match '(?i)VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})') {
        $ven = $Matches[1].ToUpperInvariant()
        $dev = $Matches[2].ToUpperInvariant()
    }

    $matchedEntity = $null
    if ($entities -and $entities.Count -gt 0) {
        # 1. Exact or prefix match on PNPDeviceID or HardwareID
        foreach ($ent in $entities) {
            if (-not $ent) { continue }
            $pnpId = if ($ent.PSObject.Properties['PNPDeviceID'] -and $ent.PNPDeviceID) { [string]$ent.PNPDeviceID } else { '' }
            $hwIds = if ($ent.PSObject.Properties['HardwareID'] -and $ent.HardwareID) { @($ent.HardwareID | ForEach-Object { [string]$_ }) } else { @() }
            if ($pnpId -and ($pnpId -ieq $cleanId -or $pnpId.StartsWith($cleanId, [System.StringComparison]::OrdinalIgnoreCase) -or $cleanId.StartsWith($pnpId, [System.StringComparison]::OrdinalIgnoreCase))) {
                $matchedEntity = $ent; break
            }
            foreach ($h in $hwIds) {
                if ($h -and ($h -ieq $cleanId -or $cleanId.StartsWith($h, [System.StringComparison]::OrdinalIgnoreCase))) {
                    $matchedEntity = $ent; break
                }
            }
            if ($matchedEntity) { break }
        }

        # 2. Match VEN_xxxx&DEV_yyyy&SUBSYS_zzzzzzzz if present
        if (-not $matchedEntity -and $ven -and $dev -and $subsys) {
            $subPat = "(?i)(?:VEN_${ven}&DEV_${dev}&SUBSYS_${subsys})"
            foreach ($ent in $entities) {
                if (-not $ent) { continue }
                $allIds = @($ent.PNPDeviceID) + @($ent.HardwareID)
                if (($allIds -join "`n") -match $subPat) { $matchedEntity = $ent; break }
            }
        }

        # 3. Match VEN_xxxx&DEV_yyyy (or VID_xxxx&PID_yyyy)
        if (-not $matchedEntity -and $ven -and $dev) {
            $vdPat = "(?i)(?:VEN_${ven}&DEV_${dev}|VID_${ven}&PID_${dev})\b"
            foreach ($ent in $entities) {
                if (-not $ent) { continue }
                $allIds = @($ent.PNPDeviceID) + @($ent.HardwareID)
                if (($allIds -join "`n") -match $vdPat) { $matchedEntity = $ent; break }
            }
        }
    }

    if ($matchedEntity) {
        $rawName = if ($matchedEntity.PSObject.Properties['Name'] -and $matchedEntity.Name) { [string]$matchedEntity.Name } elseif ($matchedEntity.PSObject.Properties['Caption'] -and $matchedEntity.Caption) { [string]$matchedEntity.Caption } elseif ($matchedEntity.PSObject.Properties['Description'] -and $matchedEntity.Description) { [string]$matchedEntity.Description } else { '' }
        $rawName = $rawName.Trim() -replace "^[^']+?'s\s+", ""
        if ($env:USERPROFILE) { $rawName = $rawName.Replace($env:USERPROFILE, "%USERPROFILE%") }
        $rawName = $rawName -replace '(?i)[a-zA-Z]:\\Users\\[^\\]+', '%USERPROFILE%'
        if ($rawName) { return $rawName }
    }

    # Offline fallback when the dump originates from another machine or Win32_PnPEntity had no match
    if ($ven -and $dev) {
        $knownDevices = @{
            '14C3&0616' = 'MediaTek Wi-Fi 6E MT7922 (RZ616) Wireless LAN Card'
            '14C3&7925' = 'MediaTek Wi-Fi 7 MT7925 Wireless LAN Card'
            '8086&15F3' = 'Intel Ethernet Controller I225-V'
            '8086&125C' = 'Intel Ethernet Controller I226-V'
            '8086&2725' = 'Intel Wi-Fi 6E AX210'
            '10EC&8125' = 'Realtek PCIe 2.5GbE Family Controller'
            '10EC&8168' = 'Realtek PCIe GbE Family Controller'
        }
        $vdKey = "$ven&$dev"
        if ($knownDevices.ContainsKey($vdKey)) { return $knownDevices[$vdKey] }

        $knownVendors = @{
            '14C3' = 'MediaTek'
            '8086' = 'Intel'
            '10EC' = 'Realtek'
            '1002' = 'AMD'
            '10DE' = 'NVIDIA'
            '14E4' = 'Broadcom'
            '17CB' = 'Qualcomm'
            '1B21' = 'ASMedia'
            '15B7' = 'WD / SanDisk'
            '144D' = 'Samsung'
            '1987' = 'Phison'
        }
        if ($knownVendors.ContainsKey($ven)) {
            return "$($knownVendors[$ven]) PCI Device (DEV_$dev)"
        }
    }

    return $null
}

function Read-DcPagedu64Header {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [byte[]]$Bytes
    )

    $buf = $null
    if ($Bytes) {
        $buf = $Bytes
    } elseif ($Path -and (Test-Path -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        try {
            $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            try {
                if ($fs.Length -lt 4096) { return $null }
                $buf = New-Object byte[] 4096
                $read = 0
                while ($read -lt 4096) {
                    $n = $fs.Read($buf, $read, 4096 - $read)
                    if ($n -le 0) { break }
                    $read += $n
                }
                if ($read -lt 4096) { return $null }
            } finally {
                $fs.Dispose()
            }
        } catch {
            return $null
        }
    }

    if (-not $buf -or $buf.Length -lt 4096) { return $null }

    $sig = [System.BitConverter]::ToUInt32($buf, 0)
    $validDump = [System.BitConverter]::ToUInt32($buf, 4)
    # 'PAGE' = 0x45474150, 'DU64' = 0x34365544
    if ($sig -ne 0x45474150 -or $validDump -ne 0x34365544) {
        return $null
    }

    $minorVersion = [System.BitConverter]::ToUInt32($buf, 0x000C)
    $machineType = [System.BitConverter]::ToUInt32($buf, 0x0030)
    $numProcessors = [System.BitConverter]::ToUInt32($buf, 0x0034)
    $bugCheckCode = [System.BitConverter]::ToUInt32($buf, 0x0038)
    $p1 = [System.BitConverter]::ToUInt64($buf, 0x0040)
    $p2 = [System.BitConverter]::ToUInt64($buf, 0x0048)
    $p3 = [System.BitConverter]::ToUInt64($buf, 0x0050)
    $p4 = [System.BitConverter]::ToUInt64($buf, 0x0058)
    $dumpType = [System.BitConverter]::ToUInt32($buf, 0x0F88)
    $sysTimeRaw = [System.BitConverter]::ToInt64($buf, 0x0FA8)
    $uptimeRaw = [System.BitConverter]::ToInt64($buf, 0x0FB8)

    $arch = switch ($machineType) {
        0x8664 { "64-bit (x64)" }
        0xAA64 { "64-bit (ARM64)" }
        0x014C { "32-bit (x86)" }
        default { "Arch 0x{0:X}" -f $machineType }
    }

    $dumpTypeName = switch ($dumpType) {
        1 { "Full Memory Dump" }
        2 { "Kernel Summary Dump" }
        4 { "Small Memory Dump (Minidump)" }
        5 { "Bitmap Dump" }
        6 { "Active Memory Dump" }
        default { "Kernel Dump ($dumpType)" }
    }

    $crashTime = $null
    if ($sysTimeRaw -gt 0) {
        try {
            $maxFt = [datetime]::MaxValue.ToFileTimeUtc()
            if ($sysTimeRaw -le $maxFt) {
                $crashTime = [datetime]::FromFileTime($sysTimeRaw)
            }
        } catch {}
    }

    $uptimeStr = $null
    if ($uptimeRaw -gt 0) {
        try {
            $ts = [timespan]::FromTicks($uptimeRaw)
            $uptimeStr = "{0} days {1}:{2:D2}:{3:D2}.{4:D3}" -f [int]$ts.TotalDays, $ts.Hours, $ts.Minutes, $ts.Seconds, $ts.Milliseconds
        } catch {}
    }

    return [PSCustomObject]@{
        Signature        = "PAGEDU64"
        OsBuild          = $minorVersion
        Architecture     = $arch
        ProcessorCount   = $numProcessors
        BugCheckCode     = ("0x{0:X8}" -f $bugCheckCode)
        BugcheckArgs     = @(
            ("0x{0:X}" -f $p1),
            ("0x{0:X}" -f $p2),
            ("0x{0:X}" -f $p3),
            ("0x{0:X}" -f $p4)
        )
        DumpType         = $dumpType
        DumpTypeName     = $dumpTypeName
        CrashTime        = $crashTime
        Uptime           = $uptimeStr
        HeaderParsed     = $true
    }
}

function Find-DcCdbPath {
    if ($script:CachedCdbPath -and (Test-Path -LiteralPath $script:CachedCdbPath)) {
        return $script:CachedCdbPath
    }
    try {
        $appx = Get-AppxPackage -Name *WinDbg* -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($appx -and $appx.InstallLocation) {
            $c = Join-Path $appx.InstallLocation "amd64\cdb.exe"
            if (Test-Path -LiteralPath $c) {
                $script:CachedCdbPath = $c
                return $c
            }
        }
    } catch {}

    $staticCandidates = @(
        "C:\Program Files\WindowsApps\Microsoft.WinDbg_1.2611.4001.0_x64__8wekyb3d8bbwe\amd64\cdb.exe",
        "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
        "C:\Program Files\Debugging Tools for Windows (x64)\cdb.exe"
    )
    foreach ($cand in $staticCandidates) {
        if (Test-Path -LiteralPath $cand) {
            $script:CachedCdbPath = $cand
            return $cand
        }
    }

    try {
        $cmd = Get-Command cdb.exe -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source)) {
            $script:CachedCdbPath = $cmd.Source
            return $cmd.Source
        }
    } catch {}

    return $null
}

function Invoke-DcDumpStackTrace {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DumpPath,
        [string]$CdbPath = $null,
        [int]$TimeoutSeconds = 40,
        [string]$RawOutputDir = $null,
        [string]$PreReadOutput = $null
    )

    $emptyResult = [PSCustomObject]@{
        CallStack          = @()
        ApiContext         = $null
        BugcheckCode       = $null
        BugcheckArgs       = @()
        FailureBucket      = $null
        CrashTime          = $null
        Uptime             = $null
        AnalysisDetail     = $null
        ProbablyCausedBy   = $null
        ModuleName         = $null
        ImageName          = $null
        SymbolName         = $null
        RawOutputPath      = $null
        CdbInspected       = $false
        IsLiveKernelDump   = $false
        HardwareId         = $null
        HardwareDeviceName = $null
    }

    $isKernel = ($DumpPath -match '(?i)SystemRoot|Windows\\(Minidump|LiveKernelReports)|MEMORY\.DMP|WATCHDOG|\d{6}-\d{5}-\d{2}\.dmp')

    $frames = [System.Collections.Generic.List[string]]::new()
    $apiContext = $null
    $kernelBugcheck = $null
    $kernelBugcheckArgs = @()
    $failureBucket = $null
    $probablyCausedBy = $null
    $moduleName = $null
    $imageName = $null
    $symbolName = $null
    $rawPath = $null
    $crashTime = $null
    $uptimeText = $null
    $analysisDetail = $null
    $hardwareId = $null
    $hardwareDeviceName = $null
    $isLiveKernelDump = $false
    $out = ""

    if (-not [string]::IsNullOrEmpty($PreReadOutput)) {
        $out = $PreReadOutput
    } else {
        $resolvedCdb = if ($CdbPath) { $CdbPath } else { Find-DcCdbPath }
        if (-not $resolvedCdb -or -not (Test-Path -LiteralPath $resolvedCdb)) {
            return $emptyResult
        }

        # Symbols: local cache plus Microsoft symbol server. Set DRIVERCHECK_OFFLINE_SYMBOLS=1 to use the local cache only.
        $dcAppData = if ($env:DRIVERCHECK_APPDATA_DIR) {
            $env:DRIVERCHECK_APPDATA_DIR
        } elseif (Get-Command Get-DcAppDataRoot -ErrorAction SilentlyContinue) {
            Get-DcAppDataRoot -Create
        } else {
            Join-Path $env:LOCALAPPDATA "DriverCheck"
        }
        $localSym = Join-Path $dcAppData "SymCache"
        if (-not (Test-Path $localSym)) { New-Item -ItemType Directory -Path $localSym -Force -ErrorAction SilentlyContinue | Out-Null }
        $symPath = if ($env:DRIVERCHECK_OFFLINE_SYMBOLS -eq '1') { "cache*$localSym" } else { "srv*$localSym*https://msdl.microsoft.com/download/symbols" }
        $symArg = "-y `"$symPath`""

        $cdbCommands = if ($isKernel) {
            ".bugcheck; .echo ===ANALYZE===; !analyze -v; .echo ===STACK===; k 25; .echo ===ENDSTACK===; q"
        } else {
            ".ecxr; .echo ===STACK===; k 25; .echo ===ENDSTACK===; q"
        }
        $cdbArgs = "-z `"$DumpPath`" $symArg -c `"$cdbCommands`""

        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $resolvedCdb
            $psi.Arguments = $cdbArgs
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.CreateNoWindow = $true

            $proc = [System.Diagnostics.Process]::Start($psi)
            $outTask = $proc.StandardOutput.ReadToEndAsync()
            $errTask = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
                try { $proc.Kill() } catch {}
            }
            $out = $outTask.GetAwaiter().GetResult()
        } catch {}
    }

    if ($out) {
        # Persist raw debugger output when produced by live CDB so it can be shared / reviewed.
        if ([string]::IsNullOrEmpty($PreReadOutput)) {
            try {
                if (-not $RawOutputDir) {
                    $dcAppDataOut = if ($env:DRIVERCHECK_APPDATA_DIR) {
                        $env:DRIVERCHECK_APPDATA_DIR
                    } elseif (Get-Command Get-DcAppDataRoot -ErrorAction SilentlyContinue) {
                        Get-DcAppDataRoot -Create
                    } else {
                        Join-Path $env:LOCALAPPDATA "DriverCheck"
                    }
                    $RawOutputDir = Join-Path $dcAppDataOut "DumpAnalysis"
                }
                if (-not (Test-Path $RawOutputDir)) { New-Item -ItemType Directory -Path $RawOutputDir -Force | Out-Null }
                $rawPath = Join-Path $RawOutputDir ("{0}.cdb.txt" -f [System.IO.Path]::GetFileName($DumpPath))
                Set-Content -LiteralPath $rawPath -Value $out -Encoding UTF8
            } catch { $rawPath = $null }
        }

        # Markers must be on their own line (cdb also echoes the command string containing them).
        $mkIdx = {
            param($name)
            $m = [regex]::Match($out, "(?m)^$([regex]::Escape($name))\s*$")
            if ($m.Success) { $m.Index } else { -1 }
        }
        $analyzeIdx = & $mkIdx '===ANALYZE==='
        $stackIdx = & $mkIdx '===STACK==='
        $endIdx = & $mkIdx '===ENDSTACK==='

        $headText = if ($analyzeIdx -ge 0) { $out.Substring(0, $analyzeIdx) } elseif ($stackIdx -ge 0) { $out.Substring(0, $stackIdx) } else { $out }
        $analyzeText = if ($analyzeIdx -ge 0 -and $stackIdx -gt $analyzeIdx) { $out.Substring($analyzeIdx, $stackIdx - $analyzeIdx) } elseif ($analyzeIdx -ge 0) { $out.Substring($analyzeIdx) } else { "" }
        $stackText = if ($stackIdx -ge 0) {
            if ($endIdx -gt $stackIdx) { $out.Substring($stackIdx, $endIdx - $stackIdx) } else { $out.Substring($stackIdx) }
        } else { "" }

        foreach ($l in ($headText -split '\r?\n')) {
            if ($l -match 'Bugcheck code\s+([0-9a-fA-F]+)') { $kernelBugcheck = "0x$($Matches[1])" }
            if ($l -match '^Debug session time:\s+(\w{3} \w{3}\s+\d+ \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4})') {
                $dt = [datetime]::MinValue
                $s = ($Matches[1] -replace '\s+', ' ' -replace '(\.\d+)', '')
                if ([datetime]::TryParseExact($s, 'ddd MMM d HH:mm:ss yyyy', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$dt)) { $crashTime = $dt }
            }
            if ($l -match '^System Uptime:\s+(.+?)\s*$') { $uptimeText = $Matches[1] }
            if ($l -match '^Arguments\s+([0-9a-fA-F`\s]+)') {
                $kernelBugcheckArgs = @($Matches[1].Trim() -split '\s+' | ForEach-Object { "0x$($_ -replace '`','')" })
            }
        }

        foreach ($l in ($analyzeText -split '\r?\n')) {
            if (-not $failureBucket -and $l -match '^FAILURE_BUCKET_ID:\s+(.+?)\s*$') { $failureBucket = $Matches[1] }
            elseif (-not $probablyCausedBy -and $l -match '^PROBABLY_CAUSED_BY:\s+(.+?)\s*$') { $probablyCausedBy = $Matches[1] }
            elseif (-not $moduleName -and $l -match '^MODULE_NAME:\s+(\S+)') { $moduleName = $Matches[1] }
            elseif (-not $imageName -and $l -match '^IMAGE_NAME:\s+(\S+)') { $imageName = $Matches[1] }
            elseif (-not $symbolName -and $l -match '^SYMBOL_NAME:\s+(.+?)\s*$') { $symbolName = $Matches[1] }
            elseif (-not $hardwareId -and $l -match '^HARDWARE_ID:\s+(\S.+?)\s*$') { $hardwareId = $Matches[1].Trim() }
        }
        if (-not $hardwareId -and $analyzeText -match '(?m)^\s*Key\s*:\s*Hardware\.HardwareID\s*\r?\n\s*Value:\s*(\S.+?)\s*$') {
            $hardwareId = $Matches[1].Trim()
        }
        if (-not $kernelBugcheck -and $analyzeText -match '(?m)^BUGCHECK_CODE:\s+([0-9a-fA-F]+)\s*$') {
            $bcHex = $Matches[1].Trim().ToUpperInvariant().PadLeft(8, '0')
            $kernelBugcheck = "0x$bcHex"
        }
        if ($hardwareId) {
            $hardwareDeviceName = Resolve-DcHardwareIdName -HardwareId $hardwareId
        }

        # Bugcheck name/description, argument meanings and process context straight from the debugger's analysis.
        $bcName = $null; $bcDesc = New-Object System.Collections.Generic.List[string]; $argDescs = New-Object System.Collections.Generic.List[object]; $procName = $null
        $aLines = $analyzeText -split '\r?\n'
        $hdr = -1
        for ($i = 0; $i -lt $aLines.Count; $i++) { if ($aLines[$i] -match 'Bugcheck Analysis') { $hdr = $i; break } }
        if ($hdr -ge 0) {
            $j = $hdr + 1
            while ($j -lt $aLines.Count -and ($aLines[$j] -match '^\*+\s*$' -or $aLines[$j] -match '^\*\s*\*?\s*$' -or [string]::IsNullOrWhiteSpace($aLines[$j]))) { $j++ }
            if ($j -lt $aLines.Count) { $bcName = $aLines[$j].Trim(); $j++ }
            while ($j -lt $aLines.Count -and $aLines[$j] -notmatch '^Arguments:') { if ($aLines[$j].Trim()) { $bcDesc.Add($aLines[$j].Trim()) }; $j++ }
        }
        foreach ($l in $aLines) {
            if ($l -match '^Arg([1-4]):\s*([0-9a-fA-F`]+)(?:,\s*(.*))?$') {
                if (@($argDescs | Where-Object { $_.Index -eq [int]$Matches[1] }).Count -eq 0) {
                    $argDescs.Add([PSCustomObject]@{ Index = [int]$Matches[1]; Value = "0x$($Matches[2])"; Description = $(if ($Matches[3]) { $Matches[3].Trim() } else { '' }) })
                }
            }
            if (-not $procName -and $l -match '^PROCESS_NAME:\s+(.+?)\s*$') { $procName = $Matches[1] }
        }
        $analysisDetail = [PSCustomObject]@{
            BugcheckName = $bcName
            Description  = [string]::Join(' ', $bcDesc.ToArray())
            ArgList      = $argDescs.ToArray()
            ProcessName  = $procName
        }

        $isLiveKernelDump = [bool](
            (Test-DcLiveKernelReportFile $DumpPath) -or
            ($headText -match '(?i)DUMP_FILE_ATTRIBUTES:.*\bLive Generated Dump\b') -or
            ($analyzeText -match '(?i)never be used for a real BugCheck;\s*it is used to identify live dumps') -or
            ($failureBucket -and $failureBucket -match '^LKD_') -or
            ($kernelBugcheck -and $kernelBugcheck -match '(?i)^0x0*(141|117|193|15e|1b8|1a8|a1000001|a2000002)$')
        )

        # If the kernel image/symbols could not be loaded, !analyze reports a bogus WRONG_SYMBOLS bucket. Don't present that as a finding.
        if ($failureBucket -match 'WRONG_SYMBOLS' -or $imageName -match 'wrong\.symbols') {
            $failureBucket = $null
            $moduleName = $null
            $imageName = $null
            $symbolName = $null
            $probablyCausedBy = "Undetermined - ntoskrnl symbols/image could not be loaded (symbol server unreachable or build not published); 'nt' frame names are unreliable"
        }

        $inStack = $false
        foreach ($l in ($stackText -split '\r?\n')) {
            if ($l -match 'Child-SP|RetAddr') { $inStack = $true; continue }
            if ($inStack -and $l -match '^(?:[0-9a-fA-F]+\s+)?([0-9a-fA-F`]+)\s+([0-9a-fA-F`]+)\s+(.+)$') {
                $frames.Add($Matches[3].Trim())
            }
        }
    }

    $allFramesText = $frames -join "`n"
    $hay = $allFramesText + "`n" + $moduleName + "`n" + $imageName + "`n" + $failureBucket
    if ($allFramesText -match '(?i)CreateComputePipelines') {
        $apiContext = "Vulkan Compute Pipeline Creation / Shader Compilation (vkCreateComputePipelines)"
    } elseif ($allFramesText -match '(?i)CreateGraphicsPipelines') {
        $apiContext = "Vulkan Graphics Pipeline Creation / Shader Compilation (vkCreateGraphicsPipelines)"
    } elseif ($allFramesText -match '(?i)CreateComputePipelineState') {
        $apiContext = "Direct3D 12 Compute Pipeline Creation / Shader Compilation (CreateComputePipelineState)"
    } elseif ($allFramesText -match '(?i)CreateGraphicsPipelineState') {
        $apiContext = "Direct3D 12 Graphics Pipeline Creation / Shader Compilation (CreateGraphicsPipelineState)"
    } elseif ($allFramesText -match '(?i)vkQueueSubmit') {
        $apiContext = "Vulkan Queue Submission / GPU Work Execution (vkQueueSubmit)"
    } elseif ($allFramesText -match '(?i)ExecuteCommandLists') {
        $apiContext = "Direct3D 12 Command List Execution (ExecuteCommandLists)"
    } elseif ($allFramesText -match '(?i)vkCmdDispatch|ID3D12GraphicsCommandList::Dispatch') {
        $apiContext = "Compute Shader Dispatch Execution"
    } elseif ($allFramesText -match '(?i)vkCmdDraw|DrawIndexedInstanced|DrawInstanced') {
        $apiContext = "Geometry Draw Call Dispatch"
    } elseif ($hay -match '(?i)VidSchiResetEngine|VidSchiSendToExecutionQueue|dxgmms2|dxgkrnl|amdkmdag|nvlddmkm') {
        # Only label as a GPU scheduler problem when GPU-stack modules actually appear (not merely KeBugCheckEx).
        if ($hay -match 'amdkmdag') {
            $apiContext = "AMD Kernel Display Driver (amdkmdag.sys) GPU Scheduler Timeout / Reset"
        } elseif ($hay -match 'nvlddmkm') {
            $apiContext = "NVIDIA Kernel Display Driver (nvlddmkm.sys) GPU Scheduler Timeout / Reset"
        } else {
            $apiContext = "DirectX Graphics Kernel Scheduler Watchdog Timeout (dxgkrnl / dxgmms2)"
        }
    }

    return [PSCustomObject]@{
        CallStack          = @($frames)
        ApiContext         = $apiContext
        BugcheckCode       = $kernelBugcheck
        BugcheckArgs       = @($kernelBugcheckArgs)
        FailureBucket      = $failureBucket
        CrashTime          = $crashTime
        Uptime             = $uptimeText
        AnalysisDetail     = $analysisDetail
        ProbablyCausedBy   = $probablyCausedBy
        ModuleName         = $moduleName
        ImageName          = $imageName
        SymbolName         = $symbolName
        RawOutputPath      = $rawPath
        CdbInspected       = ($frames.Count -gt 0 -or $null -ne $kernelBugcheck)
        IsLiveKernelDump   = $isLiveKernelDump
        HardwareId         = $hardwareId
        HardwareDeviceName = $hardwareDeviceName
    }
}

function Update-DcMinidumpFromCdb {
    param(
        [Parameter(Mandatory = $true)]
        $DumpResult,
        [Parameter(Mandatory = $true)]
        $StackInfo
    )

    if (-not $StackInfo -or -not $StackInfo.CdbInspected) { return }

    $DumpResult.CallStack = @($StackInfo.CallStack)
    $DumpResult.ApiContext = $StackInfo.ApiContext
    $DumpResult.CdbInspected = $true
    $DumpResult.FailureBucket = $StackInfo.FailureBucket
    $DumpResult.CrashTime = $StackInfo.CrashTime
    $DumpResult.Uptime = $StackInfo.Uptime
    $DumpResult.AnalysisDetail = $StackInfo.AnalysisDetail
    $DumpResult.ProbablyCausedBy = $StackInfo.ProbablyCausedBy
    $DumpResult.DebuggerModuleName = $StackInfo.ModuleName
    $DumpResult.DebuggerImageName = $StackInfo.ImageName
    $DumpResult.DebuggerSymbolName = $StackInfo.SymbolName
    $DumpResult.RawAnalysisPath = $StackInfo.RawOutputPath
    if ($StackInfo.PSObject.Properties['HardwareId'] -and $StackInfo.HardwareId) {
        $DumpResult.HardwareId = $StackInfo.HardwareId
        $DumpResult.HardwareDeviceName = $StackInfo.HardwareDeviceName
    }
    if ($StackInfo.PSObject.Properties['IsLiveKernelDump'] -and $StackInfo.IsLiveKernelDump) {
        $DumpResult.IsLiveKernelReport = $true
    }

    if ($StackInfo.BugcheckCode) {
        $DumpResult.BugcheckArgs = @($StackInfo.BugcheckArgs)
        $DumpResult.ExceptionCode = $StackInfo.BugcheckCode
        $DumpResult.IsKernelDump = $true
        $liveMeaning = if ($DumpResult.IsLiveKernelReport) { Get-DcExceptionMeaning $StackInfo.BugcheckCode } else { $null }
        if ($liveMeaning -and $liveMeaning -ne 'Unhandled Exception') {
            $DumpResult.ExceptionMeaning = $liveMeaning
        } elseif (Get-Command Get-DcBugCheckMeaning -ErrorAction SilentlyContinue) {
            $DumpResult.ExceptionMeaning = Get-DcBugCheckMeaning $StackInfo.BugcheckCode
        } else {
            $DumpResult.ExceptionMeaning = Get-DcExceptionMeaning $StackInfo.BugcheckCode
        }
        $DumpResult.IsGraphicsCrash = [bool]($DumpResult.ExceptionCode -match '(?i)^0x0*(119|116|141|117|193|1b8|1a8|a1000001|a2000002)$')
    }

    if ($DumpResult.IsKernelDump -or -not $DumpResult.FaultingModule -or $DumpResult.FaultingModule -eq 'Unknown') {
        if ($StackInfo.ImageName -and $StackInfo.ImageName -notmatch '^(?i)wrong\.symbols') {
            $DumpResult.FaultingModule = $StackInfo.ImageName
        } elseif ($StackInfo.ModuleName -and $StackInfo.ModuleName -notmatch '^(?i)wrong\.symbols') {
            $DumpResult.FaultingModule = $StackInfo.ModuleName
        }
    }

    $shouldResolveIp = $DumpResult.IsKernelDump -or (-not $DumpResult.FaultingIP) -or ($DumpResult.FaultingIP -match '^0x[0-9a-fA-F]+$')
    if ($shouldResolveIp) {
        $wrapperFrameRegex = '^(?i)(nt!(KeBugCheckEx|KiBugCheck\w*|IopLiveDump\w*|MmDuplicateMemory\w*|IoCaptureLiveDump\w*|Dbgkp?Wer\w*)|watchdog!WdLog\w*|ndis!ndisMLiveBugCheck\w*)(?:[+!]|$)'
        $osGenericModRegex = '^(?i)(nt|ntkrnlmp|ntoskrnl|watchdog|dxgmms2|dxgkrnl)(\.(exe|sys))?$'

        $nonWrapperFrame = @($StackInfo.CallStack | Where-Object { $_ -and $_ -notmatch $wrapperFrameRegex } | Select-Object -First 1)[0]
        $modSpecificFrame = if ($StackInfo.ModuleName) {
            @($StackInfo.CallStack | Where-Object { $_ -and $_ -match "^(?i)$([regex]::Escape($StackInfo.ModuleName))(?:!|\+)" } | Select-Object -First 1)[0]
        } else { $null }

        $resolvedIp = $null
        if ($StackInfo.SymbolName -and $StackInfo.SymbolName -notmatch $wrapperFrameRegex) {
            if ($StackInfo.ModuleName -and ($StackInfo.SymbolName -ieq $StackInfo.ModuleName) -and $StackInfo.ImageName) {
                $resolvedIp = $StackInfo.ImageName
            } elseif ($StackInfo.ModuleName -and ($StackInfo.ModuleName -notmatch $osGenericModRegex) -and ($StackInfo.SymbolName -notmatch "^(?i)$([regex]::Escape($StackInfo.ModuleName))(?:!|\+|\.|$)")) {
                if ($modSpecificFrame) {
                    $resolvedIp = $modSpecificFrame
                } elseif ($StackInfo.ImageName) {
                    $resolvedIp = "$($StackInfo.ImageName) ($($StackInfo.SymbolName))"
                } else {
                    $resolvedIp = $StackInfo.SymbolName
                }
            } else {
                $resolvedIp = $StackInfo.SymbolName
            }
        } elseif ($modSpecificFrame -and ($StackInfo.ModuleName -notmatch $osGenericModRegex)) {
            $resolvedIp = $modSpecificFrame
        } elseif ($StackInfo.ImageName -and $StackInfo.ImageName -notmatch '^(?i)wrong\.symbols') {
            $resolvedIp = if ($nonWrapperFrame) { "$($StackInfo.ImageName) ($nonWrapperFrame)" } else { $StackInfo.ImageName }
        } elseif ($nonWrapperFrame) {
            $resolvedIp = $nonWrapperFrame
        } elseif ($StackInfo.CallStack.Count -gt 0) {
            $resolvedIp = $StackInfo.CallStack[0]
        }

        if ($resolvedIp) {
            $DumpResult.FaultingIP = $resolvedIp
        }
    }
}

function Read-DcMinidump {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [switch]$SkipCdb,

        [Parameter(Mandatory = $false)]
        [string]$PreReadCdbOutput = $null
    )

    if (-not (Test-Path $Path)) { return $null }

    $fileInfo = Get-Item $Path
    $cleanFullName = $fileInfo.FullName
    if ($env:USERPROFILE) {
        $cleanFullName = $cleanFullName.Replace($env:USERPROFILE, "%USERPROFILE%")
    }
    $cleanFullName = $cleanFullName -replace '(?i)[a-zA-Z]:\\Users\\[^\\]+', '%USERPROFILE%'

    $isLiveByPath = Test-DcLiveKernelReportFile $fileInfo
    $result = [PSCustomObject]@{
        FileName              = $fileInfo.Name
        FullName              = $cleanFullName
        Timestamp             = $fileInfo.LastWriteTime
        SizeMb                = [math]::Round($fileInfo.Length / 1MB, 2)
        Architecture          = "Unknown"
        ExceptionCode         = $null
        ExceptionMeaning      = $null
        FaultingModule        = $null
        FaultingIP            = $null
        IsGraphicsCrash       = $false
        IsShaderCompiler      = $false
        IsRogueKernelDriver   = $false
        IsOverlayFault        = $false
        OverlayName           = $null
        LoadedOverlays        = @()
        ThreadCount           = 0
        Modules               = @()
        UnloadedModules       = @()
        DriverModuleVersions  = @{}
        GpuDriverVersion      = $null
        MainExecutable        = $null
        MainExecutableVersion = $null
        Assertions            = @()
        IsKernelDump          = ($fileInfo.DirectoryName -match '(?i)SystemRoot|Windows\\(Minidump|LiveKernelReports)' -or $fileInfo.Name -match '(?i)MEMORY\.DMP|WATCHDOG|^\d{6}-\d{5}-\d{2}\.dmp$' -or $isLiveByPath)
        IsLiveKernelReport    = $isLiveByPath
        HardwareId            = $null
        HardwareDeviceName    = $null
        CallStack             = @()
        ApiContext            = $null
        BugcheckArgs          = @()
        FailureBucket         = $null
        CrashTime             = $null
        Uptime                = $null
        AnalysisDetail        = $null
        ProbablyCausedBy      = $null
        DebuggerModuleName    = $null
        DebuggerImageName     = $null
        DebuggerSymbolName    = $null
        RawAnalysisPath       = $null
        CdbInspected          = $false
    }

    if ($fileInfo.Name -match '__sentry-event') {
        try {
            $sBytes = [System.IO.File]::ReadAllBytes($Path)
            $sText = [System.Text.Encoding]::ASCII.GetString($sBytes)
            $result.Architecture = "64-bit (x64)"
            $result.ExceptionCode = "SENTRY_FATAL"
            $result.ExceptionMeaning = "Sentry Native Crashpad Fatal Crash Event"
            if ($sText -match 'app_name\?([a-zA-Z0-9_\-\.]+)') { $result.FaultingModule = $Matches[1] }
            $asserts = [System.Collections.Generic.List[string]]::new()
            if ($sText -match 'release\?([a-zA-Z0-9_\-\.@]+)') { $asserts.Add("Release: $($Matches[1])") }
            if ($sText -match 'BuildKey\?([a-zA-Z0-9_\-]+)') { $asserts.Add("Build: $($Matches[1])") }
            $result.Assertions = @($asserts)
        } catch {}
        return $result
    }

    if ($fileInfo.Name -notmatch '\.dmp$') { return $result }

    $fs = $null
    $br = $null
    $isMdmp = $false
    $hasThreadOrMemoryStream = $false
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $br = New-Object System.IO.BinaryReader($fs)

        $sig = $br.ReadUInt32() # 'MDMP' = 0x504D444D
        if ($sig -ne 0x504D444D) {
            # Check for Windows Kernel Dump signature ('PAGE' = 0x45474150 / PAGEDU64) or generic kernel dump
            if ($sig -eq 0x45474150) {
                $result.IsKernelDump = $true
                $result.Architecture = "64-bit (x64)"
                $hdr = Read-DcPagedu64Header -Path $Path
                if ($hdr) {
                    $result.Architecture = $hdr.Architecture
                    $result.ExceptionCode = $hdr.BugCheckCode
                    $result.BugcheckArgs = @($hdr.BugcheckArgs)
                    $result.CrashTime = $hdr.CrashTime
                    $result.Uptime = $hdr.Uptime
                    $result.IsGraphicsCrash = [bool]($hdr.BugCheckCode -match '(?i)^0x0*(119|116|141|117|193|1b8|1a8|a1000001|a2000002)$')
                    if (Get-Command Get-DcBugCheckMeaning -ErrorAction SilentlyContinue) {
                        $result.ExceptionMeaning = Get-DcBugCheckMeaning $hdr.BugCheckCode
                    } else {
                        $result.ExceptionMeaning = Get-DcExceptionMeaning $hdr.BugCheckCode
                    }
                    $result | Add-Member -NotePropertyName HeaderParsed -NotePropertyValue $true -Force
                    $result | Add-Member -NotePropertyName DumpTypeName -NotePropertyValue $hdr.DumpTypeName -Force
                    $result | Add-Member -NotePropertyName OsBuild -NotePropertyValue $hdr.OsBuild -Force
                }
            }
            if (-not $SkipCdb -and ($sig -eq 0x45474150 -or $fileInfo.Name -match '(?i)\.dmp$' -or -not [string]::IsNullOrEmpty($PreReadCdbOutput))) {
                $result.IsKernelDump = $true
                if ($result.Architecture -eq "Unknown") { $result.Architecture = "64-bit (x64)" }
                try {
                    $stackInfo = Invoke-DcDumpStackTrace -DumpPath $Path -PreReadOutput $PreReadCdbOutput
                    Update-DcMinidumpFromCdb -DumpResult $result -StackInfo $stackInfo
                } catch {}
            }
            return $result
        }

        $isMdmp = $true
        $ver = $br.ReadUInt32()
        $numStreams = $br.ReadUInt32()
        $streamDirRva = $br.ReadUInt32()
        $fs.Position = $streamDirRva

        $streams = @()
        for ($i = 0; $i -lt $numStreams; $i++) {
            $type = $br.ReadUInt32()
            $size = $br.ReadUInt32()
            $rva = $br.ReadUInt32()
            $streams += [PSCustomObject]@{ Type = $type; Size = $size; Rva = $rva }
        }
        $hasThreadOrMemoryStream = (@($streams | Where-Object { $_.Type -in @(3, 5, 9) }).Count -gt 0)

        # 1. SystemInfoStream (Type 7) -> Determine x86 vs x64
        $sysInfoStream = $streams | Where-Object { $_.Type -eq 7 } | Select-Object -First 1
        $arch = "AMD64"
        if ($sysInfoStream) {
            $fs.Position = $sysInfoStream.Rva
            $cpuArch = $br.ReadUInt16()
            switch ($cpuArch) {
                0 { $arch = "x86"; $result.Architecture = "32-bit (x86)" }
                9 { $arch = "AMD64"; $result.Architecture = "64-bit (x64)" }
                default { $result.Architecture = "Arch $cpuArch" }
            }
        }

        # 2. Module List (Type 4)
        $mods = [System.Collections.Generic.List[PSCustomObject]]::new()
        $modStream = $streams | Where-Object { $_.Type -eq 4 } | Select-Object -First 1
        if ($modStream) {
            $fs.Position = $modStream.Rva
            $numMods = $br.ReadUInt32()
            for ($m = 0; $m -lt $numMods; $m++) {
                $base = $br.ReadUInt64()
                $msize = $br.ReadUInt32()
                $chk = $br.ReadUInt32()
                $tds = $br.ReadUInt32()
                $nameRva = $br.ReadUInt32()
                $verInfo = $br.ReadBytes(52)
                $cvRva = $br.ReadUInt32()
                $cvSize = $br.ReadUInt32()
                $miscRva = $br.ReadUInt32()
                $miscSize = $br.ReadUInt32()
                $br.ReadBytes(16) | Out-Null

                $modVer = $null
                if ($verInfo -and $verInfo.Length -ge 16) {
                    $fileVerMS = [System.BitConverter]::ToUInt32($verInfo, 8)
                    $fileVerLS = [System.BitConverter]::ToUInt32($verInfo, 12)
                    if ($fileVerMS -ne 0 -or $fileVerLS -ne 0) {
                        $vMaj = ($fileVerMS -shr 16) -band 0xFFFF
                        $vMin = $fileVerMS -band 0xFFFF
                        $vBld = ($fileVerLS -shr 16) -band 0xFFFF
                        $vRev = $fileVerLS -band 0xFFFF
                        $modVer = "$vMaj.$vMin.$vBld.$vRev"
                    }
                }

                $linkDate = $null
                if ($tds -gt 0 -and $tds -lt [uint32]::MaxValue) {
                    try {
                        $linkDate = [DateTimeOffset]::FromUnixTimeSeconds([int64]$tds).LocalDateTime
                    } catch {}
                }

                $mods.Add([PSCustomObject]@{
                    Base      = $base
                    Size      = $msize
                    NameRva   = $nameRva
                    Name      = ""
                    ShortName = ""
                    Version   = $modVer
                    LinkDate  = $linkDate
                })
            }
            $trackedDriverMods = @('amdkmdag.sys', 'amdxc64.dll', 'amdhdl64.dll', 'atidxx64.dll', 'nvlddmkm.sys', 'nvwgf2umx.dll', 'igdkmd64.sys', 'inpoutx64.sys', 'winring0x64.sys', 'ene.sys')
            for ($m = 0; $m -lt $mods.Count; $m++) {
                if ($mods[$m].NameRva -gt 0 -and $mods[$m].NameRva -lt $fs.Length) {
                    $fs.Position = $mods[$m].NameRva
                    $len = $br.ReadUInt32()
                    if ($len -gt 0 -and $len -lt 2048) {
                        $nameBytes = $br.ReadBytes($len)
                        $fullModName = ([System.Text.Encoding]::Unicode.GetString($nameBytes).TrimEnd([char]0))
                        $shortName = [System.IO.Path]::GetFileName($fullModName)
                        $cleanModName = $fullModName
                        if ($env:USERPROFILE) {
                            $cleanModName = $cleanModName.Replace($env:USERPROFILE, "%USERPROFILE%")
                        }
                        $cleanModName = $cleanModName -replace '(?i)[a-zA-Z]:\\Users\\[^\\]+', '%USERPROFILE%'
                        $mods[$m].Name = $cleanModName
                        $mods[$m].ShortName = $shortName

                        if ($m -eq 0 -or ($shortName -match '\.exe$' -and -not $result.MainExecutable)) {
                            $result.MainExecutable = $shortName
                            $result.MainExecutableVersion = $mods[$m].Version
                        }

                        if ($shortName -and ($trackedDriverMods -contains $shortName.ToLower())) {
                            if ($mods[$m].Version) {
                                $result.DriverModuleVersions[$shortName.ToLower()] = $mods[$m].Version
                            } elseif ($mods[$m].LinkDate) {
                                $result.DriverModuleVersions[$shortName.ToLower()] = "LinkDate:$($mods[$m].LinkDate.ToString('yyyy-MM-dd'))"
                            }
                        }
                    }
                }
            }
            $result.Modules = $mods

            # Set primary GPU driver version summary if present in loaded modules
            foreach ($gpuModKey in @('amdkmdag.sys', 'amdxc64.dll', 'amdhdl64.dll', 'atidxx64.dll', 'nvlddmkm.sys', 'nvwgf2umx.dll', 'igdkmd64.sys')) {
                if ($result.DriverModuleVersions.ContainsKey($gpuModKey) -and $result.DriverModuleVersions[$gpuModKey] -notmatch '^LinkDate:') {
                    $result.GpuDriverVersion = $result.DriverModuleVersions[$gpuModKey]
                    break
                }
            }
        }

        $overlayRegex = '(?i)^(NahimicOSD|NahimicV3DevProps|AudioDevProps2|ProductInfo|RTSSHooks64|RTSSHooks|DiscordHook64|DiscordHook|Overwolf[^\\]*|owclient|ow-graphics-vulkan|RzChromaSDK[^\\]*|medal-hook[^\\]*|obs-vulkan64|graphics-hook64|ReShade[^\\]*|SpecialK[^\\]*|fpsmon[^\\]*|fraps[^\\]*|MangoHud[^\\]*)\.dll$'
        $detectedOverlays = [System.Collections.Generic.List[string]]::new()
        foreach ($m in $mods) {
            if ($m.ShortName -and $m.ShortName -match $overlayRegex -and -not $detectedOverlays.Contains($m.ShortName)) {
                $detectedOverlays.Add($m.ShortName)
            }
        }
        $result.LoadedOverlays = @($detectedOverlays)

        # 2b. Unloaded Module List (Type 14 - MINIDUMP_UNLOADED_MODULE_LIST)
        $unloadedMods = [System.Collections.Generic.List[PSCustomObject]]::new()
        $unloadedStream = $streams | Where-Object { $_.Type -eq 14 } | Select-Object -First 1
        if ($unloadedStream -and $unloadedStream.Size -ge 12 -and ($unloadedStream.Rva + 12) -le $fs.Length) {
            $fs.Position = $unloadedStream.Rva
            $ulHeaderSize = $br.ReadUInt32()
            $ulEntrySize = $br.ReadUInt32()
            $ulCount = $br.ReadUInt32()
            if ($ulEntrySize -ge 24 -and $ulCount -gt 0 -and $ulCount -le 512) {
                for ($ui = 0; $ui -lt $ulCount; $ui++) {
                    $entryPos = [int64]$unloadedStream.Rva + [int64]$ulHeaderSize + ([int64]$ui * [int64]$ulEntrySize)
                    if (($entryPos + 24) -gt $fs.Length) { break }
                    $fs.Position = $entryPos
                    $uBase = $br.ReadUInt64()
                    $uSize = $br.ReadUInt32()
                    $null = $br.ReadUInt32() # CheckSum
                    $null = $br.ReadUInt32() # TimeDateStamp
                    $uNameRva = $br.ReadUInt32()
                    $uName = ""
                    $uShort = ""
                    if ($uNameRva -gt 0 -and ($uNameRva + 4) -lt $fs.Length) {
                        $fs.Position = $uNameRva
                        $uLen = $br.ReadUInt32()
                        if ($uLen -gt 0 -and $uLen -lt 2048 -and ($uNameRva + 4 + $uLen) -le $fs.Length) {
                            $uBytes = $br.ReadBytes($uLen)
                            $uRawName = [System.Text.Encoding]::Unicode.GetString($uBytes).TrimEnd([char]0)
                            $uShort = [System.IO.Path]::GetFileName($uRawName)
                            $uName = $uRawName
                            if ($env:USERPROFILE) { $uName = $uName.Replace($env:USERPROFILE, "%USERPROFILE%") }
                            $uName = $uName -replace '(?i)[a-zA-Z]:\\Users\\[^\\]+', '%USERPROFILE%'
                        }
                    }
                    if ($uShort) {
                        $unloadedMods.Add([PSCustomObject]@{
                            Base      = $uBase
                            Size      = $uSize
                            Name      = $uName
                            ShortName = $uShort
                        })
                    }
                }
            }
        }
        $result.UnloadedModules = @($unloadedMods)

        function Resolve-DumpAddress([UInt64]$addr, $moduleList) {
            foreach ($m in $moduleList) {
                if ($addr -ge $m.Base -and $addr -lt ($m.Base + $m.Size)) {
                    $off = $addr - $m.Base
                    $short = [System.IO.Path]::GetFileName($m.Name)
                    return ('{0}+0x{1:X}' -f $short, $off)
                }
            }
            return ('0x{0:X16}' -f $addr)
        }

        # 3. Exception Stream (Type 6)
        $excStream = $streams | Where-Object { $_.Type -eq 6 } | Select-Object -First 1
        if ($excStream) {
            $fs.Position = $excStream.Rva
            $threadId = $br.ReadUInt32()
            $align = $br.ReadUInt32()
            $excCode = $br.ReadUInt32()
            $excFlags = $br.ReadUInt32()
            $excRecord = $br.ReadUInt64()
            $excAddr = $br.ReadUInt64()

            $codeHex = "0x{0:X8}" -f $excCode
            $result.ExceptionCode = $codeHex
            $result.ExceptionMeaning = Get-DcExceptionMeaning $codeHex
            $result.FaultingIP = Resolve-DumpAddress $excAddr $mods
            if ($result.FaultingIP -match '^0x' -and $unloadedMods.Count -gt 0) {
                foreach ($um in $unloadedMods) {
                    if ($excAddr -ge $um.Base -and $excAddr -lt ($um.Base + $um.Size)) {
                        $uOff = $excAddr - $um.Base
                        $result.FaultingIP = ('<Unloaded_{0}>+0x{1:X}' -f $um.ShortName, $uOff)
                        $result.FaultingModule = "<Unloaded_$($um.ShortName)>"
                        break
                    }
                }
            }
            if (-not $result.FaultingModule) {
                $result.FaultingModule = if ($result.FaultingIP -match '^([^\+]+)\+') { $Matches[1] } else { "Unknown" }
            }

            $cleanFaultMod = ($result.FaultingModule -replace '^<Unloaded_', '' -replace '>$', '' -replace '_unloaded$', '')
            if ($cleanFaultMod -match $overlayRegex) {
                $result.IsOverlayFault = $true
                $result.OverlayName = $cleanFaultMod
                if (-not $detectedOverlays.Contains($cleanFaultMod)) {
                    $detectedOverlays.Add($cleanFaultMod)
                    $result.LoadedOverlays = @($detectedOverlays)
                }
            }

            $isShaderCompiler = ($cleanFaultMod -match '(?i)amdxc|amdxx|nvwgf2|oo2core')
            $isGfxDriver = ($cleanFaultMod -match '(?i)amdkmdag|nvlddmkm|igdkmd|dxgi|d3d12|d3d11|vulkan|atidxx|amdvlk|atiadlxx')
            $isRogueKernel = ($cleanFaultMod -match '(?i)inpoutx64|inpout32|winring0|ene\.sys|asromgdrv|asrdrv|gdrv' -or $result.ExceptionCode -eq '0x00000093')
            $result.IsShaderCompiler = $isShaderCompiler
            $result.IsRogueKernelDriver = $isRogueKernel
            $result.IsGraphicsCrash = ($isShaderCompiler -or $isGfxDriver -or ($result.ExceptionCode -match '0x887A000[156]'))
        }

        # Handle LiveKernelReports Watchdog & NDIS Live Dumps (Live Kernel Reports without user exception stream)
        if (-not $result.ExceptionCode -and ($isLiveByPath -or $fileInfo.DirectoryName -match '(?i)LiveKernelReports' -or $fileInfo.Name -match '(?i)WATCHDOG')) {
            $result.IsKernelDump = $true
            $result.IsLiveKernelReport = $true
            $hasDxgkrnlMod = ($result.Modules | Where-Object { $_.Name -match '(?i)dxgkrnl\.sys|watchdog\.sys' } | Select-Object -First 1)
            $gfxMod = $result.Modules | Where-Object { $_.Name -match '(?i)amdkmdag|nvlddmkm|igdkmd' } | Select-Object -First 1

            # Determine specific LiveKernelEvent code from filename/path or loaded modules
            if ($fileInfo.FullName -match '(?i)(?:[\\/]|^)NDIS(?:[\\/]|-)|(?:^|[^0-9a-f])0*15e(?:[^0-9a-f]|$)') {
                $result.IsGraphicsCrash = $false
                $result.ExceptionCode = "0x0000015E"
                $result.ExceptionMeaning = Get-DcExceptionMeaning "0x0000015E"
                if (-not $result.FaultingModule) { $result.FaultingModule = "ndis.sys" }
                if (-not $result.FaultingIP) { $result.FaultingIP = "ndis.sys (Live Kernel Dump)" }
            } else {
                $result.IsGraphicsCrash = $true
                if ($fileInfo.FullName -match '(?i)(?:^|[^0-9a-f])0*193(?:[^0-9a-f]|$)|VIDEO_DXGKRNL_LIVEDUMP|ProcessDeadlockThread' -or ($hasDxgkrnlMod -and -not $gfxMod)) {
                    $result.ExceptionCode = "0x00000193"
                } elseif ($fileInfo.FullName -match '(?i)(?:^|[^0-9a-f])0*117(?:[^0-9a-f]|$)') {
                    $result.ExceptionCode = "0x00000117"
                } elseif ($fileInfo.FullName -match '(?i)a1000001') {
                    $result.ExceptionCode = "0xA1000001"
                } elseif ($fileInfo.FullName -match '(?i)(?:^|[^0-9a-f])0*1b8(?:[^0-9a-f]|$)') {
                    $result.ExceptionCode = "0x000001B8"
                } elseif ($fileInfo.FullName -match '(?i)(?:^|[^0-9a-f])0*1a8(?:[^0-9a-f]|$)') {
                    $result.ExceptionCode = "0x000001A8"
                } else {
                    $result.ExceptionCode = "0x00000141"
                }
                $result.ExceptionMeaning = Get-DcExceptionMeaning $result.ExceptionCode

                if (-not $result.FaultingModule) {
                    if ($gfxMod) {
                        $result.FaultingModule = [System.IO.Path]::GetFileName($gfxMod.Name)
                    } elseif ($hasDxgkrnlMod) {
                        $result.FaultingModule = [System.IO.Path]::GetFileName($hasDxgkrnlMod.Name)
                    } else {
                        $result.FaultingModule = "dxgkrnl.sys"
                    }
                }
                if (-not $result.FaultingIP) {
                    $result.FaultingIP = if ($result.ExceptionCode -eq "0x00000193") {
                        if ($gfxMod) { "dxgkrnl.sys / $($result.FaultingModule) (Kernel Watchdog)" } else { "dxgkrnl.sys (DirectX Graphics Kernel Watchdog)" }
                    } else {
                        "$($result.FaultingModule) (Kernel Watchdog Live Dump)"
                    }
                }
            }
        }

        # 4. Thread List (Type 3)
        $threadStream = $streams | Where-Object { $_.Type -eq 3 } | Select-Object -First 1
        if ($threadStream) {
            $fs.Position = $threadStream.Rva
            $result.ThreadCount = $br.ReadUInt32()
        }

        # 5. Comment Stream (Type 10 = CommentStreamA, Type 11 = CommentStreamW)
        $commentStreamA = $streams | Where-Object { $_.Type -eq 10 } | Select-Object -First 1
        if ($commentStreamA -and $commentStreamA.Size -gt 0) {
            $fs.Position = $commentStreamA.Rva
            $cBytes = $br.ReadBytes([math]::Min($commentStreamA.Size, 4096))
            $cText = [System.Text.Encoding]::ASCII.GetString($cBytes).TrimEnd([char]0, "`r", "`n")
            if ($cText) {
                if (-not $result.Assertions) { $result.Assertions = @() }
                $result.Assertions += $cText
            }
        }
        $commentStreamW = $streams | Where-Object { $_.Type -eq 11 } | Select-Object -First 1
        if ($commentStreamW -and $commentStreamW.Size -gt 0) {
            $fs.Position = $commentStreamW.Rva
            $cBytes = $br.ReadBytes([math]::Min($commentStreamW.Size, 4096))
            $cText = [System.Text.Encoding]::Unicode.GetString($cBytes).TrimEnd([char]0, "`r", "`n")
            if ($cText) {
                if (-not $result.Assertions) { $result.Assertions = @() }
                $result.Assertions += $cText
            }
        }
    } catch {
        # Graceful degradation
    } finally {
        if ($br) { $br.Close() }
        if ($fs) { $fs.Close() }
    }

    # 6. Bounded, safe scan for text assertions (Max 2 MB scan)
    try {
        if ($fileInfo.Length -gt 0) {
            $scanLimit = [math]::Min($fileInfo.Length, 2MB)
            $buffer = New-Object byte[] $scanLimit
            $readStream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $bytesRead = $readStream.Read($buffer, 0, $scanLimit)
            $readStream.Close()

            if ($bytesRead -gt 0) {
                $ascii = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $bytesRead)
                if ($result.ExceptionCode -eq "0x00000141") {
                    if ($ascii -match '(?i)VIDEO_DXGKRNL_LIVEDUMP|ProcessDeadlockThread') {
                        $result.ExceptionCode = "0x00000193"
                        $result.ExceptionMeaning = Get-DcExceptionMeaning "0x00000193"
                        $result.FaultingIP = if ($result.FaultingModule -and $result.FaultingModule -ne "dxgkrnl.sys") {
                            "dxgkrnl.sys / $($result.FaultingModule) (Kernel Watchdog)"
                        } else {
                            "dxgkrnl.sys (DirectX Graphics Kernel Watchdog)"
                        }
                    } elseif ($ascii -match '(?i)VIDEO_TDR_TIMEOUT_DETECTED') {
                        $result.ExceptionCode = "0x00000117"
                        $result.ExceptionMeaning = Get-DcExceptionMeaning "0x00000117"
                    } elseif ($ascii -match '(?i)AMD_WATCHDOG|a1000001') {
                        $result.ExceptionCode = "0xA1000001"
                        $result.ExceptionMeaning = Get-DcExceptionMeaning "0xA1000001"
                    } elseif ($ascii -match '(?i)VIDEO_DXGKRNL_BLACK_SCREEN_LIVEDUMP') {
                        $result.ExceptionCode = "0x000001B8"
                        $result.ExceptionMeaning = Get-DcExceptionMeaning "0x000001B8"
                    } elseif ($ascii -match '(?i)VIDEO_DXGKRNL_SYSMM_FATAL_ERROR') {
                        $result.ExceptionCode = "0x000001A8"
                        $result.ExceptionMeaning = Get-DcExceptionMeaning "0x000001A8"
                    }
                }
                $matches = [regex]::Matches($ascii, '(?i)Assert(ion)?\([^\r\n]{5,180}\)|Fatal error:?\s+[^\r\n]{5,180}|DXGI_ERROR_[A-Z_]+|DeviceRemovedReason:?\s+[^\r\n]{5,120}|VK_ERROR_[A-Z_]+|D3D12 device removed|ProcessDeadlockThread') |
                    Select-Object -ExpandProperty Value -Unique |
                    Select-Object -First 6
                if ($matches) {
                    $combined = [System.Collections.Generic.List[string]]::new()
                    if ($result.Assertions) { foreach ($a in $result.Assertions) { $combined.Add($a) } }
                    foreach ($m in $matches) {
                        $alreadyContained = $false
                        foreach ($c in $combined) {
                            if ($c.Contains($m)) { $alreadyContained = $true; break }
                        }
                        if (-not $alreadyContained) { $combined.Add($m) }
                    }
                    $result.Assertions = @($combined)
                }
            }
        }
    } catch {}

    # 7. Post-process assertions & external watchdog signatures
    if (-not $result.ExceptionCode -and $result.Assertions.Count -gt 0) {
        $result.ExceptionCode = "ASSERTION"
        $result.ExceptionMeaning = "Fatal Application Assertion / Process Watchdog"
    }

    if ($result.ExceptionCode -eq "0x00000000" -and ($result.Assertions -match '(?i)cross-thread pipe|pipes\.cpp|watchdog|stall')) {
        $result.ExceptionMeaning = "STATUS_SUCCESS (Steam Watchdog Stalled Cross-Thread Pipe Kill)"
    }

    if ($result.FaultingModule -eq "Unknown" -and $fileInfo.Name -match '^crash_([a-zA-Z0-9_\-\.]+?)\.exe') {
        $result.FaultingModule = "$($Matches[1]).exe"
    }

    # Redact user profile directory paths from assertion messages
    if ($result.Assertions) {
        $result.Assertions = @($result.Assertions | ForEach-Object {
            $s = $_
            if ($env:USERPROFILE) { $s = $s.Replace($env:USERPROFILE, "%USERPROFILE%") }
            $s -replace '(?i)[a-zA-Z]:\\Users\\[^\\]+', '%USERPROFILE%'
        })
    }

    # 8. Automated Call Stack & API Stage Inspection via CDB (if available)
    $shouldRunCdb = (-not $SkipCdb) -and ($fileInfo.Name -match '\.dmp$') -and ((-not [string]::IsNullOrEmpty($PreReadCdbOutput)) -or -not ($isMdmp -and $fileInfo.Length -lt 32768 -and -not $hasThreadOrMemoryStream))
    if ($shouldRunCdb) {
        try {
            $stackInfo = Invoke-DcDumpStackTrace -DumpPath $Path -PreReadOutput $PreReadCdbOutput
            Update-DcMinidumpFromCdb -DumpResult $result -StackInfo $stackInfo
        } catch {}
    }

    return $result
}

Export-ModuleMember -Function Get-DcDumpDirectories, Get-DcCrashDumps, Get-DcLatestDumpFile, Read-DcMinidump, Read-DcPagedu64Header, Get-DcExceptionMeaning, Find-DcCdbPath, Invoke-DcDumpStackTrace, Resolve-DcHardwareIdName
