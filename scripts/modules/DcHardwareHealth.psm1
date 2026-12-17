<#
.SYNOPSIS
    DriverCheck - Hardware Health & GPU Driver Alignment Module
.DESCRIPTION
    Audits PnP device health (missing drivers Code 28, error Code 43),
    evaluates GPU drivers, detects dual-GPU driver mismatch / Windows Update downgrades,
    audits Bluetooth controllers, and inspects network adapter stability.
#>

function Get-DcPnpHealth {
    [CmdletBinding()]
    param()

    $badDevices = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -ne "OK" }

    $results = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($badDevices) {
        foreach ($bd in $badDevices) {
            $explanation = switch ($bd.ConfigManagerErrorCode) {
                28 { "Missing Driver (Code 28: Device has no driver installed. Check motherboard chipset or manufacturer driver packages)." }
                43 { "Device Failure (Code 43: Windows stopped this device because it reported problems / hardware reset / crash)." }
                10 { "Cannot Start (Code 10: Device failed firmware or resource initialization)." }
                14 { "Reboot Required (Code 14: This device cannot work properly until you restart your computer)." }
                22 { "Disabled (Code 22: This device is disabled in Device Manager)." }
                default { "Problem status: $($bd.Problem) (Code $($bd.ConfigManagerErrorCode))" }
            }

            $sanitizedFriendlyName = if ($bd.FriendlyName) {
                $bd.FriendlyName -replace "^.+?'s\s+", "" -replace "^.+?の\s*", ""
            } else {
                $bd.FriendlyName
            }

            $results.Add([PSCustomObject]@{
                FriendlyName = $sanitizedFriendlyName
                InstanceId   = $bd.InstanceId
                Status       = $bd.Status
                ErrorCode    = $bd.ConfigManagerErrorCode
                Problem      = $bd.Problem
                Explanation  = $explanation
            })
        }
    }

    return $results
}

function Get-DcRebarStatus {
    [CmdletBinding()]
    param()

    $rebarStatus = [PSCustomObject]@{
        IsSupported = $false
        IsEnabled   = $false
        BarSizeMb   = 0
        Details     = "Not Audited"
    }

    try {
        if (-not ('DcNativeRegResourceReader' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DcNativeRegResourceReader {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyEx(IntPtr hKey, string subKey, int options, int sam, out IntPtr phkResult);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegQueryValueEx(IntPtr hKey, string lpValueName, IntPtr lpReserved, out int lpType, byte[] lpData, ref int lpcbData);
    [DllImport("advapi32.dll")]
    private static extern int RegCloseKey(IntPtr hKey);

    public static byte[] ReadResourceMap(string subKey, string valName) {
        IntPtr hk;
        if (RegOpenKeyEx((IntPtr)unchecked((int)0x80000002), subKey, 0, 0x20019, out hk) != 0) return null;
        try {
            int type = 0, size = 0;
            RegQueryValueEx(hk, valName, IntPtr.Zero, out type, null, ref size);
            if (size <= 0) return null;
            byte[] buf = new byte[size];
            if (RegQueryValueEx(hk, valName, IntPtr.Zero, out type, buf, ref size) != 0) return null;
            return buf;
        } finally {
            RegCloseKey(hk);
        }
    }
}
'@ -ErrorAction SilentlyContinue
        }

        $gpus = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)
        $maxBarBytes = [int64]0

        # 1. Primary: Inspect kernel PnP CM_RESOURCE_LIST (includes 64-bit CmResourceTypeMemoryLarge BARs >= 4 GB)
        foreach ($gpu in $gpus) {
            $gpuId = $gpu.PNPDeviceID
            if (-not $gpuId -or $gpuId -notmatch '^PCI\\') { continue }
            try {
                $pdoProp = Get-PnpDeviceProperty -InstanceId $gpuId -KeyName 'DEVPKEY_Device_PDOName' -ErrorAction SilentlyContinue
                if ($pdoProp -and $pdoProp.Data) {
                    $rawBytes = [DcNativeRegResourceReader]::ReadResourceMap("HARDWARE\RESOURCEMAP\PnP Manager\PnpManager", "$($pdoProp.Data).Translated")
                    if ($rawBytes -and $rawBytes.Length -ge 40) {
                        $descCount = [BitConverter]::ToInt32($rawBytes, 16)
                        $offset = 20
                        for ($i = 0; $i -lt $descCount; $i++) {
                            if (($offset + 20) -gt $rawBytes.Length) { break }
                            $resType = $rawBytes[$offset]
                            $resFlags = [BitConverter]::ToUInt16($rawBytes, $offset + 2)
                            $rawLen = [int64][BitConverter]::ToUInt32($rawBytes, $offset + 12)
                            $barBytes = [int64]0
                            if ($resType -eq 3) {
                                # CmResourceTypeMemory (32-bit length)
                                $barBytes = $rawLen
                            } elseif ($resType -eq 7) {
                                # CmResourceTypeMemoryLarge (40/48/64-bit shifted length)
                                if ($resFlags -band 0x0200) { $barBytes = ($rawLen -shl 8) }
                                elseif ($resFlags -band 0x0400) { $barBytes = ($rawLen -shl 16) }
                                elseif ($resFlags -band 0x0800) { $barBytes = ($rawLen -shl 32) }
                            }
                            if ($barBytes -gt $maxBarBytes) {
                                $maxBarBytes = $barBytes
                            }
                            $offset += 20
                        }
                    }
                }
            } catch {}
        }

        # 2. Fallback: WMI Win32_PnPAllocatedResource -> Win32_DeviceMemoryAddress joined by StartingAddress
        if ($maxBarBytes -eq 0) {
            $memAddrs = @(Get-CimInstance Win32_DeviceMemoryAddress -ErrorAction SilentlyContinue)
            $pnpRes = @(Get-CimInstance Win32_PnPAllocatedResource -ErrorAction SilentlyContinue)
            foreach ($gpu in $gpus) {
                $gpuId = $gpu.PNPDeviceID
                if (-not $gpuId) { continue }
                $matchedRes = $pnpRes | Where-Object { $_.Dependent.DeviceID -eq $gpuId -and $null -ne $_.Antecedent.StartingAddress }
                foreach ($res in $matchedRes) {
                    $addr = $memAddrs | Where-Object { $_.StartingAddress -eq $res.Antecedent.StartingAddress } | Select-Object -First 1
                    if ($addr -and $null -ne $addr.StartingAddress -and $null -ne $addr.EndingAddress) {
                        $start = [Convert]::ToInt64($addr.StartingAddress, 10)
                        $end = [Convert]::ToInt64($addr.EndingAddress, 10)
                        $size = $end - $start + 1
                        if ($size -gt $maxBarBytes) {
                            $maxBarBytes = $size
                        }
                    }
                }
            }
        }

        $maxBarMb = [math]::Round($maxBarBytes / 1MB)
        if ($maxBarBytes -ge 536870912) { # >= 512 MB indicates 64-bit Resizable BAR is expanded (> standard 256MB)
            $rebarStatus.IsEnabled = $true
            $rebarStatus.IsSupported = $true
            $rebarStatus.BarSizeMb = $maxBarMb
            $rebarStatus.Details = "Enabled (BAR Aperture: ${maxBarMb} MB)"
        } elseif ($maxBarBytes -gt 0) {
            $rebarStatus.IsEnabled = $false
            $rebarStatus.IsSupported = $true
            $rebarStatus.BarSizeMb = $maxBarMb
            $rebarStatus.Details = "Disabled in BIOS / 256MB Legacy Aperture (Current: ${maxBarMb} MB)"
        } else {
            $rebarStatus.Details = "Memory aperture could not be resolved"
        }
    } catch {
        $rebarStatus.Details = "Query exception: $($_.Exception.Message)"
    }

    return $rebarStatus
}

function ConvertFrom-DcBiosString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $RawValue
    )

    if ($null -eq $RawValue) { return $null }

    $text = $null
    if ($RawValue -is [byte[]]) {
        if ($RawValue.Length -eq 0) { return $null }
        $utf16 = ([System.Text.Encoding]::Unicode.GetString($RawValue) -replace '\x00', '').Trim()
        $ascii = ([System.Text.Encoding]::ASCII.GetString($RawValue) -replace '\x00', '').Trim()
        $utf16Printable = ($utf16 -match '^[\x20-\x7E\r\n\t]+$')
        $asciiPrintable = ($ascii -match '^[\x20-\x7E\r\n\t]+$')
        if ($utf16 -and $utf16Printable) {
            $text = $utf16
        } elseif ($ascii -and $asciiPrintable) {
            $text = $ascii
        } elseif ($utf16) {
            $text = $utf16
        } else {
            $text = $ascii
        }
    } elseif ($RawValue -is [System.Array]) {
        $parts = @($RawValue | ForEach-Object { ([string]$_ -replace '\x00', '').Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($parts.Count -gt 0) {
            $text = $parts -join ' '
        }
    } else {
        $text = ([string]$RawValue -replace '\x00', '').Trim()
    }

    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $text = ($text -replace '[\x00-\x1F]+', ' ' -replace '\s+', ' ').Trim()
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    return $text
}

function Get-DcGpuAudioHealth {
    [CmdletBinding()]
    param()

    $mediaOnly = @(Get-PnpDevice -Class MEDIA -PresentOnly -ErrorAction SilentlyContinue)
    $sysHda = @(Get-PnpDevice -Class System -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
        $_.FriendlyName -match '(?i)High Definition Audio Controller' -or
        $_.InstanceId -match '^(?i)PCI\\VEN_(1002|10DE)&DEV_AB'
    })
    $mediaDevs = @($mediaOnly) + @($sysHda)

    $seenIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $devList = [System.Collections.Generic.List[PSCustomObject]]::new()
    $problemList = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($d in $mediaDevs) {
        if (-not $d -or -not $d.InstanceId) { continue }
        $isGpuAudio = ($d.FriendlyName -match '(?i)AMD High Definition Audio|AMD Streaming Audio|NVIDIA High Definition Audio|Intel\(R\) Display Audio|High Definition Audio Controller') -or
                      ($d.InstanceId -match '(?i)VEN_(1002|10DE)&DEV_(AA|AB|10|22)|AMDSAFD')
        if (-not $isGpuAudio) { continue }
        if (-not $seenIds.Add($d.InstanceId)) { continue }

        $vendor = if ($d.InstanceId -match '(?i)VEN_1002|AMDSAFD' -or $d.FriendlyName -match '(?i)\bAMD\b') {
            "AMD"
        } elseif ($d.InstanceId -match '(?i)VEN_10DE' -or $d.FriendlyName -match '(?i)\bNVIDIA\b') {
            "NVIDIA"
        } elseif ($d.FriendlyName -match '(?i)\bIntel\b') {
            "Intel"
        } else {
            "System"
        }

        $drvVer = $null
        $drvProv = $null
        try {
            $pVer = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue
            if ($pVer -and $pVer.Data) { $drvVer = [string]$pVer.Data }
            $pProv = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverProvider' -ErrorAction SilentlyContinue
            if ($pProv -and $pProv.Data) { $drvProv = [string]$pProv.Data }
        } catch {}

        $msiSupported = $null
        $msiPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($d.InstanceId)\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
        try {
            if (Test-Path -LiteralPath $msiPath -ErrorAction SilentlyContinue) {
                $msiProps = Get-ItemProperty -LiteralPath $msiPath -ErrorAction SilentlyContinue
                if ($msiProps -and $null -ne $msiProps.MSISupported) {
                    $msiSupported = ([int]$msiProps.MSISupported -eq 1)
                }
            }
        } catch {}

        $isHealthy = ($d.Status -eq 'OK')
        $obj = [PSCustomObject]@{
            FriendlyName  = $d.FriendlyName
            Vendor        = $vendor
            InstanceId    = $d.InstanceId
            Status        = $d.Status
            DriverVersion = $drvVer
            Provider      = $drvProv
            MsiSupported  = $msiSupported
            IsHealthy     = $isHealthy
        }
        $devList.Add($obj)
        if (-not $isHealthy) {
            $problemList.Add($obj)
        }
    }

    $summary = if ($devList.Count -eq 0) {
        "No GPU HDMI/DP audio endpoints detected"
    } elseif ($problemList.Count -gt 0) {
        "$($problemList.Count) of $($devList.Count) GPU/HD audio device(s) reporting errors"
    } else {
        "$($devList.Count) GPU/HD audio device(s) healthy (OK)"
    }

    return [PSCustomObject]@{
        Devices        = @($devList)
        HasIssues      = ($problemList.Count -gt 0)
        ProblemDevices = @($problemList)
        Summary        = $summary
    }
}

function Get-DcVulkanLayers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$ActiveGpuVendors = @(),

        [Parameter(Mandatory = $false)]
        [object[]]$LayerRegistryData = $null
    )

    $redactPath = {
        param([string]$PathStr)
        if (-not $PathStr) { return $PathStr }
        $s = $PathStr
        if ($env:USERPROFILE) {
            $s = $s.Replace($env:USERPROFILE, "%USERPROFILE%")
        }
        $s = $s -replace '(?i)[a-zA-Z]:\\Users\\[^\\"\r\n]+(?=\\)', '%USERPROFILE%'
        $s = $s -replace '(?i)[a-zA-Z]:\\Users\\[^\\"\r\n\s]+', '%USERPROFILE%'
        return $s
    }

    $classifyVendor = {
        param([string]$RawPath)
        if ($RawPath -match '(?i)nv-vk|nvidia|nvoglv') { return "NVIDIA" }
        if ($RawPath -match '(?i)amd-vulkan|amdvlk|radeon|amd_') { return "AMD" }
        if ($RawPath -match '(?i)igvk|intel') { return "Intel" }
        if ($RawPath -match '(?i)SteamOverlay|SteamFossilize') { return "Steam" }
        if ($RawPath -match '(?i)EOSOverlay|Epic Games') { return "Epic" }
        if ($RawPath -match '(?i)obs-vulkan|obs-studio') { return "OBS" }
        if ($RawPath -match '(?i)RTSSVkLayer|RivaTuner') { return "RTSS" }
        if ($RawPath -match '(?i)Overwolf') { return "Overwolf" }
        if ($RawPath -match '(?i)Gigabyte|Gbt') { return "Gigabyte" }
        return "Other"
    }

    $rawEntries = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($null -ne $LayerRegistryData) {
        foreach ($item in $LayerRegistryData) {
            if (-not $item -or -not $item.Path) { continue }
            $rawEntries.Add([PSCustomObject]@{
                RawPath    = [string]$item.Path
                Value      = [int]$item.Value
                Scope      = if ($item.PSObject.Properties['Scope'] -and $item.Scope) { [string]$item.Scope } else { "Test" }
                LayerType  = if ($item.PSObject.Properties['LayerType'] -and $item.LayerType) { [string]$item.LayerType } else { "Implicit" }
                FileExists = if ($item.PSObject.Properties['FileExists'] -and $null -ne $item.FileExists) { [bool]$item.FileExists } else { (Test-Path -LiteralPath ([string]$item.Path) -ErrorAction SilentlyContinue) }
            })
        }
    } else {
        $regTargets = @(
            @{ Path = "HKLM:\SOFTWARE\Khronos\Vulkan\ImplicitLayers";             Scope = "Machine-64"; LayerType = "Implicit" },
            @{ Path = "HKLM:\SOFTWARE\WOW6432Node\Khronos\Vulkan\ImplicitLayers"; Scope = "Machine-32"; LayerType = "Implicit" },
            @{ Path = "HKCU:\SOFTWARE\Khronos\Vulkan\ImplicitLayers";             Scope = "User";       LayerType = "Implicit" },
            @{ Path = "HKLM:\SOFTWARE\Khronos\Vulkan\ExplicitLayers";             Scope = "Machine-64"; LayerType = "Explicit" },
            @{ Path = "HKCU:\SOFTWARE\Khronos\Vulkan\ExplicitLayers";             Scope = "User";       LayerType = "Explicit" }
        )
        foreach ($rt in $regTargets) {
            try {
                if (Test-Path -LiteralPath $rt.Path -ErrorAction SilentlyContinue) {
                    $regKey = Get-Item -LiteralPath $rt.Path -ErrorAction SilentlyContinue
                    if ($regKey) {
                        foreach ($valName in $regKey.GetValueNames()) {
                            if ([string]::IsNullOrWhiteSpace($valName)) { continue }
                            $val = $regKey.GetValue($valName)
                            $intVal = 0
                            try { $intVal = [int]$val } catch { $intVal = 1 }
                            $rawEntries.Add([PSCustomObject]@{
                                RawPath    = [string]$valName
                                Value      = $intVal
                                Scope      = $rt.Scope
                                LayerType  = $rt.LayerType
                                FileExists = (Test-Path -LiteralPath ([string]$valName) -ErrorAction SilentlyContinue)
                            })
                        }
                    }
                }
            } catch {}
        }
    }

    $layers = [System.Collections.Generic.List[PSCustomObject]]::new()
    $crossVendor = [System.Collections.Generic.List[PSCustomObject]]::new()
    $missingFiles = [System.Collections.Generic.List[PSCustomObject]]::new()
    $normActiveVendors = @($ActiveGpuVendors | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Select-Object -Unique)

    foreach ($e in $rawEntries) {
        $isEnabled = ($e.Value -eq 0)
        $vendor = & $classifyVendor $e.RawPath
        $safePath = & $redactPath $e.RawPath
        $leafName = try { [System.IO.Path]::GetFileName($e.RawPath) } catch { $safePath }

        $isCrossVendor = ($isEnabled -and $vendor -in @('AMD', 'NVIDIA') -and $normActiveVendors.Count -gt 0 -and ($normActiveVendors -notcontains $vendor))
        $isMissing = ($isEnabled -and -not $e.FileExists)

        $layerObj = [PSCustomObject]@{
            Name               = $leafName
            Path               = $safePath
            Scope              = $e.Scope
            LayerType          = $e.LayerType
            Vendor             = $vendor
            RawValue           = $e.Value
            IsEnabled          = $isEnabled
            FileExists         = $e.FileExists
            IsCrossVendorStale = $isCrossVendor
            IsMissingFile      = $isMissing
        }
        $layers.Add($layerObj)
        if ($isCrossVendor) { $crossVendor.Add($layerObj) }
        if ($isMissing) { $missingFiles.Add($layerObj) }
    }

    $enabledCount = @($layers | Where-Object { $_.IsEnabled }).Count
    return [PSCustomObject]@{
        Layers            = @($layers)
        EnabledCount      = $enabledCount
        CrossVendorLayers = @($crossVendor)
        MissingFileLayers = @($missingFiles)
        HasIssues         = ($crossVendor.Count -gt 0 -or $missingFiles.Count -gt 0)
    }
}

function Get-DcDriverStoreDisplayPackages {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$RawOutput = $null
    )

    $packages = [System.Collections.Generic.List[PSCustomObject]]::new()
    try {
        if (-not $RawOutput) {
            $RawOutput = (& pnputil /enum-drivers 2>$null | Out-String)
        }
        if ([string]::IsNullOrWhiteSpace($RawOutput)) { return @() }

        $blocks = @($RawOutput -split '(?:\r?\n){2,}')
        foreach ($blk in $blocks) {
            $lines = @($blk -split "`r?`n" | Where-Object { $_.Trim() })
            if ($lines.Count -eq 0) { continue }

            $pubName = $null
            $origName = $null
            $provName = $null
            $className = $null
            $classGuid = $null
            $drvDate = $null
            $drvVer = $null

            foreach ($ln in $lines) {
                if ($ln -match '^\s*[^:]+:\s*(.+)$') {
                    $val = $Matches[1].Trim()
                    if ($ln -match '(?i)^\s*Published Name\s*:' -or ($null -eq $pubName -and $val -match '^oem\d+\.inf$')) {
                        $pubName = $val
                    } elseif ($ln -match '(?i)^\s*Original Name\s*:') {
                        $origName = $val
                    } elseif ($ln -match '(?i)^\s*Provider Name\s*:') {
                        $provName = $val
                    } elseif ($ln -match '(?i)^\s*Class Name\s*:') {
                        $className = $val
                    } elseif ($ln -match '(?i)^\s*Class GUID\s*:') {
                        $classGuid = $val
                    } elseif ($ln -match '(?i)^\s*Driver Version\s*:') {
                        if ($val -match '^(\S+)\s+(\S+)$') {
                            $drvDate = $Matches[1]
                            $drvVer = $Matches[2]
                        } else {
                            $drvVer = $val
                        }
                    }
                }
            }

            if (-not $pubName) { continue }
            $isDisplay = ($className -match '(?i)^Display') -or ($classGuid -ieq '{4d36e968-e325-11ce-bfc1-08002be10318}')
            if (-not $isDisplay) { continue }

            $vendor = if ($provName -match '(?i)Advanced Micro Devices|AMD' -or $origName -match '(?i)^u0\d+\.inf|^amd') {
                "AMD"
            } elseif ($provName -match '(?i)NVIDIA' -or $origName -match '(?i)^nv') {
                "NVIDIA"
            } elseif ($provName -match '(?i)Intel' -or $origName -match '(?i)^iigd|^igdlh') {
                "Intel"
            } elseif ($provName -match '(?i)Microsoft') {
                "Microsoft"
            } else {
                "Other"
            }

            $packages.Add([PSCustomObject]@{
                PublishedName = $pubName
                OriginalName  = $origName
                ProviderName  = $provName
                Vendor        = $vendor
                DriverDate    = $drvDate
                DriverVersion = $drvVer
            })
        }
    } catch {}

    return @($packages)
}

function ConvertTo-DcFriendlyGpuVersion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Vendor = "",

        [Parameter(Mandatory = $false)]
        [string]$WddmVersion = "",

        [Parameter(Mandatory = $false)]
        [string]$MarketingVersion = "",

        [Parameter(Mandatory = $false)]
        [string]$Edition = "",

        [Parameter(Mandatory = $false)]
        [bool]$IsGeneric = $false
    )

    $wddm = if ($WddmVersion) { ($WddmVersion.Trim() -replace '^(?i)v', '').Trim() } else { "" }
    $mkt = if ($MarketingVersion) { $MarketingVersion.Trim() } else { "" }
    $ed = if ($Edition) { $Edition.Trim() } else { "" }

    $normVendor = if ($Vendor -match '(?i)^amd$|advanced micro devices') {
        "AMD"
    } elseif ($Vendor -match '(?i)^nvidia$') {
        "NVIDIA"
    } elseif ($Vendor -match '(?i)^intel') {
        "Intel"
    } elseif ($Vendor) {
        $Vendor.Trim()
    } else {
        ""
    }

    if (-not $IsGeneric) {
        if ($normVendor -eq "NVIDIA" -and -not $mkt -and $wddm -match '^(\d+)\.(\d+)\.(\d+)\.(\d+)$') {
            # NVIDIA WDDM AA.BB.1X.YYYY encodes the public GeForce/Studio release in the last 5 digits (XXX.XX)
            $combined = "{0}{1:D4}" -f [int]$Matches[3], [int]$Matches[4]
            if ($combined.Length -ge 5) {
                $last5 = $combined.Substring($combined.Length - 5)
                $maj = [int]$last5.Substring(0, 3)
                $minStr = $last5.Substring(3, 2)
                if ($maj -ge 300 -and $maj -le 999) {
                    $mkt = "$maj.$minStr"
                }
            }
        } elseif ($normVendor -eq "Intel" -and $mkt -ieq $wddm) {
            $mkt = ""
        }
    } else {
        $mkt = ""
    }

    $displayVer = if ($mkt -and $wddm -and $mkt -ine $wddm) {
        "$mkt ($wddm)"
    } elseif ($wddm) {
        $wddm
    } elseif ($mkt) {
        $mkt
    } else {
        "Unknown"
    }

    $verSuffix = if ($displayVer -ne "Unknown") { " $displayVer" } else { "" }
    $friendlyLabel = if ($IsGeneric) {
        if ($wddm) { "Microsoft Basic Display Driver ($wddm)" } else { "Microsoft Basic Display Driver" }
    } elseif ($normVendor -in @('AMD', 'NVIDIA', 'Intel')) {
        "$normVendor GPU driver$verSuffix"
    } else {
        "GPU driver$verSuffix"
    }

    return [PSCustomObject]@{
        Vendor              = $normVendor
        WddmVersion         = if ($wddm) { $wddm } else { $null }
        MarketingVersion    = if ($mkt) { $mkt } else { $null }
        Edition             = if ($ed) { $ed } else { $null }
        DisplayVersion      = $displayVer
        FriendlyDriverLabel = $friendlyLabel
    }
}

function Get-DcGpuDriverHealth {
    [CmdletBinding()]
    param()

    $gpus = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)
    $signedDrivers = @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass = 'DISPLAY'" -ErrorAction SilentlyContinue)

    $parseDateValue = {
        param($Val)
        if ($null -eq $Val) { return $null }
        if ($Val -is [datetimeoffset]) { return $Val.LocalDateTime }
        if ($Val -is [datetime]) { return $Val }
        $s = [string]$Val
        if ([string]::IsNullOrWhiteSpace($s)) { return $null }
        if ($s -match '^\d{14}\.\d+[\+\-]\d+$') {
            try { return [System.Management.ManagementDateTimeConverter]::ToDateTime($s) } catch {}
        }
        $dtOut = [datetime]::MinValue
        if ([datetime]::TryParse($s, [ref]$dtOut)) { return $dtOut }
        return $null
    }

    # Pre-load Display Class registry subkeys once (used for friendly driver versions, INF paths, and ULPS state)
    $classSubkeysById = @{}
    $classSubkeyList = [System.Collections.Generic.List[PSCustomObject]]::new()
    $ulpsActive = $false
    try {
        $classKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        if (Test-Path $classKey) {
            $subkeys = Get-ChildItem -Path $classKey -ErrorAction SilentlyContinue
            foreach ($sk in $subkeys) {
                $p = Get-ItemProperty -Path $sk.PSPath -ErrorAction SilentlyContinue
                if (-not $p) { continue }
                if (($p.DriverDesc -match '(?i)Radeon|AMD' -or $null -ne $p.EnableUlps) -and $p.EnableUlps -eq 1) {
                    $ulpsActive = $true
                }
                if ($sk.PSChildName -match '^\d{4}$') {
                    $entry = [PSCustomObject]@{
                        SubkeyId              = $sk.PSChildName
                        DriverDesc            = [string]$p.DriverDesc
                        DriverVersion         = [string]$p.DriverVersion
                        InfPath               = [string]$p.InfPath
                        RadeonSoftwareVersion = [string]$p.RadeonSoftwareVersion
                        RadeonSoftwareEdition = [string]$p.RadeonSoftwareEdition
                        ReleaseVersion        = [string]$p.ReleaseVersion
                        VbiosVersion          = (ConvertFrom-DcBiosString $p.'HardwareInformation.BiosString')
                    }
                    $classSubkeysById[$sk.PSChildName] = $entry
                    $classSubkeyList.Add($entry)
                }
            }
        }
    } catch {}

    $amdCnReg = $null
    try {
        $amdCnReg = Get-ItemProperty -Path "HKLM:\SOFTWARE\AMD\CN" -ErrorAction SilentlyContinue
    } catch {}

    $pnpCfgEvents = @()
    try {
        $pnpCfgEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'; Id = 400; StartTime = (Get-Date).AddDays(-60) } -ErrorAction SilentlyContinue)
    } catch {}

    $gpuList = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($vc in $gpus) {
        $sd = $signedDrivers | Where-Object { $_.DeviceID -eq $vc.PNPDeviceID -or $_.DeviceName -eq $vc.Name } | Select-Object -First 1
        $ver = if ($sd -and $sd.DriverVersion) { $sd.DriverVersion } else { $vc.DriverVersion }
        $rawDate = if ($sd -and $sd.DriverDate) { $sd.DriverDate } else { $vc.DriverDate }
        $prov = if ($sd -and $sd.DriverProviderName) { $sd.DriverProviderName } else { $vc.AdapterCompatibility }

        $isGeneric = ($prov -match '(?i)Microsoft' -or $vc.Name -match '(?i)Microsoft Basic Display Adapter')
        $isAMD = ($prov -match '(?i)Advanced Micro Devices|AMD' -or $vc.Name -match '(?i)Radeon')
        $isNvidia = ($prov -match '(?i)NVIDIA' -or $vc.Name -match '(?i)GeForce|RTX|GTX')
        $isIntel = ($prov -match '(?i)Intel' -or $vc.Name -match '(?i)Arc|Iris|UHD|HD Graphics')
        $vendorName = if ($isAMD) { "AMD" } elseif ($isNvidia) { "NVIDIA" } elseif ($isIntel) { "Intel" } else { "Other" }

        # Query PnP device properties without -KeyName array (array filtering is unreliable on PowerShell 5.1)
        $pnpMap = @{}
        if ($vc.PNPDeviceID) {
            try {
                $props = @(Get-PnpDeviceProperty -InstanceId $vc.PNPDeviceID -ErrorAction SilentlyContinue)
                foreach ($pp in $props) {
                    if ($pp -and $pp.KeyName) { $pnpMap[$pp.KeyName] = $pp.Data }
                }
            } catch {}
        }

        # Match Display Class registry key (via DEVPKEY_Device_Driver, falling back to DriverDesc + DriverVersion)
        $matchedClass = $null
        if ($pnpMap.ContainsKey('DEVPKEY_Device_Driver') -and $pnpMap['DEVPKEY_Device_Driver'] -match '(\d{4})$') {
            $subId = $Matches[1]
            if ($classSubkeysById.ContainsKey($subId)) {
                $matchedClass = $classSubkeysById[$subId]
            }
        }
        if (-not $matchedClass -and $ver) {
            $matchedClass = $classSubkeyList | Where-Object { $_.DriverVersion -eq $ver -and $_.DriverDesc -eq $vc.Name } | Select-Object -First 1
            if (-not $matchedClass) {
                $matchedClass = $classSubkeyList | Where-Object { $_.DriverVersion -eq $ver } | Select-Object -First 1
            }
        }

        $marketingVer = $null
        $driverEdition = $null
        $releaseVer = $null
        if ($matchedClass) {
            if ($matchedClass.RadeonSoftwareVersion) { $marketingVer = $matchedClass.RadeonSoftwareVersion.Trim() }
            if ($matchedClass.RadeonSoftwareEdition) { $driverEdition = $matchedClass.RadeonSoftwareEdition.Trim() }
            if ($matchedClass.ReleaseVersion) { $releaseVer = $matchedClass.ReleaseVersion.Trim() }
        }
        if ($isAMD -and -not $marketingVer -and $amdCnReg -and $amdCnReg.DriverVersion -eq $ver -and $amdCnReg.PSObject.Properties['RadeonSoftwareVersion'] -and $amdCnReg.RadeonSoftwareVersion) {
            $marketingVer = [string]$amdCnReg.RadeonSoftwareVersion
        }

        $driverInfPath = $null
        if ($pnpMap.ContainsKey('DEVPKEY_Device_DriverInfPath') -and $pnpMap['DEVPKEY_Device_DriverInfPath']) {
            $driverInfPath = [string]$pnpMap['DEVPKEY_Device_DriverInfPath']
        } elseif ($matchedClass -and $matchedClass.InfPath) {
            $driverInfPath = $matchedClass.InfPath
        } elseif ($sd -and $sd.InfName) {
            $driverInfPath = [string]$sd.InfName
        }

        $pkgDate = & $parseDateValue $(if ($pnpMap.ContainsKey('DEVPKEY_Device_DriverDate') -and $pnpMap['DEVPKEY_Device_DriverDate']) { $pnpMap['DEVPKEY_Device_DriverDate'] } else { $rawDate })
        if (-not $rawDate -and $pkgDate) { $rawDate = $pkgDate }

        $instDate = $null
        if ($pnpMap.ContainsKey('DEVPKEY_Device_InstallDate') -and $pnpMap['DEVPKEY_Device_InstallDate']) {
            $instDate = & $parseDateValue $pnpMap['DEVPKEY_Device_InstallDate']
        }

        $prevDriverInf = $null
        if ($vc.PNPDeviceID -and $pnpCfgEvents.Count -gt 0) {
            $idEsc = [regex]::Escape($vc.PNPDeviceID)
            $matchingCfgEv = $pnpCfgEvents | Where-Object { $_.Message -match $idEsc } | Sort-Object TimeCreated -Descending | Select-Object -First 1
            if ($matchingCfgEv) {
                if (-not $instDate) { $instDate = [datetime]$matchingCfgEv.TimeCreated }
                if ($matchingCfgEv.Message -match '(?i)Outranked Drivers:\s*(oem\d+\.inf)') {
                    $prevDriverInf = $Matches[1]
                }
            }
        }
        if (-not $instDate -and $driverInfPath -and ($driverInfPath -match '^oem\d+\.inf$') -and $env:SystemRoot) {
            $infFull = Join-Path $env:SystemRoot "INF\$driverInfPath"
            if (Test-Path -LiteralPath $infFull -ErrorAction SilentlyContinue) {
                try {
                    $infItem = Get-Item -LiteralPath $infFull -ErrorAction Stop
                    $instDate = $infItem.LastWriteTime
                } catch {}
            }
        }

        $friendlyVerInfo = ConvertTo-DcFriendlyGpuVersion `
            -Vendor $vendorName `
            -WddmVersion $(if ($ver) { [string]$ver } else { "" }) `
            -MarketingVersion $(if ($marketingVer) { $marketingVer } else { "" }) `
            -Edition $(if ($driverEdition) { $driverEdition } else { "" }) `
            -IsGeneric $isGeneric

        # Detect AMD Software Install Type (Driver Only vs Adrenalin Full Install) and Crash Defender
        $amdInstallType = $null
        $crashDefenderActive = $false
        if ($isAMD) {
            $progFiles = if ($env:ProgramFiles) { $env:ProgramFiles } else { "C:\Program Files" }
            $hasRadeonGui = (Test-Path "$progFiles\AMD\CNext\CNext\RadeonSoftware.exe") -or
                            (Get-Service -Name "AMDRSServ" -ErrorAction SilentlyContinue)
            $amdInstallType = if ($hasRadeonGui) { "Full (Adrenalin GUI)" } else { "Driver Only" }

            $fendrSvc = Get-Service -Name "AMDFendrSR" -ErrorAction SilentlyContinue
            if ($fendrSvc -and $fendrSvc.Status -eq "Running") {
                $crashDefenderActive = $true
            }
        }

        $isHighBoost = ($vc.Name -match '(?i)9070\s*(XT)?|7900\s*(XTX|XT|GRE)|7800\s*XT|6950\s*XT|6900\s*XT|RTX\s*50[89]0|RTX\s*4090|RTX\s*4080')

        # PCIe Link Speed/Width, BDF, VBIOS, and MSI/MSI-X Interrupt Mode
        $curSpeed = if ($pnpMap.ContainsKey('DEVPKEY_PciDevice_CurrentLinkSpeed') -and $null -ne $pnpMap['DEVPKEY_PciDevice_CurrentLinkSpeed']) { [int]$pnpMap['DEVPKEY_PciDevice_CurrentLinkSpeed'] } else { $null }
        $maxSpeed = if ($pnpMap.ContainsKey('DEVPKEY_PciDevice_MaxLinkSpeed') -and $null -ne $pnpMap['DEVPKEY_PciDevice_MaxLinkSpeed']) { [int]$pnpMap['DEVPKEY_PciDevice_MaxLinkSpeed'] } else { $null }
        $curWidth = if ($pnpMap.ContainsKey('DEVPKEY_PciDevice_CurrentLinkWidth') -and $null -ne $pnpMap['DEVPKEY_PciDevice_CurrentLinkWidth']) { [int]$pnpMap['DEVPKEY_PciDevice_CurrentLinkWidth'] } else { $null }
        $maxWidth = if ($pnpMap.ContainsKey('DEVPKEY_PciDevice_MaxLinkWidth') -and $null -ne $pnpMap['DEVPKEY_PciDevice_MaxLinkWidth']) { [int]$pnpMap['DEVPKEY_PciDevice_MaxLinkWidth'] } else { $null }

        $pcieLinkSummary = if ($null -ne $curSpeed -and $null -ne $curWidth) {
            $maxPart = if ($null -ne $maxSpeed -and $null -ne $maxWidth) { " (Max: Gen $maxSpeed x$maxWidth)" } else { "" }
            "PCIe Gen $curSpeed x$curWidth$maxPart"
        } else {
            $null
        }
        $isPcieWidthDegraded = ($null -ne $curWidth -and $null -ne $maxWidth -and $curWidth -gt 0 -and $maxWidth -gt 0 -and $curWidth -lt $maxWidth)
        $isPcieGen5Active = ($null -ne $curSpeed -and $curSpeed -ge 5)
        $isPcieGen5Capable = ($null -ne $maxSpeed -and $maxSpeed -ge 5)

        $pcieBdf = $null
        $busNum = if ($pnpMap.ContainsKey('DEVPKEY_Device_BusNumber') -and $null -ne $pnpMap['DEVPKEY_Device_BusNumber']) { [int]$pnpMap['DEVPKEY_Device_BusNumber'] } else { $null }
        $devAddr = if ($pnpMap.ContainsKey('DEVPKEY_Device_Address') -and $null -ne $pnpMap['DEVPKEY_Device_Address']) { [uint32]$pnpMap['DEVPKEY_Device_Address'] } else { $null }
        if ($null -ne $busNum -and $null -ne $devAddr) {
            $devNum = ($devAddr -shr 16) -band 0xFFFF
            $fnNum = $devAddr -band 0xFFFF
            $pcieBdf = ("{0:X2}:{1:X2}.{2}" -f $busNum, $devNum, $fnNum)
        } elseif ($pnpMap.ContainsKey('DEVPKEY_Device_LocationInfo') -and $pnpMap['DEVPKEY_Device_LocationInfo'] -match 'PCI bus\s+(\d+),\s*device\s+(\d+),\s*function\s+(\d+)') {
            $pcieBdf = ("{0:X2}:{1:X2}.{2}" -f [int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
        }

        $pcieParentId = if ($pnpMap.ContainsKey('DEVPKEY_Device_Parent') -and $pnpMap['DEVPKEY_Device_Parent']) { [string]$pnpMap['DEVPKEY_Device_Parent'] } else { $null }
        $aerCapable = if ($pnpMap.ContainsKey('DEVPKEY_PciDevice_AERCapabilityPresent') -and $null -ne $pnpMap['DEVPKEY_PciDevice_AERCapabilityPresent']) { [bool]$pnpMap['DEVPKEY_PciDevice_AERCapabilityPresent'] } else { $null }

        $vbiosVer = if ($matchedClass -and $matchedClass.VbiosVersion) { $matchedClass.VbiosVersion } else { ConvertFrom-DcBiosString $vc.VideoBIOSVersion }

        $msiSupported = $null
        $interruptMode = "Unknown"
        if ($vc.PNPDeviceID -and $vc.PNPDeviceID -match '^PCI\\') {
            $msiPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($vc.PNPDeviceID)\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
            try {
                if (Test-Path -LiteralPath $msiPath -ErrorAction SilentlyContinue) {
                    $msiProps = Get-ItemProperty -LiteralPath $msiPath -ErrorAction SilentlyContinue
                    if ($msiProps -and $null -ne $msiProps.MSISupported) {
                        $msiSupported = ([int]$msiProps.MSISupported -eq 1)
                        $interruptMode = if ($msiSupported) { "MSI/MSI-X Enabled" } else { "Legacy Line IRQ (MSISupported=0)" }
                    } else {
                        $interruptMode = "Default (Not Configured)"
                    }
                } else {
                    $interruptMode = "Default (Not Configured)"
                }
            } catch {
                $interruptMode = "Unknown"
            }
        }

        $gpuList.Add([PSCustomObject]@{
            Name                 = $vc.Name
            PNPDeviceID          = $vc.PNPDeviceID
            DriverVersion        = $ver
            MarketingVersion     = $friendlyVerInfo.MarketingVersion
            DriverEdition        = $friendlyVerInfo.Edition
            ReleaseVersion       = $releaseVer
            DisplayVersion       = $friendlyVerInfo.DisplayVersion
            FriendlyDriverLabel  = $friendlyVerInfo.FriendlyDriverLabel
            DriverDate           = $rawDate
            DriverPackageDate    = $pkgDate
            DriverInstallDate    = $instDate
            DriverInfPath        = $driverInfPath
            PreviousDriverInf    = $prevDriverInf
            Provider             = $prov
            Status               = $vc.Status
            IsGeneric            = $isGeneric
            Vendor               = $vendorName
            AmdInstallType       = $amdInstallType
            CrashDefenderActive  = $crashDefenderActive
            IsHighBoostCard      = $isHighBoost
            PcieCurrentLinkSpeed = $curSpeed
            PcieMaxLinkSpeed     = $maxSpeed
            PcieCurrentLinkWidth = $curWidth
            PcieMaxLinkWidth     = $maxWidth
            PcieLinkSummary      = $pcieLinkSummary
            IsPcieWidthDegraded  = $isPcieWidthDegraded
            IsPcieGen5Active     = $isPcieGen5Active
            IsPcieGen5Capable    = $isPcieGen5Capable
            PcieBdf              = $pcieBdf
            PcieParentInstanceId = $pcieParentId
            VbiosVersion         = $vbiosVer
            MsiSupported         = $msiSupported
            InterruptMode        = $interruptMode
            AerCapable           = $aerCapable
        })
    }

    # Detect Dual-GPU Configuration, Potential Version Desync, and Hybrid Multi-GPU Setups
    $dualGpuConflict = $false
    $dualGpuDetails = $null
    $hybridMultiGpu = $false
    $hybridMultiGpuDetails = $null

    $activeGpus = @($gpuList | Where-Object { -not $_.IsGeneric })
    if ($activeGpus.Count -ge 2) {
        $hybridMultiGpu = $true
        $gpuSummaryNames = ($activeGpus | ForEach-Object { "$($_.Name) ($($_.Vendor) $($_.DisplayVersion))" }) -join ' + '
        $vendors = @($activeGpus.Vendor | Select-Object -Unique)
        if ($vendors.Count -gt 1) {
            $hybridMultiGpuDetails = "Hybrid cross-vendor multi-GPU configuration active: $gpuSummaryNames. Cross-vendor iGPU + dGPU setups can experience DXGI adapter enumeration or HAGS / DWM presentation deadlocks (LiveKernelEvent 0x193 / 0x141) in D3D12 titles."
        } else {
            $hybridMultiGpuDetails = "Multi-GPU configuration active: $gpuSummaryNames."
        }
    }

    if ($gpuList.Count -ge 2) {
        $amdGpus = @($gpuList | Where-Object { $_.Vendor -eq "AMD" })
        if ($amdGpus.Count -ge 2) {
            $versions = @($amdGpus.DriverVersion | Select-Object -Unique)
            if ($versions.Count -gt 1) {
                $dualGpuConflict = $true
                $dispVersions = @($amdGpus.DisplayVersion | Select-Object -Unique)
                $dualGpuDetails = "Discrete GPU and integrated GPU report different driver versions ($($dispVersions -join ' vs '))."
            }
        }
    }

    # Detect Conflicting / Ghost GPU Drivers, Residual Services, DriverStore Packages, and Vulkan Layers
    $ghostGpuDrivers = [System.Collections.Generic.List[string]]::new()
    $hasDiscreteAmd = @($gpuList | Where-Object { $_.Vendor -eq "AMD" -and -not $_.IsGeneric -and $_.Name -notmatch '(?i)^AMD Radeon\(TM\) Graphics$|^AMD Radeon Graphics$|Vega \d+ Graphics' }).Count -gt 0
    if (-not $hasDiscreteAmd) {
        $hasDiscreteAmd = @($gpuList | Where-Object { $_.Vendor -eq "AMD" -and -not $_.IsGeneric }).Count -gt 0
    }
    $hasDiscreteNvidia = @($gpuList | Where-Object { $_.Vendor -eq "NVIDIA" -and -not $_.IsGeneric }).Count -gt 0

    if ($hasDiscreteAmd -and -not $hasDiscreteNvidia) {
        $nvKmd = Get-Service -Name "nvlddmkm" -ErrorAction SilentlyContinue
        if ($nvKmd -and $nvKmd.StartType -ne 'Disabled') {
            $ghostGpuDrivers.Add("NVIDIA Display Driver service (nvlddmkm) is present/active on an AMD GPU system")
        }
        foreach ($nvSvcName in @("NVDisplay.ContainerLocalSystem", "NvTelemetryContainer", "NvContainerLocalSystem")) {
            $nvSvc = Get-Service -Name $nvSvcName -ErrorAction SilentlyContinue
            if ($nvSvc -and $nvSvc.StartType -ne 'Disabled') {
                $ghostGpuDrivers.Add("Residual NVIDIA service '$nvSvcName' ($($nvSvc.Status), $($nvSvc.StartType)) present on an AMD GPU system")
            }
        }
    }
    if ($hasDiscreteNvidia -and -not $hasDiscreteAmd) {
        $amdKmd = Get-Service -Name "amdkmdag" -ErrorAction SilentlyContinue
        if ($amdKmd -and $amdKmd.StartType -ne 'Disabled') {
            $ghostGpuDrivers.Add("AMD Display Driver service (amdkmdag) is present/active on an NVIDIA GPU system")
        }
        foreach ($amdSvcName in @("AMDRSServ", "AMD External Events Utility", "AMDFendrSR")) {
            $amdSvc = Get-Service -Name $amdSvcName -ErrorAction SilentlyContinue
            if ($amdSvc -and $amdSvc.StartType -ne 'Disabled') {
                $ghostGpuDrivers.Add("Residual AMD service '$amdSvcName' ($($amdSvc.Status), $($amdSvc.StartType)) present on an NVIDIA GPU system")
            }
        }
    }

    $driverStoreDisplayPkgs = @(Get-DcDriverStoreDisplayPackages)
    $staleStorePkgs = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($hasDiscreteAmd -and -not $hasDiscreteNvidia) {
        foreach ($pkg in @($driverStoreDisplayPkgs | Where-Object { $_.Vendor -eq 'NVIDIA' })) {
            $staleStorePkgs.Add($pkg)
        }
    } elseif ($hasDiscreteNvidia -and -not $hasDiscreteAmd) {
        foreach ($pkg in @($driverStoreDisplayPkgs | Where-Object { $_.Vendor -eq 'AMD' })) {
            $staleStorePkgs.Add($pkg)
        }
    }
    if ($staleStorePkgs.Count -gt 0) {
        $pkgDesc = (@($staleStorePkgs | Select-Object -First 3 | ForEach-Object { "$($_.PublishedName) ($($_.OriginalName) v$($_.DriverVersion))" }) -join ', ')
        $ghostGpuDrivers.Add("Stale cross-vendor DriverStore display package(s) still staged: $pkgDesc")
    }

    $activeVendors = @($activeGpus | ForEach-Object { $_.Vendor } | Where-Object { $_ -and $_ -ne 'Other' } | Select-Object -Unique)
    $vulkanLayers = Get-DcVulkanLayers -ActiveGpuVendors $activeVendors
    if ($vulkanLayers -and $vulkanLayers.CrossVendorLayers.Count -gt 0) {
        $vkNames = (@($vulkanLayers.CrossVendorLayers | ForEach-Object { "$($_.Name) ($($_.Vendor))" } | Select-Object -Unique) -join ', ')
        $ghostGpuDrivers.Add("Enabled cross-vendor Vulkan implicit/explicit layer(s) detected: $vkNames")
    }

    $gpuAudio = Get-DcGpuAudioHealth

    # Query Windows Update Driver Policies
    $dsReg = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching" -ErrorAction SilentlyContinue
    $searchOrderConfig = if ($dsReg) { $dsReg.SearchOrderConfig } else { $null }

    $wuReg = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" -ErrorAction SilentlyContinue
    $excludeWUDrivers = if ($wuReg) { $wuReg.ExcludeWUDriversInQualityUpdate } else { $null }

    return [PSCustomObject]@{
        Gpus                     = @($gpuList)
        DualGpuConflict          = $dualGpuConflict
        DualGpuDetails           = $dualGpuDetails
        HybridMultiGpu           = $hybridMultiGpu
        HybridMultiGpuDetails    = $hybridMultiGpuDetails
        SearchOrderConfig        = $searchOrderConfig
        ExcludeWUDrivers         = $excludeWUDrivers
        IsWUDriverBlocked        = ($searchOrderConfig -eq 0 -and $excludeWUDrivers -eq 1)
        IsUlpsEnabled            = $ulpsActive
        RebarStatus              = (Get-DcRebarStatus)
        GhostGpuDrivers          = @($ghostGpuDrivers)
        HasGhostDrivers          = ($ghostGpuDrivers.Count -gt 0)
        StaleDriverStorePackages = @($staleStorePkgs)
        VulkanLayers             = $vulkanLayers
        GpuAudio                 = $gpuAudio
    }
}

function Get-DcBluetoothHealth {
    [CmdletBinding()]
    param()

    $btDevices = Get-PnpDevice -Class Bluetooth -PresentOnly -ErrorAction SilentlyContinue
    $radios = $btDevices | Where-Object { $_.FriendlyName -match '(?i)Adapter|Radio|Bluetooth Device' -and $_.FriendlyName -notmatch 'LE Generic|Enumerator' }
    $controllers = $btDevices | Where-Object { $_.FriendlyName -match '(?i)Controller|DualSense|Xbox|Stadia|VR|Sense' }
    $audio = $btDevices | Where-Object { $_.FriendlyName -match '(?i)Buds|Headphones|Headset|AirPods|WH-|WF-' }

    # Sanitize possessive personal names (e.g. "John's AirPods" -> "AirPods") to protect user identity
    function Anonymize-BtDevice($dev) {
        if (-not $dev) { return $dev }
        $sanitizedName = $dev.FriendlyName -replace "^.+?'s\s+", "" -replace "^.+?の\s*", ""
        return [PSCustomObject]@{
            FriendlyName = $sanitizedName
            Status       = $dev.Status
            InstanceId   = $dev.InstanceId
        }
    }

    $sanitizedControllers = @($controllers | ForEach-Object { Anonymize-BtDevice $_ })
    $sanitizedAudio = @($audio | ForEach-Object { Anonymize-BtDevice $_ })

    $problemBt = $btDevices | Where-Object { $_.Status -ne "OK" }
    $sanitizedProblemBt = if ($problemBt) { @($problemBt | ForEach-Object { Anonymize-BtDevice $_ }) } else { @() }

    return [PSCustomObject]@{
        Radios        = @($radios)
        Controllers   = $sanitizedControllers
        AudioDevices  = $sanitizedAudio
        ProblemCount  = $sanitizedProblemBt.Count
        ProblemList   = $sanitizedProblemBt
    }
}

function Get-DcNetworkHealth {
    [CmdletBinding()]
    param()

    $adapters = Get-NetAdapter -ErrorAction SilentlyContinue
    $results = [System.Collections.Generic.List[PSCustomObject]]::new()

    $udpDynamicV4 = & netsh int ipv4 show dynamicport udp 2>$null
    $tcpDynamicV4 = & netsh int ipv4 show dynamicport tcp 2>$null
    $udpStart = $null; $udpNum = $null
    $tcpStart = $null; $tcpNum = $null

    if ($udpDynamicV4) {
        foreach ($line in $udpDynamicV4) {
            if ($line -match 'Start Port\s*:\s*(\d+)') { $udpStart = [int]$Matches[1] }
            if ($line -match 'Number of Ports\s*:\s*(\d+)') { $udpNum = [int]$Matches[1] }
        }
    }
    if ($tcpDynamicV4) {
        foreach ($line in $tcpDynamicV4) {
            if ($line -match 'Start Port\s*:\s*(\d+)') { $tcpStart = [int]$Matches[1] }
            if ($line -match 'Number of Ports\s*:\s*(\d+)') { $tcpNum = [int]$Matches[1] }
        }
    }

    $isUdpConstrained = ($udpNum -and $udpNum -lt 30000 -and $tcpNum -ge 30000)
    $udpRangeStr = if ($udpStart -and $udpNum) { "$udpStart-$($udpStart + $udpNum - 1) ($udpNum ports)" } else { "Default" }
    $tcpRangeStr = if ($tcpStart -and $tcpNum) { "$tcpStart-$($tcpStart + $tcpNum - 1) ($tcpNum ports)" } else { "Default" }

    foreach ($a in $adapters) {
        $speedDuplex = Get-NetAdapterAdvancedProperty -Name $a.Name -DisplayName "Speed & Duplex" -ErrorAction SilentlyContinue
        $sdVal = if ($speedDuplex) { $speedDuplex.DisplayValue } else { "N/A" }

        $vlan = Get-NetAdapterAdvancedProperty -Name $a.Name -DisplayName "Packet Priority & VLAN" -ErrorAction SilentlyContinue
        $vlanVal = if ($vlan) { $vlan.DisplayValue } else { "N/A" }

        $isIntel25G = ($a.InterfaceDescription -match '(?i)I225|I226|Intel.*Ethernet')
        $isRealtek25G = ($a.InterfaceDescription -match '(?i)Realtek.*2\.5G|RTL8125')

        $idleRestriction = $null
        $idleTimeoutMs = $null
        $enableD3ColdInS0 = $null
        $ltrEnabled = $null
        $pmArpOffload = $null
        $pmNsOffload = $null
        $ulpMode = $null
        $reduceSpeedOnPowerDown = $null
        $modernStandbyWoL = $null
        $eeeVal = $null
        $flowControlVal = $null
        $rawSpeedDuplex = $null
        $driverClassKeyPath = $null

        try {
            $netClassBase = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
            if (Test-Path $netClassBase) {
                $classSubKeys = Get-ChildItem -Path $netClassBase -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' }
                foreach ($csk in $classSubKeys) {
                    $props = Get-ItemProperty -Path $csk.PSPath -ErrorAction SilentlyContinue
                    if ($props -and (($a.InterfaceGuid -and $props.NetCfgInstanceId -eq $a.InterfaceGuid) -or ($props.DriverDesc -eq $a.InterfaceDescription))) {
                        $driverClassKeyPath = $csk.PSPath
                        $idleRestriction = $props.'*IdleRestriction'
                        $idleTimeoutMs = $props.IdleTimeoutMs
                        $enableD3ColdInS0 = $props.EnableD3ColdInS0
                        $ltrEnabled = $props.LatencyToleranceReporting
                        $pmArpOffload = $props.'*PMARPOffload'
                        $pmNsOffload = $props.'*PMNSOffload'
                        $ulpMode = $props.ULPMode
                        $reduceSpeedOnPowerDown = $props.ReduceSpeedOnPowerDown
                        $modernStandbyWoL = $props.'*ModernStandbyWoLMagicPacket'
                        $eeeVal = $props.'*EEE'
                        $flowControlVal = $props.'*FlowControl'
                        $rawSpeedDuplex = $props.'*SpeedDuplex'
                        break
                    }
                }
            }
        } catch {}

        $hasPowerSavingRisk = $false
        if ($isIntel25G -or $isRealtek25G) {
            $idleTimeoutActive = ($null -ne $idleTimeoutMs -and "$idleTimeoutMs" -ne "0")
            $d3ColdActive = ($null -eq $enableD3ColdInS0 -or "$enableD3ColdInS0" -ne "0")
            if ($idleRestriction -eq "0" -or $idleTimeoutActive -or ($isIntel25G -and $d3ColdActive) -or $ulpMode -eq "1" -or $reduceSpeedOnPowerDown -eq "1" -or $eeeVal -eq "1" -or $pmArpOffload -eq "1" -or $pmNsOffload -eq "1") {
                $hasPowerSavingRisk = $true
            }
        }
        $hasForced25GSpeed = $false
        if ($isIntel25G -or $isRealtek25G) {
            if ($rawSpeedDuplex -eq "2500" -or $sdVal -match '(?i)2\.5\s*Gbps') {
                $hasForced25GSpeed = $true
            }
        }

        $pwrParts = [System.Collections.Generic.List[string]]::new()
        if ($null -ne $idleTimeoutMs) {
            $pwrParts.Add("IdleTimeoutMs=$idleTimeoutMs" + $(if ("$idleTimeoutMs" -ne "0") { " (WDF S0-Idle Active)" } else { " (S0-Idle Disabled)" }))
        }
        if ($null -ne $enableD3ColdInS0) { $pwrParts.Add("EnableD3ColdInS0=$enableD3ColdInS0") }
        if ($null -ne $ltrEnabled) { $pwrParts.Add("LTR=$ltrEnabled") }
        if ($null -ne $idleRestriction) {
            $pwrParts.Add("IdleRestriction=$idleRestriction")
        }
        if ($null -ne $pmArpOffload) { $pwrParts.Add("PMARPOffload=$pmArpOffload") }
        if ($null -ne $pmNsOffload) { $pwrParts.Add("PMNSOffload=$pmNsOffload") }
        if ($null -ne $ulpMode) { $pwrParts.Add("ULPMode=$ulpMode") }
        if ($null -ne $reduceSpeedOnPowerDown) { $pwrParts.Add("ReduceSpeedOnPowerDown=$reduceSpeedOnPowerDown") }
        if ($null -ne $eeeVal) { $pwrParts.Add("EEE=$eeeVal") }
        if ($null -ne $flowControlVal) { $pwrParts.Add("FlowControl=$flowControlVal") }
        $powerSavingSummary = if ($pwrParts.Count -gt 0) { $pwrParts -join ", " } else { "Default" }

        $results.Add([PSCustomObject]@{
            Name                        = $a.Name
            InterfaceDescription        = $a.InterfaceDescription
            Status                      = $a.Status
            LinkSpeed                   = $a.LinkSpeed
            SpeedDuplex                 = $sdVal
            RawSpeedDuplex              = $rawSpeedDuplex
            PriorityVLAN                = $vlanVal
            IsIntel25G                  = $isIntel25G
            DriverClassKeyPath          = $driverClassKeyPath
            IdleRestriction             = $idleRestriction
            IdleTimeoutMs               = $idleTimeoutMs
            EnableD3ColdInS0            = $enableD3ColdInS0
            LatencyToleranceReporting   = $ltrEnabled
            PMARPOffload                = $pmArpOffload
            PMNSOffload                 = $pmNsOffload
            ULPMode                     = $ulpMode
            ReduceSpeedOnPowerDown      = $reduceSpeedOnPowerDown
            ModernStandbyWoLMagicPacket = $modernStandbyWoL
            EEE                         = $eeeVal
            FlowControl                 = $flowControlVal
            HasPowerSavingRisk          = $hasPowerSavingRisk
            HasForced25GSpeed           = $hasForced25GSpeed
            PowerSavingSummary          = $powerSavingSummary
            UdpPortRange                = $udpRangeStr
            TcpPortRange                = $tcpRangeStr
            IsUdpConstrained            = $isUdpConstrained
        })
    }

    return $results
}

function Get-DcActiveDisplayPaths {
    [CmdletBinding()]
    param()

    try {
        if (-not ('DcDisplayTopologyReader' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class DcDisplayTopologyReader {
    private const uint QDC_ONLY_ACTIVE_PATHS = 2;
    private const int DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME = 2;
    private const int DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME = 4;
    private const uint DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE = 1;
    private const uint DISPLAYCONFIG_PATH_MODE_IDX_INVALID = 0xFFFFFFFF;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DISPLAYCONFIG_RATIONAL {
        public uint Numerator;
        public uint Denominator;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DISPLAYCONFIG_PATH_SOURCE_INFO {
        public LUID adapterId;
        public uint id;
        public uint modeInfoIdx;
        public uint statusFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DISPLAYCONFIG_PATH_TARGET_INFO {
        public LUID adapterId;
        public uint id;
        public uint modeInfoIdx;
        public uint outputTechnology;
        public uint rotation;
        public uint scaling;
        public DISPLAYCONFIG_RATIONAL refreshRate;
        public uint scanLineOrdering;
        [MarshalAs(UnmanagedType.Bool)]
        public bool targetAvailable;
        public uint statusFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DISPLAYCONFIG_PATH_INFO {
        public DISPLAYCONFIG_PATH_SOURCE_INFO sourceInfo;
        public DISPLAYCONFIG_PATH_TARGET_INFO targetInfo;
        public uint flags;
    }

    [StructLayout(LayoutKind.Explicit, Size = 64)]
    private struct DISPLAYCONFIG_MODE_INFO {
        [FieldOffset(0)] public uint infoType;
        [FieldOffset(4)] public uint id;
        [FieldOffset(8)] public LUID adapterId;
        [FieldOffset(16)] public uint sourceWidth;
        [FieldOffset(20)] public uint sourceHeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DISPLAYCONFIG_DEVICE_INFO_HEADER {
        public int type;
        public int size;
        public LUID adapterId;
        public uint id;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DISPLAYCONFIG_TARGET_DEVICE_NAME {
        public DISPLAYCONFIG_DEVICE_INFO_HEADER header;
        public uint flags;
        public uint outputTechnology;
        public ushort edidManufactureId;
        public ushort edidProductCodeId;
        public uint connectorInstance;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string monitorFriendlyDeviceName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string monitorDevicePath;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DISPLAYCONFIG_ADAPTER_NAME {
        public DISPLAYCONFIG_DEVICE_INFO_HEADER header;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string adapterDevicePath;
    }

    [DllImport("user32.dll")]
    private static extern int GetDisplayConfigBufferSizes(uint flags, out uint numPathArrayElements, out uint numModeInfoArrayElements);

    [DllImport("user32.dll")]
    private static extern int QueryDisplayConfig(uint flags, ref uint numPathArrayElements, [Out] DISPLAYCONFIG_PATH_INFO[] pathArray, ref uint numModeInfoArrayElements, [Out] DISPLAYCONFIG_MODE_INFO[] modeInfoArray, IntPtr currentTopologyId);

    [DllImport("user32.dll")]
    private static extern int DisplayConfigGetDeviceInfo(ref DISPLAYCONFIG_TARGET_DEVICE_NAME requestPacket);

    [DllImport("user32.dll")]
    private static extern int DisplayConfigGetDeviceInfo(ref DISPLAYCONFIG_ADAPTER_NAME requestPacket);

    public sealed class ActivePathInfo {
        public string FriendlyName { get; set; }
        public string MonitorDevicePath { get; set; }
        public string AdapterDevicePath { get; set; }
        public uint OutputTechnology { get; set; }
        public uint Width { get; set; }
        public uint Height { get; set; }
        public double RefreshRateHz { get; set; }
    }

    public static ActivePathInfo[] GetActivePaths() {
        uint pathCount, modeCount;
        int rc = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, out pathCount, out modeCount);
        if (rc != 0 || pathCount == 0) return Array.Empty<ActivePathInfo>();

        var paths = new DISPLAYCONFIG_PATH_INFO[pathCount];
        var modes = new DISPLAYCONFIG_MODE_INFO[modeCount];
        rc = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, ref pathCount, paths, ref modeCount, modes, IntPtr.Zero);
        if (rc != 0 || pathCount == 0) return Array.Empty<ActivePathInfo>();

        var list = new List<ActivePathInfo>();
        for (int i = 0; i < pathCount; i++) {
            var p = paths[i];
            uint w = 0, h = 0;
            uint srcIdx = p.sourceInfo.modeInfoIdx;
            if (srcIdx != DISPLAYCONFIG_PATH_MODE_IDX_INVALID && srcIdx < modeCount && modes[srcIdx].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE) {
                w = modes[srcIdx].sourceWidth;
                h = modes[srcIdx].sourceHeight;
            }

            double hz = 0;
            if (p.targetInfo.refreshRate.Denominator > 0 && p.targetInfo.refreshRate.Numerator > 0) {
                hz = Math.Round((double)p.targetInfo.refreshRate.Numerator / p.targetInfo.refreshRate.Denominator, 1);
            }

            string friendly = "";
            string monPath = "";
            var tgtName = new DISPLAYCONFIG_TARGET_DEVICE_NAME();
            tgtName.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
            tgtName.header.size = Marshal.SizeOf(typeof(DISPLAYCONFIG_TARGET_DEVICE_NAME));
            tgtName.header.adapterId = p.targetInfo.adapterId;
            tgtName.header.id = p.targetInfo.id;
            if (DisplayConfigGetDeviceInfo(ref tgtName) == 0) {
                friendly = tgtName.monitorFriendlyDeviceName ?? "";
                monPath = tgtName.monitorDevicePath ?? "";
            }

            string adapterPath = "";
            var adpName = new DISPLAYCONFIG_ADAPTER_NAME();
            adpName.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME;
            adpName.header.size = Marshal.SizeOf(typeof(DISPLAYCONFIG_ADAPTER_NAME));
            adpName.header.adapterId = p.targetInfo.adapterId;
            adpName.header.id = 0;
            if (DisplayConfigGetDeviceInfo(ref adpName) == 0) {
                adapterPath = adpName.adapterDevicePath ?? "";
            }

            list.Add(new ActivePathInfo {
                FriendlyName = friendly,
                MonitorDevicePath = monPath,
                AdapterDevicePath = adapterPath,
                OutputTechnology = p.targetInfo.outputTechnology,
                Width = w,
                Height = h,
                RefreshRateHz = hz
            });
        }
        return list.ToArray();
    }
}
'@ -ErrorAction SilentlyContinue
        }

        if ('DcDisplayTopologyReader' -as [type]) {
            return @([DcDisplayTopologyReader]::GetActivePaths())
        }
    } catch {}
    return @()
}

function Get-DcDisplayDiagnostics {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [object[]]$ActivePaths = $null,

        [Parameter(Mandatory = $false)]
        [object[]]$Gpus = $null
    )

    $results = [PSCustomObject]@{
        Displays                   = [System.Collections.Generic.List[PSCustomObject]]::new()
        ActiveDisplayCount         = 0
        HighRiskTimingsDetected    = $false
        RiskSummary                = $null
        Guidance                   = $null
        HasRefreshRateMismatch     = $false
        RefreshRateMismatchDetails = $null
        HasMixedGpuDisplayRouting  = $false
        MixedGpuRoutingDetails     = $null
    }

    if ($null -eq $ActivePaths) {
        $ActivePaths = @(Get-DcActiveDisplayPaths)
    }

    # Query WMI Monitor info
    $wmiMonitors = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue)
    $wmiConns = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorConnectionParams -ErrorAction SilentlyContinue)
    $activeGpus = if ($null -ne $Gpus) { @($Gpus) } else { @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue) }

    $isIntegratedGpuName = {
        param([string]$GpuName)
        if (-not $GpuName) { return $false }
        return ($GpuName -match '(?i)^AMD Radeon\(TM\) Graphics$|^AMD Radeon Graphics$|Intel\(R\) UHD|Intel\(R\) HD Graphics|Intel\(R\) Iris')
    }

    $resolveAdapterForPath = {
        param([string]$AdapterPath)
        if (-not $AdapterPath -or $activeGpus.Count -eq 0) { return $null }
        $normAdp = ($AdapterPath -replace '^\\\\\?\\', '' -replace '#', '\')
        foreach ($g in $activeGpus) {
            if ($g.PNPDeviceID -and $normAdp -match [regex]::Escape($g.PNPDeviceID)) { return $g }
        }
        if ($normAdp -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') {
            $vdRegex = "(?i)VEN_$($Matches[1])&DEV_$($Matches[2])"
            $vdHit = $activeGpus | Where-Object { $_.PNPDeviceID -and $_.PNPDeviceID -match $vdRegex } | Select-Object -First 1
            if ($vdHit) { return $vdHit }
        }
        return $null
    }

    $formatConnTech = {
        param([int]$TechCode)
        switch ($TechCode) {
            10 { return @{ Name = "DisplayPort"; IsDp = $true } }
            11 { return @{ Name = "DisplayPort (External)"; IsDp = $true } }
            12 { return @{ Name = "Embedded DisplayPort (eDP)"; IsDp = $true } }
            5  { return @{ Name = "HDMI"; IsDp = $false } }
            4  { return @{ Name = "DVI"; IsDp = $false } }
            0  { return @{ Name = "VGA"; IsDp = $false } }
            default { return @{ Name = "Output Tech ($TechCode)"; IsDp = $false } }
        }
    }

    # Query Registry EDID entries
    $regDisplays = @(Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY" -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -eq "Device Parameters" })

    $edidRecords = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($reg in $regDisplays) {
        $edidBytes = (Get-ItemProperty -Path $reg.PSPath -Name "EDID" -ErrorAction SilentlyContinue).EDID
        if (-not $edidBytes -or $edidBytes.Length -lt 128) { continue }

        $pathParts = $reg.PSPath -split '\\'
        $monId = if ($pathParts.Length -ge 3) { $pathParts[-2] } else { "Unknown" }

        # Match WMI monitor for user-friendly name
        $friendlyName = $null
        $matchedWmi = $wmiMonitors | Where-Object { $reg.PSPath -match [regex]::Escape($_.InstanceName) } | Select-Object -First 1
        if ($matchedWmi -and $matchedWmi.UserFriendlyName) {
            $friendlyName = -join ($matchedWmi.UserFriendlyName | Where-Object { $_ -gt 0 } | ForEach-Object { [char]$_ })
        }

        # Connection technology
        $connType = "Unknown"
        $isDisplayPort = $false
        $matchedConn = $wmiConns | Where-Object { $reg.PSPath -match [regex]::Escape($_.InstanceName) } | Select-Object -First 1
        if ($matchedConn) {
            $ct = & $formatConnTech ([int]$matchedConn.VideoOutputTechnology)
            $connType = $ct.Name
            $isDisplayPort = $ct.IsDp
        }

        # Parse Detailed Timing Descriptors (Base block: 54, 72, 90, 108)
        $dtdOffsets = [System.Collections.Generic.List[int]]::new()
        foreach ($offset in 54, 72, 90, 108) { $dtdOffsets.Add($offset) }

        # Check Extension Blocks (CEA-861 / DisplayID)
        $numExtensions = [int]$edidBytes[126]
        if ($numExtensions -gt 0 -and $edidBytes.Length -ge (128 * ($numExtensions + 1))) {
            for ($ext = 1; $ext -le $numExtensions; $ext++) {
                $extBase = $ext * 128
                $tag = [int]$edidBytes[$extBase]
                if ($tag -eq 0x02) {
                    $dtdStart = [int]$edidBytes[$extBase + 2]
                    if ($dtdStart -ge 4 -and $dtdStart -lt 120) {
                        for ($o = ($extBase + $dtdStart); $o -le ($extBase + 128 - 18); $o += 18) {
                            $dtdOffsets.Add($o)
                        }
                    }
                }
            }
        }

        $timings = [System.Collections.Generic.List[PSCustomObject]]::new()

        foreach ($offset in $dtdOffsets) {
            if ($offset + 17 -ge $edidBytes.Length) { continue }

            $pClockLower = [int]$edidBytes[$offset]
            $pClockUpper = [int]$edidBytes[$offset + 1]

            if ($pClockLower -eq 0 -and $pClockUpper -eq 0) {
                $tag = [int]$edidBytes[$offset + 3]
                if ($tag -eq 0xFC -and -not $friendlyName) {
                    $nameBytes = $edidBytes[($offset + 5)..($offset + 17)]
                    $friendlyName = (-join ($nameBytes | Where-Object { $_ -ge 32 -and $_ -le 126 } | ForEach-Object { [char]$_ })).Trim()
                }
                continue
            }

            $pixelClockHz = (($pClockUpper -shl 8) -bor $pClockLower) * 10000
            $pixelClockMHz = [math]::Round($pixelClockHz / 1000000, 2)

            $hActive = (([int]$edidBytes[$offset + 4] -band 0xF0) -shl 4) -bor [int]$edidBytes[$offset + 2]
            $hBlank  = (([int]$edidBytes[$offset + 4] -band 0x0F) -shl 8) -bor [int]$edidBytes[$offset + 3]
            $hTotal  = $hActive + $hBlank

            $vActive = (([int]$edidBytes[$offset + 7] -band 0xF0) -shl 4) -bor [int]$edidBytes[$offset + 5]
            $vBlank  = (([int]$edidBytes[$offset + 7] -band 0x0F) -shl 8) -bor [int]$edidBytes[$offset + 6]
            $vTotal  = $vActive + $vBlank

            if ($hTotal -gt 0 -and $vTotal -gt 0) {
                $refreshRate = [math]::Round($pixelClockHz / ($hTotal * $vTotal), 1)

                $timings.Add([PSCustomObject]@{
                    HActive       = $hActive
                    VActive       = $vActive
                    HBlank        = $hBlank
                    VBlank        = $vBlank
                    HTotal        = $hTotal
                    VTotal        = $vTotal
                    PixelClockMHz = $pixelClockMHz
                    RefreshRate   = $refreshRate
                })
            }
        }

        $edidRecords.Add([PSCustomObject]@{
            RegPath       = $reg.PSPath
            MonitorId     = $monId
            FriendlyName  = $friendlyName
            Connection    = $connType
            IsDisplayPort = $isDisplayPort
            Timings       = @($timings)
        })
    }

    $buildDisplayObj = {
        param(
            [string]$DispName,
            [string]$MonId,
            [string]$ConnType,
            [bool]$IsDp,
            [string]$CurrentRes,
            $CurrentRefresh,
            [object[]]$Timings,
            [string]$AdapterName,
            [string]$AdapterPnpId,
            [bool]$AdapterIsIntegrated,
            [bool]$IsActive
        )

        $hasRisk = $false
        $riskTiming = $null
        $detailedTimings = [System.Collections.Generic.List[PSCustomObject]]::new()
        $riskReasons = [System.Collections.Generic.List[string]]::new()

        foreach ($t in @($Timings)) {
            $vBlankLines = ($t.VTotal - $t.VActive)
            $isModeHighRisk = ($t.PixelClockMHz -gt 580 -or $vBlankLines -gt 1500)
            $detailedTimings.Add([PSCustomObject]@{
                Mode          = "$($t.HActive)x$($t.VActive)@$($t.RefreshRate)Hz"
                PixelClockMHz = $t.PixelClockMHz
                VBlankLines   = $vBlankLines
                IsHighRisk    = $isModeHighRisk
            })
            if ($t.HActive -ge 2560 -and $t.VActive -ge 1440 -and $t.RefreshRate -gt 144) {
                if ($t.PixelClockMHz -ge 585 -or $t.VTotal -ge 1500) {
                    $hasRisk = $true
                    if (-not $riskTiming) { $riskTiming = $t }
                }
            }
        }

        $isKnownIssueModel = ($DispName -match '(?i)Optix.*G27|MAG27|G24C')
        $hasTimingRiskFinal = ($hasRisk -or ($isKnownIssueModel -and $CurrentRefresh -gt 144))

        if ($hasTimingRiskFinal) {
            if ($riskTiming) {
                $riskReasons.Add("High-refresh overclock timing $($riskTiming.HActive)x$($riskTiming.VActive)@$($riskTiming.RefreshRate)Hz (Pixel Clock: $($riskTiming.PixelClockMHz) MHz, V-Total: $($riskTiming.VTotal) lines) approaches DisplayPort 1.2a / budget scaler saturation limits.")
            }
            if ($isKnownIssueModel -and $CurrentRefresh -gt 144) {
                $riskReasons.Add("Known MSI Optix/MAG high-refresh DisplayPort blanking profile detected at $($CurrentRefresh)Hz.")
            }
        }

        $obj = [PSCustomObject]@{
            Name                = $DispName
            MonitorId           = $MonId
            Connection          = $ConnType
            IsDisplayPort       = $IsDp
            ActiveResolution    = $CurrentRes
            ActiveRefreshRate   = $CurrentRefresh
            AdapterName         = $AdapterName
            AdapterPnpId        = $AdapterPnpId
            AdapterIsIntegrated = $AdapterIsIntegrated
            IsActive            = $IsActive
            Timings             = @($Timings)
            DetailedTimings     = @($detailedTimings)
            HasTimingRisk       = $hasTimingRiskFinal
            RiskTiming          = $riskTiming
            RiskReasons         = @($riskReasons)
            IsKnownIssueModel   = $isKnownIssueModel
        }

        if ($obj.HasTimingRisk -and -not $results.HighRiskTimingsDetected) {
            $results.HighRiskTimingsDetected = $true
            $timingStr = if ($riskTiming) { "$($riskTiming.HActive)x$($riskTiming.VActive) @ $($riskTiming.RefreshRate)Hz (Pixel Clock: $($riskTiming.PixelClockMHz) MHz, V-Total: $($riskTiming.VTotal) lines)" } else { "Active Refresh: $($CurrentRefresh)Hz" }
            $results.RiskSummary = "Display '$DispName' ($ConnType) is running a high-refresh factory overclock ($timingStr). On DisplayPort 1.2a without DSC, bloated factory blanking operates budget monitor scalers at their electrical and thermal limits, causing periodic phase desync, Hot-Plug Detect (HPD) link drops, and 2-3s blackouts without triggering GPU driver TDRs."
            $results.Guidance = $null
        }
        return $obj
    }

    $displayList = [System.Collections.Generic.List[PSCustomObject]]::new()

    if (@($ActivePaths).Count -gt 0) {
        foreach ($ap in $ActivePaths) {
            $monNorm = if ($ap.PSObject.Properties['MonitorDevicePath'] -and $ap.MonitorDevicePath) {
                ($ap.MonitorDevicePath -replace '^\\\\\?\\', '' -replace '#', '\')
            } else { "" }

            $monInstanceFragment = $null
            if ($monNorm -match '(?i)(DISPLAY\\[^\\]+\\[^\\]+)') {
                $monInstanceFragment = $Matches[1]
            }

            $matchedEdid = $null
            if ($monInstanceFragment) {
                $matchedEdid = $edidRecords | Where-Object { $_.RegPath -match [regex]::Escape($monInstanceFragment) } | Select-Object -First 1
            }
            if (-not $matchedEdid -and $monNorm -match '(?i)DISPLAY\\([^\\]+)\\') {
                $monCode = $Matches[1]
                $matchedEdid = $edidRecords | Where-Object { $_.RegPath -match [regex]::Escape("DISPLAY\$monCode\") } | Select-Object -First 1
            }
            if (-not $matchedEdid -and $ap.FriendlyName) {
                $matchedEdid = $edidRecords | Where-Object { $_.FriendlyName -and $_.FriendlyName -ieq $ap.FriendlyName } | Select-Object -First 1
            }

            $monId = if ($matchedEdid) { $matchedEdid.MonitorId } elseif ($monNorm -match '(?i)DISPLAY\\[^\\]+\\([^\\]+)') { $Matches[1] } else { "Display" }
            $dispName = if ($ap.FriendlyName) { $ap.FriendlyName } elseif ($matchedEdid -and $matchedEdid.FriendlyName) { $matchedEdid.FriendlyName } else { $monId }

            $connType = if ($matchedEdid -and $matchedEdid.Connection -ne "Unknown") { $matchedEdid.Connection } else { "Unknown" }
            $isDp = if ($matchedEdid) { $matchedEdid.IsDisplayPort } else { $false }
            if ($ap.PSObject.Properties['OutputTechnology'] -and $null -ne $ap.OutputTechnology -and ([int]$ap.OutputTechnology -gt 0 -or $connType -eq "Unknown")) {
                $ct = & $formatConnTech ([int]$ap.OutputTechnology)
                if ($connType -eq "Unknown" -or [int]$ap.OutputTechnology -in @(0, 4, 5, 10, 11, 12)) {
                    $connType = $ct.Name
                    $isDp = $ct.IsDp
                }
            }

            $curRes = if ($ap.Width -and $ap.Height) { "$($ap.Width)x$($ap.Height)" } else { "Unknown" }
            $curHz = if ($ap.RefreshRateHz) { [double]$ap.RefreshRateHz } else { 0 }

            $matchedGpu = & $resolveAdapterForPath $(if ($ap.PSObject.Properties['AdapterDevicePath']) { [string]$ap.AdapterDevicePath } else { "" })
            $adpName = if ($matchedGpu) { [string]$matchedGpu.Name } elseif ($ap.PSObject.Properties['AdapterName'] -and $ap.AdapterName) { [string]$ap.AdapterName } else { $null }
            $adpPnp = if ($matchedGpu) { [string]$matchedGpu.PNPDeviceID } else { $null }
            $adpInt = if ($ap.PSObject.Properties['AdapterIsIntegrated'] -and $null -ne $ap.AdapterIsIntegrated) {
                [bool]$ap.AdapterIsIntegrated
            } elseif ($adpName) {
                & $isIntegratedGpuName $adpName
            } else { $false }

            $edidTimings = if ($matchedEdid) { $matchedEdid.Timings } else { @() }
            $displayList.Add((& $buildDisplayObj $dispName $monId $connType $isDp $curRes $curHz $edidTimings $adpName $adpPnp $adpInt $true))
        }
    } else {
        foreach ($er in $edidRecords) {
            $currentRes = "Unknown"
            $currentRefresh = 0
            if ($activeGpus -and $activeGpus.Count -gt 0) {
                $g = $activeGpus[0]
                if ($g.CurrentHorizontalResolution -and $g.CurrentVerticalResolution) {
                    $currentRes = "$($g.CurrentHorizontalResolution)x$($g.CurrentVerticalResolution)"
                    $currentRefresh = $g.CurrentRefreshRate
                }
            }
            $dispName = if ($er.FriendlyName) { $er.FriendlyName } else { $er.MonitorId }
            $displayList.Add((& $buildDisplayObj $dispName $er.MonitorId $er.Connection $er.IsDisplayPort $currentRes $currentRefresh $er.Timings $null $null $false $true))
        }
    }

    $results.Displays = @($displayList)
    $activeDisp = @($displayList | Where-Object { $_.IsActive })
    $results.ActiveDisplayCount = $activeDisp.Count

    # Refresh-rate mismatch detection (>= 5 Hz spread avoids 59.94 vs 60 Hz false positives)
    $hzValues = @($activeDisp | Where-Object { $_.ActiveRefreshRate -gt 0 } | ForEach-Object { [double]$_.ActiveRefreshRate })
    if ($hzValues.Count -ge 2) {
        $minHz = ($hzValues | Measure-Object -Minimum).Minimum
        $maxHz = ($hzValues | Measure-Object -Maximum).Maximum
        if (($maxHz - $minHz) -ge 5) {
            $results.HasRefreshRateMismatch = $true
            $rateList = ($activeDisp | Where-Object { $_.ActiveRefreshRate -gt 0 } | ForEach-Object { "$($_.Name) @ $($_.ActiveRefreshRate) Hz" }) -join ' vs '
            $results.RefreshRateMismatchDetails = "Active displays run at mismatched refresh rates ($rateList), which can trigger DWM Multi-Plane Overlay (MPO) composition stutters, black screens, or elevated idle VRAM clocks on multi-monitor setups."
        }
    }

    # Mixed iGPU / dGPU display routing detection
    $routedAdapters = @($activeDisp | Where-Object { $_.AdapterName } | Select-Object -ExpandProperty AdapterName -Unique)
    $hasDiscretePresent = @($activeGpus | Where-Object {
        $_ -and -not ($_.PSObject.Properties['IsGeneric'] -and $_.IsGeneric) -and -not (& $isIntegratedGpuName $_.Name)
    }).Count -gt 0
    $igpuMonitors = @($activeDisp | Where-Object { $_.AdapterIsIntegrated })

    if (($routedAdapters.Count -ge 2) -or ($igpuMonitors.Count -gt 0 -and $hasDiscretePresent)) {
        $results.HasMixedGpuDisplayRouting = $true
        $routeParts = @($activeDisp | Where-Object { $_.AdapterName } | ForEach-Object {
            $roleTag = if ($_.AdapterIsIntegrated) { "integrated GPU" } else { "discrete GPU" }
            "$($_.Name) -> $($_.AdapterName) [$roleTag]"
        })
        $results.MixedGpuRoutingDetails = "Display output(s) are routed across multiple GPUs or through integrated graphics while a discrete GPU is installed ($($routeParts -join '; ')). Plug all monitors directly into the discrete GPU ports unless intentionally using the iGPU."
    }

    return $results
}

function Get-DcProblematicKernelDrivers {
    [CmdletBinding()]
    param()

    $results = [PSCustomObject]@{
        RogueDriversDetected = $false
        Drivers              = [System.Collections.Generic.List[PSCustomObject]]::new()
        RiskSummary          = $null
        Guidance             = $null
    }

    $knownRogue = @(
        @{
            ServiceName = "inpoutx64"
            FileName    = "inpoutx64.sys"
            Vendor      = "Highresolution Enterprises (InpOutx64)"
            Software    = "SignalRGB / OpenRGB / Legacy RGB Tools"
            RiskReason  = "Legacy direct I/O port driver."
            FixCommand  = "sc config inpoutx64 start= disabled"
        },
        @{
            ServiceName = "inpout32"
            FileName    = "inpout32.sys"
            Vendor      = "Highresolution Enterprises (InpOut32)"
            Software    = "Legacy 32-bit RGB / Hardware Utilities"
            RiskReason  = "Direct I/O port driver. Triggers anti-cheat blocks, DPC latency spikes, and system freezes."
            FixCommand  = "sc config inpout32 start= disabled"
        },
        @{
            ServiceName = "WinRing0x64"
            FileName    = "WinRing0x64.sys"
            Vendor      = "OpenLibSys (WinRing0)"
            Software    = "EVGA Precision X / OpenRGB / Custom Fan Tools"
            RiskReason  = "Known vulnerable kernel driver (CVE-2020-14979). Blocked by Windows Memory Integrity and modern game anti-cheats."
            FixCommand  = "sc config WinRing0x64 start= disabled"
        },
        @{
            ServiceName = "ene"
            FileName    = "ene.sys"
            Vendor      = "ENE Technology"
            Software    = "ENE RGB / Kingston Fury CTRL / MSI Mystic Light"
            RiskReason  = "Legacy DRAM RGB driver. Causes high DPC latency, thread deadlocks, and random game stutter/freezes."
            FixCommand  = "sc config ene start= disabled"
        },
        @{
            ServiceName = "AsrOmgDrv"
            FileName    = "AsrOmgDrv.sys"
            Vendor      = "ASRock"
            Software    = "ASRock Polychrome RGB / A-Tuning"
            RiskReason  = "Legacy motherboard driver. Causes kernel handle exhaustion and random game crashes."
            FixCommand  = "sc config AsrOmgDrv start= disabled"
        },
        @{
            ServiceName = "gdrv"
            FileName    = "gdrv.sys"
            Vendor      = "GIGABYTE"
            Software    = "GIGABYTE App Center / RGB Fusion"
            RiskReason  = "Known unstable kernel driver with memory safety defects and anti-cheat incompatibility."
            FixCommand  = "sc config gdrv start= disabled"
        },
        @{
            ServiceName = "gdrv2"
            FileName    = "gdrv2.sys"
            Vendor      = "GIGABYTE"
            Software    = "GIGABYTE Control Center (GCC) / App Center"
            RiskReason  = "Gigabyte direct hardware I/O driver; known to trigger DPC latency spikes, anti-cheat blocks, and telemetry polling conflicts."
            FixCommand  = "sc config gdrv2 start= disabled"
        },
        @{
            ServiceName = "gdrv3"
            FileName    = "gdrv3.sys"
            Vendor      = "GIGABYTE"
            Software    = "GIGABYTE Control Center (GCC)"
            RiskReason  = "Gigabyte direct hardware I/O driver used by GCC sensor/RGB polling; can conflict with GPU telemetry and anti-cheat."
            FixCommand  = "sc config gdrv3 start= disabled"
        },
        @{
            ServiceName = "RTCore64"
            FileName    = "RTCore64.sys"
            Vendor      = "Micro-Star INT'L (RivaTuner)"
            Software    = "MSI Afterburner / RivaTuner Statistics Server (RTSS)"
            RiskReason  = "Direct physical memory/port I/O driver (CVE-2019-16098); blocked by HVCI/anti-cheats and can conflict with vendor GPU tuning."
            FixCommand  = "sc config RTCore64 start= disabled"
        },
        @{
            ServiceName = "GLCKIo2"
            FileName    = "GLCKIo2.sys"
            Vendor      = "ASUSTeK"
            Software    = "ASUS Aura Sync / Armoury Crate"
            RiskReason  = "Legacy ASUS I/O driver (CVE-2021-41285); associated with Memory Integrity blocks and SMBus/RGB polling stalls."
            FixCommand  = "sc config GLCKIo2 start= disabled"
        }
    )

    $driversDir = Join-Path $env:SystemRoot "System32\drivers"

    foreach ($entry in $knownRogue) {
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($entry.ServiceName)"
        $serviceReg = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
        $filePath = Join-Path $driversDir $entry.FileName

        $isInstalled = ($null -ne $serviceReg -or (Test-Path $filePath))
        if ($isInstalled) {
            $startType = if ($serviceReg) { $serviceReg.Start } else { $null }
            $startDesc = switch ($startType) {
                0 { "Boot" }
                1 { "System" }
                2 { "Automatic" }
                3 { "Manual" }
                4 { "Disabled" }
                default { "Unknown" }
            }

            $isActiveOrAuto = ($startType -in @(0, 1, 2, 3) -or (-not $serviceReg -and (Test-Path $filePath)))

            $driverObj = [PSCustomObject]@{
                ServiceName = $entry.ServiceName
                FileName    = $entry.FileName
                Vendor      = $entry.Vendor
                Software    = $entry.Software
                StartType   = $startDesc
                IsDisabled  = ($startType -eq 4)
                IsActive    = $isActiveOrAuto
                FileExists  = (Test-Path $filePath)
                RiskReason  = $entry.RiskReason
                FixCommand  = $entry.FixCommand
            }

            $results.Drivers.Add($driverObj)

            if ($driverObj.IsActive -and -not $driverObj.IsDisabled) {
                $results.RogueDriversDetected = $true
            }
        }
    }

    if ($results.RogueDriversDetected) {
        $activeNames = ($results.Drivers | Where-Object { $_.IsActive -and -not $_.IsDisabled } | ForEach-Object { "$($_.FileName) ($($_.ServiceName))" }) -join ", "
        $results.RiskSummary = "Legacy kernel I/O driver(s) configured to load on boot: $activeNames."
        $results.Guidance = $null
    }

    $controlSuites = @(Get-DcHardwareControlSuites)
    $results | Add-Member -NotePropertyName HardwareControlSuites -NotePropertyValue $controlSuites -Force

    return $results
}

function Get-DcHardwareControlSuites {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$RunningProcesses = $null,

        [Parameter(Mandatory = $false)]
        [object[]]$Services = $null
    )

    if ($null -eq $RunningProcesses) {
        try {
            $RunningProcesses = @(Get-Process -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
        } catch {
            $RunningProcesses = @()
        }
    }
    if ($null -eq $Services) {
        try {
            $Services = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' })
        } catch {
            $Services = @()
        }
    }

    $suiteDefs = @(
        @{
            Name      = "Gigabyte Control Center (GCC)"
            Processes = @("GCC", "GbtService", "GigabyteUpdateService")
            Services  = @("GbtService", "GigabyteUpdateService", "GBT_Service", "GCCService")
            Note      = "Active hardware monitoring/control suite (polls GPU/SMBus sensors or manages fan/RGB/clock profiles)"
        },
        @{
            Name      = "Corsair iCUE"
            Processes = @("iCUE", "Corsair.Service.CpuIdRemote64", "CorsairLlaService")
            Services  = @("CorsairService", "CorsairLlaService", "CorsairDeviceListingService")
            Note      = "Active hardware monitoring/RGB suite (frequently linked in community reports to SMBus/GPU polling freezes when active)"
        },
        @{
            Name      = "MSI Afterburner / RTSS"
            Processes = @("MSIAfterburner", "RTSS", "RTSSHooksLoader64", "MSI.CentralServer")
            Services  = @("MSI_Central_Service", "MSI Foundation Service")
            Note      = "Active GPU overclocking, fan-curve, or OSD hook suite (can override driver voltage/clock limits or inject hooks)"
        },
        @{
            Name      = "ASUS Armoury Crate"
            Processes = @("ArmouryCrate.UserSessionHelper", "ArmouryCrate.Service", "LightingService")
            Services  = @("ArmouryCrateService", "LightingService", "AsusCertService")
            Note      = "Active hardware monitoring/RGB control suite (manages fan, RGB, and power profiles)"
        },
        @{
            Name      = "HWiNFO"
            Processes = @("HWiNFO64", "HWiNFO32")
            Services  = @()
            Note      = "Active low-level SMBus/PCIe/GPU sensor polling monitor"
        },
        @{
            Name      = "NZXT CAM"
            Processes = @("NZXT CAM")
            Services  = @("CAMService")
            Note      = "Active hardware monitoring/control suite (polls GPU/SMBus sensors and manages fan/RGB profiles)"
        },
        @{
            Name      = "Lian Li L-Connect"
            Processes = @("L-Connect 3", "LConnectService")
            Services  = @("LConnectService")
            Note      = "Active fan/RGB hardware control suite"
        },
        @{
            Name      = "AMD Ryzen Master"
            Processes = @("AMD Ryzen Master")
            Services  = @("AMDRyzenMasterSDK")
            Note      = "Active AMD CPU overclocking/telemetry utility (loads AMDRyzenMasterDriver service)"
        }
    )

    $procSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($RunningProcesses)) {
        if ($p) { [void]$procSet.Add(([string]$p).Trim()) }
    }
    $runningSvcSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($s in @($Services)) {
        if ($s -is [string]) {
            [void]$runningSvcSet.Add($s.Trim())
        } elseif ($s -and $s.PSObject.Properties['Name'] -and $s.Name) {
            if (-not $s.PSObject.Properties['Status'] -or $s.Status -eq 'Running') {
                [void]$runningSvcSet.Add(([string]$s.Name).Trim())
            }
        }
    }

    $detected = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($def in $suiteDefs) {
        $hitProcs = @($def.Processes | Where-Object { $procSet.Contains($_) })
        $hitSvcs = @($def.Services | Where-Object { $runningSvcSet.Contains($_) })
        if ($hitProcs.Count -gt 0 -or $hitSvcs.Count -gt 0) {
            $detected.Add([PSCustomObject]@{
                Name             = $def.Name
                RunningProcesses = @($hitProcs)
                ActiveServices   = @($hitSvcs)
                Note             = $def.Note
            })
        }
    }

    return @($detected)
}

function Get-DcMotherboardAndChipsetHealth {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [object[]]$Gpus = $null
    )

    # 1. BaseBoard / Motherboard Info
    $bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
    $mbManufacturer = if ($bb -and $bb.Manufacturer) { $bb.Manufacturer.Trim() } else { "Unknown" }
    $mbProduct = if ($bb -and $bb.Product) { $bb.Product.Trim() } else { "Unknown" }
    $mbVersion = if ($bb -and $bb.Version) { $bb.Version.Trim() } else { "" }

    # 2. BIOS Info
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1
    $biosVendor = if ($bios -and $bios.Manufacturer) { $bios.Manufacturer.Trim() } else { "Unknown" }
    $biosVersion = if ($bios -and $bios.SMBIOSBIOSVersion) { $bios.SMBIOSBIOSVersion.Trim() } else { "Unknown" }

    $biosDateStr = $null
    $biosAgeDays = $null
    $biosAgeYears = $null
    $isBiosOutdated = $false
    $parsedDate = $null

    if ($bios -and $bios.ReleaseDate) {
        try {
            $parsedDate = [datetime]$bios.ReleaseDate
            $biosDateStr = $parsedDate.ToString("yyyy-MM-dd")
            $diff = (Get-Date) - $parsedDate
            $biosAgeDays = [math]::Round($diff.TotalDays)
            $biosAgeYears = [math]::Round($biosAgeDays / 365.25, 1)
            # Flag if BIOS is > 3 years old (>1095 days)
            if ($biosAgeDays -gt 1095) {
                $isBiosOutdated = $true
            }
        } catch {
            $biosDateStr = "$($bios.ReleaseDate)"
        }
    }

    # Platform-aware BIOS advisory for modern PCIe 5.0 / RDNA 4 / Blackwell GPUs on older firmware
    if ($null -eq $Gpus) {
        $Gpus = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)
    }
    $modernGpuMatch = $null
    foreach ($g in @($Gpus)) {
        if (-not $g) { continue }
        $hasGen5Flag = ($g.PSObject.Properties['IsPcieGen5Capable'] -and $g.IsPcieGen5Capable) -or ($g.PSObject.Properties['IsPcieGen5Active'] -and $g.IsPcieGen5Active)
        $hasModernName = ($g.Name -match '(?i)RX\s*90[67]\d|RTX\s*50[5-9]0')
        if ($hasGen5Flag -or $hasModernName) {
            $modernGpuMatch = $g.Name
            break
        }
    }
    $isBiosPlatformAdvisory = $false
    $biosAdvisoryReason = $null
    $isOlderPlatformBoard = ($mbProduct -match '(?i)Z690|B660|H670|H610|Z790|B760|B550|X570|X470|B450|B650|X670')
    if ($modernGpuMatch -and $parsedDate) {
        $cutoff2024 = [datetime]::new(2024, 6, 1)
        if ($parsedDate -lt $cutoff2024 -or ($isOlderPlatformBoard -and $biosAgeDays -gt 540)) {
            $isBiosPlatformAdvisory = $true
            $biosAdvisoryReason = "BIOS release date ($biosDateStr) predates or is >18 months behind current PCIe 5.0 / RDNA 4 / Blackwell GPU ($modernGpuMatch) firmware interoperability updates (GOP, ReBAR, PCIe link training)."
        }
    }

    # 3. Detect Platform CPU Vendor to know which Chipset drivers to look for
    $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $cpuName = if ($cpu -and $cpu.Name) { $cpu.Name.Trim() } else { "" }

    if (-not $isBiosPlatformAdvisory -and $parsedDate) {
        if ($mbProduct -match '(?i)\b(B650E?|X670E?|A620)\b' -or $cpuName -match '(?i)Ryzen\s+[3579]\s+[789]\d{3}') {
            $cutoffAm5 = [datetime]::new(2024, 7, 1)
            if ($parsedDate -lt $cutoffAm5 -or $biosAgeDays -gt 540) {
                $isBiosPlatformAdvisory = $true
                $biosAdvisoryReason = "AM5 motherboard BIOS ($biosVersion, released $biosDateStr) is >18 months old or predates mid-2024 AGESA updates covering DDR5 EXPO memory training stability, SoC voltage limits, and PCIe/GPU interoperability."
            }
        } elseif ($cpuName -match '(?i)Core\(TM\)\s+i[579]-1[34]\d{3}') {
            $cutoffIntel1314 = [datetime]::new(2024, 9, 1)
            if ($parsedDate -lt $cutoffIntel1314) {
                $isBiosPlatformAdvisory = $true
                $biosAdvisoryReason = "BIOS release date ($biosDateStr) predates Intel 0x129/0x12B microcode updates addressing 13th/14th Gen desktop voltage/stability crashes."
            }
        }
    }

    $isAmdCpu = ($cpuName -match '(?i)AMD|Ryzen|Threadripper|EPYC' -or $mbProduct -match '(?i)B450|B550|X470|X570|A520|A620|B650|B850|X670|X870|TRX40|WRX80|WRX90')
    $isIntelCpu = ($cpuName -match '(?i)Intel|Core\(TM\)|Xeon' -or $mbProduct -match '(?i)Z490|Z590|Z690|Z790|Z890|B460|B560|B660|B760|B860|H610|H670|H770')

    # 4. Query Installed Chipset Software from Registry (Uninstall keys)
    $uninstallPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $installedApps = @(Get-ItemProperty $uninstallPaths -ErrorAction SilentlyContinue)

    $chipsetSoftware = $null
    $chipsetVersion = $null
    $chipsetInstallDate = $null

    $amdChipset = $installedApps | Where-Object { $_.DisplayName -match '(?i)AMD Chipset Software' } | Select-Object -First 1
    $intelChipset = $installedApps | Where-Object { $_.DisplayName -match '(?i)Intel(\(R\))? Chipset Device Software' } | Select-Object -First 1

    if ($amdChipset) {
        $chipsetSoftware = $amdChipset.DisplayName
        $chipsetVersion = $amdChipset.DisplayVersion
        $chipsetInstallDate = $amdChipset.InstallDate
    } elseif ($intelChipset) {
        $chipsetSoftware = $intelChipset.DisplayName
        $chipsetVersion = $intelChipset.DisplayVersion
        $chipsetInstallDate = $intelChipset.InstallDate
    }

    # 5. Audit Core Platform Controller Drivers (PnP)
    $allDrivers = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue)
    $allPnp = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue)

    $controllerAudit = [System.Collections.Generic.List[PSCustomObject]]::new()
    $missingChipsetControllers = [System.Collections.Generic.List[string]]::new()

    if ($isAmdCpu) {
        # Check AMD GPIO Controller
        $gpio = $allPnp | Where-Object { $_.FriendlyName -match '(?i)AMD GPIO' -or $_.InstanceId -match '(?i)AMDI0030|AMDI0031|AMD0030' } | Select-Object -First 1
        $gpioDrv = if ($gpio) { $allDrivers | Where-Object { $_.DeviceID -eq $gpio.InstanceId } | Select-Object -First 1 } else { $null }
        $controllerAudit.Add([PSCustomObject]@{
            Controller = "AMD GPIO Controller"
            Present    = ($null -ne $gpio)
            Status     = if ($gpio) { $gpio.Status } else { "Not Present" }
            DriverVer  = if ($gpioDrv) { $gpioDrv.DriverVersion } else { "N/A" }
            Provider   = if ($gpioDrv) { $gpioDrv.DriverProviderName } else { "N/A" }
        })
        if (-not $gpio -or ($gpio -and $gpio.Status -ne "OK")) {
            $missingChipsetControllers.Add("AMD GPIO Controller")
        }

        # Check AMD I2C Controller
        $i2c = $allPnp | Where-Object { $_.FriendlyName -match '(?i)AMD I2C' -or $_.InstanceId -match '(?i)AMDI0010|AMDI0011' } | Select-Object -First 1
        $i2cDrv = if ($i2c) { $allDrivers | Where-Object { $_.DeviceID -eq $i2c.InstanceId } | Select-Object -First 1 } else { $null }
        if ($i2c) {
            $controllerAudit.Add([PSCustomObject]@{
                Controller = "AMD I2C Controller"
                Present    = $true
                Status     = $i2c.Status
                DriverVer  = if ($i2cDrv) { $i2cDrv.DriverVersion } else { "N/A" }
                Provider   = if ($i2cDrv) { $i2cDrv.DriverProviderName } else { "N/A" }
            })
            if ($i2c.Status -ne "OK") {
                $missingChipsetControllers.Add("AMD I2C Controller ($($i2c.Status))")
            }
        }

        # Check AMD PCI Device Driver (amdfendr / amdpcidev)
        $pciDev = $allPnp | Where-Object { $_.FriendlyName -match '(?i)AMD PCI' -or $_.InstanceId -match '(?i)VEN_1022&DEV_148A|VEN_1022&DEV_149A' } | Select-Object -First 1
        $pciDevDrv = if ($pciDev) { $allDrivers | Where-Object { $_.DeviceID -eq $pciDev.InstanceId } | Select-Object -First 1 } else { $null }
        if ($pciDev) {
            $controllerAudit.Add([PSCustomObject]@{
                Controller = "AMD PCI Device Driver"
                Present    = $true
                Status     = $pciDev.Status
                DriverVer  = if ($pciDevDrv) { $pciDevDrv.DriverVersion } else { "N/A" }
                Provider   = if ($pciDevDrv) { $pciDevDrv.DriverProviderName } else { "N/A" }
            })
            if ($pciDev.Status -ne "OK") {
                $missingChipsetControllers.Add("AMD PCI Device Driver ($($pciDev.Status))")
            }
        }

        # Check AMD PSP (Platform Security Processor)
        $psp = $allPnp | Where-Object { $_.FriendlyName -match '(?i)AMD PSP|Platform Security Processor' -or $_.InstanceId -match '(?i)VEN_1022&DEV_1486|VEN_1022&DEV_15DF|VEN_1022&DEV_1649' } | Select-Object -First 1
        $pspDrv = if ($psp) { $allDrivers | Where-Object { $_.DeviceID -eq $psp.InstanceId } | Select-Object -First 1 } else { $null }
        if ($psp) {
            $controllerAudit.Add([PSCustomObject]@{
                Controller = "AMD PSP Device"
                Present    = $true
                Status     = $psp.Status
                DriverVer  = if ($pspDrv) { $pspDrv.DriverVersion } else { "N/A" }
                Provider   = if ($pspDrv) { $pspDrv.DriverProviderName } else { "N/A" }
            })
            if ($psp.Status -ne "OK") {
                $missingChipsetControllers.Add("AMD PSP Device ($($psp.Status))")
            }
        }

        # Check AMD 3D V-Cache Optimizer (if X3D CPU)
        if ($cpuName -match '(?i)X3D') {
            $vcacheSvc = Get-Service -Name "amd3dvcache" -ErrorAction SilentlyContinue
            $controllerAudit.Add([PSCustomObject]@{
                Controller = "AMD 3D V-Cache Optimizer"
                Present    = ($null -ne $vcacheSvc)
                Status     = if ($vcacheSvc) { $vcacheSvc.Status.ToString() } else { "Not Installed" }
                DriverVer  = "Service"
                Provider   = "AMD"
            })
            if (-not $vcacheSvc -or $vcacheSvc.Status -ne "Running") {
                $missingChipsetControllers.Add("AMD 3D V-Cache Optimizer Service (Not running for X3D CPU)")
            }
        }
    } elseif ($isIntelCpu) {
        # Check Intel Management Engine (MEI) - match MEI/HECI specifically rather than any VEN_8086 device
        $mei = $allPnp | Where-Object { $_.FriendlyName -match '(?i)Intel.*Management Engine|Intel.*MEI|\bHECI\b' } | Select-Object -First 1
        $meiDrv = if ($mei) { $allDrivers | Where-Object { $_.DeviceID -eq $mei.InstanceId } | Select-Object -First 1 } else { $null }
        if ($mei) {
            $controllerAudit.Add([PSCustomObject]@{
                Controller = "Intel Management Engine (MEI)"
                Present    = $true
                Status     = $mei.Status
                DriverVer  = if ($meiDrv) { $meiDrv.DriverVersion } else { "N/A" }
                Provider   = if ($meiDrv) { $meiDrv.DriverProviderName } else { "N/A" }
            })
            if ($mei.Status -ne "OK") {
                $missingChipsetControllers.Add("Intel Management Engine ($($mei.Status))")
            }
        }

        # Check Intel Power Management Controller (PMC)
        $pmc = $allPnp | Where-Object { $_.FriendlyName -match '(?i)Power Management Controller|\bIntel.*PMC\b' } | Select-Object -First 1
        $pmcDrv = if ($pmc) { $allDrivers | Where-Object { $_.DeviceID -eq $pmc.InstanceId } | Select-Object -First 1 } else { $null }
        if ($pmc) {
            $controllerAudit.Add([PSCustomObject]@{
                Controller = "Intel Power Management Controller (PMC)"
                Present    = $true
                Status     = $pmc.Status
                DriverVer  = if ($pmcDrv) { $pmcDrv.DriverVersion } else { "N/A" }
                Provider   = if ($pmcDrv) { $pmcDrv.DriverProviderName } else { "N/A" }
            })
            if ($pmc.Status -ne "OK") {
                $missingChipsetControllers.Add("Intel Power Management Controller ($($pmc.Status))")
            }
        }

        # Check Intel PCIe Root Ports / PEG Controllers
        $pciePorts = @($allPnp | Where-Object { $_.FriendlyName -match '(?i)Intel.*PCI Express Root Port|Intel.*PCIe Controller|PEG\d+' })
        if ($pciePorts.Count -gt 0) {
            $badPorts = @($pciePorts | Where-Object { $_.Status -ne "OK" })
            $firstPort = $pciePorts[0]
            $portDrv = $allDrivers | Where-Object { $_.DeviceID -eq $firstPort.InstanceId } | Select-Object -First 1
            $portStatus = if ($badPorts.Count -gt 0) { "$($badPorts[0].Status) ($($badPorts.Count) of $($pciePorts.Count) erroring)" } else { "OK ($($pciePorts.Count) port(s))" }
            $controllerAudit.Add([PSCustomObject]@{
                Controller = "Intel PCIe Root Ports"
                Present    = $true
                Status     = $portStatus
                DriverVer  = if ($portDrv) { $portDrv.DriverVersion } else { "N/A" }
                Provider   = if ($portDrv) { $portDrv.DriverProviderName } else { "N/A" }
            })
            if ($badPorts.Count -gt 0) {
                $missingChipsetControllers.Add("Intel PCIe Root Ports ($($badPorts.Count) with errors)")
            }
        }
    }

    # Summary Health Assessment
    $isHealthy = ($missingChipsetControllers.Count -eq 0)
    $summary = if ($chipsetSoftware) {
        "$chipsetSoftware v$chipsetVersion"
    } elseif ($isAmdCpu) {
        "AMD Platform (Generic / Unregistered Chipset Package)"
    } elseif ($isIntelCpu) {
        "Intel Platform (Generic / Unregistered Chipset Package)"
    } else {
        "Standard Platform"
    }

    return [PSCustomObject]@{
        MotherboardManufacturer = $mbManufacturer
        MotherboardProduct      = $mbProduct
        MotherboardVersion      = $mbVersion
        BiosVendor              = $biosVendor
        BiosVersion             = $biosVersion
        BiosReleaseDate         = $biosDateStr
        BiosAgeDays             = $biosAgeDays
        BiosAgeYears            = $biosAgeYears
        IsBiosOutdated          = $isBiosOutdated
        IsBiosPlatformAdvisory  = $isBiosPlatformAdvisory
        BiosAdvisoryReason      = $biosAdvisoryReason
        CpuName                 = $cpuName
        IsAmdCpu                = $isAmdCpu
        IsIntelCpu              = $isIntelCpu
        ChipsetSoftware         = $chipsetSoftware
        ChipsetVersion          = $chipsetVersion
        ChipsetInstallDate      = $chipsetInstallDate
        ChipsetControllers      = @($controllerAudit)
        MissingControllers      = @($missingChipsetControllers)
        IsHealthy               = $isHealthy
        Summary                 = $summary
    }
}

function Get-DcMemoryHealth {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [object[]]$RawModules = $null
    )

    $sticks = if ($null -ne $RawModules) { @($RawModules) } else { @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue) }
    $memResults = [PSCustomObject]@{
        TotalCapacityGb             = 0
        ModuleCount                 = 0
        MemoryType                  = "Unknown"
        ConfiguredClockSpeed        = 0
        MaxSpeed                    = 0
        IsRunningBaseJedec          = $false
        IsExpoOrXmpActive           = $false
        HasSuboptimalSlotPopulation = $false
        SlotPopulationNote          = $null
        HasMismatchedModules        = $false
        MismatchNote                = $null
        StabilityNotes              = @()
        Modules                     = [System.Collections.Generic.List[PSCustomObject]]::new()
        Summary                     = "No physical memory modules detected"
    }

    if ($sticks.Count -gt 0) {
        $totalBytes = [int64]0
        $maxSpeed = 0
        $configuredSpeed = 0
        $smbiosType = $null

        foreach ($s in $sticks) {
            if (-not $s) { continue }
            $capBytes = if ($s.Capacity) { [Convert]::ToInt64($s.Capacity, 10) } else { 0 }
            $totalBytes += $capBytes
            $spd = if ($s.Speed) { [int]$s.Speed } else { 0 }
            $cfg = if ($s.ConfiguredClockSpeed) { [int]$s.ConfiguredClockSpeed } else { 0 }
            if ($spd -gt $maxSpeed) { $maxSpeed = $spd }
            if ($cfg -gt $configuredSpeed) { $configuredSpeed = $cfg }
            if ($null -eq $smbiosType -and $s.PSObject.Properties['SMBIOSMemoryType'] -and $s.SMBIOSMemoryType) {
                $smbiosType = [int]$s.SMBIOSMemoryType
            }

            $memResults.Modules.Add([PSCustomObject]@{
                BankLabel       = $s.BankLabel
                DeviceLocator   = $s.DeviceLocator
                CapacityGb      = [math]::Round($capBytes / 1GB, 1)
                Manufacturer    = if ($s.Manufacturer) { $s.Manufacturer.Trim() } else { "Unknown" }
                PartNumber      = if ($s.PartNumber) { $s.PartNumber.Trim() } else { "Unknown" }
                Speed           = $spd
                ConfiguredSpeed = $cfg
            })
        }

        $memType = switch ($smbiosType) {
            34 { "DDR5" }
            26 { "DDR4" }
            24 { "DDR3" }
            21 { "DDR2" }
            35 { "LPDDR5" }
            30 { "LPDDR4" }
            default { $null }
        }
        if (-not $memType) {
            if ($configuredSpeed -ge 4400 -or $maxSpeed -ge 4400) { $memType = "DDR5" }
            elseif ($configuredSpeed -ge 2133 -or $maxSpeed -ge 2133) { $memType = "DDR4" }
            else { $memType = "Unknown" }
        }

        $totalGb = [math]::Round($totalBytes / 1GB)
        $memResults.TotalCapacityGb = $totalGb
        $memResults.ModuleCount = $memResults.Modules.Count
        $memResults.MemoryType = $memType
        $memResults.ConfiguredClockSpeed = $configuredSpeed
        $memResults.MaxSpeed = $maxSpeed

        if ($maxSpeed -gt 0 -and $configuredSpeed -gt 0 -and $configuredSpeed -lt $maxSpeed) {
            $memResults.IsRunningBaseJedec = $true
        }

        if (($memType -eq 'DDR5' -and $configuredSpeed -ge 5600) -or
            ($memType -eq 'DDR4' -and $configuredSpeed -ge 3400) -or
            ($maxSpeed -gt 0 -and $configuredSpeed -gt $maxSpeed)) {
            $memResults.IsExpoOrXmpActive = $true
        }

        # Check 2-module DIMM slot population (only when slot naming clearly exposes Channel A/B and Slot 1/2)
        if ($memResults.Modules.Count -eq 2) {
            $parseSlot = {
                param($Mod)
                foreach ($cand in @($Mod.DeviceLocator, $Mod.BankLabel)) {
                    if (-not $cand) { continue }
                    $txt = [string]$cand
                    if ($txt -match '(?i)(?:^|[^A-Z0-9])([AB])([12])(?:$|[^0-9])') {
                        return [PSCustomObject]@{ Channel = $Matches[1].ToUpperInvariant(); Slot = [int]$Matches[2]; Raw = $txt.Trim() }
                    }
                    if ($txt -match '(?i)Channel\s*([AB])[^A-Z0-9]*DIMM\s*([01])') {
                        $slotIdx = ([int]$Matches[2]) + 1
                        return [PSCustomObject]@{ Channel = $Matches[1].ToUpperInvariant(); Slot = $slotIdx; Raw = $txt.Trim() }
                    }
                }
                return $null
            }
            $s0 = & $parseSlot $memResults.Modules[0]
            $s1 = & $parseSlot $memResults.Modules[1]
            if ($s0 -and $s1) {
                $slotPair = "$($s0.Channel)$($s0.Slot) + $($s1.Channel)$($s1.Slot)"
                if ($s0.Channel -eq $s1.Channel) {
                    $memResults.HasSuboptimalSlotPopulation = $true
                    $memResults.SlotPopulationNote = "2 RAM modules are populated on the same memory channel ($slotPair) — single-channel operation; verify motherboard dual-channel slot pairing (typically A2 + B2)."
                } elseif ($s0.Slot -eq 1 -and $s1.Slot -eq 1) {
                    $memResults.HasSuboptimalSlotPopulation = $true
                    $memResults.SlotPopulationNote = "2 RAM modules are installed in primary slots ($slotPair). Most 4-slot DDR4/DDR5 boards (including AM5/B650) require A2 + B2 for optimal signal integrity and EXPO/XMP stability."
                }
            }
        }

        # Check mixed capacities or mixed part numbers across 2+ sticks
        if ($memResults.Modules.Count -ge 2) {
            $caps = @($memResults.Modules | ForEach-Object { $_.CapacityGb } | Where-Object { $_ -gt 0 } | Select-Object -Unique)
            $parts = @($memResults.Modules | ForEach-Object { $_.PartNumber } | Where-Object { $_ -and $_ -notmatch '^(?i)(Unknown|None|Not Specified|N/A|0+)$' } | ForEach-Object { $_.ToUpperInvariant() } | Select-Object -Unique)
            if ($caps.Count -gt 1 -or $parts.Count -gt 1) {
                $memResults.HasMismatchedModules = $true
                $partDesc = if ($parts.Count -gt 1) { "part numbers: $($parts -join ' vs ')" } else { "capacities: $($caps -join ' GB vs ') GB" }
                $memResults.MismatchNote = "Mismatched RAM modules detected ($partDesc). Mixed kits can fail EXPO/XMP stability under gaming or kernel memory loads."
            }
        }

        $notes = [System.Collections.Generic.List[string]]::new()
        if ($memResults.IsExpoOrXmpActive) {
            $notes.Add("Memory overclock profile ($memType @ $configuredSpeed MT/s, EXPO/XMP) is active.")
        }
        if ($memResults.HasSuboptimalSlotPopulation -and $memResults.SlotPopulationNote) {
            $notes.Add($memResults.SlotPopulationNote)
        }
        if ($memResults.HasMismatchedModules -and $memResults.MismatchNote) {
            $notes.Add($memResults.MismatchNote)
        }
        $memResults.StabilityNotes = @($notes)

        $typePrefix = if ($memType -ne "Unknown") { " $memType" } else { "" }
        $memResults.Summary = "${totalGb} GB${typePrefix} ($($memResults.Modules.Count) module(s) @ ${configuredSpeed} MT/s)"
    }

    return $memResults
}

function Get-DcStorageHealth {
    [CmdletBinding()]
    param()

    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType = 3" -ErrorAction SilentlyContinue)
    $results = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($d in $disks) {
        $totalGb = if ($d.Size) { [math]::Round([Convert]::ToInt64($d.Size, 10) / 1GB, 1) } else { 0 }
        $freeGb = if ($d.FreeSpace) { [math]::Round([Convert]::ToInt64($d.FreeSpace, 10) / 1GB, 1) } else { 0 }
        $pctFree = if ($totalGb -gt 0) { [math]::Round(($freeGb / $totalGb) * 100, 1) } else { 0 }
        $isLowSpace = ($freeGb -lt 10)

        $results.Add([PSCustomObject]@{
            DeviceID    = $d.DeviceID
            VolumeName  = if ($d.VolumeName) { $d.VolumeName } else { "Local Disk" }
            TotalGb     = $totalGb
            FreeGb      = $freeGb
            PercentFree = $pctFree
            IsLowSpace  = $isLowSpace
        })
    }

    return $results
}

function Get-DcPhysicalDiskHealth {
    [CmdletBinding()]
    param([int]$EventDays = 30)

    $result = [PSCustomObject]@{
        Disks        = [System.Collections.Generic.List[PSCustomObject]]::new()
        StorageEvents = [System.Collections.Generic.List[PSCustomObject]]::new()
        Findings     = [System.Collections.Generic.List[string]]::new()
        Notes        = [System.Collections.Generic.List[string]]::new()
    }

    $physical = @()
    try { $physical = @(Get-PhysicalDisk -ErrorAction Stop) } catch { $result.Notes.Add("Get-PhysicalDisk unavailable: $($_.Exception.Message)") }

    foreach ($pd in $physical) {
        $rel = $null
        try { $rel = $pd | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}

        $sizeGb = if ($pd.Size) { [math]::Round([double]$pd.Size / 1GB, 0) } else { 0 }
        $disk = [PSCustomObject]@{
            FriendlyName          = $pd.FriendlyName
            MediaType             = [string]$pd.MediaType
            BusType               = [string]$pd.BusType
            SizeGb                = $sizeGb
            HealthStatus          = [string]$pd.HealthStatus
            OperationalStatus     = (@($pd.OperationalStatus) -join ', ')
            Wear                  = if ($rel) { $rel.Wear } else { $null }
            TemperatureC          = if ($rel) { $rel.Temperature } else { $null }
            TemperatureMaxC       = if ($rel) { $rel.TemperatureMax } else { $null }
            PowerOnHours          = if ($rel) { $rel.PowerOnHours } else { $null }
            ReadErrorsTotal       = if ($rel) { $rel.ReadErrorsTotal } else { $null }
            ReadErrorsUncorrected = if ($rel) { $rel.ReadErrorsUncorrected } else { $null }
            WriteErrorsTotal      = if ($rel) { $rel.WriteErrorsTotal } else { $null }
            WriteErrorsUncorrected = if ($rel) { $rel.WriteErrorsUncorrected } else { $null }
            ReliabilityAvailable  = ($null -ne $rel)
        }
        $result.Disks.Add($disk)

        $name = "$($pd.FriendlyName) ($sizeGb GB $($disk.BusType))"
        if ($disk.HealthStatus -and $disk.HealthStatus -ne 'Healthy') { $result.Findings.Add("$name reports HealthStatus '$($disk.HealthStatus)' (Operational: $($disk.OperationalStatus)).") }
        if ($null -ne $disk.Wear -and $disk.Wear -ge 80) { $result.Findings.Add("$name wear is $($disk.Wear)% (SSD nearing end of life).") }
        if ($null -ne $disk.TemperatureC -and $disk.TemperatureC -ge 70) { $result.Findings.Add("$name temperature is $($disk.TemperatureC) C (max recorded: $($disk.TemperatureMaxC) C).") }
        if ($disk.ReadErrorsUncorrected -gt 0 -or $disk.WriteErrorsUncorrected -gt 0) { $result.Findings.Add("$name has uncorrected I/O errors (read: $($disk.ReadErrorsUncorrected), write: $($disk.WriteErrorsUncorrected)).") }
        if (-not $disk.ReliabilityAvailable) { $result.Notes.Add("$($pd.FriendlyName): Overall drive status is $($disk.HealthStatus) (detailed NVMe SMART wear/temperature counters require Administrator).") }
    }

    # Storage-related errors from the System log (disk, filesystem, NVMe/SATA controller)
    try {
        $since = (Get-Date).AddDays(-$EventDays)
        $wanted = @{
            'disk'     = @(7, 11, 15, 51, 52, 153)
            'Ntfs'     = @(55, 137)
            'stornvme' = @(129, 130)
            'storahci' = @(129)
            'volmgr'   = @(46, 161)
        }
        $evts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = @($wanted.Keys); StartTime = $since } -ErrorAction SilentlyContinue)
        foreach ($e in $evts) {
            if ($wanted[$e.ProviderName] -and ($wanted[$e.ProviderName] -contains $e.Id)) {
                $msg = if ($e.Message) { ($e.Message -split "`r?`n")[0] } else { "" }
                if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) }
                $result.StorageEvents.Add([PSCustomObject]@{ TimeCreated = $e.TimeCreated; Provider = $e.ProviderName; Id = $e.Id; Message = $msg })
            }
        }
        if ($result.StorageEvents.Count -gt 0) {
            $grp = $result.StorageEvents | Group-Object Provider, Id | Sort-Object Count -Descending
            $summary = ($grp | Select-Object -First 4 | ForEach-Object { "$($_.Name -replace ', ',' event ') x$($_.Count)" }) -join '; '
            $result.Findings.Add("$($result.StorageEvents.Count) storage/filesystem error event(s) in the last $EventDays days: $summary.")
        }
    } catch {}

    return $result
}

function Get-DcPciBdfMap {
    [CmdletBinding()]
    param()

    $map = @{}
    $byVenDev = @{}
    try {
        $pciEntities = @(Get-CimInstance Win32_PnPEntity -Filter "PNPDeviceID LIKE 'PCI\\%'" -Property Name, PNPDeviceID, PNPClass -ErrorAction SilentlyContinue)
        foreach ($ent in $pciEntities) {
            if (-not $ent.PNPDeviceID) { continue }
            $id = [string]$ent.PNPDeviceID
            $ven = $null
            $dev = $null
            if ($id -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') {
                $ven = $Matches[1].ToUpperInvariant()
                $dev = $Matches[2].ToUpperInvariant()
            }

            $locInfo = $null
            try {
                $enumPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$id"
                $enumProps = Get-ItemProperty -LiteralPath $enumPath -Name "LocationInformation" -ErrorAction SilentlyContinue
                if ($enumProps -and $enumProps.LocationInformation) {
                    $locInfo = [string]$enumProps.LocationInformation
                }
            } catch {}

            $bus = $null; $dNum = $null; $fn = $null
            if ($locInfo -and $locInfo -match ';?\((\d+),(\d+),(\d+)\)\s*$') {
                $bus = [int]$Matches[1]
                $dNum = [int]$Matches[2]
                $fn = [int]$Matches[3]
            } elseif ($locInfo -and $locInfo -match 'PCI bus\s+(\d+),\s*device\s+(\d+),\s*function\s+(\d+)') {
                $bus = [int]$Matches[1]
                $dNum = [int]$Matches[2]
                $fn = [int]$Matches[3]
            }

            $entry = [PSCustomObject]@{
                FriendlyName = if ($ent.Name) { [string]$ent.Name } else { $id }
                InstanceId   = $id
                Class        = if ($ent.PNPClass) { [string]$ent.PNPClass } else { "" }
                VendorId     = $ven
                DeviceId     = $dev
                Bus          = $bus
                Device       = $dNum
                Function     = $fn
            }
            if ($null -ne $bus -and $null -ne $dNum -and $null -ne $fn) {
                $bdfKey = "$bus|$dNum|$fn"
                if (-not $map.ContainsKey($bdfKey)) {
                    $map[$bdfKey] = $entry
                }
            }
            if ($ven -and $dev) {
                $vdKey = "$ven|$dev"
                if (-not $byVenDev.ContainsKey($vdKey)) {
                    $byVenDev[$vdKey] = $entry
                }
            }
        }
    } catch {}

    return @{
        ByBdf    = $map
        ByVenDev = $byVenDev
    }
}

function Resolve-DcPciDeviceByBdf {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [Nullable[int]]$Bus = $null,

        [Parameter(Mandatory = $false)]
        [Nullable[int]]$Device = $null,

        [Parameter(Mandatory = $false)]
        [Nullable[int]]$Function = $null,

        [Parameter(Mandatory = $false)]
        [string]$VendorId = '',

        [Parameter(Mandatory = $false)]
        [string]$DeviceId = '',

        [Parameter(Mandatory = $false)]
        [hashtable]$BdfMap = $null
    )

    if ($null -eq $BdfMap) {
        $BdfMap = Get-DcPciBdfMap
    }

    $byBdf = if ($BdfMap.ContainsKey('ByBdf')) { $BdfMap['ByBdf'] } else { $BdfMap }
    $byVenDev = if ($BdfMap.ContainsKey('ByVenDev')) { $BdfMap['ByVenDev'] } else { @{} }

    $hit = $null
    $bdfStr = $null
    if ($null -ne $Bus -and $null -ne $Device -and $null -ne $Function) {
        $bdfStr = ("{0:X2}:{1:X2}.{2}" -f [int]$Bus, [int]$Device, [int]$Function)
        $k = "$([int]$Bus)|$([int]$Device)|$([int]$Function)"
        if ($byBdf -and $byBdf.ContainsKey($k)) {
            $hit = $byBdf[$k]
        }
    }

    if (-not $hit -and $VendorId -and $DeviceId) {
        $vClean = ($VendorId.Trim() -replace '^(?i)0x', '').ToUpperInvariant().PadLeft(4, '0')
        $dClean = ($DeviceId.Trim() -replace '^(?i)0x', '').ToUpperInvariant().PadLeft(4, '0')
        $vdKey = "$vClean|$dClean"
        if ($byVenDev -and $byVenDev.ContainsKey($vdKey)) {
            $hit = $byVenDev[$vdKey]
        }
    }

    if (-not $hit) { return $null }

    $name = [string]$hit.FriendlyName
    $cls = [string]$hit.Class
    $cat = if ($cls -ieq 'Display' -or $name -match '(?i)Radeon|GeForce|RTX|GTX|Intel\(R\) Arc|Display Adapter') {
        'GPU'
    } elseif ($name -match '(?i)PCI Express Root Port|Root Complex|PCI-to-PCI|PCI Standard PCI-to-PCI') {
        'PCIe Root Port'
    } elseif ($cls -match '(?i)DiskDrive|SCSIAdapter' -or $name -match '(?i)NVMe|NVM Express|Storage Controller') {
        'NVMe / Storage'
    } elseif ($name -match '(?i)Power Management Controller|\bPMC\b|LPC|SMBus|Chipset') {
        'Chipset / PMC'
    } else {
        'PCIe Device'
    }

    return [PSCustomObject]@{
        FriendlyName   = $name
        InstanceId     = $hit.InstanceId
        Class          = $cls
        Bdf            = $bdfStr
        TargetCategory = $cat
    }
}

function ConvertFrom-DcWheaEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$EventRecord,

        [Parameter(Mandatory = $false)]
        [hashtable]$BdfMap = $null
    )

    $msg = if ($EventRecord.Message) { [string]$EventRecord.Message } else { "" }
    $msgShort = (($msg -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' ')
    if ($msgShort.Length -gt 220) { $msgShort = $msgShort.Substring(0, 220) }

    $xmlData = @{}
    try {
        if ($EventRecord.PSObject.Methods['ToXml']) {
            $xmlText = $EventRecord.ToXml()
            if ($xmlText) {
                $xml = [xml]$xmlText
                if ($xml -and $xml.Event -and $xml.Event.EventData -and $xml.Event.EventData.Data) {
                    $idx = 0
                    foreach ($node in $xml.Event.EventData.Data) {
                        if ($node -is [string]) {
                            $xmlData["Data_$idx"] = $node
                        } elseif ($null -ne $node) {
                            $val = if ($null -ne $node.'#text') { $node.'#text' } else { "$node" }
                            if ($node.PSObject.Properties['Name'] -and $node.Name) {
                                $xmlData[$node.Name] = $val
                            } else {
                                $xmlData["Data_$idx"] = $val
                            }
                        }
                        $idx++
                    }
                }
            }
        }
    } catch {}

    $parseIntFlex = {
        param([string]$Val)
        if ([string]::IsNullOrWhiteSpace($Val)) { return $null }
        $v = $Val.Trim()
        if ($v -match '^0x([0-9a-fA-F]+)$') {
            try { return [Convert]::ToInt32($Matches[1], 16) } catch { return $null }
        }
        if ($v -match '^\d+$') {
            try { return [int]$v } catch { return $null }
        }
        return $null
    }

    $bus = $null; $dev = $null; $fn = $null
    foreach ($k in @('PrimaryBus', 'Bus')) {
        if ($xmlData.ContainsKey($k) -and $null -eq $bus) { $bus = & $parseIntFlex ([string]$xmlData[$k]) }
    }
    foreach ($k in @('PrimaryDevice', 'Device')) {
        if ($xmlData.ContainsKey($k) -and $null -eq $dev) { $dev = & $parseIntFlex ([string]$xmlData[$k]) }
    }
    foreach ($k in @('PrimaryFunction', 'Function')) {
        if ($xmlData.ContainsKey($k) -and $null -eq $fn) { $fn = & $parseIntFlex ([string]$xmlData[$k]) }
    }

    if ($null -eq $bus -and $msg -match '(?i)Primary Bus:Device:Function:\s*0x([0-9a-fA-F]+):0x([0-9a-fA-F]+):0x([0-9a-fA-F]+)') {
        $bus = [Convert]::ToInt32($Matches[1], 16)
        $dev = [Convert]::ToInt32($Matches[2], 16)
        $fn  = [Convert]::ToInt32($Matches[3], 16)
    } elseif ($null -eq $bus -and $msg -match '(?i)Bus:Device:Function:\s*([0-9a-fA-Fx]+):([0-9a-fA-Fx]+):([0-9a-fA-Fx]+)') {
        $bus = & $parseIntFlex $Matches[1]
        $dev = & $parseIntFlex $Matches[2]
        $fn  = & $parseIntFlex $Matches[3]
    }

    $venId = if ($xmlData.ContainsKey('VendorID')) { [string]$xmlData['VendorID'] } elseif ($xmlData.ContainsKey('PrimaryVendorId')) { [string]$xmlData['PrimaryVendorId'] } else { '' }
    $devId = if ($xmlData.ContainsKey('DeviceID')) { [string]$xmlData['DeviceID'] } elseif ($xmlData.ContainsKey('PrimaryDeviceId')) { [string]$xmlData['PrimaryDeviceId'] } else { '' }
    if (-not $venId -and $msg -match '(?i)(?:Primary )?Vendor ID:\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]{4})') { $venId = $Matches[1] }
    if (-not $devId -and $msg -match '(?i)(?:Primary )?Device ID:\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]{4})') { $devId = $Matches[1] }

    $primDevName = if ($xmlData.ContainsKey('PrimaryDeviceName')) { [string]$xmlData['PrimaryDeviceName'] } else { '' }
    if (-not $primDevName -and $msg -match '(?i)Primary Device Name:\s*([^\r\n]+)') { $primDevName = $Matches[1].Trim() }
    if (-not $venId -and $primDevName -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') {
        $venId = "0x$($Matches[1])"
        $devId = "0x$($Matches[2])"
    }

    $errSrc = if ($xmlData.ContainsKey('ErrorSource')) { [string]$xmlData['ErrorSource'] } elseif ($msg -match '(?i)Error Source:\s*([^\r\n]+)') { $Matches[1].Trim() } else { $null }
    $apicId = if ($xmlData.ContainsKey('ApicId')) { [string]$xmlData['ApicId'] } elseif ($msg -match '(?i)Processor APIC ID:\s*(\S+)') { $Matches[1].Trim() } else { $null }
    $mciStatus = if ($xmlData.ContainsKey('MCi_STATUS')) { [string]$xmlData['MCi_STATUS'] } elseif ($xmlData.ContainsKey('MciStatus')) { [string]$xmlData['MciStatus'] } elseif ($msg -match '(?i)MCi_STATUS:\s*(0x[0-9a-fA-F]+)') { $Matches[1] } else { $null }

    $bdfStr = if ($null -ne $bus -and $null -ne $dev -and $null -ne $fn) { ("{0:X2}:{1:X2}.{2}" -f $bus, $dev, $fn) } else { $null }
    $resolved = $null
    if ($bdfStr -or ($venId -and $devId)) {
        $resolved = Resolve-DcPciDeviceByBdf -Bus $bus -Device $dev -Function $fn -VendorId $venId -DeviceId $devId -BdfMap $BdfMap
    }

    $evId = if ($null -ne $EventRecord.Id) { [int]$EventRecord.Id } else { 0 }
    $isPcie = ($evId -eq 17 -or $msg -match '(?i)PCI Express|PCIe' -or $null -ne $bdfStr)
    $targetCat = if ($resolved -and $resolved.TargetCategory) {
        $resolved.TargetCategory
    } elseif ($evId -in @(18, 19) -or $apicId -or $mciStatus) {
        'CPU / Machine Check'
    } elseif ($isPcie) {
        'PCIe Bus'
    } else {
        'Hardware'
    }

    $resolvedName = if ($resolved) { $resolved.FriendlyName } elseif ($primDevName) { $primDevName } else { $null }
    $lvlDisp = if ($EventRecord.PSObject.Properties['LevelDisplayName'] -and $EventRecord.LevelDisplayName) { [string]$EventRecord.LevelDisplayName } else { "Warning" }

    return [PSCustomObject]@{
        TimeCreated       = $EventRecord.TimeCreated
        Id                = $evId
        Level             = $lvlDisp
        IsPcieError       = $isPcie
        ErrorSource       = $errSrc
        Bdf               = $bdfStr
        VendorId          = if ($venId) { $venId } else { $null }
        DeviceId          = if ($devId) { $devId } else { $null }
        PrimaryDeviceName = if ($primDevName) { $primDevName } else { $null }
        ResolvedDevice    = $resolvedName
        TargetCategory    = $targetCat
        ApicId            = $apicId
        MciStatus         = $mciStatus
        Message           = $msgShort
    }
}

function Get-DcAntiCheatAndSecurityHealth {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [object[]]$Services = $null,

        [Parameter(Mandatory = $false)]
        [Nullable[bool]]$SecureBootEnabled = $null,

        [Parameter(Mandatory = $false)]
        [Nullable[bool]]$HvciEnabled = $null,

        [Parameter(Mandatory = $false)]
        [Nullable[bool]]$TpmPresent = $null,

        [Parameter(Mandatory = $false)]
        [object[]]$RogueDrivers = $null
    )

    $acDefs = @(
        @{ Name = "Riot Vanguard (Valorant / LoL)";    Services = @("vgk", "vgc");                   IsVanguard = $true },
        @{ Name = "Easy Anti-Cheat (Fortnite / EOS)"; Services = @("EasyAntiCheat", "EasyAntiCheat_EOS"); IsVanguard = $false },
        @{ Name = "BattlEye";                          Services = @("BEDaisy");                      IsVanguard = $false },
        @{ Name = "FACEIT Anti-Cheat";                 Services = @("FACEIT");                       IsVanguard = $false },
        @{ Name = "EA Anti-Cheat";                     Services = @("EAAntiCheatService");           IsVanguard = $false }
    )

    $presentSvcMap = @{}
    if ($null -ne $Services) {
        foreach ($s in $Services) {
            if ($s -is [string] -and $s.Trim()) {
                $presentSvcMap[$s.Trim()] = [PSCustomObject]@{ Name = $s.Trim(); Status = "Running"; StartType = "System" }
            } elseif ($s -and $s.PSObject.Properties['Name'] -and $s.Name) {
                $presentSvcMap[[string]$s.Name] = $s
            }
        }
    } else {
        $allSvcNames = @($acDefs | ForEach-Object { $_.Services })
        foreach ($sn in $allSvcNames) {
            $regSvc = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$sn" -ErrorAction SilentlyContinue
            $scmSvc = Get-Service -Name $sn -ErrorAction SilentlyContinue
            if ($regSvc -or $scmSvc) {
                $st = if ($scmSvc) { $scmSvc.Status.ToString() } else { "Registered" }
                $startDesc = if ($regSvc -and $null -ne $regSvc.Start) {
                    switch ([int]$regSvc.Start) { 0 { "Boot" } 1 { "System" } 2 { "Automatic" } 3 { "Manual" } 4 { "Disabled" } default { "Unknown" } }
                } elseif ($scmSvc) { $scmSvc.StartType.ToString() } else { "Unknown" }
                $presentSvcMap[$sn] = [PSCustomObject]@{ Name = $sn; Status = $st; StartType = $startDesc }
            }
        }
    }

    $detectedAc = [System.Collections.Generic.List[PSCustomObject]]::new()
    $hasVanguard = $false
    foreach ($def in $acDefs) {
        $hitSvcs = [System.Collections.Generic.List[string]]::new()
        $anyActive = $false
        foreach ($sn in $def.Services) {
            if ($presentSvcMap.ContainsKey($sn)) {
                $obj = $presentSvcMap[$sn]
                $stStr = if ($obj.PSObject.Properties['Status']) { [string]$obj.Status } else { "Registered" }
                $hitSvcs.Add("$sn ($stStr)")
                if (-not ($obj.PSObject.Properties['StartType'] -and $obj.StartType -eq 'Disabled')) {
                    $anyActive = $true
                }
            }
        }
        if ($hitSvcs.Count -gt 0 -and $anyActive) {
            $detectedAc.Add([PSCustomObject]@{
                Name     = $def.Name
                Services = @($hitSvcs)
            })
            if ($def.IsVanguard) { $hasVanguard = $true }
        }
    }

    if ($null -eq $SecureBootEnabled) {
        try {
            $sbReg = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State" -ErrorAction SilentlyContinue
            if ($sbReg -and $null -ne $sbReg.UEFISecureBootEnabled) {
                $SecureBootEnabled = ([int]$sbReg.UEFISecureBootEnabled -eq 1)
            }
        } catch {}
    }
    if ($null -eq $HvciEnabled) {
        try {
            $hvReg = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -ErrorAction SilentlyContinue
            if ($hvReg -and $null -ne $hvReg.Enabled) {
                $HvciEnabled = ([int]$hvReg.Enabled -eq 1)
            } else {
                $HvciEnabled = $false
            }
        } catch { $HvciEnabled = $false }
    }
    if ($null -eq $TpmPresent) {
        try {
            $tpmPnp = Get-PnpDevice -Class SecurityDevices -PresentOnly -ErrorAction SilentlyContinue |
                Where-Object { $_.FriendlyName -match '(?i)TPM|Trusted Platform Module' -and $_.Status -eq 'OK' } | Select-Object -First 1
            if ($tpmPnp) {
                $TpmPresent = $true
            } else {
                $tpmSvc = Get-Service -Name "TPM" -ErrorAction SilentlyContinue
                $TpmPresent = ($null -ne $tpmSvc)
            }
        } catch { $TpmPresent = $null }
    }

    $issues = [System.Collections.Generic.List[string]]::new()
    $activeRogue = @($RogueDrivers | Where-Object { $_ -and $_.IsActive -and -not $_.IsDisabled })
    if ($detectedAc.Count -gt 0 -and $activeRogue.Count -gt 0) {
        $acNames = (@($detectedAc | ForEach-Object { $_.Name }) -join ', ')
        $rogueNames = (@($activeRogue | ForEach-Object { "$($_.FileName) ($($_.Software))" }) -join ', ')
        $issues.Add("Kernel anti-cheat ($acNames) is active alongside legacy direct-I/O kernel driver(s) ($rogueNames). Anti-cheats frequently block or destabilize systems with WinRing0/inpoutx64/ENE/RTCore64 loaded (0x93 BSODs, freezes, or silent game exits).")
    }
    if ($hasVanguard -and $SecureBootEnabled -eq $false) {
        $issues.Add("Riot Vanguard is installed while UEFI Secure Boot is disabled. On Windows 11, Vanguard requires Secure Boot to be enabled in BIOS; mismatches can trigger VAN errors or forced game/session termination.")
    }
    if ($hasVanguard -and $TpmPresent -eq $false) {
        $issues.Add("Riot Vanguard is installed but no active TPM 2.0 device was detected.")
    }

    $sbTxt = if ($SecureBootEnabled -eq $true) { "On" } elseif ($SecureBootEnabled -eq $false) { "Off" } else { "Unknown" }
    $hvTxt = if ($HvciEnabled -eq $true) { "On" } else { "Off" }
    $acTxt = if ($detectedAc.Count -gt 0) { (@($detectedAc | ForEach-Object { $_.Name }) -join ', ') } else { "None detected" }
    $summary = "Anti-Cheat: $acTxt | Secure Boot: $sbTxt | HVCI (Memory Integrity): $hvTxt"

    return [PSCustomObject]@{
        AntiCheats               = @($detectedAc)
        HasKernelAntiCheat       = ($detectedAc.Count -gt 0)
        HasVanguard              = $hasVanguard
        SecureBootEnabled        = $SecureBootEnabled
        HvciEnabled              = $HvciEnabled
        TpmPresent               = $TpmPresent
        HasAntiCheatConflictRisk = ($issues.Count -gt 0)
        Issues                   = @($issues)
        Summary                  = $summary
    }
}

function Get-DcAmdSoftwareContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [Nullable[bool]]$IsAmdPlatform = $null,

        [Parameter(Mandatory = $false)]
        [object[]]$RyzenMasterServices = $null,

        [Parameter(Mandatory = $false)]
        [object[]]$GpuClassEntries = $null,

        [Parameter(Mandatory = $false)]
        [hashtable]$AdrenalinSettings = $null,

        [Parameter(Mandatory = $false)]
        [string[]]$TuningProfileFiles = $null
    )

    $redactUser = {
        param([string]$Txt)
        if (-not $Txt) { return $Txt }
        $s = $Txt
        if ($env:USERPROFILE) { $s = $s.Replace($env:USERPROFILE, "%USERPROFILE%") }
        if ($env:DRIVERCHECK_TARGET_USERPROFILE) { $s = $s.Replace($env:DRIVERCHECK_TARGET_USERPROFILE, "%USERPROFILE%") }
        $s = $s -replace '(?i)[a-zA-Z]:\\Users\\[^\\"\r\n]+(?=\\)', '%USERPROFILE%'
        $s = $s -replace '(?i)[a-zA-Z]:\\Users\\[^\\"\r\n\s]+', '%USERPROFILE%'
        return $s
    }

    if ($null -eq $RyzenMasterServices) {
        $rmList = [System.Collections.Generic.List[PSCustomObject]]::new()
        try {
            $svcKeys = @(Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -match '(?i)^AMDRyzenMasterDriver' })
            foreach ($sk in $svcKeys) {
                $props = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
                $rawImg = if ($props -and $props.ImagePath) { [string]$props.ImagePath } else { "" }
                $resolvedImg = $rawImg -replace '^\\\?\?\\', ''
                if ($resolvedImg -match '^\\SystemRoot\\') {
                    $winRoot = if ($env:SystemRoot) { $env:SystemRoot } else { "C:\Windows" }
                    $resolvedImg = $resolvedImg -replace '^\\SystemRoot', $winRoot
                }
                $exists = if ($resolvedImg) { Test-Path -LiteralPath $resolvedImg -ErrorAction SilentlyContinue } else { $false }
                $startVal = if ($props -and $null -ne $props.Start) { [int]$props.Start } else { $null }
                $rmList.Add([PSCustomObject]@{
                    ServiceName = $sk.PSChildName
                    StartType   = $startVal
                    ImagePath   = (& $redactUser $resolvedImg)
                    FileExists  = [bool]$exists
                })
            }
        } catch {}
        $RyzenMasterServices = @($rmList)
    }

    $orphanedRm = @($RyzenMasterServices | Where-Object { $_ -and -not $_.FileExists -and $_.StartType -ne 4 })
    $activeRm = @($RyzenMasterServices | Where-Object { $_ -and $_.StartType -ne 4 })
    $duplicateRm = ($activeRm.Count -ge 2)

    if ($null -eq $GpuClassEntries) {
        $clsList = [System.Collections.Generic.List[PSCustomObject]]::new()
        try {
            $classKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
            if (Test-Path $classKey) {
                foreach ($sk in @(Get-ChildItem -Path $classKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
                    $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
                    if ($p -and ($p.DriverDesc -match '(?i)Radeon|AMD' -or $null -ne $p.PP_PhmSoftPowerPlayTable -or $null -ne $p.KMD_DeLagEnabled)) {
                        $clsList.Add([PSCustomObject]@{
                            DriverDesc         = [string]$p.DriverDesc
                            HasSoftPowerPlay   = ($null -ne $p.PP_PhmSoftPowerPlayTable)
                            KmdDeLagEnabled    = ($null -ne $p.KMD_DeLagEnabled -and [int]$p.KMD_DeLagEnabled -eq 1)
                        })
                    }
                }
            }
        } catch {}
        $GpuClassEntries = @($clsList)
    }

    $hasCustomPowerPlay = @($GpuClassEntries | Where-Object { $_.HasSoftPowerPlay }).Count -gt 0
    $hasKmdAntiLag = @($GpuClassEntries | Where-Object { $_.KmdDeLagEnabled }).Count -gt 0

    if ($null -eq $AdrenalinSettings) {
        $AdrenalinSettings = @{}
        try {
            $cnPath = "HKCU:\Software\AMD\CN"
            if (Test-Path $cnPath) {
                $cnProps = Get-ItemProperty -LiteralPath $cnPath -ErrorAction SilentlyContinue
                if ($cnProps) {
                    foreach ($key in @("OverlayEnabled", "ShowOverlay", "InstantReplayEnabled", "RecordDesktopEnabled", "AntiLag", "RadeonBoost", "EnhancedSync")) {
                        if ($cnProps.PSObject.Properties[$key] -and $null -ne $cnProps.$key) {
                            $AdrenalinSettings[$key] = $cnProps.$key
                        }
                    }
                }
            }
        } catch {}
    }

    if ($null -eq $TuningProfileFiles) {
        $profList = [System.Collections.Generic.List[string]]::new()
        try {
            $effLocal = if ($env:DRIVERCHECK_TARGET_LOCALAPPDATA) { $env:DRIVERCHECK_TARGET_LOCALAPPDATA } else { $env:LOCALAPPDATA }
            if ($effLocal) {
                $cnDir = Join-Path $effLocal "AMD\CN"
                if (Test-Path -LiteralPath $cnDir -ErrorAction SilentlyContinue) {
                    foreach ($xf in @(Get-ChildItem -LiteralPath $cnDir -Filter "*.xml" -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)tune|oc|wattman|profile' })) {
                        $profList.Add((& $redactUser $xf.FullName))
                    }
                }
            }
        } catch {}
        $TuningProfileFiles = @($profList)
    } else {
        $TuningProfileFiles = @($TuningProfileFiles | ForEach-Object { & $redactUser ([string]$_) })
    }

    $activeFeatures = [System.Collections.Generic.List[string]]::new()
    $flagLabels = [ordered]@{
        "OverlayEnabled"       = "Adrenalin In-Game Overlay"
        "ShowOverlay"          = "Adrenalin In-Game Overlay"
        "InstantReplayEnabled" = "Adrenalin Instant Replay"
        "RecordDesktopEnabled" = "Adrenalin Desktop Recording"
        "AntiLag"              = "Radeon Anti-Lag"
        "RadeonBoost"          = "Radeon Boost"
        "EnhancedSync"         = "Radeon Enhanced Sync"
    }
    foreach ($fk in $flagLabels.Keys) {
        if ($AdrenalinSettings.ContainsKey($fk)) {
            $v = $AdrenalinSettings[$fk]
            if ("$v" -eq "1" -or "$v" -ieq "true") {
                if (-not $activeFeatures.Contains($flagLabels[$fk])) {
                    $activeFeatures.Add($flagLabels[$fk])
                }
            }
        }
    }
    if ($hasKmdAntiLag -and -not $activeFeatures.Contains("Radeon Anti-Lag")) {
        $activeFeatures.Add("Radeon Anti-Lag")
    }
    if ($TuningProfileFiles.Count -gt 0) {
        $activeFeatures.Add("Custom Adrenalin Tuning XML ($($TuningProfileFiles.Count) file(s))")
    }

    $issues = [System.Collections.Generic.List[string]]::new()
    if ($orphanedRm.Count -gt 0) {
        $orpNames = (@($orphanedRm | ForEach-Object { "$($_.ServiceName) -> $($_.ImagePath)" }) -join '; ')
        $issues.Add("Orphaned AMD Ryzen Master kernel service(s) point to missing driver binary ($orpNames). Stale Ryzen Master registry entries commonly cause Service Control Manager errors and instability on Ryzen systems.")
    }
    if ($duplicateRm) {
        $dupNames = (@($activeRm | ForEach-Object { $_.ServiceName }) -join ', ')
        $issues.Add("Multiple active AMDRyzenMasterDriver service versions registered simultaneously ($dupNames); clean up stale older Ryzen Master entries.")
    }
    if ($hasCustomPowerPlay) {
        $issues.Add("Custom SoftPowerPlayTable registry override (PP_PhmSoftPowerPlayTable) detected on AMD display adapter — non-stock voltage/frequency tables can trigger GPU TDR timeouts.")
    }

    $summaryParts = [System.Collections.Generic.List[string]]::new()
    if ($orphanedRm.Count -gt 0) { $summaryParts.Add("$($orphanedRm.Count) orphaned Ryzen Master service(s)") }
    if ($duplicateRm) { $summaryParts.Add("$($activeRm.Count) duplicate Ryzen Master services") }
    if ($hasCustomPowerPlay) { $summaryParts.Add("Custom SoftPowerPlayTable") }
    if ($activeFeatures.Count -gt 0) { $summaryParts.Add("Active features: $($activeFeatures -join ', ')") }
    $summary = if ($summaryParts.Count -gt 0) { $summaryParts -join ' | ' } else { "Clean (no stale Ryzen Master services or custom PowerPlay overrides)" }

    return [PSCustomObject]@{
        RyzenMasterServices          = @($RyzenMasterServices)
        OrphanedRyzenMasterServices  = @($orphanedRm)
        DuplicateRyzenMasterServices = $duplicateRm
        HasCustomPowerPlayTable      = $hasCustomPowerPlay
        ActiveAdrenalinFeatures      = @($activeFeatures)
        TuningProfileFiles           = @($TuningProfileFiles)
        HasIssues                    = ($issues.Count -gt 0)
        Issues                       = @($issues)
        Summary                      = $summary
    }
}

function Get-DcWheaEvents {
    [CmdletBinding()]
    param([int]$Days = 30)

    $events = [System.Collections.Generic.List[PSCustomObject]]::new()
    try {
        $since = (Get-Date).AddDays(-$Days)
        $rawEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $since } -ErrorAction SilentlyContinue)
        if ($rawEvents.Count -gt 0) {
            $bdfMap = Get-DcPciBdfMap
            foreach ($e in $rawEvents) {
                $events.Add((ConvertFrom-DcWheaEvent -EventRecord $e -BdfMap $bdfMap))
            }
        }
    } catch {}
    return $events
}
Export-ModuleMember -Function Get-DcPnpHealth, Get-DcGpuDriverHealth, ConvertTo-DcFriendlyGpuVersion, ConvertFrom-DcBiosString, Get-DcGpuAudioHealth, Get-DcVulkanLayers, Get-DcDriverStoreDisplayPackages, Get-DcPciBdfMap, Resolve-DcPciDeviceByBdf, ConvertFrom-DcWheaEvent, Get-DcRebarStatus, Get-DcMemoryHealth, Get-DcStorageHealth, Get-DcPhysicalDiskHealth, Get-DcWheaEvents, Get-DcBluetoothHealth, Get-DcNetworkHealth, Get-DcDisplayDiagnostics, Get-DcActiveDisplayPaths, Get-DcProblematicKernelDrivers, Get-DcHardwareControlSuites, Get-DcMotherboardAndChipsetHealth, Get-DcAntiCheatAndSecurityHealth, Get-DcAmdSoftwareContext
