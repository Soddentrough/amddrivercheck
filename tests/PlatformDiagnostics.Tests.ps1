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
            [switch]$BeLessThan,
            [switch]$BeGreaterThan,
            [switch]$BeGreaterOrEqual,
            [switch]$Contain,
            [Parameter(Position = 0)]
            $ExpectedValue
        )
        begin {
            $items = [System.Collections.Generic.List[object]]::new()
        }
        process {
            $items.Add($ActualValue)
        }
        end {
            $val = if ($items.Count -eq 0) { $null } elseif ($items.Count -eq 1) { $items[0] } else { $items.ToArray() }
            if ($BeNullOrEmpty) {
                $isEmpty = ($null -eq $val) -or ($val -is [string] -and $val.Length -eq 0) -or ($val -is [System.Collections.ICollection] -and $val.Count -eq 0)
                if ($Not -and $isEmpty) { throw "Expected value not to be null or empty, but it was null/empty." }
                if (-not $Not -and -not $isEmpty) { throw "Expected null or empty, but got '$val'." }
                return
            }
            if ($Be) {
                if ($Not) {
                    if ($val -eq $ExpectedValue) { throw "Expected '$val' not to be '$ExpectedValue'." }
                } else {
                    if ($val -ne $ExpectedValue) { throw "Expected '$ExpectedValue', but got '$val'." }
                }
                return
            }
            if ($Match) {
                if ($Not) {
                    if ([string]$val -match $ExpectedValue) { throw "Expected '$val' not to match '$ExpectedValue'." }
                } else {
                    if ([string]$val -notmatch $ExpectedValue) { throw "Expected '$val' to match '$ExpectedValue'." }
                }
                return
            }
            if ($BeLessThan) {
                if (-not ($val -lt $ExpectedValue)) { throw "Expected '$val' to be less than '$ExpectedValue'." }
                return
            }
            if ($BeGreaterThan) {
                if (-not ($val -gt $ExpectedValue)) { throw "Expected '$val' to be greater than '$ExpectedValue'." }
                return
            }
            if ($BeGreaterOrEqual) {
                if (-not ($val -ge $ExpectedValue)) { throw "Expected '$val' to be >= '$ExpectedValue'." }
                return
            }
            if ($Contain) {
                if (@($val) -notcontains $ExpectedValue) { throw "Expected collection to contain '$ExpectedValue'." }
                return
            }
        }
    }
}

Describe "DcHardwareHealth - ConvertFrom-DcBiosString" {
    It "Decodes UTF-16LE byte arrays, string arrays, plain strings, and handles null/empty" {
        $utf16 = [System.Text.Encoding]::Unicode.GetBytes("113-D7020100-102`0`0")
        (ConvertFrom-DcBiosString $utf16) | Should -Be "113-D7020100-102"

        (ConvertFrom-DcBiosString @("015.050.000", "001.000")) | Should -Be "015.050.000 001.000"
        (ConvertFrom-DcBiosString "  BIOS-9070XT  ") | Should -Be "BIOS-9070XT"
        (ConvertFrom-DcBiosString $null) | Should -BeNullOrEmpty
        (ConvertFrom-DcBiosString ([byte[]]@())) | Should -BeNullOrEmpty
    }
}

Describe "DcHardwareHealth - PCIe Link Speed/Width, BDF, VBIOS & MSI in Get-DcGpuDriverHealth" {
    It "Classifies Gen 1 idle speed on x16 as non-degraded, Gen 5 x16 as Gen 5 active, and x8 of x16 as width degraded" {
        Mock -ModuleName DcHardwareHealth Get-CimInstance {
            if ($ClassName -eq 'Win32_VideoController') {
                return @(
                    [PSCustomObject]@{
                        Name                 = "AMD Radeon RX 9070 XT"
                        PNPDeviceID          = "PCI\VEN_1002&DEV_7550&SUBSYS_00001002&REV_C0\6&1234&0&0008"
                        DriverVersion        = "32.0.13031.1000"
                        DriverDate           = (Get-Date).AddDays(-5)
                        AdapterCompatibility = "Advanced Micro Devices, Inc."
                        Status               = "OK"
                        VideoBIOSVersion     = "113-9070XT-001"
                    },
                    [PSCustomObject]@{
                        Name                 = "Secondary PCIe Test Card"
                        PNPDeviceID          = "PCI\VEN_1002&DEV_744C&SUBSYS_00001002&REV_C8\6&5678&0&0009"
                        DriverVersion        = "32.0.13031.1000"
                        DriverDate           = (Get-Date).AddDays(-5)
                        AdapterCompatibility = "Advanced Micro Devices, Inc."
                        Status               = "OK"
                        VideoBIOSVersion     = "113-7900-001"
                    }
                )
            }
            if ($ClassName -eq 'Win32_PnPSignedDriver') { return @() }
            return @()
        }
        Mock -ModuleName DcHardwareHealth Get-PnpDeviceProperty {
            if ($InstanceId -match '7550') {
                return @(
                    [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_CurrentLinkSpeed'; Data = [uint32]5 },
                    [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_MaxLinkSpeed';     Data = [uint32]5 },
                    [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_CurrentLinkWidth'; Data = [uint32]16 },
                    [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_MaxLinkWidth';     Data = [uint32]16 },
                    [PSCustomObject]@{ KeyName = 'DEVPKEY_Device_BusNumber';           Data = [uint32]3 },
                    [PSCustomObject]@{ KeyName = 'DEVPKEY_Device_Address';             Data = [uint32]0 },
                    [PSCustomObject]@{ KeyName = 'DEVPKEY_Device_Parent';              Data = 'PCI\VEN_8086&DEV_460D\3&11583659&0&08' }
                )
            }
            return @(
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_CurrentLinkSpeed'; Data = [uint32]1 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_MaxLinkSpeed';     Data = [uint32]4 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_CurrentLinkWidth'; Data = [uint32]8 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_MaxLinkWidth';     Data = [uint32]16 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_Device_BusNumber';           Data = [uint32]4 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_Device_Address';             Data = [uint32]0x00010002 }
            )
        }
        Mock -ModuleName DcHardwareHealth Get-WinEvent { return @() }
        Mock -ModuleName DcHardwareHealth Get-DcDriverStoreDisplayPackages { return @() }
        Mock -ModuleName DcHardwareHealth Get-DcVulkanLayers {
            return [PSCustomObject]@{ Layers = @(); EnabledCount = 0; CrossVendorLayers = @(); MissingFileLayers = @(); HasIssues = $false }
        }
        Mock -ModuleName DcHardwareHealth Get-DcGpuAudioHealth {
            return [PSCustomObject]@{ Devices = @(); HasIssues = $false; ProblemDevices = @(); Summary = "1 GPU/HD audio device(s) healthy (OK)" }
        }
        Mock -ModuleName DcHardwareHealth Get-DcRebarStatus {
            return [PSCustomObject]@{ IsSupported = $true; IsEnabled = $true; BarSizeMb = 16384; Details = "Enabled (BAR Aperture: 16384 MB)" }
        }

        $res = Get-DcGpuDriverHealth
        $res.Gpus.Count | Should -Be 2

        $g0 = $res.Gpus[0]
        $g0.PcieLinkSummary | Should -Be "PCIe Gen 5 x16 (Max: Gen 5 x16)"
        $g0.IsPcieGen5Active | Should -Be $true
        $g0.IsPcieGen5Capable | Should -Be $true
        $g0.IsPcieWidthDegraded | Should -Be $false
        $g0.PcieBdf | Should -Be "03:00.0"
        $g0.VbiosVersion | Should -Be "113-9070XT-001"

        $g1 = $res.Gpus[1]
        $g1.PcieLinkSummary | Should -Be "PCIe Gen 1 x8 (Max: Gen 4 x16)"
        $g1.IsPcieWidthDegraded | Should -Be $true
        $g1.PcieBdf | Should -Be "04:01.2"
    }

    It "Does not flag width degradation when only CurrentLinkSpeed idles down at Gen 1 x16" {
        Mock -ModuleName DcHardwareHealth Get-CimInstance {
            if ($ClassName -eq 'Win32_VideoController') {
                return @(
                    [PSCustomObject]@{
                        Name                 = "AMD Radeon RX 9070 XT"
                        PNPDeviceID          = "PCI\VEN_1002&DEV_7550\6&1234&0&0008"
                        DriverVersion        = "32.0.13031.1000"
                        AdapterCompatibility = "Advanced Micro Devices, Inc."
                        Status               = "OK"
                    }
                )
            }
            return @()
        }
        Mock -ModuleName DcHardwareHealth Get-PnpDeviceProperty {
            return @(
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_CurrentLinkSpeed'; Data = [uint32]1 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_MaxLinkSpeed';     Data = [uint32]5 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_CurrentLinkWidth'; Data = [uint32]16 },
                [PSCustomObject]@{ KeyName = 'DEVPKEY_PciDevice_MaxLinkWidth';     Data = [uint32]16 }
            )
        }
        Mock -ModuleName DcHardwareHealth Get-WinEvent { return @() }
        Mock -ModuleName DcHardwareHealth Get-DcDriverStoreDisplayPackages { return @() }
        Mock -ModuleName DcHardwareHealth Get-DcVulkanLayers { return [PSCustomObject]@{ Layers = @(); EnabledCount = 0; CrossVendorLayers = @(); MissingFileLayers = @(); HasIssues = $false } }
        Mock -ModuleName DcHardwareHealth Get-DcGpuAudioHealth { return [PSCustomObject]@{ Devices = @(); HasIssues = $false; ProblemDevices = @(); Summary = "OK" } }
        Mock -ModuleName DcHardwareHealth Get-DcRebarStatus { return [PSCustomObject]@{ IsSupported = $false; IsEnabled = $false; BarSizeMb = 0; Details = "N/A" } }

        $res = Get-DcGpuDriverHealth
        $res.Gpus[0].IsPcieWidthDegraded | Should -Be $false
        $res.Gpus[0].IsPcieGen5Active | Should -Be $false
        $res.Gpus[0].IsPcieGen5Capable | Should -Be $true
    }
}

Describe "DcHardwareHealth - WHEA BDF Resolution & Machine Check Decoding" {
    It "Decodes WHEA Event 17 BDF and resolves target PCIe GPU or Root Port" {
        $bdfMap = @{
            ByBdf = @{
                "3|0|0" = [PSCustomObject]@{
                    FriendlyName = "AMD Radeon RX 9070 XT"
                    InstanceId   = "PCI\VEN_1002&DEV_7550\6&1234&0&0008"
                    Class        = "Display"
                    VendorId     = "1002"
                    DeviceId     = "7550"
                }
                "0|1|0" = [PSCustomObject]@{
                    FriendlyName = "Intel(R) PEG10 PCI Express Root Port"
                    InstanceId   = "PCI\VEN_8086&DEV_460D\3&11583659&0&08"
                    Class        = "System"
                    VendorId     = "8086"
                    DeviceId     = "460D"
                }
            }
            ByVenDev = @{}
        }

        $fakeEv = [PSCustomObject]@{
            Id               = 17
            TimeCreated      = Get-Date
            LevelDisplayName = "Warning"
            Message          = @"
A corrected hardware error has occurred.
Component: PCI Express Root Port
Error Source: Advanced Error Reporting (PCI Express)
Primary Bus:Device:Function: 0x3:0x0:0x0
Primary Vendor ID: 0x1002
Primary Device ID: 0x7550
"@
        }

        $decoded = ConvertFrom-DcWheaEvent -EventRecord $fakeEv -BdfMap $bdfMap
        $decoded.IsPcieError | Should -Be $true
        $decoded.Bdf | Should -Be "03:00.0"
        $decoded.ResolvedDevice | Should -Be "AMD Radeon RX 9070 XT"
        $decoded.TargetCategory | Should -Be "GPU"

        $rootHit = Resolve-DcPciDeviceByBdf -Bus 0 -Device 1 -Function 0 -BdfMap $bdfMap
        $rootHit.TargetCategory | Should -Be "PCIe Root Port"
        $rootHit.FriendlyName | Should -Match "PEG10"
    }

    It "Decodes WHEA Event 18/19 CPU Machine Check APIC ID and MCi_STATUS" {
        $fakeMce = [PSCustomObject]@{
            Id               = 18
            TimeCreated      = Get-Date
            LevelDisplayName = "Error"
            Message          = @"
A fatal hardware error has occurred.
Reported by component: Processor Core
Error Source: Machine Check Exception
Processor APIC ID: 4
MCi_STATUS: 0xbe00000000800400
"@
        }
        $decoded = ConvertFrom-DcWheaEvent -EventRecord $fakeMce -BdfMap @{ ByBdf = @{}; ByVenDev = @{} }
        $decoded.IsPcieError | Should -Be $false
        $decoded.TargetCategory | Should -Be "CPU / Machine Check"
        $decoded.ApicId | Should -Be "4"
        $decoded.MciStatus | Should -Be "0xbe00000000800400"
    }
}

Describe "DcHardwareHealth - Vulkan Layers & DriverStore Display Packages" {
    It "Respects DWORD 0 enabled semantics, flags cross-vendor NVIDIA layers and missing JSONs, and redacts User paths" {
        $entries = @(
            [PSCustomObject]@{ Path = "C:\Windows\System32\nv-vk64.json"; Value = 0; Scope = "Machine-64"; LayerType = "Implicit"; FileExists = $true },
            [PSCustomObject]@{ Path = "C:\Users\SecretUser\AppData\Local\MissingLayer\layer.json"; Value = 0; Scope = "User"; LayerType = "Implicit"; FileExists = $false },
            [PSCustomObject]@{ Path = "C:\Program Files (x86)\Steam\SteamOverlayVulkanLayer64.json"; Value = 1; Scope = "Machine-64"; LayerType = "Implicit"; FileExists = $true },
            [PSCustomObject]@{ Path = "C:\Windows\System32\amd-vulkan64.json"; Value = 0; Scope = "Machine-64"; LayerType = "Implicit"; FileExists = $true }
        )

        $vk = Get-DcVulkanLayers -ActiveGpuVendors @("AMD") -LayerRegistryData $entries
        $vk.EnabledCount | Should -Be 3
        $vk.HasIssues | Should -Be $true
        $vk.CrossVendorLayers.Count | Should -Be 1
        $vk.CrossVendorLayers[0].Vendor | Should -Be "NVIDIA"
        $vk.MissingFileLayers.Count | Should -Be 1
        $vk.MissingFileLayers[0].Path | Should -Not -Match "SecretUser"
        $vk.MissingFileLayers[0].Path | Should -Match "%USERPROFILE%"
    }

    It "Parses pnputil /enum-drivers output for Display INF packages" {
        $samplePnp = @"
Microsoft PnP Utility

Published Name:     oem12.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Class Name:         Display
Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}
Driver Version:     03/10/2025 32.0.15.7283

Published Name:     oem41.inf
Original Name:      amd3dvcache.inf
Provider Name:      Advanced Micro Devices, Inc.
Class Name:         System
Class GUID:         {4d36e97d-e325-11ce-bfc1-08002be10318}
Driver Version:     09/26/2025 1.0.0.12

Published Name:     oem25.inf
Original Name:      u0410000.inf
Provider Name:      Advanced Micro Devices, Inc.
Class Name:         Display
Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}
Driver Version:     02/25/2026 32.0.13031.1000
"@
        $pkgs = @(Get-DcDriverStoreDisplayPackages -RawOutput $samplePnp)
        $pkgs.Count | Should -Be 2
        $pkgs[0].PublishedName | Should -Be "oem12.inf"
        $pkgs[0].Vendor | Should -Be "NVIDIA"
        $pkgs[0].DriverVersion | Should -Be "32.0.15.7283"
        $pkgs[1].Vendor | Should -Be "AMD"
    }
}

Describe "DcHardwareHealth - Platform-Aware BIOS Advisory, Intel Chipset & Control Suites" {
    It "Flags Z690 + 2023 BIOS with RX 9070 XT and matches Intel MEI/PMC/PCIe specifically (not generic VEN_8086)" {
        Mock -ModuleName DcHardwareHealth Get-CimInstance {
            if ($ClassName -eq 'Win32_BaseBoard') {
                return [PSCustomObject]@{ Manufacturer = "Gigabyte Technology Co., Ltd."; Product = "Z690 AORUS ELITE AX"; Version = "x.x" }
            }
            if ($ClassName -eq 'Win32_BIOS') {
                return [PSCustomObject]@{ Manufacturer = "American Megatrends International, LLC."; SMBIOSBIOSVersion = "F23"; ReleaseDate = [datetime]::new(2023, 5, 10) }
            }
            if ($ClassName -eq 'Win32_Processor') {
                return [PSCustomObject]@{ Name = "12th Gen Intel(R) Core(TM) i5-12600K" }
            }
            if ($ClassName -eq 'Win32_PnPSignedDriver') {
                return @(
                    [PSCustomObject]@{ DeviceID = 'PCI\VEN_8086&DEV_7AE8\3&11583659&0&A2'; DriverVersion = '2201.16.0.2645'; DriverProviderName = 'Intel' },
                    [PSCustomObject]@{ DeviceID = 'PCI\VEN_8086&DEV_7AA4\3&11583659&0&FD'; DriverVersion = '10.1.36.6'; DriverProviderName = 'Intel' }
                )
            }
            return @()
        }
        Mock -ModuleName DcHardwareHealth Get-PnpDevice {
            return @(
                # Generic VEN_8086 SATA controller MUST NOT match Intel MEI
                [PSCustomObject]@{ FriendlyName = "Standard SATA AHCI Controller"; InstanceId = "PCI\VEN_8086&DEV_7AE2\3&11583659&0&B8"; Status = "Error" },
                [PSCustomObject]@{ FriendlyName = "Intel(R) Management Engine Interface #1"; InstanceId = "PCI\VEN_8086&DEV_7AE8\3&11583659&0&A2"; Status = "OK" },
                [PSCustomObject]@{ FriendlyName = "Intel(R) Power Management Controller - 7AA4"; InstanceId = "PCI\VEN_8086&DEV_7AA4\3&11583659&0&FD"; Status = "OK" },
                [PSCustomObject]@{ FriendlyName = "Intel(R) PEG10 PCI Express Root Port"; InstanceId = "PCI\VEN_8086&DEV_460D\3&11583659&0&08"; Status = "OK" }
            )
        }
        Mock -ModuleName DcHardwareHealth Get-ItemProperty { return @() }

        $gpus = @([PSCustomObject]@{ Name = "AMD Radeon RX 9070 XT"; IsPcieGen5Capable = $true; IsPcieGen5Active = $true })
        $mb = Get-DcMotherboardAndChipsetHealth -Gpus $gpus
        $mb.IsBiosPlatformAdvisory | Should -Be $true
        $mb.BiosAdvisoryReason | Should -Match "2023-05-10"
        $mb.IsHealthy | Should -Be $true
        $meiCtrl = $mb.ChipsetControllers | Where-Object { $_.Controller -eq "Intel Management Engine (MEI)" }
        $meiCtrl.Status | Should -Be "OK"
        $pmcCtrl = $mb.ChipsetControllers | Where-Object { $_.Controller -eq "Intel Power Management Controller (PMC)" }
        $pmcCtrl.Status | Should -Be "OK"
        $pcieCtrl = $mb.ChipsetControllers | Where-Object { $_.Controller -eq "Intel PCIe Root Ports" }
        $pcieCtrl | Should -Not -BeNullOrEmpty
    }

    It "Does not trigger BIOS platform advisory when BIOS is recent (2025)" {
        Mock -ModuleName DcHardwareHealth Get-CimInstance {
            if ($ClassName -eq 'Win32_BaseBoard') { return [PSCustomObject]@{ Manufacturer = "Gigabyte"; Product = "Z690 AORUS ELITE AX"; Version = "1.0" } }
            if ($ClassName -eq 'Win32_BIOS') { return [PSCustomObject]@{ Manufacturer = "AMI"; SMBIOSBIOSVersion = "F30"; ReleaseDate = [datetime]::new(2025, 11, 15) } }
            if ($ClassName -eq 'Win32_Processor') { return [PSCustomObject]@{ Name = "12th Gen Intel(R) Core(TM) i5-12600K" } }
            return @()
        }
        Mock -ModuleName DcHardwareHealth Get-PnpDevice { return @() }
        Mock -ModuleName DcHardwareHealth Get-ItemProperty { return @() }

        $gpus = @([PSCustomObject]@{ Name = "AMD Radeon RX 9070 XT"; IsPcieGen5Capable = $true })
        $mb = Get-DcMotherboardAndChipsetHealth -Gpus $gpus
        $mb.IsBiosPlatformAdvisory | Should -Be $false
    }

    It "Detects active hardware control suites (GCC, iCUE, Afterburner) observationally" {
        $suites = @(Get-DcHardwareControlSuites -RunningProcesses @("GCC", "iCUE", "MSIAfterburner", "explorer") -Services @("CorsairService"))
        $suites.Count | Should -Be 3
        ($suites | ForEach-Object { $_.Name }) | Should -Contain "Gigabyte Control Center (GCC)"
        ($suites | ForEach-Object { $_.Name }) | Should -Contain "Corsair iCUE"
        ($suites | ForEach-Object { $_.Name }) | Should -Contain "MSI Afterburner / RTSS"
    }
}

Describe "DcSystemTelemetry - Crash Dump Readiness & Diagnostic Leads" {
    It "Flags disabled CrashDumpEnabled and disabled pagefile, and passes when Automatic + System-Managed" {
        $bad = Get-DcCrashDumpReadiness `
            -CrashControlProps ([PSCustomObject]@{ CrashDumpEnabled = 0; AutoReboot = 1; NMICrashDump = 0; DumpFile = "C:\Windows\MEMORY.DMP" }) `
            -KbdHidProps $null -I8042Props $null `
            -AutoManagedPagefile $false -PageFileUsages @() `
            -WerProps ([PSCustomObject]@{ Disabled = 1 }) -LiveKernelReportsExists $false

        $bad.IsDumpReady | Should -Be $false
        $bad.IsPagefileDisabled | Should -Be $true
        $bad.WerDisabled | Should -Be $true
        $bad.Issues.Count | Should -Be 3

        $good = Get-DcCrashDumpReadiness `
            -CrashControlProps ([PSCustomObject]@{ CrashDumpEnabled = 7; AutoReboot = 1; NMICrashDump = 0; DumpFile = "C:\Windows\MEMORY.DMP" }) `
            -KbdHidProps ([PSCustomObject]@{ CrashOnCtrlScroll = 1 }) -I8042Props $null `
            -AutoManagedPagefile $true -PageFileUsages @([PSCustomObject]@{ Name = "C:\pagefile.sys"; AllocatedBaseSize = 4096 }) `
            -WerProps $null -LiveKernelReportsExists $true

        $good.IsDumpReady | Should -Be $true
        $good.CrashOnCtrlScroll | Should -Be $true
        $good.Issues.Count | Should -Be 0
    }

    It "Surfaces platform leads, plain-English next checks, and renders HTML cleanly without PII" {
        $now = Get-Date
        $gpuObj = [PSCustomObject]@{
            Name                 = "AMD Radeon RX 9070 XT"
            Vendor               = "AMD"
            DriverVersion        = "32.0.13031.1000"
            DisplayVersion       = "26.3.1 (32.0.13031.1000)"
            FriendlyDriverLabel  = "AMD GPU driver 26.3.1 (32.0.13031.1000)"
            DriverDate           = $now.AddDays(-10)
            Status               = "OK"
            IsGeneric            = $false
            PcieLinkSummary      = "PCIe Gen 5 x8 (Max: Gen 5 x16)"
            PcieCurrentLinkSpeed = 5
            PcieMaxLinkSpeed     = 5
            PcieCurrentLinkWidth = 8
            PcieMaxLinkWidth     = 16
            IsPcieWidthDegraded  = $true
            IsPcieGen5Active     = $true
            IsPcieGen5Capable    = $true
            PcieBdf              = "03:00.0"
            VbiosVersion         = "113-9070XT-GIGABYTE"
            InterruptMode        = "MSI/MSI-X Enabled"
        }
        $gpuHealthObj = [PSCustomObject]@{
            Gpus            = @($gpuObj)
            DualGpuConflict = $false
            HybridMultiGpu  = $false
            IsUlpsEnabled   = $false
            RebarStatus     = [PSCustomObject]@{ IsSupported = $true; IsEnabled = $true; Details = "Enabled (BAR Aperture: 16384 MB)" }
            GhostGpuDrivers = @("Residual NVIDIA service 'NVDisplay.ContainerLocalSystem' present on an AMD GPU system")
            HasGhostDrivers = $true
            VulkanLayers    = [PSCustomObject]@{
                Layers            = @()
                EnabledCount      = 2
                CrossVendorLayers = @([PSCustomObject]@{ Name = "nv-vk64.json"; Vendor = "NVIDIA"; Scope = "Machine-64"; Path = "C:\Windows\System32\nv-vk64.json" })
                MissingFileLayers = @()
                HasIssues         = $true
            }
            GpuAudio        = [PSCustomObject]@{
                Devices        = @()
                HasIssues      = $true
                ProblemDevices = @([PSCustomObject]@{ FriendlyName = "AMD High Definition Audio Device"; Status = "Error" })
                Summary        = "1 of 1 GPU/HD audio device(s) reporting errors"
            }
        }
        $mbObj = [PSCustomObject]@{
            MotherboardManufacturer = "Gigabyte"
            MotherboardProduct      = "Z690 AORUS ELITE AX"
            BiosVersion             = "F23"
            BiosReleaseDate         = "2024-03-10"
            BiosAgeYears            = 2.7
            IsBiosOutdated          = $false
            IsBiosPlatformAdvisory  = $true
            BiosAdvisoryReason      = "BIOS release date (2024-03-10) predates current PCIe 5.0 / RDNA 4 GPU updates."
            CpuName                 = "12th Gen Intel(R) Core(TM) i5-12600K"
            IsHealthy               = $true
            MissingControllers      = @()
            Summary                 = "Intel Chipset Device Software v10.1.19600.8418"
        }
        $cdrObj = Get-DcCrashDumpReadiness `
            -CrashControlProps ([PSCustomObject]@{ CrashDumpEnabled = 0; AutoReboot = 1; NMICrashDump = 0; DumpFile = "C:\Windows\MEMORY.DMP" }) `
            -KbdHidProps $null -I8042Props $null `
            -AutoManagedPagefile $true -PageFileUsages @() `
            -WerProps $null -LiveKernelReportsExists $true

        $telemObj = [PSCustomObject]@{
            IsElevated             = $false
            FastStartup            = [PSCustomObject]@{ FastStartupEnabled = $false }
            PciePowerManagement    = [PSCustomObject]@{ IsEnabled = $true; ACSettingName = "Moderate power savings"; SchemeName = "Balanced" }
            GraphicsDriverSettings = [PSCustomObject]@{ TdrDelay = $null; HAGSStatus = "Enabled"; IsMpoDisabled = $false; IsUlpsEnabled = $false }
            CrashDumpReadiness     = $cdrObj
            WheaErrors             = @([PSCustomObject]@{ TimeCreated = $now.AddHours(-1); Id = 17; Provider = "WHEA-Logger"; IsPcieError = $true; Bdf = "03:00.0"; ResolvedDevice = "AMD Radeon RX 9070 XT"; TargetCategory = "GPU"; Message = "PCI Express error" })
            PcieWheaErrors         = @([PSCustomObject]@{ TimeCreated = $now.AddHours(-1); Id = 17; Provider = "WHEA-Logger"; IsPcieError = $true; Bdf = "03:00.0"; ResolvedDevice = "AMD Radeon RX 9070 XT"; TargetCategory = "GPU"; Message = "PCI Express error" })
            PlatformPowerEvents    = @()
            TdrEvents              = @()
            KernelBugChecks        = @()
            AbruptReboots          = @([PSCustomObject]@{ TimeCreated = $now.AddMinutes(-30); Id = 41; Provider = "Kernel-Power"; BugcheckCode = 0; PowerButtonTimestamp = $null; Message = "BugcheckCode 0 hard freeze" })
            UnexpectedShutdowns    = @()
            PnpDriverFailures      = @()
            StorageErrors          = @()
            AppCrashes             = @()
            AppHangs               = @()
            WerAppReports          = @()
            WerKernelEvents        = @()
            NetworkDrops           = @()
            UdpPortExhaustions     = @()
            TopUdpConsumers        = @()
            StuckServices          = @()
            PciDeviceResets        = @()
            WlanFailovers          = @()
            SleepTransitions       = @()
            CpuThrottlingEvents    = @()
            DisplayHotplugEvents   = @()
            TdrWorkloads           = @()
            MemoryExhaustion       = @()
        }

        $findings = Resolve-DcDiagnosticFindings -ParsedDumps @() -Telemetry $telemObj -GpuHealth $gpuHealthObj -MotherboardHealth $mbObj
        $leadText = ($findings.Leads | ForEach-Object { $_.Lead }) -join "`n"
        $leadText | Should -Match "PCIe lane width"
        $leadText | Should -Match "PCIe Gen 5"
        $leadText | Should -Match "Cross-vendor GPU migration residue"
        $leadText | Should -Match "Crash dump configuration prevents dump capture"

        $hwForSum = [PSCustomObject]@{
            Gpus                  = @($gpuObj)
            Motherboard           = $mbObj
            Memory                = [PSCustomObject]@{ Summary = "32 GB @ 3200 MT/s"; ConfiguredClockSpeed = 3200 }
            PhysicalDisks         = [PSCustomObject]@{ Disks = @(); Findings = @(); Notes = @() }
            WheaEvents            = $telemObj.WheaErrors
            GpuAudio              = $gpuHealthObj.GpuAudio
            VulkanLayers          = $gpuHealthObj.VulkanLayers
            HardwareControlSuites = @([PSCustomObject]@{ Name = "Gigabyte Control Center (GCC)"; Note = "Active control suite" })
        }
        $fakeCrash = [PSCustomObject]@{
            Index = 1; Kind = "Unexpected reboot"; LogTime = $now.AddMinutes(-30); BugcheckCode = $null; Dump = $null; CrashTime = $null
            PreEvents = @(); Timeline = @(); Components = @()
        }
        $fakeForensics = [PSCustomObject]@{
            Crashes = @($fakeCrash)
            GpuDisplayEvents = @()
            LiveKernelHistory = @()
            IncidentAttributions = @()
            Patterns = [PSCustomObject]@{ CrashCount = 1; NoPrecursorCrashes = 0 }
        }
        $plain = Get-DcPlainEnglishSummary -Forensics $fakeForensics -Dumps @() -Telemetry $telemObj -Hardware $hwForSum
        ($plain.SensibleNextChecks -join "`n") | Should -Match "PCIe slot seating"
        ($plain.SensibleNextChecks -join "`n") | Should -Match "Gen 4"
        ($plain.SensibleNextChecks -join "`n") | Should -Match "BIOS update"
        ($plain.SensibleNextChecks -join "`n") | Should -Match "GPU HDMI/DisplayPort audio"

        $tempHtml = Join-Path ([System.IO.Path]::GetTempPath()) ("dc_plat_" + [guid]::NewGuid().ToString("N") + ".html")
        try {
            $rep = [PSCustomObject]@{
                GeneratedAt          = $now
                ScanMode             = "LatestIncident"
                HoursScanned         = 48
                IncidentAnchor       = [PSCustomObject]@{ Timestamp = $now; AgeDescription = "30m ago"; LookbackDays = 30 }
                RootCauseTitle       = $findings.RootCauseTitle
                RootCauseDescription = $findings.RootCauseDescription
                RootCauseGuidance    = ""
                RootCauseSeverity    = $findings.RootCauseSeverity
                Findings             = $findings.Findings
                SecondaryFindings    = $findings.SecondaryFindings
                Leads                = $findings.Leads
                Dumps                = @()
                EngineLogs           = @()
                SteamLogs            = @()
                CrashForensics       = [PSCustomObject]@{
                    Crashes              = @()
                    GpuDisplayEvents     = @()
                    LiveKernelHistory    = @()
                    IncidentAttributions = @()
                    PlainSummary         = $plain
                }
                SystemTelemetry      = $telemObj
                HardwareHealth       = [PSCustomObject]@{
                    Gpus                  = @($gpuObj)
                    DualGpuConflict       = $false
                    HybridMultiGpu        = $false
                    IsUlpsEnabled         = $false
                    Motherboard           = $mbObj
                    Memory                = $hwForSum.Memory
                    PhysicalDisks         = $hwForSum.PhysicalDisks
                    WheaEvents            = $telemObj.WheaErrors
                    RebarStatus           = $gpuHealthObj.RebarStatus
                    GhostGpuDrivers       = $gpuHealthObj.GhostGpuDrivers
                    VulkanLayers          = $gpuHealthObj.VulkanLayers
                    GpuAudio              = $gpuHealthObj.GpuAudio
                    HardwareControlSuites = $hwForSum.HardwareControlSuites
                    PnpIssues             = @()
                    Displays              = @()
                    KernelDrivers         = @()
                    NetworkAdapters       = @()
                }
            }
            $outPath = Export-DcHtmlReport -ReportData $rep -OutputPath $tempHtml
            $html = Get-Content -LiteralPath $outPath -Raw -Encoding UTF8
            $html | Should -Match "113-9070XT-GIGABYTE"
            $html | Should -Match "WIDTH DEGRADED"
            $html | Should -Match "BIOS PLATFORM ADVISORY"
            $html | Should -Match "Crash Dump Readiness"
            $html | Should -Match "Gigabyte Control Center"
            $html | Should -Match "nv-vk64\.json"
        } finally {
            if (Test-Path -LiteralPath $tempHtml) { Remove-Item -LiteralPath $tempHtml -Force -ErrorAction SilentlyContinue }
        }
    }
}

Describe "DcHardwareHealth - Multi-Monitor Active Topology, Refresh Mismatch & Mixed GPU Routing" {
    It "Reports independent per-monitor modes, flags 165Hz vs 60Hz mismatch (ignoring 59.9 vs 60Hz), and detects iGPU+dGPU routing" {
        Mock -ModuleName DcHardwareHealth Get-CimInstance { return @() }
        Mock -ModuleName DcHardwareHealth Get-ChildItem { return @() }

        $gpus = @(
            [PSCustomObject]@{ Name = "AMD Radeon RX 7900 GRE"; PNPDeviceID = "PCI\VEN_1002&DEV_744C\6&1234&0&0008"; IsGeneric = $false },
            [PSCustomObject]@{ Name = "AMD Radeon(TM) Graphics"; PNPDeviceID = "PCI\VEN_1002&DEV_164E\6&9999&0&0000"; IsGeneric = $false }
        )

        $pathsMismatch = @(
            [PSCustomObject]@{
                FriendlyName      = "Primary Display"
                MonitorDevicePath = "\\?\DISPLAY#OFF1440#5&1111&0&UID1#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}"
                AdapterDevicePath = "\\?\PCI#VEN_1002&DEV_744C#6&1234&0&0008#{5b45201d-f2f2-4f3b-85bb-30ff1f953599}"
                OutputTechnology  = 10
                Width             = 2560
                Height            = 1440
                RefreshRateHz     = 165
            },
            [PSCustomObject]@{
                FriendlyName      = "Secondary Display"
                MonitorDevicePath = "\\?\DISPLAY#OFF1080#5&2222&0&UID2#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}"
                AdapterDevicePath = "\\?\PCI#VEN_1002&DEV_164E#6&9999&0&0000#{5b45201d-f2f2-4f3b-85bb-30ff1f953599}"
                OutputTechnology  = 5
                Width             = 1920
                Height            = 1080
                RefreshRateHz     = 60
            }
        )

        $res = Get-DcDisplayDiagnostics -ActivePaths $pathsMismatch -Gpus $gpus
        $res.ActiveDisplayCount | Should -Be 2
        $res.Displays[0].ActiveResolution | Should -Be "2560x1440"
        $res.Displays[0].ActiveRefreshRate | Should -Be 165
        $res.Displays[0].AdapterName | Should -Be "AMD Radeon RX 7900 GRE"
        $res.Displays[0].AdapterIsIntegrated | Should -Be $false
        $res.Displays[1].ActiveResolution | Should -Be "1920x1080"
        $res.Displays[1].ActiveRefreshRate | Should -Be 60
        $res.Displays[1].AdapterName | Should -Be "AMD Radeon(TM) Graphics"
        $res.Displays[1].AdapterIsIntegrated | Should -Be $true
        $res.HasRefreshRateMismatch | Should -Be $true
        $res.HasMixedGpuDisplayRouting | Should -Be $true
        $res.MixedGpuRoutingDetails | Should -Match "AMD Radeon\(TM\) Graphics"

        $pathsMatch = @(
            [PSCustomObject]@{ FriendlyName = "MonA"; MonitorDevicePath = ""; AdapterDevicePath = "\\?\PCI#VEN_1002&DEV_744C#1"; OutputTechnology = 10; Width = 1920; Height = 1080; RefreshRateHz = 59.9 },
            [PSCustomObject]@{ FriendlyName = "MonB"; MonitorDevicePath = ""; AdapterDevicePath = "\\?\PCI#VEN_1002&DEV_744C#1"; OutputTechnology = 5;  Width = 1920; Height = 1080; RefreshRateHz = 60.0 }
        )
        $resClean = Get-DcDisplayDiagnostics -ActivePaths $pathsMatch -Gpus $gpus
        $resClean.HasRefreshRateMismatch | Should -Be $false
        $resClean.HasMixedGpuDisplayRouting | Should -Be $false
    }
}

Describe "DcHardwareHealth - DDR5 EXPO, DIMM Slot Population & Kit Mismatch" {
    It "Identifies DDR5 EXPO active, A1+B1 and A1+A2 slot issues, clean A2+B2, and mismatched kits" {
        $expoClean = Get-DcMemoryHealth -RawModules @(
            [PSCustomObject]@{ BankLabel = "BANK 0"; DeviceLocator = "DIMM_A2"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5M2B6000"; Speed = 4800; ConfiguredClockSpeed = 6000; SMBIOSMemoryType = 34 },
            [PSCustomObject]@{ BankLabel = "BANK 1"; DeviceLocator = "DIMM_B2"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5M2B6000"; Speed = 4800; ConfiguredClockSpeed = 6000; SMBIOSMemoryType = 34 }
        )
        $expoClean.MemoryType | Should -Be "DDR5"
        $expoClean.IsExpoOrXmpActive | Should -Be $true
        $expoClean.HasSuboptimalSlotPopulation | Should -Be $false
        $expoClean.HasMismatchedModules | Should -Be $false
        $expoClean.Summary | Should -Match "32 GB DDR5.*6000 MT/s"

        $subPrimary = Get-DcMemoryHealth -RawModules @(
            [PSCustomObject]@{ BankLabel = "BANK 0"; DeviceLocator = "DIMM_A1"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5M2B6000"; Speed = 4800; ConfiguredClockSpeed = 6000; SMBIOSMemoryType = 34 },
            [PSCustomObject]@{ BankLabel = "BANK 1"; DeviceLocator = "DIMM_B1"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5M2B6000"; Speed = 4800; ConfiguredClockSpeed = 6000; SMBIOSMemoryType = 34 }
        )
        $subPrimary.HasSuboptimalSlotPopulation | Should -Be $true
        $subPrimary.SlotPopulationNote | Should -Match "A2 \+ B2"

        $singleChannel = Get-DcMemoryHealth -RawModules @(
            [PSCustomObject]@{ BankLabel = "BANK 0"; DeviceLocator = "DIMM_A1"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5M2B6000"; Speed = 4800; ConfiguredClockSpeed = 4800; SMBIOSMemoryType = 34 },
            [PSCustomObject]@{ BankLabel = "BANK 1"; DeviceLocator = "DIMM_A2"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5M2B6000"; Speed = 4800; ConfiguredClockSpeed = 4800; SMBIOSMemoryType = 34 }
        )
        $singleChannel.HasSuboptimalSlotPopulation | Should -Be $true
        $singleChannel.SlotPopulationNote | Should -Match "same memory channel"

        $mismatched = Get-DcMemoryHealth -RawModules @(
            [PSCustomObject]@{ BankLabel = "BANK 0"; DeviceLocator = "DIMM_A2"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "PART-A"; Speed = 4800; ConfiguredClockSpeed = 4800; SMBIOSMemoryType = 34 },
            [PSCustomObject]@{ BankLabel = "BANK 1"; DeviceLocator = "DIMM_B2"; Capacity = 17179869184; Manufacturer = "G.Skill"; PartNumber = "PART-B"; Speed = 4800; ConfiguredClockSpeed = 4800; SMBIOSMemoryType = 34 }
        )
        $mismatched.HasMismatchedModules | Should -Be $true
    }
}

Describe "DcHardwareHealth - AM5 & Intel 13th/14th Gen BIOS Advisories" {
    It "Triggers BIOS advisory for MSI B650 + Ryzen 7 7700X on 2023 BIOS, clears on 2025 BIOS, and flags Intel 14th Gen pre-0x129 BIOS" {
        Mock -ModuleName DcHardwareHealth Get-PnpDevice { return @() }
        Mock -ModuleName DcHardwareHealth Get-ItemProperty { return @() }

        Mock -ModuleName DcHardwareHealth Get-CimInstance {
            if ($ClassName -eq 'Win32_BaseBoard') { return [PSCustomObject]@{ Manufacturer = "Micro-Star International Co., Ltd."; Product = "B650 GAMING PLUS WIFI (MS-7E26)"; Version = "1.0" } }
            if ($ClassName -eq 'Win32_BIOS') { return [PSCustomObject]@{ Manufacturer = "AMI"; SMBIOSBIOSVersion = "1.70"; ReleaseDate = [datetime]::new(2023, 10, 15) } }
            if ($ClassName -eq 'Win32_Processor') { return [PSCustomObject]@{ Name = "AMD Ryzen 7 7700X 8-Core Processor" } }
            return @()
        }
        $am5Old = Get-DcMotherboardAndChipsetHealth -Gpus @([PSCustomObject]@{ Name = "AMD Radeon RX 7900 GRE" })
        $am5Old.IsBiosPlatformAdvisory | Should -Be $true
        $am5Old.BiosAdvisoryReason | Should -Match "AM5.*AGESA"

        Mock -ModuleName DcHardwareHealth Get-CimInstance {
            if ($ClassName -eq 'Win32_BaseBoard') { return [PSCustomObject]@{ Manufacturer = "Micro-Star International Co., Ltd."; Product = "B650 GAMING PLUS WIFI (MS-7E26)"; Version = "1.0" } }
            if ($ClassName -eq 'Win32_BIOS') { return [PSCustomObject]@{ Manufacturer = "AMI"; SMBIOSBIOSVersion = "1.H0"; ReleaseDate = [datetime]::new(2025, 11, 20) } }
            if ($ClassName -eq 'Win32_Processor') { return [PSCustomObject]@{ Name = "AMD Ryzen 7 7700X 8-Core Processor" } }
            return @()
        }
        $am5New = Get-DcMotherboardAndChipsetHealth -Gpus @([PSCustomObject]@{ Name = "AMD Radeon RX 7900 GRE" })
        $am5New.IsBiosPlatformAdvisory | Should -Be $false

        Mock -ModuleName DcHardwareHealth Get-CimInstance {
            if ($ClassName -eq 'Win32_BaseBoard') { return [PSCustomObject]@{ Manufacturer = "ASUS"; Product = "ROG STRIX Z790-E"; Version = "1.0" } }
            if ($ClassName -eq 'Win32_BIOS') { return [PSCustomObject]@{ Manufacturer = "AMI"; SMBIOSBIOSVersion = "1801"; ReleaseDate = [datetime]::new(2024, 3, 1) } }
            if ($ClassName -eq 'Win32_Processor') { return [PSCustomObject]@{ Name = "Intel(R) Core(TM) i7-14700K" } }
            return @()
        }
        $intelOld = Get-DcMotherboardAndChipsetHealth -Gpus @([PSCustomObject]@{ Name = "NVIDIA GeForce RTX 4080" })
        $intelOld.IsBiosPlatformAdvisory | Should -Be $true
        $intelOld.BiosAdvisoryReason | Should -Match "0x129/0x12B"
    }
}

Describe "DcHardwareHealth - Anti-Cheat Conflict & Security Posture + AMD Software Context" {
    It "Flags Vanguard + active legacy kernel I/O driver and Vanguard + disabled Secure Boot" {
        $rogue = @([PSCustomObject]@{ FileName = "ene.sys"; ServiceName = "ene"; Software = "MSI Mystic Light"; IsActive = $true; IsDisabled = $false })
        $acRisk = Get-DcAntiCheatAndSecurityHealth -Services @("vgk", "EasyAntiCheat_EOS") -SecureBootEnabled $false -HvciEnabled $false -TpmPresent $true -RogueDrivers $rogue
        $acRisk.HasKernelAntiCheat | Should -Be $true
        $acRisk.HasVanguard | Should -Be $true
        $acRisk.HasAntiCheatConflictRisk | Should -Be $true
        ($acRisk.Issues -join "`n") | Should -Match "ene\.sys"
        ($acRisk.Issues -join "`n") | Should -Match "Secure Boot is disabled"

        $acClean = Get-DcAntiCheatAndSecurityHealth -Services @("vgk") -SecureBootEnabled $true -HvciEnabled $true -TpmPresent $true -RogueDrivers @()
        $acClean.HasAntiCheatConflictRisk | Should -Be $false
    }

    It "Detects orphaned/duplicate Ryzen Master services, SoftPowerPlayTable, and active Adrenalin features with PII redaction" {
        $rmSvcs = @(
            [PSCustomObject]@{ ServiceName = "AMDRyzenMasterDriverV20"; StartType = 2; ImagePath = "C:\Program Files\AMD\CNext\AMDRyzenMasterDriver.sys"; FileExists = $false },
            [PSCustomObject]@{ ServiceName = "AMDRyzenMasterDriverV22"; StartType = 2; ImagePath = "C:\Program Files\AMD\RyzenMaster\AMDRyzenMasterDriver.sys"; FileExists = $true }
        )
        $clsEntries = @([PSCustomObject]@{ DriverDesc = "AMD Radeon RX 7900 GRE"; HasSoftPowerPlay = $true; KmdDeLagEnabled = $true })
        $adrSet = @{ OverlayEnabled = 1; InstantReplayEnabled = 1 }
        $profFiles = @("C:\Users\SecretUser\AppData\Local\AMD\CN\custom_tune.xml")

        $amdCtx = Get-DcAmdSoftwareContext -IsAmdPlatform $true -RyzenMasterServices $rmSvcs -GpuClassEntries $clsEntries -AdrenalinSettings $adrSet -TuningProfileFiles $profFiles
        $amdCtx.HasIssues | Should -Be $true
        $amdCtx.DuplicateRyzenMasterServices | Should -Be $true
        $amdCtx.OrphanedRyzenMasterServices.Count | Should -Be 1
        $amdCtx.HasCustomPowerPlayTable | Should -Be $true
        $amdCtx.ActiveAdrenalinFeatures | Should -Contain "Adrenalin In-Game Overlay"
        $amdCtx.ActiveAdrenalinFeatures | Should -Contain "Radeon Anti-Lag"
        $amdCtx.TuningProfileFiles[0] | Should -Not -Match "SecretUser"
        $amdCtx.TuningProfileFiles[0] | Should -Match "%USERPROFILE%"
    }
}

Describe "End-to-End Blindspot Integration - AM5 7700X + 7900 GRE + Dual Monitors + Valorant/Fortnite" {
    It "Surfaces all new leads, plain-English checks, Discord summary lines, and HTML cards without PII" {
        $now = Get-Date
        $gpuHealth = [PSCustomObject]@{
            Gpus = @(
                [PSCustomObject]@{ Name = "AMD Radeon RX 7900 GRE"; Vendor = "AMD"; DriverVersion = "32.0.12033.1030"; DisplayVersion = "25.3.1"; FriendlyDriverLabel = "AMD GPU driver 25.3.1"; DriverDate = $now.AddDays(-20); Status = "OK"; IsGeneric = $false; IsHighBoostCard = $true; PcieLinkSummary = "PCIe Gen 4 x16 (Max: Gen 4 x16)"; IsPcieWidthDegraded = $false; IsPcieGen5Active = $false; IsPcieGen5Capable = $false; PcieBdf = "03:00.0"; VbiosVersion = "113-7900GRE"; InterruptMode = "MSI/MSI-X Enabled" }
            )
            DualGpuConflict = $false; HybridMultiGpu = $false; IsUlpsEnabled = $false
            RebarStatus = [PSCustomObject]@{ IsSupported = $true; IsEnabled = $true; Details = "Enabled" }
            GhostGpuDrivers = @(); VulkanLayers = $null; GpuAudio = $null
        }
        $mb = [PSCustomObject]@{
            MotherboardManufacturer = "MSI"; MotherboardProduct = "B650 GAMING PLUS WIFI"; BiosVersion = "1.70"; BiosReleaseDate = "2023-10-15"; BiosAgeYears = 3.1; IsBiosOutdated = $true; IsBiosPlatformAdvisory = $true; BiosAdvisoryReason = "AM5 motherboard BIOS predates mid-2024 AGESA updates."; CpuName = "AMD Ryzen 7 7700X"; IsHealthy = $true; MissingControllers = @(); Summary = "AMD Chipset Software"
        }
        $mem = Get-DcMemoryHealth -RawModules @(
            [PSCustomObject]@{ BankLabel = "B0"; DeviceLocator = "DIMM_A1"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5"; Speed = 4800; ConfiguredClockSpeed = 6000; SMBIOSMemoryType = 34 },
            [PSCustomObject]@{ BankLabel = "B1"; DeviceLocator = "DIMM_B1"; Capacity = 17179869184; Manufacturer = "Corsair"; PartNumber = "CMK32GX5"; Speed = 4800; ConfiguredClockSpeed = 6000; SMBIOSMemoryType = 34 }
        )
        $disp = [PSCustomObject]@{
            Displays = @(
                [PSCustomObject]@{ Name = "OffBrand165"; MonitorId = "OB1"; Connection = "DisplayPort"; ActiveResolution = "2560x1440"; ActiveRefreshRate = 165; AdapterName = "AMD Radeon RX 7900 GRE"; AdapterIsIntegrated = $false; HasTimingRisk = $false; DetailedTimings = @() },
                [PSCustomObject]@{ Name = "OffBrand60"; MonitorId = "OB2"; Connection = "HDMI"; ActiveResolution = "1920x1080"; ActiveRefreshRate = 60; AdapterName = "AMD Radeon(TM) Graphics"; AdapterIsIntegrated = $true; HasTimingRisk = $false; DetailedTimings = @() }
            )
            ActiveDisplayCount = 2; HighRiskTimingsDetected = $false; HasRefreshRateMismatch = $true; RefreshRateMismatchDetails = "Active displays run at mismatched refresh rates (165 Hz vs 60 Hz)."
            HasMixedGpuDisplayRouting = $true; MixedGpuRoutingDetails = "Display output(s) are routed across multiple GPUs (OffBrand60 -> AMD Radeon(TM) Graphics [integrated GPU])."
        }
        $ac = Get-DcAntiCheatAndSecurityHealth -Services @("vgk", "EasyAntiCheat_EOS") -SecureBootEnabled $false -HvciEnabled $false -TpmPresent $true -RogueDrivers @([PSCustomObject]@{ FileName = "ene.sys"; Software = "MSI Mystic Light"; IsActive = $true; IsDisabled = $false })
        $amdCtx = Get-DcAmdSoftwareContext -IsAmdPlatform $true -RyzenMasterServices @([PSCustomObject]@{ ServiceName = "AMDRyzenMasterDriverV20"; StartType = 2; ImagePath = "C:\Missing\rm.sys"; FileExists = $false }) -GpuClassEntries @() -AdrenalinSettings @{ OverlayEnabled = 1 } -TuningProfileFiles @()

        $telem = [PSCustomObject]@{
            IsElevated = $false; FastStartup = [PSCustomObject]@{ FastStartupEnabled = $false }; PciePowerManagement = [PSCustomObject]@{ IsEnabled = $false; ACSettingName = "Off"; SchemeName = "Balanced" }
            GraphicsDriverSettings = [PSCustomObject]@{ TdrDelay = $null; HAGSStatus = "Enabled"; IsMpoDisabled = $false; IsUlpsEnabled = $false }
            CrashDumpReadiness = [PSCustomObject]@{ IsDumpReady = $true; CrashDumpMode = "Automatic"; CrashOnCtrlScroll = $false; Issues = @(); Summary = "Automatic" }
            WheaErrors = @(); PcieWheaErrors = @(); PlatformPowerEvents = @(); KernelBugChecks = @(); AbruptReboots = @(); UnexpectedShutdowns = @(); PnpDriverFailures = @(); StorageErrors = @()
            TdrEvents = @([PSCustomObject]@{ TimeCreated = $now.AddHours(-1); Code = "141"; Meaning = "VIDEO_ENGINE_TDR_TIMEOUT"; Message = "TDR 141" })
            AppCrashes = @(); AppHangs = @(); WerAppReports = @(); WerKernelEvents = @(); NetworkDrops = @(); UdpPortExhaustions = @(); TopUdpConsumers = @(); StuckServices = @(); PciDeviceResets = @(); WlanFailovers = @(); SleepTransitions = @(); CpuThrottlingEvents = @(); DisplayHotplugEvents = @(); TdrWorkloads = @(); MemoryExhaustion = @()
            CodeIntegrityBlocks = @([PSCustomObject]@{ TimeCreated = $now.AddMinutes(-30); Id = 3033; BlockedFile = "C:\Users\SecretUser\AppData\Local\bad.dll"; ProcessName = "VALORANT.exe"; Message = "Blocked bad.dll" })
        }

        $findings = Resolve-DcDiagnosticFindings -ParsedDumps @() -Telemetry $telem -GpuHealth $gpuHealth -MotherboardHealth $mb -DisplayHealth $disp -MemoryHealth $mem -AntiCheatHealth $ac -AmdSoftwareContext $amdCtx
        $leadTxt = ($findings.Leads | ForEach-Object { $_.Lead }) -join "`n"
        $leadTxt | Should -Match "routed across multiple GPUs"
        $leadTxt | Should -Match "mismatched refresh rates"
        $leadTxt | Should -Match "A2 \+ B2"
        $leadTxt | Should -Match "6000 MT/s EXPO/XMP"
        $leadTxt | Should -Match "Riot Vanguard"
        $leadTxt | Should -Match "Code Integrity blocked"
        $leadTxt | Should -Match "Orphaned AMD Ryzen Master"
        $leadTxt | Should -Match "separate, dedicated PCIe power cables"

        $hwAll = [PSCustomObject]@{
            Gpus = $gpuHealth.Gpus; DualGpuConflict = $false; HybridMultiGpu = $false; IsUlpsEnabled = $false
            Motherboard = $mb; Memory = $mem; PhysicalDisks = [PSCustomObject]@{ Disks = @(); Findings = @(); Notes = @() }; WheaEvents = @()
            RebarStatus = $gpuHealth.RebarStatus; GhostGpuDrivers = @(); VulkanLayers = $null; GpuAudio = $null; HardwareControlSuites = @()
            PnpIssues = @(); Displays = $disp.Displays; DisplaySummary = $disp; KernelDrivers = @(); NetworkAdapters = @()
            AntiCheat = $ac; AmdSoftware = $amdCtx
        }
        $fakeForensics = [PSCustomObject]@{
            Crashes = @(); GpuDisplayEvents = @([PSCustomObject]@{ Time = $now.AddHours(-1); Category = "GPU Driver Timeout (TDR)"; Code = "0x141"; Summary = "TDR"; Explanation = "TDR"; ActiveApps = @("Fortnite") })
            LiveKernelHistory = @(); IncidentAttributions = @([PSCustomObject]@{ Classification = "UNATTRIBUTED"; SurfaceSymptom = "GPU Driver Timeout"; IsGpuDriverFault = $false }); Patterns = [PSCustomObject]@{ CrashCount = 0; NoPrecursorCrashes = 0 }
        }
        $plain = Get-DcPlainEnglishSummary -Forensics $fakeForensics -Dumps @() -Telemetry $telem -Hardware $hwAll
        $ncTxt = $plain.SensibleNextChecks -join "`n"
        $ncTxt | Should -Match "Move monitor cables"
        $ncTxt | Should -Match "Check RAM DIMM slot population"
        $ncTxt | Should -Match "EXPO/XMP"
        $ncTxt | Should -Match "anti-cheat"
        $ncTxt | Should -Match "Code Integrity"
        $ncTxt | Should -Match "Ryzen Master"

        $rep = [PSCustomObject]@{
            GeneratedAt = $now; ScanMode = "LatestIncident"; HoursScanned = 48; IncidentAnchor = [PSCustomObject]@{ Timestamp = $now; AgeDescription = "1h ago"; LookbackDays = 30 }
            RootCauseTitle = $findings.RootCauseTitle; RootCauseDescription = $findings.RootCauseDescription; RootCauseGuidance = ""; RootCauseSeverity = $findings.RootCauseSeverity
            Findings = $findings.Findings; SecondaryFindings = $findings.SecondaryFindings; Leads = $findings.Leads
            Dumps = @(); EngineLogs = @(); SteamLogs = @(); CrashForensics = [PSCustomObject]@{ Crashes = @(); GpuDisplayEvents = $fakeForensics.GpuDisplayEvents; LiveKernelHistory = @(); IncidentAttributions = @(); PlainSummary = $plain }
            SystemTelemetry = $telem; HardwareHealth = $hwAll
        }
        $discord = Get-DcDiscordSummaryText -ReportData $rep
        $discord | Should -Match "REFRESH MISMATCH"
        $discord | Should -Match "MIXED GPU ROUTING"
        $discord | Should -Match "Anti-Cheat/Sec:"
        $discord | Should -Match "AMD Software:"

        $tempHtml = Join-Path ([System.IO.Path]::GetTempPath()) ("dc_blindspot_" + [guid]::NewGuid().ToString("N") + ".html")
        try {
            $outPath = Export-DcHtmlReport -ReportData $rep -OutputPath $tempHtml
            $html = Get-Content -LiteralPath $outPath -Raw -Encoding UTF8
            $html | Should -Match "Memory Configuration &amp; DIMM Slots"
            $html | Should -Match "Anti-Cheat, Secure Boot &amp; Code Integrity"
            $html | Should -Match "AMD Software &amp; Ryzen Master Services"
            $html | Should -Match "Mixed GPU Display Routing"
            $html | Should -Not -Match "SecretUser"
        } finally {
            if (Test-Path -LiteralPath $tempHtml) { Remove-Item -LiteralPath $tempHtml -Force -ErrorAction SilentlyContinue }
        }
    }
}

Describe "Regression - Issue #1 Get-PnpDeviceDiagnostics Parameter Binding" {
    It "Contains no unparenthesized control-flow statements after parameter flags in Get-PnpDeviceDiagnostics.ps1" {
        $dcMod = Get-Module DriverCheck
        if (-not $dcMod) { $dcMod = Get-Module DcHardwareHealth }
        $rootDir = if ($dcMod) { Split-Path -Parent (Split-Path -Parent $dcMod.ModuleBase) } else { (Get-Location).Path }
        $pnpScript = Join-Path $rootDir "scripts\Get-PnpDeviceDiagnostics.ps1"
        $content = Get-Content -LiteralPath $pnpScript -Raw -Encoding UTF8
        $content | Should -Not -Match '(?i)(?:^|\s)-[a-zA-Z][a-zA-Z0-9]*\s+(?:if|switch|foreach|for|while)\s*\('
    }
}
