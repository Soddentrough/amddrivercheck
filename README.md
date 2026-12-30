# DriverCheck — Game & PC Crash Troubleshooter (`drivercheck`)

> **Windows PC & game crash diagnostics.** Find the cause of Blue Screens (BSODs), GPU driver timeouts (TDR 4101 / `0x141` / `0x193`), black screens, network drops, and unexpected reboots, see what was ruled out in plain English, and apply backed-up fixes with 1-click rollback.

---

## Quick Start

### Option 1: Desktop App (`DriverCheck.exe`) — Recommended
1. Download and extract the latest release package (or run the `DriverCheck-Setup` installer).
2. Double-click **`DriverCheck.exe`**.
3. Click **`Full Scan (Admin)`** to inspect Blue Screen dumps, `LiveKernelReports`, NVMe SMART health, and system logs while keeping your Steam/game profile paths intact (or **`Quick Scan`** without Admin).
4. Review the plain-English **Verdict & Overview**, check **What This Rules Out**, apply any backed-up 1-click fixes or restore snapshots under **Fixes & Rollback**, or click **Copy Summary** / **Support ZIP** to share on Discord or Reddit.

### Option 1b: Interactive Terminal Menu (`Run-Diagnostics.bat`)
For headless/terminal use, double-click **`Run-Diagnostics.bat`** and press **`[1]`** (**Crash check and Report**). An HTML Report (`CrashReport_<timestamp>.html`) will open in your browser.

```text
========================================================================
  DriverCheck - Game & PC Crash Troubleshooter (v5.0.1)
========================================================================

  [1] Crash check and Report (Recommended)
  [2] Check full crash history
  [3] Create support ZIP (for Discord / tech support)
  [4] Check motherboard, chipset, and device drivers
  [5] Check monitor and refresh rate settings
  [6] Check GPU driver status and version
  [7] Stop Windows Update from overwriting GPU drivers
  [8] Check power and sleep settings
  [9] Check network connection and drops
  [M] Fixes and cleanup tools
  [0] Exit
========================================================================
```

Selecting Option **`[1]`** in `Run-Diagnostics.bat` scans backward up to 30 days to locate the most recent crash or driver timeout, correlates Windows event logs around that timestamp, and opens the HTML report. Option **`[2]`** scans all incidents across the past 30 days.

### Option 2: PowerShell Command Line
Run directly from PowerShell (no administrator privileges required for standard-user scanning):

```powershell
# Default: Crash check and HTML report
PowerShell.exe -ExecutionPolicy Bypass -File .\Analyze-LatestCrash.ps1 -ExportHtml -OpenReport

# Full Incident History Scan (Past 30 Days)
PowerShell.exe -ExecutionPolicy Bypass -File .\Analyze-LatestCrash.ps1 -AllIncidents -ExportHtml

# Create Support Bundle ZIP (Report + Sanitized Logs for Reddit/Discord)
PowerShell.exe -ExecutionPolicy Bypass -File .\Analyze-LatestCrash.ps1 -ExportZip

# JSON Export for automated pipelines or CI
PowerShell.exe -ExecutionPolicy Bypass -File .\Analyze-LatestCrash.ps1 -ExportJson -Quiet
```

---

## What `drivercheck` Checks & Reports On

`drivercheck` follows an evidence-first 4-tier pipeline (`Crash Dumps` → `App & Game Logs` → `Windows Event Logs` → `Hardware & Config`):

| Diagnostic Area | Checks Performed |
| :--- | :--- |
| **Cause Separation & Plain-English Forensics** | • Separates incidents by layer (**GPU Driver** vs. **App / Overlay** vs. **Shader / Workload** vs. **OS / System** vs. **Device / Hardware**) with confidence levels and plain-English explanations.<br>• Reconstructs per-crash timelines (`BOOT` / `PRE` / `RUN` / `POST` phases around crash time) and summarizes **What This Rules Out** so you don't waste time reinstalling drivers unnecessarily. |
| **Crash Dumps (`PAGEDU64`, `MDMP` & Optional WinDbg)** | • **Offline `PAGEDU64` Kernel Header Parser**: Decodes Windows BSOD BugCheck codes, all 4 parameters, OS build, crash timestamp, and uptime without requiring WinDbg.<br>• **User-Mode `MDMP` Parser & Optional Deep Stack Unwind**: Inspects `C:\Windows\Minidump`, `C:\Windows\LiveKernelReports`, `C:\Windows\MEMORY.DMP`, WER `%LOCALAPPDATA%\CrashDumps`, Steam, Unreal (`Saved\Crashes`), and Unity dumps. If Microsoft WinDbg (`cdb.exe`) is installed (or added via the app's 1-click **Install WinDbg** button), unwinds kernel call stacks and resolves `FAILURE_BUCKET_ID` and PCI `HARDWARE_ID`. |
| **Windows Event Logs & Crash Dump Readiness** | • **GPU Driver Resets**: Display driver timeouts (`4101` / `0x141` / `0x117` / `0xA1000001` / `0x193` / `VIDEO_TDR_ERROR`).<br>• **Kernel BugChecks & Abrupt Reboots**: `WER-SystemErrorReporting` (`1001`), Kernel-Power `41`, and Event `6008`.<br>• **Virtual Memory & Network**: Commit limit exhaustion (`2004`), NCSI drops (`4042`), PCI resets (`1`), UDP port exhaustion (`4266`), and Wi-Fi failovers.<br>• **Crash Dump Readiness**: Verifies Windows dump configuration (`CrashDumpEnabled`) and OS-drive pagefile so future crashes can be captured. |
| **GPU Drivers, PCIe Link & Migration Residue** | • Detects **Dual-GPU driver mismatch**, generic display adapter fallbacks, and Windows Update overwrite policies (`SearchOrderConfig`, `ExcludeWUDriversInQualityUpdate`).<br>• Audits **PCIe negotiated link speed/width & BDF** (flagging degraded x8/x4 widths or Gen 5 links alongside stability faults), **Resizable BAR**, **VBIOS / IRQ mode**, **GPU HDMI/DP audio endpoints**, **Vulkan implicit/explicit layers** (cross-vendor or missing JSONs), cross-vendor migration residue, and **AMD Ryzen Master / Adrenalin** stale services or custom PowerPlay overrides. |
| **Memory (DDR5/DDR4), EXPO & DIMM Slots** | • Identifies memory generation (`DDR5` / `DDR4`) and active **EXPO/XMP** overclock profiles alongside crashes/timeouts.<br>• Flags suboptimal 2-module DIMM slot placement (single-channel or `A1+B1` instead of `A2+B2`) and mismatched capacities or part numbers. |
| **Storage NVMe SMART & WHEA BDF Resolution** | • Reads physical disk health, NVMe wear %, temperature, and uncorrected read/write counters (`Get-StorageReliabilityCounter`, full counters unlocked with Admin), plus storage/filesystem event errors.<br>• Parses `WHEA-Logger` events (Event `17` PCIe AER, Event `18`/`19` Machine Check) and resolves PCI Bus:Device:Function (`BDF`) targets to the exact GPU, NVMe drive, or Root Port. |
| **Motherboard, BIOS & Chipset Drivers** | • Checks motherboard model, BIOS release date/age, and platform advisories (**AM5 B650/X670/A620 AGESA**, **Intel 13th/14th Gen `0x129`/`0x12B` microcode**, and **PCIe 5.0 / RDNA 4 / Blackwell** firmware).<br>• Checks AMD/Intel chipset packages and controller status (AMD GPIO, I2C, PCI Device, PSP, 3D V-Cache / Intel MEI, PMC, Root Ports), plus PnP errors (Code 28 / Code 43). |
| **Display Topology, EDID & GPU Routing** | • Queries active Win32 display paths for each monitor's independent resolution, refresh rate, and connected GPU adapter — flagging **multi-monitor refresh-rate mismatches** and **mixed iGPU/dGPU display routing**.<br>• Parses binary EDID Detailed Timing Descriptors (DTDs) across HDMI and DisplayPort, flagging high pixel clocks or vertical blanking (>1500 lines) on DP 1.2a scalers. |
| **Anti-Cheat, Code Integrity & Legacy Drivers** | • Audits active kernel anti-cheats (**Riot Vanguard**, **Easy Anti-Cheat**, **BattlEye**, **FACEIT**, **EA Anti-Cheat**), UEFI **Secure Boot**, **HVCI**, **TPM**, and `Microsoft-Windows-CodeIntegrity/Operational` driver/DLL load blocks.<br>• Scans for legacy direct port I/O drivers (`inpoutx64.sys`, `WinRing0x64.sys`, `ene.sys`, `AsrOmgDrv.sys`, `gdrv.sys`, `RTCore64.sys`) that conflict with anti-cheat software or cause `0x93` BSODs, and lists active user-mode RGB/monitoring suites for context. |
| **Power, Fast Startup & Network Adapters** | • Checks **Fast Startup** (`HiberbootEnabled`), **PCIe ASPM Link State Power Management**, `TdrDelay` / HAGS / DWM MPO, Ethernet idle power states (`e2fn.sys` / EEE / ULP), and dynamic UDP ephemeral port space. |

---

## Common Symptoms & What They Point To

| Symptom | Typical Causes Checked |
| :--- | :--- |
| **GPU Driver Timeout (TDR 4101 / 0x141 / 0x193)** | Injected overlays (`RTSSHooks`, `NahimicOSD`), shader compilation/DRED faults, PCIe ASPM wake latency, short `TdrDelay` on wake, or dual-GPU driver mismatch. |
| **Black Screen for 2–3s (No crash dump)** | DisplayPort 1.2a scaler bandwidth limit / high EDID vertical blanking (>1500 lines) or display hotplug (`Event 1010`). |
| **Game Freezes with Audio Still Playing** | Anti-cheat conflict with legacy RGB/fan kernel I/O drivers (`inpoutx64.sys`, `WinRing0`, `ene.sys`, `0x93`). |
| **Game Closes to Desktop Without Error** | Steam watchdog cross-thread pipe stall (`pipes.cpp`), engine assertions / `LowLevelFatalError`, anti-cheat/Code Integrity blocks, DDR5 EXPO instability, or Ethernet link drops. |
| **PC Instantly Reboots or Powers Off** | Kernel-Power Event 41 (BugcheckCode 0), PSU transient power trips / daisy-chained PCIe GPU cables, WHEA hardware faults, or Fast Startup state issues. |
| **Out-of-Memory / D3D Device Lost** | Windows commit limit exhaustion (Event 2004) or disabled/undersized pagefile. |
| **BSOD 0x9F DRIVER_POWER_STATE_FAILURE** | Device/driver power transition hang (`HARDWARE_ID` / blamed driver), dual-GPU mismatch, or Fast Startup sleep/wake failure. |

---

## Desktop App Views & Safe Fixes

`DriverCheck.exe` organizes diagnostics into six focused views and stores all app state cleanly under `%LOCALAPPDATA%\DriverCheck\` (`Reports\`, `Backups\`, `SymCache\`, `DumpAnalysis\`):

1. **Verdict & Overview**: Plain-English status hero, clickable KPI cards, Cause Separation cards, **What This Rules Out**, **Recommended Next Checks** with inline 1-click fix/tool buttons, and contextual prompts when Admin or WinDbg would unlock more detail.
2. **Timeline & Forensics**: Crash-by-crash timeline (`BOOT` / `PRE` / `RUN` / `POST` phases, `T-` / `T+` offsets, `CRASH / HANG POINT` divider) with a **"Hide boot & post-reboot noise"** toggle and non-fatal GPU/display history.
3. **Hardware & Drivers**: Dedicated tables for GPUs, PCIe links, NVMe SMART counters, WHEA events, displays, network adapters, and legacy kernel I/O drivers.
4. **Fixes & Rollback**: Context-aware badges (`Recommended`, `Already Clean`, `Already Applied`, `Optional`) based on your latest scan, a pre-change confirmation modal showing exact changes, and a 1-click **Restore** table for saved snapshots.
5. **Dumps & Raw Logs**: Searchable crash dumps, call stacks, and game/Steam log excerpts.
6. **Scan History**: Instant reload of previous scans saved in `%LOCALAPPDATA%\DriverCheck\Reports\`.

---

## Sharing Results for Troubleshooting

To share your diagnostic results safely on Discord or Reddit:

1. **Copy Summary**: Click **Copy Summary** in the top bar of `DriverCheck.exe` (or use the copy box at the bottom of the standalone HTML report).
2. **Instant Support ZIP**: Click **Support ZIP** in `DriverCheck.exe` to build `DriverCheck_SupportBundle.zip` (containing `CrashReport.html`, `CrashForensics.txt`, `CrashReport.json`, `DiscordSummary.txt`, and redacted debugger logs). From the CLI (`Run-Diagnostics.bat` Option **`[3]`** or `-ExportZip`), DriverCheck creates `DriverCheck_SupportBundle_<timestamp>.zip` (containing `CrashReport.html`, `CrashForensics.txt`, sanitized game logs, and redacted debugger logs).

### Privacy & Redaction
* **100% Local**: No diagnostic data is sent over the network.
* **Automatic Redaction**: Reports, JSON exports, and support bundles redact:
  * Windows usernames and user profile paths (`C:\Users\<username>` → `%USERPROFILE%`)
  * `User: DOMAIN\Username` strings
  * Wi-Fi network SSIDs (`[Redacted Wi-Fi Network]`)
  * Steam Account IDs (`[U:1:REDACTED]`)
  * Possessive names on Bluetooth audio devices

---

## Standalone Scripts

Each standalone script (in `scripts/` or at the repository root) can also be run individually from PowerShell:

| Script | Area | Description |
| :--- | :--- | :--- |
| **`Get-GPUDriverDiagnostics.ps1`** *(root)* | GPU | Checks GPU driver status/version, PCIe link, Vulkan layers, and Windows Update overwrite settings (`-ApplyFix` locks policies). |
| **`scripts/Inspect-CrashDumps.ps1`** | Crash Dumps | Inspector for BSOD (`PAGEDU64`), LiveKernelReports, WER, Steam, Unreal, and Unity minidumps. |
| **`scripts/Inspect-GameLogs.ps1`** | Logs | Scans Unreal, Unity, idTech, Godot, Pearl Abyss, REDengine, Creation Engine, and RE Engine logs. |
| **`scripts/Inspect-SteamLogs.ps1`** | Logs | Analyzes Steam IPC pipes, browser cache errors, and connection drops. |
| **`scripts/Get-PnpDeviceDiagnostics.ps1`** | Hardware | Checks devices for missing drivers (Code 28) and errors (Code 43). |
| **`scripts/Get-MotherboardAndChipsetDiagnostics.ps1`** | Hardware | Checks motherboard model, BIOS version/date, and chipset drivers (AMD/Intel). |
| **`scripts/Get-DisplayDiagnostics.ps1`** | Display | Checks connected monitors, EDID timings, and DisplayPort bandwidth limits. |
| **`scripts/Get-PowerAndSleepDiagnostics.ps1`** | Power | Checks Windows Fast Startup, PCIe ASPM, crash dump readiness, and sleep/wake history. |
| **`scripts/Get-BluetoothDiagnostics.ps1`** | Peripherals | Checks Bluetooth radios, controllers, and connection resets. |
| **`scripts/Get-NetworkDiagnostics.ps1`** | Network | Checks network adapter speed, duplex settings, PCI resets, UDP port range, and link drops. |
| **`scripts/Get-WindowsUpdateHistory.ps1`** | System | Lists recently installed Windows Quality Updates and driver updates. |
| **`scripts/Clean-ShaderCache.ps1`** | Fix / Cleanup | Clears DirectX, AMD (`DxCache`/`DxcCache`/`VkCache`/`GLCache`/`OclCache`), and NVIDIA shader caches. |
| **`scripts/Clean-GameConfig.ps1`** | Fix / Cleanup | Clears stuck game crash locks and stale configs (creates `.bak` backups first). |
| **`scripts/Clean-SteamCache.ps1`** | Fix / Cleanup | Clears the Steam browser cache (`%LOCALAPPDATA%\Steam\htmlcache`). |
| **`scripts/Repair-EthernetSettings.ps1`** | Fix / Cleanup | Disables Packet Priority & VLAN and NetAdapterCx idle power-down on Intel/Realtek adapters, and expands UDP ports. |
| **`scripts/Repair-PciePowerSettings.ps1`** | Fix / Cleanup | Turns off PCIe Link State Power Management (ASPM) on the active power plan. |
| **`scripts/Repair-GpuSleepSettings.ps1`** | Fix / Cleanup | Sets GPU watchdog timeout (`TdrDelay = 8s`) for 4K / HDMI 2.1 display wake stability. |
| **`scripts/Disable-RogueKernelDrivers.ps1`** | Fix / Cleanup | Disables conflicting legacy kernel I/O drivers (`inpoutx64`, `winring0`, etc.). |

---

## Safety & Backups

All diagnostic scans are **read-only**. When you choose to apply a fix, the following safeguards apply:

* **Automatic Backups**: Registry (`SearchOrderConfig`, `TdrDelay`, Fast Startup) and network adapter changes are backed up to `%LOCALAPPDATA%\DriverCheck\Backups` before changes are applied (and can be restored in the app's **Fixes & Rollback** tab or via `Restore-DcRemediationState`). Game configuration cleanup (`Clean-GameConfig.ps1`) creates `.bak` file copies in the same folder. PCIe ASPM (`Repair-PciePowerSettings.ps1`) is a standard Windows power-plan toggle reversible via Power Options.
* **Preserved Link Speed & Power Efficiency**: `Repair-EthernetSettings.ps1` preserves your active negotiated Ethernet link speed by default, and `Repair-GpuSleepSettings.ps1` extends `TdrDelay` to 8 seconds without disabling GPU sleep states.
* **Non-Destructive Driver Disabling**: `Disable-RogueKernelDrivers.ps1` sets legacy driver services to `disabled` via Service Control Manager (`sc.exe`) without deleting files.

---

## System Requirements

* **Operating System:** Windows 10 or Windows 11 (64-bit).
* **Desktop App:** Microsoft Edge WebView2 Runtime (built into Windows 11 and modern Windows 10). Self-contained releases bundle the .NET 8 runtime so no separate .NET install is required.
* **PowerShell:** Windows PowerShell 5.1 (included with Windows) or PowerShell 7+.
* **Permissions:** Standard user permissions are sufficient for Quick Scans, game logs, and cache cleanup. In the desktop app, **Full Scan (Admin)** and system fixes automatically prompt for UAC only when needed while keeping your user Steam/game profile paths intact.

---

## Building & Testing From Source

Requires the **.NET 8 SDK** (and optionally **Inno Setup 6** for `DriverCheck-Setup-v<ver>.exe`):

```powershell
# Run .NET xUnit tests
dotnet test app\DriverCheck.sln -c Release

# Run PowerShell Pester tests
Invoke-Pester .\tests\AppIntegration.Tests.ps1, .\tests\PlatformDiagnostics.Tests.ps1, .\tests\ResolvedTimeoutAnalysis.Tests.ps1

# Build release portable ZIP (and Inno Setup installer if ISCC.exe is installed)
.\build-release.ps1 -Version 5.0.1
```
