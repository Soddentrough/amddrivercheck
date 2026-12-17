using System.Text.Json;
using System.Text.Json.Serialization;

namespace DriverCheck.App.Models;

public sealed class UiRequest
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("command")]
    public string Command { get; set; } = string.Empty;

    [JsonPropertyName("payload")]
    public JsonElement? Payload { get; set; }
}

public sealed class UiResponse
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("type")]
    public string Type { get; set; } = "response";

    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("cancelled")]
    public bool Cancelled { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }

    [JsonPropertyName("data")]
    public object? Data { get; set; }
}

public sealed class ProgressEvent
{
    [JsonPropertyName("stage")]
    public int Stage { get; set; }

    [JsonPropertyName("total")]
    public int Total { get; set; } = 5;

    [JsonPropertyName("label")]
    public string Label { get; set; } = string.Empty;

    [JsonPropertyName("detail")]
    public string? Detail { get; set; }
}

public sealed class ScanRequest
{
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "latest"; // "latest" | "history" | "hours"

    [JsonPropertyName("hours")]
    public int Hours { get; set; }

    [JsonPropertyName("elevate")]
    public bool Elevate { get; set; }

    [JsonPropertyName("exportZip")]
    public bool ExportZip { get; set; }
}

public sealed class RemediationRequest
{
    [JsonPropertyName("actionId")]
    public string ActionId { get; set; } = string.Empty;

    [JsonPropertyName("disableUlps")]
    public bool DisableUlps { get; set; }
}

public sealed class RestoreRequest
{
    [JsonPropertyName("fileName")]
    public string FileName { get; set; } = string.Empty;
}

public sealed class UserContextInfo
{
    [JsonPropertyName("userProfile")]
    public string UserProfile { get; set; } = string.Empty;

    [JsonPropertyName("localAppData")]
    public string LocalAppData { get; set; } = string.Empty;

    [JsonPropertyName("steamPath")]
    public string? SteamPath { get; set; }

    [JsonPropertyName("appDataRoot")]
    public string AppDataRoot { get; set; } = string.Empty;
}

public sealed class EnvironmentStatus
{
    [JsonPropertyName("appVersion")]
    public string AppVersion { get; set; } = "5.0.0";

    [JsonPropertyName("isElevated")]
    public bool IsElevated { get; set; }

    [JsonPropertyName("engineAvailable")]
    public bool EngineAvailable { get; set; }

    [JsonPropertyName("engineRoot")]
    public string? EngineRoot { get; set; }

    [JsonPropertyName("winDbgAvailable")]
    public bool WinDbgAvailable { get; set; }

    [JsonPropertyName("cdbPath")]
    public string? CdbPath { get; set; }

    [JsonPropertyName("wingetAvailable")]
    public bool WingetAvailable { get; set; }

    [JsonPropertyName("protectedDumpsPresent")]
    public bool ProtectedDumpsPresent { get; set; }

    [JsonPropertyName("protectedDumpLocations")]
    public List<string> ProtectedDumpLocations { get; set; } = new();

    [JsonPropertyName("unreadableDumpLocations")]
    public List<string> UnreadableDumpLocations { get; set; } = new();

    [JsonPropertyName("appDataRoot")]
    public string AppDataRoot { get; set; } = string.Empty;

    [JsonPropertyName("history")]
    public List<ReportHistoryItem> History { get; set; } = new();

    [JsonPropertyName("backups")]
    public List<BackupItem> Backups { get; set; } = new();

    [JsonPropertyName("actions")]
    public List<ActionDescriptor> Actions { get; set; } = new();
}

public sealed class ReportHistoryItem
{
    [JsonPropertyName("runId")]
    public string RunId { get; set; } = string.Empty;

    [JsonPropertyName("generatedAt")]
    public DateTime GeneratedAt { get; set; }

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = "Unknown";

    [JsonPropertyName("headline")]
    public string Headline { get; set; } = string.Empty;

    [JsonPropertyName("scanMode")]
    public string ScanMode { get; set; } = string.Empty;

    [JsonPropertyName("isElevated")]
    public bool IsElevated { get; set; }

    [JsonPropertyName("jsonPath")]
    public string JsonPath { get; set; } = string.Empty;

    [JsonPropertyName("htmlPath")]
    public string? HtmlPath { get; set; }
}

public sealed class BackupItem
{
    [JsonPropertyName("fileName")]
    public string FileName { get; set; } = string.Empty;

    [JsonPropertyName("actionName")]
    public string ActionName { get; set; } = string.Empty;

    [JsonPropertyName("timestamp")]
    public DateTime Timestamp { get; set; }
}

public sealed class WorkerJob
{
    [JsonPropertyName("jobId")]
    public string JobId { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = string.Empty; // "scan" | "remediate" | "restore_backup" | "export_zip"

    [JsonPropertyName("scan")]
    public ScanRequest? Scan { get; set; }

    [JsonPropertyName("remediation")]
    public RemediationRequest? Remediation { get; set; }

    [JsonPropertyName("restoreFileName")]
    public string? RestoreFileName { get; set; }

    [JsonPropertyName("runId")]
    public string? RunId { get; set; }

    [JsonPropertyName("userContext")]
    public UserContextInfo UserContext { get; set; } = new();

    [JsonPropertyName("outputDir")]
    public string? OutputDir { get; set; }

    [JsonPropertyName("progressFile")]
    public string ProgressFile { get; set; } = string.Empty;

    [JsonPropertyName("resultFile")]
    public string ResultFile { get; set; } = string.Empty;
}

public sealed class WorkerResult
{
    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("cancelled")]
    public bool Cancelled { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }

    [JsonPropertyName("runId")]
    public string? RunId { get; set; }

    [JsonPropertyName("reportJsonPath")]
    public string? ReportJsonPath { get; set; }

    [JsonPropertyName("htmlReportPath")]
    public string? HtmlReportPath { get; set; }

    [JsonPropertyName("zipPath")]
    public string? ZipPath { get; set; }

    [JsonPropertyName("output")]
    public string? Output { get; set; }
}

public sealed class Pagedu64Info
{
    public string Signature { get; init; } = "PAGEDU64";
    public uint OsBuild { get; init; }
    public string Architecture { get; init; } = "64-bit (x64)";
    public uint ProcessorCount { get; init; }
    public string BugCheckCode { get; init; } = string.Empty;
    public string[] BugCheckParameters { get; init; } = Array.Empty<string>();
    public uint DumpType { get; init; }
    public string DumpTypeName { get; init; } = string.Empty;
    public DateTime? CrashTimeUtc { get; init; }
    public TimeSpan? Uptime { get; init; }
}

public sealed record ActionDescriptor(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("requiresAdmin")] bool RequiresAdmin,
    [property: JsonPropertyName("createsBackup")] bool CreatesBackup,
    [property: JsonPropertyName("summary")] string Summary,
    [property: JsonPropertyName("exactChanges")] string ExactChanges,
    [property: JsonPropertyName("psSwitch")] string PsSwitch
);

public static class ActionCatalog
{
    public static readonly IReadOnlyList<ActionDescriptor> All = new List<ActionDescriptor>
    {
        new("clean_shader_cache",
            "Clear GPU & DirectX Shader Caches",
            "User Cleanup",
            RequiresAdmin: false,
            CreatesBackup: false,
            Summary: "Deletes compiled DirectX, AMD, and NVIDIA shader caches so games recompile clean shaders on next launch.",
            ExactChanges: "Removes cached shader files under %LOCALAPPDATA%\\D3DSCache, AMD\\*Cache, NVIDIA\\*Cache, and LocalLow equivalents.",
            PsSwitch: "-CleanShaderCache"),

        new("clean_steam_cache",
            "Clear Steam Browser Cache",
            "User Cleanup",
            RequiresAdmin: false,
            CreatesBackup: false,
            Summary: "Purges Steam's Chromium (CEF) browser cache to resolve Steam overlay/store hangs.",
            ExactChanges: "Deletes files inside %LOCALAPPDATA%\\Steam\\htmlcache (terminating stuck Steam processes first if needed).",
            PsSwitch: "-CleanSteamCache -KillHungSteam"),

        new("clean_game_config",
            "Reset Stale Game Configs & Crash Locks",
            "User Cleanup",
            RequiresAdmin: false,
            CreatesBackup: false,
            Summary: "Backs up and removes stale engine lock/config files for supported titles.",
            ExactChanges: "Creates .bak backups before removing *.local/*.cfg/crash_marker.txt and Pearl Abyss DumpCache locks.",
            PsSwitch: "-CleanConfig"),

        new("kill_hung_steam",
            "Close Stuck / Zombie Steam Processes",
            "User Cleanup",
            RequiresAdmin: false,
            CreatesBackup: false,
            Summary: "Terminates unresponsive or headless Steam processes blocking game relaunch.",
            ExactChanges: "Stops hung or headless steam / steamwebhelper / gameoverlayui processes.",
            PsSwitch: "-KillHungSteam"),

        new("repair_pcie_aspm",
            "Disable PCIe Link State Power Saving (ASPM)",
            "System Stability",
            RequiresAdmin: true,
            CreatesBackup: false,
            Summary: "Prevents Windows from putting the GPU/NVMe PCIe link into deep sleep during idle or bursty loads.",
            ExactChanges: "Runs powercfg to set PCI Express Link State Power Management (ASPM) to Off (0) for AC and DC on the active power plan.",
            PsSwitch: "-DisablePciePowerSavings"),

        new("lock_wu_gpu_drivers",
            "Stop Windows Update From Overwriting GPU Drivers",
            "System Stability",
            RequiresAdmin: true,
            CreatesBackup: true,
            Summary: "Prevents Windows Update from silently downgrading or replacing your GPU driver.",
            ExactChanges: "Backs up registry state, then sets SearchOrderConfig = 0 and ExcludeWUDriversInQualityUpdate = 1.",
            PsSwitch: "-FixDrivers"),

        new("repair_gpu_sleep",
            "Extend GPU Watchdog Wake Timeout (TdrDelay = 8s)",
            "System Stability",
            RequiresAdmin: true,
            CreatesBackup: true,
            Summary: "Gives 4K / HDMI 2.1 / high-refresh monitors more time to wake before Windows triggers a GPU TDR reset.",
            ExactChanges: "Backs up registry state, then sets TdrDelay = 8 and TdrDdiDelay = 8 under HKLM\\...\\GraphicsDrivers (zero idle power impact unless Disable ULPS is checked).",
            PsSwitch: "-RepairGpuSleep"),

        new("repair_ethernet",
            "Optimize Ethernet Adapter Stability & UDP Ports",
            "Network",
            RequiresAdmin: true,
            CreatesBackup: true,
            Summary: "Stabilizes Intel/Realtek Ethernet adapters against link drops and expands UDP ephemeral ports.",
            ExactChanges: "Backs up adapter & UDP state, disables Packet Priority/VLAN, disables NetAdapterCx/EEE idle sleep states, and expands dynamic UDP ports to 1024-65535.",
            PsSwitch: "-RepairNetwork -ExpandUdpPorts"),

        new("expand_udp_ports",
            "Expand Windows UDP Ephemeral Port Range",
            "Network",
            RequiresAdmin: true,
            CreatesBackup: true,
            Summary: "Prevents Event 4266 UDP port exhaustion during Steam server browsing or multiplayer matchmaking.",
            ExactChanges: "Backs up netsh state and sets IPv4/IPv6 dynamic UDP port range to start=1024 num=64511.",
            PsSwitch: "-ExpandUdpPorts"),

        new("disable_rogue_drivers",
            "Disable Legacy RGB / Hardware Kernel I/O Drivers",
            "System Stability",
            RequiresAdmin: true,
            CreatesBackup: true,
            Summary: "Disables legacy port-I/O drivers (inpoutx64, WinRing0, ENE) that conflict with anti-cheat and cause 0x93 BSODs.",
            ExactChanges: "Backs up state and sets detected legacy kernel driver services to disabled via sc.exe (no files deleted).",
            PsSwitch: "-DisableRogueDrivers")
    };

    private static readonly Dictionary<string, ActionDescriptor> ById =
        All.ToDictionary(a => a.Id, StringComparer.OrdinalIgnoreCase);

    public static bool TryGet(string? actionId, out ActionDescriptor descriptor)
    {
        if (string.IsNullOrWhiteSpace(actionId))
        {
            descriptor = null!;
            return false;
        }
        return ById.TryGetValue(actionId.Trim(), out descriptor!);
    }

    public static readonly IReadOnlyDictionary<string, (string FileName, string Arguments)> SystemTools =
        new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase)
        {
            ["open_mdsched"] = ("mdsched.exe", ""),
            ["open_devmgmt"] = ("mmc.exe", "devmgmt.msc"),
            ["open_eventvwr"] = ("mmc.exe", "eventvwr.msc"),
            ["open_winver"] = ("winver.exe", "")
        };
}
