using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text.Json;
using DriverCheck.App.Models;
using Microsoft.Win32;

namespace DriverCheck.App.Services;

public static class PrivilegeHelper
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    public static bool IsCurrentProcessElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static UserContextInfo CaptureUserContext()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string? steamPath = null;

        try
        {
            using var cuKey = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam");
            var val = cuKey?.GetValue("SteamPath") as string;
            if (!string.IsNullOrWhiteSpace(val))
            {
                steamPath = val.Replace('/', '\\');
            }
        }
        catch { }

        if (string.IsNullOrWhiteSpace(steamPath))
        {
            try
            {
                using var lmKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Valve\Steam");
                steamPath = lmKey?.GetValue("InstallPath") as string;
            }
            catch { }
        }

        if (string.IsNullOrWhiteSpace(steamPath) && Directory.Exists(@"C:\Program Files (x86)\Steam"))
        {
            steamPath = @"C:\Program Files (x86)\Steam";
        }

        return new UserContextInfo
        {
            UserProfile = userProfile,
            LocalAppData = localAppData,
            SteamPath = steamPath,
            AppDataRoot = AppPaths.GetAppDataRoot()
        };
    }

    public static string? FindCdbPath()
    {
        try
        {
            var winApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
            if (Directory.Exists(winApps))
            {
                foreach (var dir in Directory.EnumerateDirectories(winApps, "Microsoft.WinDbg*"))
                {
                    var cand = Path.Combine(dir, "amd64", "cdb.exe");
                    if (File.Exists(cand)) return cand;
                }
            }
        }
        catch { }

        var staticCandidates = new[]
        {
            @"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
            @"C:\Program Files\Debugging Tools for Windows (x64)\cdb.exe"
        };

        foreach (var c in staticCandidates)
        {
            if (File.Exists(c)) return c;
        }

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var seg in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var cand = Path.Combine(seg.Trim(), "cdb.exe");
                if (File.Exists(cand)) return cand;
            }
            catch { }
        }

        return null;
    }

    public static bool IsWingetAvailable()
    {
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var defaultAlias = Path.Combine(localApp, "Microsoft", "WindowsApps", "winget.exe");
        if (File.Exists(defaultAlias)) return true;

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var seg in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                if (File.Exists(Path.Combine(seg.Trim(), "winget.exe"))) return true;
            }
            catch { }
        }
        return false;
    }

    public static EnvironmentStatus ProbeEnvironment(string? appDataRootOverride = null)
    {
        var appRoot = AppPaths.GetAppDataRoot(appDataRootOverride);
        var engineRoot = AppPaths.FindEngineRoot();
        var cdb = FindCdbPath();
        var winRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        var protectedLocs = new List<string>();
        var unreadableLocs = new List<string>();

        foreach (var folder in new[] { Path.Combine(winRoot, "Minidump"), Path.Combine(winRoot, "LiveKernelReports") })
        {
            if (Directory.Exists(folder))
            {
                protectedLocs.Add(folder);
                try
                {
                    _ = Directory.EnumerateFileSystemEntries(folder).Take(1).ToList();
                }
                catch
                {
                    unreadableLocs.Add(folder);
                }
            }
        }

        var memDump = Path.Combine(winRoot, "MEMORY.DMP");
        if (File.Exists(memDump))
        {
            protectedLocs.Add(memDump);
            try
            {
                using var fs = new FileStream(memDump, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            }
            catch
            {
                unreadableLocs.Add(memDump);
            }
        }

        return new EnvironmentStatus
        {
            AppVersion = AppPaths.AppVersion,
            IsElevated = IsCurrentProcessElevated(),
            EngineAvailable = engineRoot is not null,
            EngineRoot = engineRoot,
            WinDbgAvailable = cdb is not null,
            CdbPath = cdb,
            WingetAvailable = IsWingetAvailable(),
            ProtectedDumpsPresent = protectedLocs.Count > 0,
            ProtectedDumpLocations = protectedLocs,
            UnreadableDumpLocations = unreadableLocs,
            AppDataRoot = appRoot,
            History = LoadReportHistory(appRoot),
            Backups = LoadBackups(appRoot),
            Actions = ActionCatalog.All.ToList()
        };
    }

    public static List<ReportHistoryItem> LoadReportHistory(string? appDataRoot = null)
    {
        var list = new List<ReportHistoryItem>();
        var reportsDir = AppPaths.GetReportsDir(appDataRoot);

        foreach (var dir in Directory.EnumerateDirectories(reportsDir))
        {
            try
            {
                var jsonPath = Path.Combine(dir, "CrashReport.json");
                if (!File.Exists(jsonPath)) continue;

                using var stream = File.OpenRead(jsonPath);
                using var doc = JsonDocument.Parse(stream);
                var root = doc.RootElement;

                var runId = Path.GetFileName(dir);
                var severity = root.TryGetProperty("RootCauseSeverity", out var sEl) ? sEl.GetString() ?? "Unknown" : "Unknown";
                var scanMode = root.TryGetProperty("ScanMode", out var mEl) ? mEl.GetString() ?? "" : "";
                var isElev = root.TryGetProperty("IsElevated", out var eEl) && eEl.ValueKind == JsonValueKind.True;

                string headline = root.TryGetProperty("RootCauseTitle", out var tEl) ? tEl.GetString() ?? "" : "";
                if (root.TryGetProperty("CrashForensics", out var cfEl) &&
                    cfEl.ValueKind == JsonValueKind.Object &&
                    cfEl.TryGetProperty("PlainSummary", out var psEl) &&
                    psEl.ValueKind == JsonValueKind.Object &&
                    psEl.TryGetProperty("Headline", out var hEl) &&
                    !string.IsNullOrWhiteSpace(hEl.GetString()))
                {
                    headline = hEl.GetString()!;
                }

                var genAt = File.GetLastWriteTime(jsonPath);
                if (root.TryGetProperty("GeneratedAt", out var gEl) && gEl.ValueKind == JsonValueKind.String)
                {
                    if (DateTime.TryParse(gEl.GetString(), out var parsed)) genAt = parsed;
                }

                var htmlPath = Path.Combine(dir, "CrashReport.html");
                list.Add(new ReportHistoryItem
                {
                    RunId = runId,
                    GeneratedAt = genAt,
                    Severity = severity,
                    Headline = headline,
                    ScanMode = scanMode,
                    IsElevated = isElev,
                    JsonPath = jsonPath,
                    HtmlPath = File.Exists(htmlPath) ? htmlPath : null
                });
            }
            catch
            {
                // Skip malformed entry
            }
        }

        return list.OrderByDescending(r => r.GeneratedAt).Take(25).ToList();
    }

    public static List<BackupItem> LoadBackups(string? appDataRoot = null)
    {
        var list = new List<BackupItem>();
        var backupsDir = AppPaths.GetBackupsDir(appDataRoot);

        foreach (var file in Directory.EnumerateFiles(backupsDir, "Remediation-Backup-*.json"))
        {
            try
            {
                var info = new FileInfo(file);
                string actionName = info.Name;
                DateTime ts = info.LastWriteTime;

                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                if (doc.RootElement.TryGetProperty("ActionName", out var aEl) && !string.IsNullOrWhiteSpace(aEl.GetString()))
                {
                    actionName = aEl.GetString()!;
                }
                if (doc.RootElement.TryGetProperty("Timestamp", out var tEl) && DateTime.TryParse(tEl.GetString(), out var parsedTs))
                {
                    ts = parsedTs;
                }

                list.Add(new BackupItem
                {
                    FileName = info.Name,
                    ActionName = actionName,
                    Timestamp = ts
                });
            }
            catch { }
        }

        return list.OrderByDescending(b => b.Timestamp).Take(30).ToList();
    }

    public static async Task<WorkerResult> RunElevatedWorkerAsync(
        WorkerJob job,
        Action<ProgressEvent>? onProgress,
        CancellationToken ct)
    {
        var jobDir = Path.Combine(AppPaths.GetJobsDir(job.UserContext.AppDataRoot), job.JobId);
        Directory.CreateDirectory(jobDir);

        var jobPath = Path.Combine(jobDir, "job.json");
        job.ProgressFile = Path.Combine(jobDir, "progress.jsonl");
        job.ResultFile = Path.Combine(jobDir, "result.json");

        await File.WriteAllTextAsync(jobPath, JsonSerializer.Serialize(job, JsonOpts), ct);

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            return new WorkerResult { Ok = false, Error = "Could not locate DriverCheck executable for elevation." };
        }

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = $"--worker --job \"{jobPath}\"",
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden
        };

        Process? proc;
        try
        {
            proc = Process.Start(psi);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new WorkerResult
            {
                Ok = false,
                Cancelled = true,
                Error = "Administrator permission prompt was cancelled."
            };
        }
        catch (Exception ex)
        {
            return new WorkerResult
            {
                Ok = false,
                Error = $"Failed to launch elevated worker: {ex.Message}"
            };
        }

        if (proc is null)
        {
            return new WorkerResult { Ok = false, Error = "Elevated worker process failed to start." };
        }

        using (proc)
        {
            int linesRead = 0;
            while (!proc.HasExited)
            {
                if (ct.IsCancellationRequested)
                {
                    try { proc.Kill(entireProcessTree: true); } catch { }
                    return new WorkerResult { Ok = false, Cancelled = true, Error = "Operation cancelled." };
                }

                linesRead = ReadNewProgressLines(job.ProgressFile, linesRead, onProgress);
                await Task.Delay(250, ct).ConfigureAwait(false);
            }

            ReadNewProgressLines(job.ProgressFile, linesRead, onProgress);

            if (File.Exists(job.ResultFile))
            {
                try
                {
                    var json = await File.ReadAllTextAsync(job.ResultFile, ct);
                    var res = JsonSerializer.Deserialize<WorkerResult>(json, JsonOpts);
                    if (res is not null) return res;
                }
                catch { }
            }

            return new WorkerResult
            {
                Ok = proc.ExitCode == 0,
                Error = proc.ExitCode == 0 ? null : $"Elevated worker exited with code {proc.ExitCode}."
            };
        }
    }

    private static int ReadNewProgressLines(string progressFile, int alreadyRead, Action<ProgressEvent>? onProgress)
    {
        if (onProgress is null || !File.Exists(progressFile)) return alreadyRead;
        try
        {
            using var fs = new FileStream(progressFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sr = new StreamReader(fs);
            int idx = 0;
            while (!sr.EndOfStream)
            {
                var line = sr.ReadLine();
                if (idx >= alreadyRead && !string.IsNullOrWhiteSpace(line))
                {
                    try
                    {
                        var ev = JsonSerializer.Deserialize<ProgressEvent>(line, JsonOpts);
                        if (ev is not null) onProgress(ev);
                    }
                    catch { }
                }
                idx++;
            }
            return idx;
        }
        catch
        {
            return alreadyRead;
        }
    }
}
