using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DriverCheck.App.Models;

namespace DriverCheck.App.Services;

public static class EngineRunner
{
    public const string ProgressPrefix = "@@DC_PROGRESS@@";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static bool TryParseProgressLine(string? line, out ProgressEvent progressEvent)
    {
        progressEvent = null!;
        if (string.IsNullOrWhiteSpace(line) || !line.StartsWith(ProgressPrefix, StringComparison.Ordinal))
            return false;

        var json = line.Substring(ProgressPrefix.Length).Trim();
        if (string.IsNullOrEmpty(json)) return false;

        try
        {
            var parsed = JsonSerializer.Deserialize<ProgressEvent>(json, JsonOpts);
            if (parsed is null) return false;
            progressEvent = parsed;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string ResolvePowerShellExe()
    {
        var sysPs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
        return File.Exists(sysPs) ? sysPs : "powershell.exe";
    }

    public static List<string> BuildScanArguments(string engineScriptPath, ScanRequest req, string outputDir)
    {
        var args = new List<string>
        {
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-File", engineScriptPath,
            "-OutputDir", outputDir,
            "-ExportHtml",
            "-ExportJson",
            "-NoInteractive",
            "-EmitProgress"
        };

        if (string.Equals(req.Mode, "history", StringComparison.OrdinalIgnoreCase))
        {
            args.Add("-AllIncidents");
        }
        else if (string.Equals(req.Mode, "hours", StringComparison.OrdinalIgnoreCase) && req.Hours > 0)
        {
            args.Add("-Hours");
            args.Add(req.Hours.ToString());
        }

        if (req.ExportZip)
        {
            args.Add("-ExportZip");
        }

        return args;
    }

    public static bool TryBuildRemediationArguments(string engineScriptPath, RemediationRequest req, out List<string> args, out ActionDescriptor descriptor)
    {
        args = new List<string>();
        if (!ActionCatalog.TryGet(req.ActionId, out descriptor))
            return false;

        args.AddRange(new[]
        {
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-File", engineScriptPath
        });

        switch (descriptor.Id)
        {
            case "clean_shader_cache":
                args.Add("-CleanShaderCache");
                break;
            case "clean_steam_cache":
                args.Add("-CleanSteamCache");
                args.Add("-KillHungSteam");
                break;
            case "clean_game_config":
                args.Add("-CleanConfig");
                break;
            case "kill_hung_steam":
                args.Add("-KillHungSteam");
                break;
            case "repair_pcie_aspm":
                args.Add("-DisablePciePowerSavings");
                break;
            case "lock_wu_gpu_drivers":
                args.Add("-FixDrivers");
                break;
            case "repair_gpu_sleep":
                args.Add("-RepairGpuSleep");
                if (req.DisableUlps) args.Add("-DisableUlps");
                break;
            case "repair_ethernet":
                args.Add("-RepairNetwork");
                args.Add("-ExpandUdpPorts");
                break;
            case "expand_udp_ports":
                args.Add("-ExpandUdpPorts");
                break;
            case "disable_rogue_drivers":
                args.Add("-DisableRogueDrivers");
                break;
            default:
                return false;
        }

        return true;
    }

    public static async Task<WorkerResult> RunScanAsync(
        ScanRequest req,
        UserContextInfo userCtx,
        Action<ProgressEvent>? onProgress,
        CancellationToken ct,
        string? explicitOutputDir = null)
    {
        var engineRoot = AppPaths.FindEngineRoot();
        if (engineRoot is null)
        {
            return new WorkerResult { Ok = false, Error = "Could not find DriverCheck PowerShell engine (Analyze-LatestCrash.ps1)." };
        }

        var engineScript = Path.Combine(engineRoot, "Analyze-LatestCrash.ps1");
        var runId = DateTime.Now.ToString("yyyyMMdd_HHmmss") + "_" + Guid.NewGuid().ToString("N")[..6];
        var outDir = explicitOutputDir ?? Path.Combine(AppPaths.GetReportsDir(userCtx.AppDataRoot), runId);
        Directory.CreateDirectory(outDir);

        var args = BuildScanArguments(engineScript, req, outDir);
        var (exitCode, stdout, stderr, cancelled) = await ExecuteProcessAsync(
            ResolvePowerShellExe(),
            args,
            engineRoot,
            userCtx,
            onProgress,
            ct).ConfigureAwait(false);

        if (cancelled)
        {
            return new WorkerResult { Ok = false, Cancelled = true, Error = "Diagnostic scan cancelled." };
        }

        var jsonPath = Path.Combine(outDir, "CrashReport.json");
        var htmlPath = Path.Combine(outDir, "CrashReport.html");
        var zipPath = Path.Combine(outDir, "DriverCheck_SupportBundle.zip");

        if (!File.Exists(jsonPath))
        {
            var errMsg = string.IsNullOrWhiteSpace(stderr) ? $"Scan finished (exit {exitCode}) without producing CrashReport.json." : stderr.Trim();
            return new WorkerResult { Ok = false, Error = errMsg, Output = stdout };
        }

        return new WorkerResult
        {
            Ok = true,
            RunId = runId,
            ReportJsonPath = jsonPath,
            HtmlReportPath = File.Exists(htmlPath) ? htmlPath : null,
            ZipPath = File.Exists(zipPath) ? zipPath : null,
            Output = stdout
        };
    }

    public static async Task<WorkerResult> RunRemediationAsync(
        RemediationRequest req,
        UserContextInfo userCtx,
        Action<ProgressEvent>? onProgress,
        CancellationToken ct)
    {
        var engineRoot = AppPaths.FindEngineRoot();
        if (engineRoot is null)
        {
            return new WorkerResult { Ok = false, Error = "Could not find DriverCheck PowerShell engine." };
        }

        if (!TryBuildRemediationArguments(Path.Combine(engineRoot, "Analyze-LatestCrash.ps1"), req, out var args, out var desc))
        {
            return new WorkerResult { Ok = false, Error = $"Unknown or unsupported action '{req.ActionId}'." };
        }

        onProgress?.Invoke(new ProgressEvent { Stage = 1, Total = 2, Label = $"Applying: {desc.Title}..." });

        var (exitCode, stdout, stderr, cancelled) = await ExecuteProcessAsync(
            ResolvePowerShellExe(),
            args,
            engineRoot,
            userCtx,
            onProgress,
            ct).ConfigureAwait(false);

        if (cancelled)
        {
            return new WorkerResult { Ok = false, Cancelled = true, Error = "Action cancelled." };
        }

        var combinedOut = string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout}\n{stderr}".Trim();
        var ok = exitCode == 0 && !combinedOut.Contains("[ERROR]", StringComparison.OrdinalIgnoreCase);

        return new WorkerResult
        {
            Ok = ok,
            Error = ok ? null : (string.IsNullOrWhiteSpace(stderr) ? "Action reported an error. Review the output log." : stderr.Trim()),
            Output = combinedOut
        };
    }

    public static async Task<WorkerResult> RestoreBackupAsync(
        string fileName,
        UserContextInfo userCtx,
        Action<ProgressEvent>? onProgress,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(fileName) ||
            Path.GetFileName(fileName) != fileName ||
            !fileName.StartsWith("Remediation-Backup-", StringComparison.OrdinalIgnoreCase) ||
            !fileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
        {
            return new WorkerResult { Ok = false, Error = "Invalid backup file name." };
        }

        var backupPath = Path.Combine(AppPaths.GetBackupsDir(userCtx.AppDataRoot), fileName);
        if (!File.Exists(backupPath))
        {
            return new WorkerResult { Ok = false, Error = $"Backup file not found: {fileName}" };
        }

        var engineRoot = AppPaths.FindEngineRoot();
        if (engineRoot is null)
        {
            return new WorkerResult { Ok = false, Error = "Could not find DriverCheck PowerShell modules." };
        }

        var remModule = Path.Combine(engineRoot, "scripts", "modules", "DcRemediation.psm1");
        onProgress?.Invoke(new ProgressEvent { Stage = 1, Total = 2, Label = $"Restoring backup {fileName}..." });

        var escapedMod = remModule.Replace("'", "''");
        var escapedPath = backupPath.Replace("'", "''");
        var psCommand = $"Import-Module '{escapedMod}' -Force; $ok = Restore-DcRemediationState -BackupFilePath '{escapedPath}' -Confirm:$false; if (-not $ok) {{ exit 1 }}";

        var args = new List<string>
        {
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-Command", psCommand
        };

        var (exitCode, stdout, stderr, cancelled) = await ExecuteProcessAsync(
            ResolvePowerShellExe(),
            args,
            engineRoot,
            userCtx,
            onProgress,
            ct).ConfigureAwait(false);

        if (cancelled)
        {
            return new WorkerResult { Ok = false, Cancelled = true, Error = "Restore cancelled." };
        }

        var combinedOut = string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout}\n{stderr}".Trim();
        return new WorkerResult
        {
            Ok = exitCode == 0,
            Error = exitCode == 0 ? null : "Restore failed. Ensure Administrator permission was granted.",
            Output = combinedOut
        };
    }

    public static string RedactSupportText(string text, string? userProfile = null)
    {
        if (string.IsNullOrEmpty(text)) return text;

        var s = text;
        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            s = s.Replace(userProfile, "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);
        }
        s = Regex.Replace(s, @"[a-zA-Z]:\\Users\\[^\\""<>\r\n]+(?=\\)", "%USERPROFILE%", RegexOptions.IgnoreCase);
        s = Regex.Replace(s, @"[a-zA-Z]:\\Users\\[^\\""<>\r\n\s]+", "%USERPROFILE%", RegexOptions.IgnoreCase);
        s = Regex.Replace(s, @"User:\s*[^\r\n""<>\\]+\\[^\r\n""<>\.]+", "User: [REDACTED]", RegexOptions.IgnoreCase);
        s = Regex.Replace(s, @"\[U:\d+:\d+\]", "[U:1:REDACTED]");
        return s;
    }

    public static async Task<WorkerResult> ExportSupportZipAsync(
        string runId,
        UserContextInfo userCtx,
        Action<ProgressEvent>? onProgress,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(runId) || Path.GetFileName(runId) != runId)
        {
            return new WorkerResult { Ok = false, Error = "Invalid report run ID." };
        }

        var reportDir = Path.Combine(AppPaths.GetReportsDir(userCtx.AppDataRoot), runId);
        var zipPath = Path.Combine(reportDir, "DriverCheck_SupportBundle.zip");
        if (File.Exists(zipPath))
        {
            return new WorkerResult { Ok = true, RunId = runId, ZipPath = zipPath };
        }

        var htmlPath = Path.Combine(reportDir, "CrashReport.html");
        var jsonPath = Path.Combine(reportDir, "CrashReport.json");
        var forensicsPath = Path.Combine(reportDir, "CrashForensics.txt");

        if (File.Exists(htmlPath) || File.Exists(jsonPath))
        {
            onProgress?.Invoke(new ProgressEvent { Stage = 1, Total = 2, Label = "Packaging Support ZIP from saved report..." });

            var tmpZip = zipPath + ".tmp";
            if (File.Exists(tmpZip)) File.Delete(tmpZip);

            using (var fs = new FileStream(tmpZip, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
            {
                async Task AddFileAsync(string sourcePath, string entryName, bool redact = false)
                {
                    if (!File.Exists(sourcePath)) return;
                    var entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                    await using var es = entry.Open();
                    if (redact)
                    {
                        var content = await File.ReadAllTextAsync(sourcePath, Encoding.UTF8, ct).ConfigureAwait(false);
                        var bytes = Encoding.UTF8.GetBytes(RedactSupportText(content, userCtx.UserProfile));
                        await es.WriteAsync(bytes, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        await using var src = File.OpenRead(sourcePath);
                        await src.CopyToAsync(es, ct).ConfigureAwait(false);
                    }
                }

                await AddFileAsync(htmlPath, "CrashReport.html").ConfigureAwait(false);
                await AddFileAsync(forensicsPath, "CrashForensics.txt", redact: true).ConfigureAwait(false);
                await AddFileAsync(jsonPath, "CrashReport.json", redact: true).ConfigureAwait(false);

                if (File.Exists(jsonPath))
                {
                    try
                    {
                        var jsonRaw = await File.ReadAllTextAsync(jsonPath, Encoding.UTF8, ct).ConfigureAwait(false);
                        using var doc = JsonDocument.Parse(jsonRaw);
                        var root = doc.RootElement;

                        if (root.TryGetProperty("DiscordSummary", out var dsEl) && dsEl.ValueKind == JsonValueKind.String)
                        {
                            var summary = dsEl.GetString();
                            if (!string.IsNullOrWhiteSpace(summary))
                            {
                                var entry = archive.CreateEntry("DiscordSummary.txt", CompressionLevel.Optimal);
                                await using var es = entry.Open();
                                var bytes = Encoding.UTF8.GetBytes(RedactSupportText(summary, userCtx.UserProfile));
                                await es.WriteAsync(bytes, ct).ConfigureAwait(false);
                            }
                        }

                        if (root.TryGetProperty("Dumps", out var dumpsEl) && dumpsEl.ValueKind == JsonValueKind.Array)
                        {
                            var seenCdb = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            int cdbCount = 0;
                            foreach (var d in dumpsEl.EnumerateArray())
                            {
                                if (cdbCount >= 6) break;
                                if (d.ValueKind == JsonValueKind.Object &&
                                    d.TryGetProperty("RawAnalysisPath", out var rawEl) &&
                                    rawEl.ValueKind == JsonValueKind.String)
                                {
                                    var cdbPath = rawEl.GetString();
                                    if (!string.IsNullOrWhiteSpace(cdbPath) &&
                                        File.Exists(cdbPath) &&
                                        seenCdb.Add(cdbPath))
                                    {
                                        await AddFileAsync(cdbPath, $"Logs/dump-analysis/{Path.GetFileName(cdbPath)}", redact: true).ConfigureAwait(false);
                                        cdbCount++;
                                    }
                                }
                            }
                        }
                    }
                    catch
                    {
                        // Ignore optional JSON enrichment errors; core report files are already bundled
                    }
                }
            }

            File.Move(tmpZip, zipPath, overwrite: true);
            onProgress?.Invoke(new ProgressEvent { Stage = 2, Total = 2, Label = "Support ZIP ready." });
            return new WorkerResult { Ok = true, RunId = runId, ZipPath = zipPath };
        }

        // Fall back to full scan only if no saved report artifacts exist in this directory
        return await RunScanAsync(
            new ScanRequest { Mode = "latest", ExportZip = true },
            userCtx,
            onProgress,
            ct,
            explicitOutputDir: reportDir).ConfigureAwait(false);
    }

    public static async Task<WorkerResult> InstallWinDbgAsync(
        Action<ProgressEvent>? onProgress,
        CancellationToken ct)
    {
        var args = new List<string>
        {
            "install",
            "--id", "Microsoft.WinDbg",
            "-e",
            "--accept-source-agreements",
            "--accept-package-agreements"
        };

        onProgress?.Invoke(new ProgressEvent { Stage = 1, Total = 2, Label = "Installing Microsoft WinDbg via winget..." });

        var (exitCode, stdout, stderr, cancelled) = await ExecuteProcessAsync(
            "winget.exe",
            args,
            Environment.CurrentDirectory,
            userCtx: null,
            onProgress,
            ct).ConfigureAwait(false);

        if (cancelled)
        {
            return new WorkerResult { Ok = false, Cancelled = true, Error = "WinDbg installation cancelled." };
        }

        var combined = string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout}\n{stderr}".Trim();
        var foundCdb = PrivilegeHelper.FindCdbPath();
        return new WorkerResult
        {
            Ok = exitCode == 0 || foundCdb is not null,
            Error = (exitCode == 0 || foundCdb is not null) ? null : $"winget exited with code {exitCode}.",
            Output = combined
        };
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr, bool Cancelled)> ExecuteProcessAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        string workingDirectory,
        UserContextInfo? userCtx,
        Action<ProgressEvent>? onProgress,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        foreach (var arg in arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        if (userCtx is not null)
        {
            if (!string.IsNullOrWhiteSpace(userCtx.UserProfile))
                psi.Environment["DRIVERCHECK_TARGET_USERPROFILE"] = userCtx.UserProfile;
            if (!string.IsNullOrWhiteSpace(userCtx.LocalAppData))
                psi.Environment["DRIVERCHECK_TARGET_LOCALAPPDATA"] = userCtx.LocalAppData;
            if (!string.IsNullOrWhiteSpace(userCtx.SteamPath))
                psi.Environment["DRIVERCHECK_TARGET_STEAMPATH"] = userCtx.SteamPath;
            if (!string.IsNullOrWhiteSpace(userCtx.AppDataRoot))
                psi.Environment["DRIVERCHECK_APPDATA_DIR"] = userCtx.AppDataRoot;
            psi.Environment["DRIVERCHECK_PROGRESS"] = "1";
        }

        using var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var stdoutSb = new StringBuilder();
        var stderrSb = new StringBuilder();

        proc.Start();

        var outTask = Task.Run(async () =>
        {
            while (!proc.StandardOutput.EndOfStream)
            {
                var line = await proc.StandardOutput.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null) break;
                if (TryParseProgressLine(line, out var prog))
                {
                    onProgress?.Invoke(prog);
                }
                else
                {
                    lock (stdoutSb) { stdoutSb.AppendLine(line); }
                    if (onProgress is not null && !string.IsNullOrWhiteSpace(line) &&
                        (line.Contains("[1/") || line.Contains("[2/") || line.Contains("[3/") || line.Contains("[4/") ||
                         line.Contains("Inspecting") || line.Contains("[OK]") || line.Contains("[SUCCESS]")))
                    {
                        onProgress(new ProgressEvent { Stage = 0, Total = 5, Label = "", Detail = line.Trim() });
                    }
                }
            }
        }, CancellationToken.None);

        var errTask = Task.Run(async () =>
        {
            while (!proc.StandardError.EndOfStream)
            {
                var line = await proc.StandardError.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null) break;
                lock (stderrSb) { stderrSb.AppendLine(line); }
            }
        }, CancellationToken.None);

        using var reg = ct.Register(() =>
        {
            try
            {
                if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            }
            catch { }
        });

        await proc.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
        await Task.WhenAll(outTask, errTask).ConfigureAwait(false);

        return (proc.ExitCode, stdoutSb.ToString(), stderrSb.ToString(), ct.IsCancellationRequested);
    }
}
