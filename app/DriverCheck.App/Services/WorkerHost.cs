using System.IO;
using System.Text.Json;
using DriverCheck.App.Models;

namespace DriverCheck.App.Services;

public static class WorkerHost
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    public static async Task<int> RunAsync(string jobPath)
    {
        if (string.IsNullOrWhiteSpace(jobPath) || !File.Exists(jobPath))
        {
            return 2;
        }

        WorkerJob? job = null;
        try
        {
            var json = await File.ReadAllTextAsync(jobPath);
            job = JsonSerializer.Deserialize<WorkerJob>(json, JsonOpts);
        }
        catch
        {
            return 3;
        }

        if (job is null) return 3;

        var progressLock = new object();
        void EmitProgress(ProgressEvent ev)
        {
            if (string.IsNullOrWhiteSpace(job.ProgressFile)) return;
            try
            {
                var line = JsonSerializer.Serialize(ev) + Environment.NewLine;
                lock (progressLock)
                {
                    File.AppendAllText(job.ProgressFile, line);
                }
            }
            catch { }
        }

        WorkerResult result;
        try
        {
            using var cts = new CancellationTokenSource();
            result = job.Kind.ToLowerInvariant() switch
            {
                "scan" => await EngineRunner.RunScanAsync(
                    job.Scan ?? new ScanRequest(),
                    job.UserContext,
                    EmitProgress,
                    cts.Token,
                    job.OutputDir),

                "remediate" => await EngineRunner.RunRemediationAsync(
                    job.Remediation ?? new RemediationRequest(),
                    job.UserContext,
                    EmitProgress,
                    cts.Token),

                "restore_backup" => await EngineRunner.RestoreBackupAsync(
                    job.RestoreFileName ?? "",
                    job.UserContext,
                    EmitProgress,
                    cts.Token),

                "export_zip" => await EngineRunner.ExportSupportZipAsync(
                    job.RunId ?? "",
                    job.UserContext,
                    EmitProgress,
                    cts.Token),

                _ => new WorkerResult { Ok = false, Error = $"Unsupported worker job kind '{job.Kind}'." }
            };
        }
        catch (Exception ex)
        {
            result = new WorkerResult { Ok = false, Error = ex.Message };
        }

        if (!string.IsNullOrWhiteSpace(job.ResultFile))
        {
            var tmp = job.ResultFile + ".tmp";
            await File.WriteAllTextAsync(tmp, JsonSerializer.Serialize(result, JsonOpts));
            File.Move(tmp, job.ResultFile, overwrite: true);
        }

        return result.Ok ? 0 : 1;
    }
}
