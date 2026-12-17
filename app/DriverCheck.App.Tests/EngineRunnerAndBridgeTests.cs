using System.IO;
using System.IO.Compression;
using DriverCheck.App.Models;
using DriverCheck.App.Services;
using Xunit;

namespace DriverCheck.App.Tests;

public class EngineRunnerAndBridgeTests
{
    [Fact]
    public void TryParseProgressLine_ParsesValidMarkerAndIgnoresNormalText()
    {
        Assert.False(EngineRunner.TryParseProgressLine(null, out _));
        Assert.False(EngineRunner.TryParseProgressLine("Normal log line", out _));
        Assert.False(EngineRunner.TryParseProgressLine("@@DC_PROGRESS@@{not-json", out _));

        bool ok = EngineRunner.TryParseProgressLine(
            "@@DC_PROGRESS@@{\"stage\":2,\"total\":5,\"label\":\"Inspecting game logs...\"}",
            out var ev);

        Assert.True(ok);
        Assert.Equal(2, ev.Stage);
        Assert.Equal(5, ev.Total);
        Assert.Equal("Inspecting game logs...", ev.Label);
    }

    [Fact]
    public void ActionCatalog_EnforcesAllowList()
    {
        Assert.True(ActionCatalog.TryGet("clean_shader_cache", out var desc));
        Assert.False(desc.RequiresAdmin);

        Assert.True(ActionCatalog.TryGet("repair_pcie_aspm", out var adminDesc));
        Assert.True(adminDesc.RequiresAdmin);

        Assert.False(ActionCatalog.TryGet("clean_shader_cache; calc.exe", out _));
        Assert.False(ActionCatalog.TryGet("", out _));
    }

    [Fact]
    public void TryBuildRemediationArguments_MapsSafely()
    {
        bool ok = EngineRunner.TryBuildRemediationArguments(
            @"C:\DriverCheck\Analyze-LatestCrash.ps1",
            new RemediationRequest { ActionId = "repair_gpu_sleep", DisableUlps = true },
            out var args,
            out _);

        Assert.True(ok);
        Assert.Contains("-RepairGpuSleep", args);
        Assert.Contains("-DisableUlps", args);

        bool bad = EngineRunner.TryBuildRemediationArguments(
            @"C:\DriverCheck\Analyze-LatestCrash.ps1",
            new RemediationRequest { ActionId = "evil_action" },
            out _,
            out _);
        Assert.False(bad);
    }

    [Fact]
    public void BuildScanArguments_ConfiguresHistoryAndZipFlags()
    {
        var args = EngineRunner.BuildScanArguments(
            @"C:\DriverCheck\Analyze-LatestCrash.ps1",
            new ScanRequest { Mode = "history", ExportZip = true },
            @"C:\Out");

        Assert.Contains("-AllIncidents", args);
        Assert.Contains("-ExportZip", args);
        Assert.Contains("-EmitProgress", args);
        Assert.Contains(@"C:\Out", args);
    }

    [Fact]
    public void ExtractEmbeddedUiAssets_WritesHtmlCssJsToTempAppData()
    {
        var tmpRoot = Path.Combine(Path.GetTempPath(), "dc_test_" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            var uiDir = AppPaths.ExtractEmbeddedUiAssets(tmpRoot);
            Assert.True(File.Exists(Path.Combine(uiDir, "index.html")));
            Assert.True(File.Exists(Path.Combine(uiDir, "app.css")));
            Assert.True(File.Exists(Path.Combine(uiDir, "app.js")));
        }
        finally
        {
            if (Directory.Exists(tmpRoot)) Directory.Delete(tmpRoot, recursive: true);
        }
    }

    [Fact]
    public async Task ExportSupportZipAsync_BuildsRedactedZipInstantlyFromSavedReport()
    {
        var tmpRoot = Path.Combine(Path.GetTempPath(), "dc_zip_test_" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            var runId = "20261210_testrun";
            var reportDir = Path.Combine(AppPaths.GetReportsDir(tmpRoot), runId);
            Directory.CreateDirectory(reportDir);

            var fakeUserProfile = @"C:\Users\TestGamer";
            var cdbPath = Path.Combine(tmpRoot, "crash1.cdb.txt");
            await File.WriteAllTextAsync(cdbPath, $"Dump path: {fakeUserProfile}\\AppData\\Local\\Temp\\crash.dmp [U:1:12345678]");

            await File.WriteAllTextAsync(Path.Combine(reportDir, "CrashReport.html"), "<html><body>Report</body></html>");
            await File.WriteAllTextAsync(Path.Combine(reportDir, "CrashForensics.txt"), $"Log in {fakeUserProfile}\\Logs");
            var reportJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                DiscordSummary = "Summary text",
                Dumps = new[] { new { RawAnalysisPath = cdbPath } }
            });
            await File.WriteAllTextAsync(Path.Combine(reportDir, "CrashReport.json"), reportJson);

            var userCtx = new UserContextInfo
            {
                UserProfile = fakeUserProfile,
                LocalAppData = Path.Combine(fakeUserProfile, "AppData", "Local"),
                AppDataRoot = tmpRoot
            };

            var res = await EngineRunner.ExportSupportZipAsync(runId, userCtx, null, CancellationToken.None);

            Assert.True(res.Ok);
            Assert.NotNull(res.ZipPath);
            Assert.True(File.Exists(res.ZipPath));

            using var archive = ZipFile.OpenRead(res.ZipPath!);
            Assert.NotNull(archive.GetEntry("CrashReport.html"));
            Assert.NotNull(archive.GetEntry("CrashReport.json"));
            Assert.NotNull(archive.GetEntry("CrashForensics.txt"));
            Assert.NotNull(archive.GetEntry("DiscordSummary.txt"));
            var cdbEntry = archive.GetEntry("Logs/dump-analysis/crash1.cdb.txt");
            Assert.NotNull(cdbEntry);

            using var sr = new StreamReader(cdbEntry!.Open());
            var cdbContent = await sr.ReadToEndAsync();
            Assert.DoesNotContain("TestGamer", cdbContent);
            Assert.DoesNotContain("12345678", cdbContent);
            Assert.Contains("%USERPROFILE%", cdbContent);
            Assert.Contains("[U:1:REDACTED]", cdbContent);
        }
        finally
        {
            if (Directory.Exists(tmpRoot)) Directory.Delete(tmpRoot, recursive: true);
        }
    }
}
