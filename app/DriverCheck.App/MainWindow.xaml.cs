using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using DriverCheck.App.Models;
using DriverCheck.App.Services;
using Microsoft.Web.WebView2.Core;

namespace DriverCheck.App;

public partial class MainWindow : Window
{
    private const string VirtualHost = "app.drivercheck.local";
    private const int DwmwaUseImmersiveDarkMode = 20;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private CancellationTokenSource? _activeScanCts;
    private readonly UserContextInfo _userContext;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public MainWindow()
    {
        InitializeComponent();
        _userContext = PrivilegeHelper.CaptureUserContext();
        SourceInitialized += (_, _) => ApplyDarkTitleBar();
        Loaded += MainWindow_Loaded;
    }

    private void ApplyDarkTitleBar()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd != IntPtr.Zero)
            {
                int enabled = 1;
                DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref enabled, sizeof(int));
            }
        }
        catch { }
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            var uiDir = AppPaths.ExtractEmbeddedUiAssets();
            var userDataDir = AppPaths.GetWebView2UserDataDir();
            var env = await CoreWebView2Environment.CreateAsync(userDataFolder: userDataDir);
            await WebView.EnsureCoreWebView2Async(env);

            var core = WebView.CoreWebView2;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.AreBrowserAcceleratorKeysEnabled = false;
#if !DEBUG
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
#endif
            core.SetVirtualHostNameToFolderMapping(
                VirtualHost,
                uiDir,
                CoreWebView2HostResourceAccessKind.Allow);

            core.WebMessageReceived += Core_WebMessageReceived;
            core.NavigationCompleted += (_, args) =>
            {
                if (args.IsSuccess)
                {
                    LoadingPanel.Visibility = Visibility.Collapsed;
                    WebView.Visibility = Visibility.Visible;
                }
            };

            core.Navigate($"https://{VirtualHost}/index.html");
        }
        catch (WebView2RuntimeNotFoundException)
        {
            LoadingPanel.Visibility = Visibility.Collapsed;
            MissingRuntimePanel.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            LoadingStatusText.Text = $"Failed to initialize UI: {ex.Message}";
        }
    }

    private void DownloadWebView2_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "https://developer.microsoft.com/en-us/microsoft-edge/webview2/",
                UseShellExecute = true
            });
        }
        catch { }
    }

    private async void Core_WebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        UiRequest? req = null;
        try
        {
            req = JsonSerializer.Deserialize<UiRequest>(e.WebMessageAsJson, JsonOpts);
        }
        catch
        {
            return;
        }

        if (req is null) return;

        try
        {
            var response = await HandleRequestAsync(req);
            SendToUi(response);
        }
        catch (Exception ex)
        {
            SendToUi(new UiResponse
            {
                Id = req.Id,
                Ok = false,
                Error = ex.Message
            });
        }
    }

    private async Task<UiResponse> HandleRequestAsync(UiRequest req)
    {
        switch (req.Command.ToLowerInvariant())
        {
            case "get_status":
                return new UiResponse
                {
                    Id = req.Id,
                    Ok = true,
                    Data = await Task.Run(() => PrivilegeHelper.ProbeEnvironment())
                };

            case "run_scan":
            {
                var scanReq = req.Payload.HasValue
                    ? JsonSerializer.Deserialize<ScanRequest>(req.Payload.Value.GetRawText(), JsonOpts) ?? new ScanRequest()
                    : new ScanRequest();

                _activeScanCts?.Cancel();
                _activeScanCts = new CancellationTokenSource();
                var ct = _activeScanCts.Token;

                var runId = DateTime.Now.ToString("yyyyMMdd_HHmmss") + "_" + Guid.NewGuid().ToString("N")[..6];
                var outputDir = Path.Combine(AppPaths.GetReportsDir(_userContext.AppDataRoot), runId);

                WorkerResult res;
                if (scanReq.Elevate && !PrivilegeHelper.IsCurrentProcessElevated())
                {
                    var job = new WorkerJob
                    {
                        JobId = "scan_" + runId,
                        Kind = "scan",
                        Scan = scanReq,
                        OutputDir = outputDir,
                        UserContext = _userContext
                    };
                    res = await PrivilegeHelper.RunElevatedWorkerAsync(job, EmitProgressToUi, ct);
                }
                else
                {
                    res = await EngineRunner.RunScanAsync(scanReq, _userContext, EmitProgressToUi, ct, outputDir);
                }

                if (!res.Ok)
                {
                    return new UiResponse
                    {
                        Id = req.Id,
                        Ok = false,
                        Cancelled = res.Cancelled,
                        Error = res.Error ?? "Diagnostic scan failed."
                    };
                }

                var reportElement = await ReadReportJsonElementAsync(res.ReportJsonPath!);
                return new UiResponse
                {
                    Id = req.Id,
                    Ok = true,
                    Data = new
                    {
                        runId,
                        report = reportElement,
                        htmlPath = res.HtmlReportPath,
                        zipPath = res.ZipPath,
                        status = PrivilegeHelper.ProbeEnvironment()
                    }
                };
            }

            case "cancel_scan":
                _activeScanCts?.Cancel();
                return new UiResponse { Id = req.Id, Ok = true };

            case "load_report":
            {
                var runId = GetPayloadString(req.Payload, "runId");
                if (string.IsNullOrWhiteSpace(runId) || Path.GetFileName(runId) != runId)
                    return new UiResponse { Id = req.Id, Ok = false, Error = "Invalid report run ID." };

                var dir = Path.Combine(AppPaths.GetReportsDir(_userContext.AppDataRoot), runId);
                var jsonPath = Path.Combine(dir, "CrashReport.json");
                if (!File.Exists(jsonPath))
                    return new UiResponse { Id = req.Id, Ok = false, Error = "Report file no longer exists." };

                var reportElement = await ReadReportJsonElementAsync(jsonPath);
                var htmlPath = Path.Combine(dir, "CrashReport.html");
                return new UiResponse
                {
                    Id = req.Id,
                    Ok = true,
                    Data = new
                    {
                        runId,
                        report = reportElement,
                        htmlPath = File.Exists(htmlPath) ? htmlPath : null
                    }
                };
            }

            case "run_fix":
            {
                var remReq = req.Payload.HasValue
                    ? JsonSerializer.Deserialize<RemediationRequest>(req.Payload.Value.GetRawText(), JsonOpts) ?? new RemediationRequest()
                    : new RemediationRequest();

                if (!ActionCatalog.TryGet(remReq.ActionId, out var desc))
                    return new UiResponse { Id = req.Id, Ok = false, Error = "Unknown fix action." };

                WorkerResult res;
                if (desc.RequiresAdmin && !PrivilegeHelper.IsCurrentProcessElevated())
                {
                    var job = new WorkerJob
                    {
                        JobId = "fix_" + Guid.NewGuid().ToString("N")[..8],
                        Kind = "remediate",
                        Remediation = remReq,
                        UserContext = _userContext
                    };
                    res = await PrivilegeHelper.RunElevatedWorkerAsync(job, EmitProgressToUi, CancellationToken.None);
                }
                else
                {
                    res = await EngineRunner.RunRemediationAsync(remReq, _userContext, EmitProgressToUi, CancellationToken.None);
                }

                return new UiResponse
                {
                    Id = req.Id,
                    Ok = res.Ok,
                    Cancelled = res.Cancelled,
                    Error = res.Error,
                    Data = new
                    {
                        output = res.Output,
                        status = PrivilegeHelper.ProbeEnvironment()
                    }
                };
            }

            case "restore_backup":
            {
                var fileName = GetPayloadString(req.Payload, "fileName") ?? "";
                WorkerResult res;
                if (!PrivilegeHelper.IsCurrentProcessElevated())
                {
                    var job = new WorkerJob
                    {
                        JobId = "restore_" + Guid.NewGuid().ToString("N")[..8],
                        Kind = "restore_backup",
                        RestoreFileName = fileName,
                        UserContext = _userContext
                    };
                    res = await PrivilegeHelper.RunElevatedWorkerAsync(job, EmitProgressToUi, CancellationToken.None);
                }
                else
                {
                    res = await EngineRunner.RestoreBackupAsync(fileName, _userContext, EmitProgressToUi, CancellationToken.None);
                }

                return new UiResponse
                {
                    Id = req.Id,
                    Ok = res.Ok,
                    Cancelled = res.Cancelled,
                    Error = res.Error,
                    Data = new
                    {
                        output = res.Output,
                        status = PrivilegeHelper.ProbeEnvironment()
                    }
                };
            }

            case "export_zip":
            {
                var runId = GetPayloadString(req.Payload, "runId") ?? "";
                var res = await EngineRunner.ExportSupportZipAsync(runId, _userContext, EmitProgressToUi, CancellationToken.None);
                if (res.Ok && !string.IsNullOrWhiteSpace(res.ZipPath) && File.Exists(res.ZipPath))
                {
                    Process.Start("explorer.exe", $"/select,\"{res.ZipPath}\"");
                }
                return new UiResponse
                {
                    Id = req.Id,
                    Ok = res.Ok,
                    Error = res.Error,
                    Data = new { zipPath = res.ZipPath }
                };
            }

            case "open_html_report":
            {
                var runId = GetPayloadString(req.Payload, "runId") ?? "";
                if (string.IsNullOrWhiteSpace(runId) || Path.GetFileName(runId) != runId)
                    return new UiResponse { Id = req.Id, Ok = false, Error = "Invalid report run ID." };

                var htmlPath = Path.Combine(AppPaths.GetReportsDir(_userContext.AppDataRoot), runId, "CrashReport.html");
                if (!File.Exists(htmlPath))
                    return new UiResponse { Id = req.Id, Ok = false, Error = "HTML report file not found." };

                Process.Start(new ProcessStartInfo { FileName = htmlPath, UseShellExecute = true });
                return new UiResponse { Id = req.Id, Ok = true };
            }

            case "open_folder":
            {
                var kind = GetPayloadString(req.Payload, "kind") ?? "appdata";
                var targetDir = kind.ToLowerInvariant() switch
                {
                    "reports" => AppPaths.GetReportsDir(_userContext.AppDataRoot),
                    "backups" => AppPaths.GetBackupsDir(_userContext.AppDataRoot),
                    _ => AppPaths.GetAppDataRoot(_userContext.AppDataRoot)
                };
                Process.Start(new ProcessStartInfo { FileName = targetDir, UseShellExecute = true });
                return new UiResponse { Id = req.Id, Ok = true };
            }

            case "copy_text":
            {
                var text = GetPayloadString(req.Payload, "text") ?? "";
                Clipboard.SetText(text);
                return new UiResponse { Id = req.Id, Ok = true };
            }

            case "install_windbg":
            {
                var res = await EngineRunner.InstallWinDbgAsync(EmitProgressToUi, CancellationToken.None);
                return new UiResponse
                {
                    Id = req.Id,
                    Ok = res.Ok,
                    Error = res.Error,
                    Data = new
                    {
                        output = res.Output,
                        status = PrivilegeHelper.ProbeEnvironment()
                    }
                };
            }

            case "launch_system_tool":
            {
                var toolId = GetPayloadString(req.Payload, "toolId") ?? "";
                if (!ActionCatalog.SystemTools.TryGetValue(toolId, out var tool))
                    return new UiResponse { Id = req.Id, Ok = false, Error = "Unknown system tool." };

                Process.Start(new ProcessStartInfo
                {
                    FileName = tool.FileName,
                    Arguments = tool.Arguments,
                    UseShellExecute = true
                });
                return new UiResponse { Id = req.Id, Ok = true };
            }

            default:
                return new UiResponse { Id = req.Id, Ok = false, Error = $"Unknown command '{req.Command}'." };
        }
    }

    private static string? GetPayloadString(JsonElement? payload, string prop)
    {
        if (!payload.HasValue || payload.Value.ValueKind != JsonValueKind.Object) return null;
        return payload.Value.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;
    }

    private static async Task<JsonElement> ReadReportJsonElementAsync(string jsonPath)
    {
        var text = await File.ReadAllTextAsync(jsonPath);
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.Clone();
    }

    private void EmitProgressToUi(ProgressEvent ev)
    {
        Dispatcher.InvokeAsync(() =>
        {
            SendToUi(new UiResponse
            {
                Type = "progress",
                Ok = true,
                Data = ev
            });
        });
    }

    private void SendToUi(UiResponse resp)
    {
        if (WebView?.CoreWebView2 is null) return;
        var json = JsonSerializer.Serialize(resp);
        WebView.CoreWebView2.PostWebMessageAsJson(json);
    }
}
