using System.IO;
using System.Reflection;

namespace DriverCheck.App.Services;

public static class AppPaths
{
    public const string AppVersion = "5.0.0";

    public static string GetAppDataRoot(string? overrideRoot = null)
    {
        var root = !string.IsNullOrWhiteSpace(overrideRoot)
            ? overrideRoot
            : Environment.GetEnvironmentVariable("DRIVERCHECK_APPDATA_DIR");

        if (string.IsNullOrWhiteSpace(root))
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(local))
            {
                local = Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? Path.GetTempPath();
            }
            root = Path.Combine(local, "DriverCheck");
        }

        Directory.CreateDirectory(root);
        return root;
    }

    public static string GetReportsDir(string? appDataRoot = null)
    {
        var dir = Path.Combine(GetAppDataRoot(appDataRoot), "Reports");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static string GetBackupsDir(string? appDataRoot = null)
    {
        var dir = Path.Combine(GetAppDataRoot(appDataRoot), "Backups");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static string GetJobsDir(string? appDataRoot = null)
    {
        var dir = Path.Combine(GetAppDataRoot(appDataRoot), "Jobs");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static string GetWebView2UserDataDir(string? appDataRoot = null)
    {
        var dir = Path.Combine(GetAppDataRoot(appDataRoot), "WebView2");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static string GetUiDir(string? appDataRoot = null)
    {
        var dir = Path.Combine(GetAppDataRoot(appDataRoot), "ui", $"v{AppVersion}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static string? FindEngineRoot(string? baseDirOverride = null)
    {
        var baseDir = baseDirOverride ?? AppContext.BaseDirectory;
        var candidates = new List<string>();

        if (!string.IsNullOrWhiteSpace(baseDir))
        {
            candidates.Add(baseDir);
            candidates.Add(Path.Combine(baseDir, "engine"));

            var cur = new DirectoryInfo(baseDir);
            for (int i = 0; i < 6 && cur != null; i++)
            {
                candidates.Add(cur.FullName);
                cur = cur.Parent;
            }
        }

        foreach (var cand in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var entryScript = Path.Combine(cand, "Analyze-LatestCrash.ps1");
                var modScript = Path.Combine(cand, "scripts", "modules", "DriverCheck.psm1");
                if (File.Exists(entryScript) && File.Exists(modScript))
                {
                    return Path.GetFullPath(cand);
                }
            }
            catch
            {
                // Ignore inaccessible probe path
            }
        }

        return null;
    }

    public static string ExtractEmbeddedUiAssets(string? appDataRoot = null)
    {
        var uiDir = GetUiDir(appDataRoot);
        var asm = Assembly.GetExecutingAssembly();
        var files = new[] { "index.html", "app.css", "app.js" };

        foreach (var fileName in files)
        {
            var suffix = $".wwwroot.{fileName}";
            var resName = asm.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));

            if (resName is null)
            {
                // Fallback to physical file beside binary during dev runs if resource missing
                var devFile = Path.Combine(AppContext.BaseDirectory, "wwwroot", fileName);
                if (File.Exists(devFile))
                {
                    File.Copy(devFile, Path.Combine(uiDir, fileName), overwrite: true);
                }
                continue;
            }

            using var stream = asm.GetManifestResourceStream(resName);
            if (stream is null) continue;

            using var ms = new MemoryStream();
            stream.CopyTo(ms);
            var bytes = ms.ToArray();

            var destPath = Path.Combine(uiDir, fileName);
            if (!File.Exists(destPath) || !File.ReadAllBytes(destPath).SequenceEqual(bytes))
            {
                File.WriteAllBytes(destPath, bytes);
            }
        }

        return uiDir;
    }
}
