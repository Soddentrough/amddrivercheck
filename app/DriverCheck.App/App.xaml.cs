using System.Windows;
using DriverCheck.App.Services;

namespace DriverCheck.App;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var args = e.Args;
        int workerIdx = Array.FindIndex(args, a => string.Equals(a, "--worker", StringComparison.OrdinalIgnoreCase));
        if (workerIdx >= 0)
        {
            string? jobPath = null;
            int jobFlagIdx = Array.FindIndex(args, a => string.Equals(a, "--job", StringComparison.OrdinalIgnoreCase));
            if (jobFlagIdx >= 0 && jobFlagIdx + 1 < args.Length)
            {
                jobPath = args[jobFlagIdx + 1];
            }

            int exitCode = await WorkerHost.RunAsync(jobPath ?? string.Empty);
            Shutdown(exitCode);
            return;
        }

        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }
}
