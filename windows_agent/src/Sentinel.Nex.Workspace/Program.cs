using System.Windows.Forms;

namespace Sentinel.Nex.Workspace;

internal static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        string statePath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SentinelSOC", "nex_workspace", "workspace_state.json");
        string? screenWorkerDir = null;
        string? captureOnceDir = null;
        string? broadcastStatePath = null;

        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--state", StringComparison.OrdinalIgnoreCase))
            {
                statePath = args[i + 1];
            }
            else if (string.Equals(args[i], "--screen-worker", StringComparison.OrdinalIgnoreCase))
            {
                screenWorkerDir = args[i + 1];
            }
            else if (string.Equals(args[i], "--capture-once", StringComparison.OrdinalIgnoreCase))
            {
                captureOnceDir = args[i + 1];
            }
            else if (string.Equals(args[i], "--broadcast", StringComparison.OrdinalIgnoreCase))
            {
                broadcastStatePath = args[i + 1];
            }
        }

        if (!string.IsNullOrWhiteSpace(broadcastStatePath))
        {
            Application.Run(new BroadcastOverlayForm(broadcastStatePath));
            return;
        }

        if (!string.IsNullOrWhiteSpace(captureOnceDir))
        {
            ScreenWorkerRunner.CaptureOnce(captureOnceDir);
            return;
        }

        if (!string.IsNullOrWhiteSpace(screenWorkerDir))
        {
            ScreenWorkerRunner.Run(screenWorkerDir);
            return;
        }

        Application.Run(new WorkspaceForm(statePath));
    }
}
