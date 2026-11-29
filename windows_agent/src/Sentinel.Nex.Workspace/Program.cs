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

        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--state", StringComparison.OrdinalIgnoreCase))
            {
                statePath = args[i + 1];
            }
        }

        Application.Run(new WorkspaceForm(statePath));
    }
}
