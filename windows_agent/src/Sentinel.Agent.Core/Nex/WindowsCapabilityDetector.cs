using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;

namespace Sentinel.Agent.Core.Nex;

public static class WindowsCapabilityDetector
{
    public static NexCapabilityReport Detect()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new NexCapabilityReport
            {
                Platform = "windows",
                WindowsEdition = "Non-Windows",
                SummaryNote = "Running outside Windows OS."
            };
        }

        string productName = "Windows";
        string editionId = "Unknown";
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            productName = key?.GetValue("ProductName")?.ToString() ?? productName;
            editionId = key?.GetValue("EditionID")?.ToString() ?? editionId;
        }
        catch
        {
            // Ignore registry probe failures
        }

        var editionFamily = editionId switch
        {
            var e when e.Contains("Enterprise", StringComparison.OrdinalIgnoreCase) => "Enterprise",
            var e when e.Contains("Education", StringComparison.OrdinalIgnoreCase) => "Education",
            var e when e.Contains("Pro", StringComparison.OrdinalIgnoreCase) => "Pro",
            _ => "Home"
        };

        bool isElevated = false;
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(id);
            isElevated = id.IsSystem || principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            isElevated = false;
        }

        bool appIdRunning = false;
        bool appIdExists = false;
        try
        {
            var svc = ServiceController.GetServices()
                .FirstOrDefault(s => string.Equals(s.ServiceName, "AppIDSvc", StringComparison.OrdinalIgnoreCase));
            if (svc != null)
            {
                appIdExists = true;
                appIdRunning = svc.Status == ServiceControllerStatus.Running;
                svc.Dispose();
            }
        }
        catch
        {
            // Ignore
        }

        bool appLockerSupported = editionFamily is "Enterprise" or "Education" || (editionFamily == "Pro" && appIdExists);
        bool shellLauncherSupported = editionFamily is "Enterprise" or "Education";

        var note = editionFamily is "Enterprise" or "Education"
            ? $"Full Windows {editionFamily} management (AppLocker={appLockerSupported}, ShellLauncher={shellLauncherSupported}, Registry+ProcessGuard=True)."
            : $"Windows {editionFamily} detected: Registry Policies (DisallowRun/RestrictRun/Settings) + Active Process Guard + Sentinel Workspace supported. AppLocker/ShellLauncher varies by SKU.";

        return new NexCapabilityReport
        {
            Platform = "windows",
            WindowsEdition = $"{productName} [{editionId}]",
            EditionFamily = editionFamily,
            IsElevatedService = isElevated,
            AppLockerSupported = appLockerSupported,
            AppIdSvcRunning = appIdRunning,
            ShellLauncherSupported = shellLauncherSupported,
            RegistryPoliciesSupported = true,
            ProcessGuardSupported = true,
            SummaryNote = note
        };
    }
}
