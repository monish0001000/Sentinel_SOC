using System.Collections.Concurrent;
using System.Drawing;
using System.Drawing.Imaging;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Sentinel.Agent.Core.Nex;

public static class WindowsAppInventoryCollector
{
    private static readonly ConcurrentDictionary<string, string> IconBase64Cache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] UninstallRoots =
    {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    };

    public static List<InstalledAppRecord> DiscoverInstalledApps(int maxCount = 120)
    {
        var seen = new Dictionary<string, InstalledAppRecord>(StringComparer.OrdinalIgnoreCase);

        if (OperatingSystem.IsWindows())
        {
            foreach (var rootPath in UninstallRoots)
            {
                ScanRegistryUninstallKey(RegistryHive.LocalMachine, rootPath, seen);
            }

            // Scan active interactive user's HKCU uninstall apps (e.g. Chrome/VSCode per-user installs)
            try
            {
                var userSid = ResolveConsoleUserSid();
                if (!string.IsNullOrWhiteSpace(userSid))
                {
                    using var usersHive = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
                    using var userUninstall = usersHive.OpenSubKey($@"{userSid}\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                    if (userUninstall != null)
                        ScanSubkeys(userUninstall, seen);
                }
            }
            catch
            {
                // Ignore user hive access issues
            }

            ScanAppPaths(seen);
            AddBuiltInWindowsApps(seen);
        }

        var result = seen.Values
            .OrderByDescending(a => a.Launchable && !string.IsNullOrEmpty(a.ExecutablePath))
            .ThenBy(a => a.IsSystemApp)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .Take(maxCount)
            .ToList();

        if (OperatingSystem.IsWindows())
        {
            int iconsExtracted = 0;
            foreach (var app in result)
            {
                if (iconsExtracted >= 80) break;
                if (app.Launchable && !string.IsNullOrWhiteSpace(app.ExecutablePath))
                {
                    app.IconBase64 = ExtractPngIconBase64(app.ExecutablePath);
                    if (!string.IsNullOrEmpty(app.IconBase64))
                        iconsExtracted++;
                }
            }
        }

        return result;
    }

    public static string ComputeInventoryHash(IEnumerable<InstalledAppRecord> apps)
    {
        var sb = new StringBuilder();
        foreach (var app in apps.OrderBy(a => a.PackageId, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append(app.PackageId).Append('|')
              .Append(app.Name).Append('|')
              .Append(app.Version).Append('|')
              .Append(app.ExecutablePath).Append('\n');
        }
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private static void ScanAppPaths(Dictionary<string, InstalledAppRecord> seen)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            using var appPaths = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths");
            if (appPaths == null) return;

            foreach (var subName in appPaths.GetSubKeyNames())
            {
                try
                {
                    using var sub = appPaths.OpenSubKey(subName);
                    var rawPath = (sub?.GetValue(null)?.ToString() ?? "").Trim().Trim('"');
                    if (string.IsNullOrWhiteSpace(rawPath) || !rawPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!File.Exists(rawPath)) continue;

                    var pkg = Path.GetFileName(rawPath).ToLowerInvariant();
                    if (seen.Values.Any(v => v.PackageId.Equals(pkg, StringComparison.OrdinalIgnoreCase)))
                        continue;

                    var friendlyName = Path.GetFileNameWithoutExtension(subName);
                    if (!seen.ContainsKey(friendlyName))
                    {
                        seen[friendlyName] = new InstalledAppRecord
                        {
                            PackageId = pkg,
                            Name = friendlyName,
                            Version = string.Empty,
                            Publisher = string.Empty,
                            Category = ClassifyCategory(friendlyName, "", pkg),
                            ExecutablePath = rawPath,
                            InstallLocation = Path.GetDirectoryName(rawPath) ?? string.Empty,
                            Platform = "windows",
                            IsSystemApp = false,
                            Launchable = true
                        };
                    }
                }
                catch
                {
                    // Skip malformed App Paths key
                }
            }
        }
        catch
        {
            // Ignore unreachable App Paths
        }
    }

    private static string ExtractPngIconBase64(string exePath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(exePath))
            return string.Empty;

        if (IconBase64Cache.TryGetValue(exePath, out var cached))
            return cached;

        try
        {
            if (!File.Exists(exePath)) return string.Empty;
            using var icon = Icon.ExtractAssociatedIcon(exePath);
            if (icon == null) return string.Empty;
            using var bmp = new Bitmap(24, 24);
            using (var g = Graphics.FromImage(bmp))
            {
                g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                g.DrawIcon(icon, new Rectangle(0, 0, 24, 24));
            }
            using var ms = new MemoryStream();
            bmp.Save(ms, ImageFormat.Png);
            var b64 = ms.Length <= 4096 ? Convert.ToBase64String(ms.ToArray()) : string.Empty;
            IconBase64Cache[exePath] = b64;
            return b64;
        }
        catch
        {
            IconBase64Cache[exePath] = string.Empty;
            return string.Empty;
        }
    }

    private static void ScanRegistryUninstallKey(RegistryHive hive, string path, Dictionary<string, InstalledAppRecord> seen)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using var uninstall = baseKey.OpenSubKey(path);
            if (uninstall != null)
                ScanSubkeys(uninstall, seen);
        }
        catch
        {
            // Ignore unreachable hive
        }
    }

    private static void ScanSubkeys(RegistryKey parent, Dictionary<string, InstalledAppRecord> seen)
    {
        foreach (var subName in parent.GetSubKeyNames())
        {
            try
            {
                using var sub = parent.OpenSubKey(subName);
                if (sub == null) continue;

                var systemComponent = sub.GetValue("SystemComponent")?.ToString();
                if (systemComponent == "1") continue;

                var displayName = sub.GetValue("DisplayName")?.ToString()?.Trim();
                if (string.IsNullOrWhiteSpace(displayName)) continue;
                if (displayName.StartsWith("KB", StringComparison.OrdinalIgnoreCase) && displayName.Length <= 12) continue;

                var version = sub.GetValue("DisplayVersion")?.ToString()?.Trim() ?? "";
                var publisher = sub.GetValue("Publisher")?.ToString()?.Trim() ?? "";
                var installLoc = (sub.GetValue("InstallLocation")?.ToString() ?? "").Trim().Trim('"');
                var displayIcon = sub.GetValue("DisplayIcon")?.ToString()?.Trim() ?? "";

                var exePath = ExtractExePath(displayIcon, installLoc);
                var pkgId = !string.IsNullOrWhiteSpace(exePath)
                    ? Path.GetFileName(exePath).ToLowerInvariant()
                    : subName.ToLowerInvariant();

                if (!seen.ContainsKey(displayName))
                {
                    seen[displayName] = new InstalledAppRecord
                    {
                        PackageId = pkgId,
                        Name = displayName,
                        Version = version,
                        Publisher = publisher,
                        Category = ClassifyCategory(displayName, publisher, pkgId),
                        ExecutablePath = exePath,
                        InstallLocation = installLoc,
                        Platform = "windows",
                        IsSystemApp = false,
                        Launchable = !string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath)
                    };
                }
            }
            catch
            {
                // Ignore malformed key
            }
        }
    }

    private static void AddBuiltInWindowsApps(Dictionary<string, InstalledAppRecord> seen)
    {
        var builtins = new (string Pkg, string Name, string Exe, string Cat)[]
        {
            ("notepad.exe", "Notepad", Path.Combine(Environment.SystemDirectory, "notepad.exe"), "Productivity"),
            ("calc.exe", "Windows Calculator", Path.Combine(Environment.SystemDirectory, "calc.exe"), "Utility"),
            ("mspaint.exe", "Paint", Path.Combine(Environment.SystemDirectory, "mspaint.exe"), "Productivity"),
            ("cmd.exe", "Command Prompt", Path.Combine(Environment.SystemDirectory, "cmd.exe"), "System Tool"),
            ("powershell.exe", "Windows PowerShell", Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), "System Tool"),
            ("taskmgr.exe", "Task Manager", Path.Combine(Environment.SystemDirectory, "Taskmgr.exe"), "System Tool")
        };

        foreach (var (pkg, name, exe, cat) in builtins)
        {
            if (File.Exists(exe) && !seen.Values.Any(v => v.PackageId.Equals(pkg, StringComparison.OrdinalIgnoreCase)))
            {
                seen[name] = new InstalledAppRecord
                {
                    PackageId = pkg,
                    Name = name,
                    Version = Environment.OSVersion.Version.ToString(),
                    Publisher = "Microsoft Corporation",
                    Category = cat,
                    ExecutablePath = exe,
                    InstallLocation = Path.GetDirectoryName(exe) ?? string.Empty,
                    Platform = "windows",
                    IsSystemApp = true,
                    Launchable = File.Exists(exe)
                };
            }
        }
    }

    public static string? ResolveConsoleUserSid()
    {
        try
        {
            using var explorer = System.Diagnostics.Process.GetProcessesByName("explorer").FirstOrDefault();
            if (explorer == null) return null;
            if (OpenProcessToken(explorer.Handle, 0x0008 /* TOKEN_QUERY */, out var tok))
            {
                try
                {
                    using var wi = new WindowsIdentity(tok);
                    return wi.User?.Value;
                }
                finally
                {
                    CloseHandle(tok);
                }
            }
        }
        catch
        {
            // Fallback below
        }

        try
        {
            using var cur = WindowsIdentity.GetCurrent();
            return cur.IsSystem ? null : cur.User?.Value;
        }
        catch
        {
            return null;
        }
    }

    private static string ExtractExePath(string displayIcon, string installLocation)
    {
        if (!string.IsNullOrWhiteSpace(displayIcon))
        {
            var raw = displayIcon.Split(',')[0].Trim().Trim('"');
            if (raw.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(raw))
                return raw;
        }

        if (!string.IsNullOrWhiteSpace(installLocation) && Directory.Exists(installLocation))
        {
            try
            {
                var firstExe = Directory.EnumerateFiles(installLocation, "*.exe", SearchOption.TopDirectoryOnly)
                    .FirstOrDefault(f => !Path.GetFileName(f).StartsWith("unins", StringComparison.OrdinalIgnoreCase));
                if (!string.IsNullOrEmpty(firstExe))
                    return firstExe;
            }
            catch
            {
                // Ignore protected directory
            }
        }
        return string.Empty;
    }

    private static string ClassifyCategory(string name, string publisher, string pkg)
    {
        var all = $"{name} {publisher} {pkg}".ToLowerInvariant();
        if (all.Contains("chrome") || all.Contains("edge") || all.Contains("firefox") || all.Contains("brave"))
            return "Browser";
        if (all.Contains("code") || all.Contains("studio") || all.Contains("git") || all.Contains("python") || all.Contains("node") || all.Contains("dotnet"))
            return "Developer";
        if (all.Contains("office") || all.Contains("word") || all.Contains("excel") || all.Contains("notepad") || all.Contains("acrobat") || all.Contains("pdf"))
            return "Productivity";
        if (all.Contains("teams") || all.Contains("zoom") || all.Contains("slack") || all.Contains("telegram") || all.Contains("discord"))
            return "Communication";
        if (all.Contains("vlc") || all.Contains("spotify") || all.Contains("media"))
            return "Media";
        if (all.Contains("defender") || all.Contains("sentinel") || all.Contains("vpn") || all.Contains("security"))
            return "Security";
        return "Application";
    }

    [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
