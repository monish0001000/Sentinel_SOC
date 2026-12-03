using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace Sentinel.Agent.Core.Nex;

public static class WindowsReleaseUpdater
{
    public static int CompareSemver(string? a, string? b)
    {
        var pa = ParseParts(a);
        var pb = ParseParts(b);
        var len = Math.Max(pa.Length, pb.Length);
        for (int i = 0; i < len; i++)
        {
            var va = i < pa.Length ? pa[i] : 0;
            var vb = i < pb.Length ? pb[i] : 0;
            if (va != vb) return va > vb ? 1 : -1;
        }
        return 0;
    }

    private static int[] ParseParts(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return new[] { 0, 0, 0 };
        var clean = new string(s.Select(c => char.IsDigit(c) || c == '.' ? c : ' ').ToArray()).Trim();
        return clean.Split('.', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => int.TryParse(p.Trim(), out var v) ? v : 0)
            .ToArray();
    }

    public static AgentUpdateStatus EvaluateRelease(string installedVersion, AgentReleaseManifest? manifest)
    {
        if (manifest == null || string.IsNullOrWhiteSpace(manifest.Version))
        {
            return new AgentUpdateStatus
            {
                AvailableVersion = installedVersion,
                UpdateState = "up_to_date",
                LastCheckedAt = DateTimeOffset.UtcNow
            };
        }

        if (CompareSemver(manifest.Version, installedVersion) > 0)
        {
            return new AgentUpdateStatus
            {
                AvailableVersion = manifest.Version,
                UpdateState = "update_available",
                LastCheckedAt = DateTimeOffset.UtcNow
            };
        }

        return new AgentUpdateStatus
        {
            AvailableVersion = manifest.Version,
            UpdateState = "up_to_date",
            LastCheckedAt = DateTimeOffset.UtcNow
        };
    }

    public static void WriteWorkspaceUpdateBanner(
        string dataDir,
        string installedVersion,
        AgentUpdateStatus status,
        AgentReleaseManifest? manifest)
    {
        try
        {
            var dir = Path.Combine(dataDir, "nex_workspace");
            Directory.CreateDirectory(dir);
            var bannerFile = Path.Combine(dir, "update_available.json");
            if (status.UpdateState == "update_available" && manifest != null)
            {
                File.WriteAllText(bannerFile, JsonSerializer.Serialize(new
                {
                    installedVersion,
                    availableVersion = manifest.Version,
                    downloadUrl = manifest.DownloadUrl,
                    sha256 = manifest.Sha256,
                    checkedAtUtc = DateTimeOffset.UtcNow
                }));
            }
            else if (File.Exists(bannerFile))
            {
                File.Delete(bannerFile);
            }
        }
        catch
        {
            // Non-fatal UI notification file
        }
    }

    public static async Task<(bool Ok, string StagedExePath, string Error)> DownloadAndVerifyInstallerAsync(
        HttpClient http,
        string downloadUrl,
        string expectedSha256,
        string targetVersion,
        CancellationToken ct)
    {
        if (!Uri.TryCreate(downloadUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            return (false, string.Empty, "Update download URL must use HTTPS.");

        var cleanExpected = (expectedSha256 ?? string.Empty).Trim().ToLowerInvariant();
        if (cleanExpected.Length != 64)
            return (false, string.Empty, "Missing valid 64-hex SHA-256 checksum for update artifact.");

        var tempDir = Path.Combine(Path.GetTempPath(), "SentinelUpdate");
        Directory.CreateDirectory(tempDir);
        var safeVer = new string((targetVersion ?? "latest").Where(c => char.IsLetterOrDigit(c) || c == '.' || c == '-').ToArray());
        var targetFile = Path.Combine(tempDir, $"SentinelAgentSetup_{safeVer}.exe");

        try
        {
            using var resp = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!resp.IsSuccessStatusCode)
                return (false, string.Empty, $"Download HTTP {(int)resp.StatusCode}");

            await using (var fs = new FileStream(targetFile, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                await resp.Content.CopyToAsync(fs, ct);
            }

            await using var readStream = File.OpenRead(targetFile);
            var digest = await SHA256.HashDataAsync(readStream, ct);
            var actualHex = Convert.ToHexString(digest).ToLowerInvariant();

            if (!string.Equals(actualHex, cleanExpected, StringComparison.OrdinalIgnoreCase))
            {
                TryDelete(targetFile);
                return (false, string.Empty, $"SHA-256 verification failed: expected {cleanExpected[..12]}..., got {actualHex[..12]}...");
            }

            return (true, targetFile, string.Empty);
        }
        catch (Exception ex)
        {
            TryDelete(targetFile);
            return (false, string.Empty, ex.Message);
        }
    }

    public static bool LaunchDetachedSilentUpgrade(string stagedInstallerExePath)
    {
        if (string.IsNullOrWhiteSpace(stagedInstallerExePath) || !File.Exists(stagedInstallerExePath))
            return false;

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c timeout /t 2 /nobreak >nul & \"{stagedInstallerExePath}\" --silent --repair",
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Ignore cleanup failure
        }
    }
}
