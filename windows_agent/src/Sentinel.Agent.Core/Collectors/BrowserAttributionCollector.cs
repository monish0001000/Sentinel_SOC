using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Collectors;

/// <summary>
/// Legitimately reads recent browser navigation history (Chrome, Edge, Brave, Firefox)
/// from active user profiles via read-only shadow copies so encrypted HTTPS traffic
/// can be accurately correlated with real visited URLs without MITM/decryption.
/// </summary>
public sealed class BrowserAttributionCollector
{
    private readonly ILogger<BrowserAttributionCollector>? _logger;
    private readonly object _lock = new();
    private List<BrowserNavigationEvent> _recentEvents = new();
    private DateTimeOffset _lastRefreshUtc = DateTimeOffset.MinValue;

    public BrowserAttributionCollector(ILogger<BrowserAttributionCollector>? logger = null)
    {
        _logger = logger;
    }

    public List<BrowserNavigationEvent> GetRecentNavigations(int lookbackSeconds = 180)
    {
        lock (_lock)
        {
            var now = DateTimeOffset.UtcNow;
            if ((now - _lastRefreshUtc).TotalSeconds >= 4)
            {
                _recentEvents = CollectFromAllUsers(lookbackSeconds);
                _lastRefreshUtc = now;
            }
            return _recentEvents.ToList();
        }
    }

    private static readonly string[] KnownBrowserProcesses = { "chrome", "msedge", "brave", "firefox", "opera", "vivaldi" };

    public (string Url, string Domain, string Source) MatchNavigation(
        string? processName,
        string? knownDomain,
        DateTimeOffset packetTime)
    {
        var proc = (processName ?? string.Empty).ToLowerInvariant();
        var domain = (knownDomain ?? string.Empty).ToLowerInvariant();
        var isBrowserProc = !string.IsNullOrWhiteSpace(proc) &&
            KnownBrowserProcesses.Any(b => proc.Contains(b, StringComparison.OrdinalIgnoreCase));

        // Never treat unrelated or unattributed processes as browser history matches
        if (!isBrowserProc || string.IsNullOrWhiteSpace(domain))
        {
            return !string.IsNullOrWhiteSpace(domain)
                ? ("UNKNOWN", domain, "domain_only")
                : ("UNKNOWN", string.Empty, "unavailable");
        }

        var events = GetRecentNavigations(180);
        if (events.Count == 0)
        {
            return ("UNKNOWN", domain, "domain_only");
        }

        // Exact browser process + domain match within +/- 30s (clearly labeled as historical_browser_url)
        var match = events.FirstOrDefault(e =>
            (proc.Contains(e.ProcessName, StringComparison.OrdinalIgnoreCase) || e.ProcessName.Contains(proc, StringComparison.OrdinalIgnoreCase)) &&
            (e.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
             domain.EndsWith("." + e.Domain, StringComparison.OrdinalIgnoreCase) ||
             e.Domain.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase)) &&
            Math.Abs((packetTime - e.VisitedAtUtc).TotalSeconds) <= 30);

        if (match != null)
            return (match.Url, match.Domain, "historical_browser_url");

        return ("UNKNOWN", domain, "domain_only");
    }

    private List<BrowserNavigationEvent> CollectFromAllUsers(int lookbackSeconds)
    {
        var results = new List<BrowserNavigationEvent>();
        var cutoff = DateTimeOffset.UtcNow.AddSeconds(-lookbackSeconds);

        var userRoots = new List<string>();
        var usersDir = @"C:\Users";
        if (Directory.Exists(usersDir))
        {
            try
            {
                userRoots.AddRange(Directory.GetDirectories(usersDir)
                    .Where(d => !Path.GetFileName(d).Equals("Public", StringComparison.OrdinalIgnoreCase) &&
                                !Path.GetFileName(d).Equals("Default", StringComparison.OrdinalIgnoreCase)));
            }
            catch { /* ignore */ }
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var profile = Directory.GetParent(Directory.GetParent(localAppData)?.FullName ?? string.Empty)?.FullName;
            if (!string.IsNullOrWhiteSpace(profile) && !userRoots.Contains(profile, StringComparer.OrdinalIgnoreCase))
                userRoots.Add(profile);
        }

        foreach (var userDir in userRoots)
        {
            // Chromium-based browsers
            TryReadChromiumHistory(Path.Combine(userDir, @"AppData\Local\Google\Chrome\User Data\Default\History"), "Chrome", "chrome", cutoff, results);
            TryReadChromiumHistory(Path.Combine(userDir, @"AppData\Local\Microsoft\Edge\User Data\Default\History"), "Edge", "msedge", cutoff, results);
            TryReadChromiumHistory(Path.Combine(userDir, @"AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\History"), "Brave", "brave", cutoff, results);

            // Firefox profiles
            var ffProfiles = Path.Combine(userDir, @"AppData\Roaming\Mozilla\Firefox\Profiles");
            if (Directory.Exists(ffProfiles))
            {
                try
                {
                    foreach (var pDir in Directory.GetDirectories(ffProfiles))
                    {
                        TryReadFirefoxHistory(Path.Combine(pDir, "places.sqlite"), cutoff, results);
                    }
                }
                catch { /* ignore */ }
            }
        }

        return results.OrderByDescending(r => r.VisitedAtUtc).Take(200).ToList();
    }

    private void TryReadChromiumHistory(
        string historyPath,
        string browserName,
        string processName,
        DateTimeOffset cutoff,
        List<BrowserNavigationEvent> output)
    {
        if (!File.Exists(historyPath)) return;
        var tempCopy = Path.Combine(Path.GetTempPath(), $"sentinel_hist_{Guid.NewGuid():N}.db");
        try
        {
            File.Copy(historyPath, tempCopy, overwrite: true);
            // Webkit epoch: microseconds since 1601-01-01 UTC
            var webkitCutoff = (cutoff.UtcDateTime - new DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks / 10;

            using var conn = new SqliteConnection($"Data Source={tempCopy};Mode=ReadOnly");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT url, title, last_visit_time
                FROM urls
                WHERE last_visit_time >= $cutoff
                ORDER BY last_visit_time DESC
                LIMIT 40;";
            cmd.Parameters.AddWithValue("$cutoff", webkitCutoff);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var url = reader.IsDBNull(0) ? "" : reader.GetString(0);
                var title = reader.IsDBNull(1) ? "" : reader.GetString(1);
                var webkitMicros = reader.IsDBNull(2) ? 0L : reader.GetInt64(2);
                if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri)) continue;
                if (uri.Scheme != "http" && uri.Scheme != "https") continue;

                var visited = new DateTimeOffset(new DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(webkitMicros * 10), TimeSpan.Zero);
                output.Add(new BrowserNavigationEvent
                {
                    BrowserName = browserName,
                    ProcessName = processName,
                    Url = url,
                    Domain = uri.Host,
                    Title = title,
                    VisitedAtUtc = visited
                });
            }
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Could not read {Browser} history at {Path}", browserName, historyPath);
        }
        finally
        {
            try { if (File.Exists(tempCopy)) File.Delete(tempCopy); } catch { /* ignore */ }
        }
    }

    private void TryReadFirefoxHistory(
        string placesPath,
        DateTimeOffset cutoff,
        List<BrowserNavigationEvent> output)
    {
        if (!File.Exists(placesPath)) return;
        var tempCopy = Path.Combine(Path.GetTempPath(), $"sentinel_ff_{Guid.NewGuid():N}.db");
        try
        {
            File.Copy(placesPath, tempCopy, overwrite: true);
            var unixMicrosCutoff = cutoff.ToUnixTimeMilliseconds() * 1000L;

            using var conn = new SqliteConnection($"Data Source={tempCopy};Mode=ReadOnly");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT url, COALESCE(title, ''), last_visit_date
                FROM moz_places
                WHERE last_visit_date >= $cutoff
                ORDER BY last_visit_date DESC
                LIMIT 40;";
            cmd.Parameters.AddWithValue("$cutoff", unixMicrosCutoff);

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var url = reader.IsDBNull(0) ? "" : reader.GetString(0);
                var title = reader.IsDBNull(1) ? "" : reader.GetString(1);
                var micros = reader.IsDBNull(2) ? 0L : reader.GetInt64(2);
                if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri)) continue;
                if (uri.Scheme != "http" && uri.Scheme != "https") continue;

                var visited = DateTimeOffset.FromUnixTimeMilliseconds(micros / 1000L);
                output.Add(new BrowserNavigationEvent
                {
                    BrowserName = "Firefox",
                    ProcessName = "firefox",
                    Url = url,
                    Domain = uri.Host,
                    Title = title,
                    VisitedAtUtc = visited
                });
            }
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Could not read Firefox history at {Path}", placesPath);
        }
        finally
        {
            try { if (File.Exists(tempCopy)) File.Delete(tempCopy); } catch { /* ignore */ }
        }
    }
}
