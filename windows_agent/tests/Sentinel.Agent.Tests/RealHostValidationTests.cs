using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Sentinel.Agent.Core.Collectors;
using Sentinel.Agent.Core.Firewall;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Storage;
using Xunit;
using Xunit.Abstractions;

namespace Sentinel.Agent.Tests;

[Collection("FIM")]
public sealed class RealHostValidationTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly string _tempDir;

    public RealHostValidationTests(ITestOutputHelper output)
    {
        _out = output;
        _tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_real_val_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task RealHost_TelemetryAndSocConnectivityProbe()
    {
        var collector = new SystemTelemetryCollector();
        var snap = collector.Collect("real_host_probe", includeConnections: true);

        Assert.False(string.IsNullOrWhiteSpace(snap.Hostname));
        Assert.True(snap.MemoryTotalMb > 0);
        Assert.True(snap.ProcessCount > 10);
        _out.WriteLine($"Hostname={snap.Hostname} | OS={snap.OsVersion} | Procs={snap.ProcessCount} | Firewall={snap.FirewallEnabled} | ActiveConns={snap.ActiveConnections.Count}");

        var probe = await SafeFirewallManager.VerifyIsolationAsync(CancellationToken.None);
        _out.WriteLine($"ConnectivityProbe: SocReachable={probe.SocReachable} | Detail={probe.Detail}");
        Assert.True(probe.SocReachable, $"Expected SOC endpoints reachable on non-isolated host, got: {probe.Detail}");
    }

    [Fact]
    public void RealHost_BrowserHistoryAttribution_SeparatesHistoricalFromUnrelatedProcesses()
    {
        var browser = new BrowserAttributionCollector();
        var events = browser.GetRecentNavigations(86400);
        _out.WriteLine($"Observed {events.Count} real local browser navigation event(s) in last 24h.");

        if (events.Count > 0)
        {
            var sample = events[0];
            _out.WriteLine($"Sample: Browser={sample.BrowserName} | Domain={sample.Domain}");

            // Matching browser process within window -> labeled historical_browser_url (never confirmed_http)
            var (u1, d1, s1) = browser.MatchNavigation(sample.ProcessName, sample.Domain, sample.VisitedAtUtc);
            Assert.Equal(sample.Url, u1);
            Assert.Equal(sample.Domain, d1);
            Assert.Equal("historical_browser_url", s1);

            // Unrelated process (svchost.exe) -> MUST NOT inherit browser URL
            var (u2, d2, s2) = browser.MatchNavigation("svchost.exe", sample.Domain, sample.VisitedAtUtc);
            Assert.Equal("UNKNOWN", u2);
            Assert.Equal(sample.Domain, d2);
            Assert.Equal("domain_only", s2);
        }
        else
        {
            var (u, d, s) = browser.MatchNavigation("chrome.exe", "example.com", DateTimeOffset.UtcNow);
            Assert.Equal("UNKNOWN", u);
            Assert.Equal("example.com", d);
            Assert.Equal("domain_only", s);
        }
    }

    [Fact]
    public void RealHost_FimStress_MultiDirBurstLockedFileAndRestartRecovery()
    {
        var dir1 = Path.Combine(_tempDir, "d1");
        var dir2 = Path.Combine(_tempDir, "d2");
        var dir3 = Path.Combine(_tempDir, "d3");
        Directory.CreateDirectory(dir1);
        Directory.CreateDirectory(dir2);
        Directory.CreateDirectory(dir3);

        for (int i = 0; i < 40; i++)
        {
            File.WriteAllText(Path.Combine(dir1, $"f_{i}.txt"), $"orig_{i}");
        }
        var lockedPath = Path.Combine(dir2, "locked_target.dat");
        File.WriteAllText(lockedPath, "initial_locked_content");

        var dbPath = Path.Combine(_tempDir, "fim_stress.db");
        using (var store1 = new DurableQueueStore(dbPath))
        using (var fim1 = new FileIntegrityMonitor(store1))
        {
            Assert.Empty(fim1.ScanConfiguredDirectories("ep_stress", new[] { dir1, dir2, dir3 }));
            fim1.StartRealtimeWatchers(new[] { dir1, dir2, dir3 });
            Thread.Sleep(250);

            // Simultaneous create, modify, delete, rename, move across 3 directories
            for (int i = 0; i < 25; i++)
            {
                File.WriteAllText(Path.Combine(dir1, $"f_{i}.txt"), $"mod_{i}_{Guid.NewGuid():N}");
            }
            for (int i = 25; i < 35; i++)
            {
                File.Delete(Path.Combine(dir1, $"f_{i}.txt"));
            }
            for (int i = 35; i < 40; i++)
            {
                File.Move(Path.Combine(dir1, $"f_{i}.txt"), Path.Combine(dir3, $"moved_{i}.txt"));
            }
            for (int i = 0; i < 10; i++)
            {
                File.WriteAllText(Path.Combine(dir2, $"new_{i}.ps1"), $"Write-Output {i}");
            }

            // Hold an exclusive lock (FileShare.None) on locked_target.dat while writing to it
            using (var lockStream = new FileStream(lockedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var bytes = System.Text.Encoding.UTF8.GetBytes("modified_while_locked");
                lockStream.Write(bytes, 0, bytes.Length);
                lockStream.Flush();

                var deadline = DateTime.UtcNow.AddSeconds(6);
                while (fim1.BufferedEventCount < 45 && DateTime.UtcNow < deadline)
                    Thread.Sleep(50);

                var alerts = fim1.DrainBufferedEvents("ep_stress");
                Assert.NotEmpty(alerts);
                _out.WriteLine($"FIM Burst Alerts={alerts.Count} | RuleId={alerts[0].RuleId} | DriftCount={fim1.LastSummary?.DriftCount}");

                // Verify locked file was NEVER falsely claimed as verified
                var lockedRecord = fim1.LastSummary?.RecentChanges.FirstOrDefault(c =>
                    c.FilePath.Equals(lockedPath, StringComparison.OrdinalIgnoreCase));
                if (lockedRecord != null)
                {
                    _out.WriteLine($"LockedFileRecord: ChangeType={lockedRecord.ChangeType} | Hash={lockedRecord.CurrentSha256}");
                    Assert.Equal("hash_failed", lockedRecord.ChangeType);
                    Assert.Equal("HASH_FAILED", lockedRecord.CurrentSha256);
                }

                foreach (var al in alerts)
                    store1.Enqueue(QueueItemType.Alert, al.IdempotencyKey, "{}");
            }
        }

        using (var store2 = new DurableQueueStore(dbPath))
        {
            var pending = store2.GetPendingCount();
            _out.WriteLine($"PendingQueueAfterRestart={pending}");
            Assert.True(pending >= 1);
        }
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
