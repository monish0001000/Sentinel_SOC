using Microsoft.Data.Sqlite;
using Sentinel.Agent.Core.Collectors;
using Sentinel.Agent.Core.Detection;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Storage;
using Xunit;

namespace Sentinel.Agent.Tests;

public sealed class DetectionAndIntelligenceTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_v13_test_{Guid.NewGuid():N}");

    public DetectionAndIntelligenceTests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void DetectionEngine_FlagsLotlParentChild_EncodedCommand_And_C2Port()
    {
        var procs = new List<ProcessNodeSummary>
        {
            new()
            {
                Pid = 4100,
                ParentPid = 2200,
                Name = "powershell.exe",
                ParentName = "winword.exe",
                ExecutablePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                CommandLine = "powershell.exe -EncodedCommand UwB0AGEAcgB0AC0AUwBsAGUAZQBwAA=="
            },
            new()
            {
                Pid = 5200,
                ParentPid = 1000,
                Name = "payload.exe",
                ParentName = "explorer.exe",
                ExecutablePath = Path.Combine(_tempDir, "payload.exe"),
                CommandLine = "payload.exe"
            }
        };

        var conns = new List<NetworkConnectionSummary>
        {
            new()
            {
                Protocol = "TCP",
                LocalAddress = "10.0.0.5",
                LocalPort = 51120,
                RemoteAddress = "203.0.113.77",
                RemotePort = 4444,
                State = "Established",
                ProcessId = 4100,
                ProcessName = "powershell"
            }
        };

        var alerts = DetectionEngine.EvaluateProcessesAndConnections("ep-v13", procs, conns, new[] { _tempDir });
        Assert.Contains(alerts, a => a.RuleId == "LOTL-PARENT-CHILD");
        Assert.Contains(alerts, a => a.RuleId == "NET-C2-PORT-EXFIL");
        Assert.Contains(alerts, a => a.RuleId == "PROC-TEMP-EXEC");
    }

    [Fact]
    public void DetectionEngine_RedactsCommandLineSecrets()
    {
        var sanitized = DetectionEngine.SanitizeCommandLine("curl.exe -H Authorization Bearer=abc123456 --api_key=mysecretvalue https://example.com");
        Assert.DoesNotContain("abc123456", sanitized);
        Assert.DoesNotContain("mysecretvalue", sanitized);
        Assert.Contains("[REDACTED]", sanitized);
    }

    [Fact]
    public void LoginAnomalyDetector_DetectsBruteForce_ThenCompromiseSuccess_And_ExternalRdp()
    {
        var detector = new LoginAnomalyDetector();
        var t0 = DateTimeOffset.UtcNow;

        for (int i = 0; i < 4; i++)
        {
            Assert.Null(detector.RecordLogon("ep-1", 4625, t0.AddSeconds(i * 10), "admin", 3, "198.51.100.25", 100 + i));
        }

        var brute = detector.RecordLogon("ep-1", 4625, t0.AddSeconds(50), "admin", 3, "198.51.100.25", 105);
        Assert.NotNull(brute);
        Assert.Equal("AUTH-BRUTE-FORCE", brute!.RuleId);
        Assert.Equal("high", brute.Severity);

        var compromise = detector.RecordLogon("ep-1", 4624, t0.AddSeconds(90), "admin", 10, "198.51.100.25", 106);
        Assert.NotNull(compromise);
        Assert.Equal("AUTH-BRUTE-SUCCESS", compromise!.RuleId);
        Assert.Equal("critical", compromise.Severity);

        var rdpExternal = detector.RecordLogon("ep-1", 4624, t0.AddMinutes(30), "bob", 10, "203.0.113.9", 200);
        Assert.NotNull(rdpExternal);
        Assert.Equal("AUTH-RDP-EXTERNAL", rdpExternal!.RuleId);
    }

    [Fact]
    public void FileIntegrityMonitor_DetectsCreateModifyAndDelete_WithSummary()
    {
        var dbPath = Path.Combine(_tempDir, "fim_test.db");
        using var store = new DurableQueueStore(dbPath, 1000, 10 * 1024 * 1024, 1024);
        var fimDir = Path.Combine(_tempDir, "watched");
        Directory.CreateDirectory(fimDir);

        var initialFile = Path.Combine(fimDir, "hosts.txt");
        File.WriteAllText(initialFile, "127.0.0.1 localhost");

        var monitor = new FileIntegrityMonitor(store);
        var first = monitor.ScanConfiguredDirectories("ep-fim", new[] { fimDir });
        Assert.Empty(first);
        Assert.NotNull(monitor.LastSummary);
        Assert.Equal(1, monitor.LastSummary!.TrackedFileCount);

        // 1. Modify + 2. Create executable script
        Thread.Sleep(50);
        File.WriteAllText(initialFile, "127.0.0.1 localhost\n203.0.113.5 evil.local");
        var dropped = Path.Combine(fimDir, "persist.ps1");
        File.WriteAllText(dropped, "Write-Host 'test'");

        var second = monitor.ScanConfiguredDirectories("ep-fim", new[] { fimDir });
        Assert.Contains(second, a => a.RuleId == "FIM-HASH-CHANGED");
        Assert.Contains(second, a => a.RuleId == "FIM-FILE-CREATED" && a.Severity == "high");

        // 3. Delete file
        File.Delete(dropped);
        var third = monitor.ScanConfiguredDirectories("ep-fim", new[] { fimDir });
        Assert.Contains(third, a => a.RuleId == "FIM-FILE-DELETED");
        Assert.Equal(3, monitor.LastSummary!.DriftCount);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
