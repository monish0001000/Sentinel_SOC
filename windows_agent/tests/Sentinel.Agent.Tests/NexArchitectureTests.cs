using System.Text.Json;
using Microsoft.Data.Sqlite;
using Sentinel.Agent.Core.Nex;
using Sentinel.Agent.Core.Storage;
using Xunit;

namespace Sentinel.Agent.Tests;

public sealed class NexArchitectureTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_nex_test_{Guid.NewGuid():N}");

    public NexArchitectureTests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void NexPolicyValidator_VerifiesHmacSignature_AntiReplay_And_Rollback()
    {
        var dbPath = Path.Combine(_tempDir, "nex_test.db");
        using var store = new DurableQueueStore(dbPath, 1000, 10 * 1024 * 1024, 1024);

        const string hmacKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var payloadObj = new NexCanonicalPayload
        {
            PolicyId = "pol-kiosk-1",
            PolicyVersion = 2,
            TargetEndpointId = "ep-win-1",
            TargetPlatform = "windows",
            Mode = "protected",
            Nonce = "nonce_abcdef123456",
            IssuedAtIso = DateTimeOffset.UtcNow.ToString("O"),
            ExpiresAtIso = DateTimeOffset.UtcNow.AddHours(1).ToString("O"),
            RecoveryPinSha256 = NexPolicyValidator.ComputeSha256Hex("123456"),
            Apps = new List<NexAppRule>
            {
                new() { PackageId = "notepad.exe", Name = "Notepad", Allowed = true, Visible = true, Blocked = false },
                new() { PackageId = "cmd.exe", Name = "Command Prompt", Allowed = false, Visible = false, Blocked = true }
            }
        };

        var canonical = JsonSerializer.Serialize(payloadObj);
        var sha = NexPolicyValidator.ComputeSha256Hex(canonical);
        var hmac = NexPolicyValidator.ComputeHmacSha256Hex(hmacKey, canonical);

        var dep = new NexDeploymentRecord
        {
            DeploymentId = "dep-1",
            PolicyId = "pol-kiosk-1",
            PolicyVersion = 2,
            TargetEndpointId = "ep-win-1",
            Mode = "protected",
            Nonce = payloadObj.Nonce,
            PayloadSha256 = sha,
            SignatureHmac = hmac,
            CanonicalPayload = canonical,
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1)
        };

        // 1. Valid deployment passes
        var ok = NexPolicyValidator.ValidateDeployment(dep, "ep-win-1", 1, hmacKey, store.HasSeenNexNonce);
        Assert.True(ok.Valid);
        store.RecordNexNonce(dep.Nonce);

        // 2. Replay of exact same nonce is rejected
        var replay = NexPolicyValidator.ValidateDeployment(dep, "ep-win-1", 2, hmacKey, store.HasSeenNexNonce);
        Assert.False(replay.Valid);
        Assert.Contains("Replay", replay.Reason);

        // 3. Tampered canonical payload fails HMAC / SHA check
        var tampered = new NexDeploymentRecord
        {
            DeploymentId = "dep-2",
            PolicyId = dep.PolicyId,
            PolicyVersion = 3,
            TargetEndpointId = "ep-win-1",
            Mode = "normal",
            Nonce = "nonce_fresh_999999",
            PayloadSha256 = sha,
            SignatureHmac = hmac,
            CanonicalPayload = canonical.Replace("protected", "normal"),
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1)
        };
        var tamperedRes = NexPolicyValidator.ValidateDeployment(tampered, "ep-win-1", 2, hmacKey, store.HasSeenNexNonce);
        Assert.False(tamperedRes.Valid);

        // 4. Unapproved downgrade (v1 when v2 is active) is rejected
        var v1Obj = new NexCanonicalPayload
        {
            PolicyId = "pol-kiosk-1",
            PolicyVersion = 1,
            RollbackAuthorized = false,
            TargetEndpointId = "ep-win-1",
            Mode = "normal",
            Nonce = "nonce_downgrade_111"
        };
        var v1Canon = JsonSerializer.Serialize(v1Obj);
        var downgrade = new NexDeploymentRecord
        {
            DeploymentId = "dep-3",
            PolicyId = "pol-kiosk-1",
            PolicyVersion = 1,
            TargetEndpointId = "ep-win-1",
            Mode = "normal",
            Nonce = v1Obj.Nonce,
            PayloadSha256 = NexPolicyValidator.ComputeSha256Hex(v1Canon),
            SignatureHmac = NexPolicyValidator.ComputeHmacSha256Hex(hmacKey, v1Canon),
            CanonicalPayload = v1Canon,
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1)
        };
        var downRes = NexPolicyValidator.ValidateDeployment(downgrade, "ep-win-1", 2, hmacKey, store.HasSeenNexNonce);
        Assert.False(downRes.Valid);
        Assert.Contains("Rollback", downRes.Reason);
    }

    [Fact]
    public void NexScheduleEvaluator_EnforcesWindows_And_OvernightRanges()
    {
        var rule = new NexAppRule
        {
            PackageId = "chrome.exe",
            Allowed = true,
            Blocked = false,
            ScheduleEnabled = true,
            ScheduleDays = new List<int> { (int)DayOfWeek.Monday },
            ScheduleStartHHmm = "09:00",
            ScheduleEndHHmm = "17:00"
        };

        var monNoon = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero); // Monday
        var monNight = new DateTimeOffset(2026, 11, 30, 21, 0, 0, TimeSpan.Zero);
        var tueNoon = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero); // Tuesday

        Assert.True(NexScheduleEvaluator.IsAllowedNow(rule, monNoon));
        Assert.False(NexScheduleEvaluator.IsAllowedNow(rule, monNight));
        Assert.False(NexScheduleEvaluator.IsAllowedNow(rule, tueNoon));

        var blockedRule = new NexAppRule { PackageId = "chrome.exe", Allowed = true, Blocked = true };
        Assert.False(NexScheduleEvaluator.IsAllowedNow(blockedRule, monNoon));
    }

    [Fact]
    public void WindowsCapabilityAndAppInventory_ReturnRealHostMetadata()
    {
        var cap = WindowsCapabilityDetector.Detect();
        Assert.Equal("windows", cap.Platform);
        Assert.False(string.IsNullOrWhiteSpace(cap.WindowsEdition));

        var apps = WindowsAppInventoryCollector.DiscoverInstalledApps(200);
        Assert.NotEmpty(apps);
        Assert.Contains(apps, a => a.Launchable && !string.IsNullOrEmpty(a.IconBase64));
        Assert.Contains(apps, a => a.PackageId == "notepad.exe");

        var hash1 = WindowsAppInventoryCollector.ComputeInventoryHash(apps);
        var hash2 = WindowsAppInventoryCollector.ComputeInventoryHash(apps);
        Assert.Equal(64, hash1.Length);
        Assert.Equal(hash1, hash2);
    }

    [Fact]
    public void WindowsReleaseUpdater_EvaluatesSemverCleanly()
    {
        var manifest = new AgentReleaseManifest { Version = "1.5.0", DownloadUrl = "https://example.com/a.exe", Sha256 = new string('a', 64) };
        var avail = WindowsReleaseUpdater.EvaluateRelease("1.4.0", manifest);
        Assert.Equal("update_available", avail.UpdateState);
        Assert.Equal("1.5.0", avail.AvailableVersion);

        var current = WindowsReleaseUpdater.EvaluateRelease("1.5.0", manifest);
        Assert.Equal("up_to_date", current.UpdateState);
    }

    [Fact]
    public void SafeFirewallManager_AllowsScreenMonitoringLifecycleActions()
    {
        var cfg = new Sentinel.Agent.Core.Models.AgentConfig { EnableRemoteFirewallControl = false };
        var mgr = new Sentinel.Agent.Core.Firewall.SafeFirewallManager(cfg);

        foreach (var action in new[] { "start_screen_monitor", "stop_screen_monitor", "capture_screenshot_now" })
        {
            var policy = new Sentinel.Agent.Core.Models.FirewallPolicy
            {
                PolicyId = $"pol_{action}",
                TargetEndpointId = "ep_win_1",
                Action = action,
                Approved = true,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
                IntervalSeconds = 7
            };
            var (valid, reason) = mgr.ValidatePolicy(policy, "ep_win_1");
            Assert.True(valid, $"Expected {action} to be valid, got: {reason}");
        }
    }

    [Fact]
    public void WindowsScreenMonitorManager_TransitionsStartCaptureStopCleanly()
    {
        var monDir = Path.Combine(_tempDir, "screen_mon_test");
        using var mon = new WindowsScreenMonitorManager(customJobDir: monDir);

        var (idleCaptureOk, _) = mon.RequestCaptureNow();
        Assert.False(idleCaptureOk);

        var (startOk, _) = mon.Start(1, "bot_tok", "12345"); // clamped to min 3s
        Assert.True(startOk);
        Assert.True(mon.State.Active);
        Assert.Equal(3, mon.State.IntervalSeconds);
        Assert.Equal("ready", mon.State.TelegramStatus);
        Assert.False(string.IsNullOrWhiteSpace(mon.State.SessionId));

        var (capOk, _) = mon.RequestCaptureNow();
        Assert.True(capOk);
        Assert.True(File.Exists(Path.Combine(monDir, "capture_now.flag")));

        var (stopOk, _) = mon.Stop();
        Assert.True(stopOk);
        Assert.False(mon.State.Active);
        Assert.Equal("stopped", mon.State.TelegramStatus);
        Assert.True(File.Exists(Path.Combine(monDir, "stop.flag")));
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
