using System.Net;
using System.Text;
using Microsoft.Data.Sqlite;
using Sentinel.Agent.Core.Collectors;
using Sentinel.Agent.Core.Storage;
using Xunit;

namespace Sentinel.Agent.Tests;

[Collection("FIM")]
public sealed class EnterpriseUpgradeTests : IDisposable
{
    private readonly string _tempDir;

    public EnterpriseUpgradeTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_ent_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void PacketCaptureCollector_DecodesIpv4TcpHttpPacketAndRawEthernetFrame()
    {
        var browser = new BrowserAttributionCollector();
        using var cap = new PacketCaptureCollector(browser);

        var httpBytes = Encoding.ASCII.GetBytes("GET /watch?v=123 HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n");
        var totalLen = 20 + 20 + httpBytes.Length;
        var ip = new byte[totalLen];

        // IPv4 header
        ip[0] = 0x45;
        ip[2] = (byte)(totalLen >> 8);
        ip[3] = (byte)(totalLen & 0xFF);
        ip[8] = 64; // TTL
        ip[9] = 6;  // TCP
        Buffer.BlockCopy(IPAddress.Parse("192.168.1.50").GetAddressBytes(), 0, ip, 12, 4);
        Buffer.BlockCopy(IPAddress.Parse("142.250.190.46").GetAddressBytes(), 0, ip, 16, 4);

        // TCP header (src 54321 -> dst 80, SYN+ACK+PSH)
        ip[20] = (byte)(54321 >> 8);
        ip[21] = (byte)(54321 & 0xFF);
        ip[22] = 0;
        ip[23] = 80;
        ip[24] = 0; ip[25] = 0; ip[26] = 1; ip[27] = 0; // seq 256
        ip[28] = 0; ip[29] = 0; ip[30] = 2; ip[31] = 0; // ack 512
        ip[32] = 0x50; // data offset 20
        ip[33] = 0x18; // PSH, ACK
        Buffer.BlockCopy(httpBytes, 0, ip, 40, httpBytes.Length);

        var pkt = cap.DecodeIpv4Packet(ip, 42, DateTimeOffset.UtcNow, "Ethernet");
        Assert.NotNull(pkt);
        Assert.Equal("192.168.1.50", pkt!.SrcIp);
        Assert.Equal("142.250.190.46", pkt.DstIp);
        Assert.Equal(54321, pkt.SrcPort);
        Assert.Equal(80, pkt.DstPort);
        Assert.Equal("HTTP", pkt.Protocol);
        Assert.Equal("TCP", pkt.TransportLayer);
        Assert.Contains("PSH", pkt.TcpFlags);
        Assert.Contains("ACK", pkt.TcpFlags);
        Assert.Equal((uint)256, pkt.SeqNum);
        Assert.Equal((uint)512, pkt.AckNum);
        Assert.Equal("http://www.youtube.com/watch?v=123", pkt.BrowserUrl);
        Assert.Equal("www.youtube.com", pkt.BrowserDomain);

        // Raw IPv4 packet must preserve exact IPv4 bytes (LINKTYPE_IPV4 = 228) without fabricated Ethernet header
        var frame = Convert.FromBase64String(pkt.RawFrameBase64);
        Assert.Equal(totalLen, frame.Length);
        Assert.Equal(0x45, frame[0]);
        Assert.Equal(6, frame[9]);
    }

    [Fact]
    public void FileIntegrityMonitor_Handles100SimultaneousChangesWithoutDroppingEvents()
    {
        var watchDir = Path.Combine(_tempDir, "fim_burst");
        Directory.CreateDirectory(watchDir);

        for (int i = 0; i < 100; i++)
        {
            File.WriteAllText(Path.Combine(watchDir, $"doc_{i:D3}.txt"), $"initial_{i}");
        }

        using var store = new DurableQueueStore(Path.Combine(_tempDir, "q.db"));
        using var fim = new FileIntegrityMonitor(store);

        // 1. Initial baseline scan
        var baselineAlerts = fim.ScanConfiguredDirectories("ep_test", new[] { watchDir });
        Assert.Empty(baselineAlerts);

        // 2. Start real-time FileSystemWatcher and modify 100 files simultaneously
        fim.StartRealtimeWatchers(new[] { watchDir });
        Thread.Sleep(250);

        for (int i = 0; i < 100; i++)
        {
            File.WriteAllText(Path.Combine(watchDir, $"doc_{i:D3}.txt"), $"tampered_{i}_{Guid.NewGuid():N}");
        }

        // Wait up to 6s for FileSystemWatcher events to buffer
        var deadline = DateTime.UtcNow.AddSeconds(6);
        while (fim.BufferedEventCount < 100 && DateTime.UtcNow < deadline)
        {
            Thread.Sleep(50);
        }

        var buffered = fim.BufferedEventCount;
        var alerts = fim.DrainBufferedEvents("ep_test");
        Assert.True(buffered >= 100, $"Expected >= 100 buffered events, got {buffered}");
        Assert.Single(alerts);
        Assert.Equal("FIM-BURST-ACTIVITY", alerts[0].RuleId);
        Assert.Equal("100", alerts[0].Evidence["affectedFileCount"]);
        Assert.Equal("100", alerts[0].Evidence["modifiedCount"]);
        Assert.NotNull(fim.LastSummary);
        Assert.Equal(100, fim.LastSummary!.DriftCount);
    }

    [Fact]
    public void BrowserAttributionCollector_NeverAttributesUnrelatedOrEmptyProcess()
    {
        var browser = new BrowserAttributionCollector();
        var (u1, d1, s1) = browser.MatchNavigation(string.Empty, "www.google.com", DateTimeOffset.UtcNow);
        Assert.Equal("UNKNOWN", u1);
        Assert.Equal("www.google.com", d1);
        Assert.Equal("domain_only", s1);

        var (u2, d2, s2) = browser.MatchNavigation("svchost.exe", "www.youtube.com", DateTimeOffset.UtcNow);
        Assert.Equal("UNKNOWN", u2);
        Assert.Equal("www.youtube.com", d2);
        Assert.Equal("domain_only", s2);

        var (u3, d3, s3) = browser.MatchNavigation("curl.exe", string.Empty, DateTimeOffset.UtcNow);
        Assert.Equal("UNKNOWN", u3);
        Assert.Equal(string.Empty, d3);
        Assert.Equal("unavailable", s3);
    }

    [Fact]
    public void FileIntegrityMonitor_MultiDirectoryOperationsAndQueueRecoveryPersistAcrossRestart()
    {
        var dirA = Path.Combine(_tempDir, "dirA");
        var dirB = Path.Combine(_tempDir, "dirB");
        Directory.CreateDirectory(dirA);
        Directory.CreateDirectory(dirB);

        var fMod = Path.Combine(dirA, "config.ini");
        var fDel = Path.Combine(dirA, "old.txt");
        var fRenOld = Path.Combine(dirB, "before.txt");
        var fRenNew = Path.Combine(dirB, "after.txt");
        var fNew = Path.Combine(dirB, "payload.ps1");

        File.WriteAllText(fMod, "v1");
        File.WriteAllText(fDel, "bye");
        File.WriteAllText(fRenOld, "rename_me");

        var dbPath = Path.Combine(_tempDir, "restart_q.db");
        using (var store1 = new DurableQueueStore(dbPath))
        using (var fim1 = new FileIntegrityMonitor(store1))
        {
            Assert.Empty(fim1.ScanConfiguredDirectories("ep_multi", new[] { dirA, dirB }));

            fim1.StartRealtimeWatchers(new[] { dirA, dirB });
            Thread.Sleep(250);

            File.WriteAllText(fMod, "v2_modified");
            File.Delete(fDel);
            File.Move(fRenOld, fRenNew);
            File.WriteAllText(fNew, "Write-Host 'test'");

            var deadline = DateTime.UtcNow.AddSeconds(8);
            while (fim1.BufferedEventCount < 4 && DateTime.UtcNow < deadline)
                Thread.Sleep(50);

            var alerts = fim1.DrainBufferedEvents("ep_multi");
            Assert.True(alerts.Count >= 3, $"Expected >= 3 FIM alerts, got {alerts.Count}");
            foreach (var al in alerts)
            {
                store1.Enqueue(Sentinel.Agent.Core.Models.QueueItemType.Alert, al.IdempotencyKey, "{}");
            }
            Assert.True(store1.GetPendingCount() >= 3);
        }

        // Simulate service restart: reopen SQLite queue and confirm queued FIM alerts survived
        using (var store2 = new DurableQueueStore(dbPath))
        {
            Assert.True(store2.GetPendingCount() >= 3);
            store2.ClearAll();
            Assert.Equal(0, store2.GetPendingCount());
        }
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
