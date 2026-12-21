using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Sentinel.Agent.Core.Collectors;
using Sentinel.Agent.Core.Firebase;
using Sentinel.Agent.Core.Storage;
using Xunit;

namespace Sentinel.Agent.Tests;

[Collection("FIM")]
public sealed class PacketAutomationTests
{
    private static byte[] MakeSyntheticIpv4TcpPacket(int payloadBytes = 1400)
    {
        int totalLen = 40 + payloadBytes;
        var pkt = new byte[totalLen];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[2] = (byte)(totalLen >> 8);
        pkt[3] = (byte)(totalLen & 0xFF);
        pkt[8] = 64;   // TTL
        pkt[9] = 6;    // TCP
        // Src 10.0.0.10 -> Dst 93.184.216.34
        pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 10;
        pkt[16] = 93; pkt[17] = 184; pkt[18] = 216; pkt[19] = 34;
        // SrcPort 51234, DstPort 443
        pkt[20] = 0xC8; pkt[21] = 0x22;
        pkt[22] = 0x01; pkt[23] = 0xBB;
        pkt[32] = 0x50; // Data offset 20 bytes
        pkt[33] = 0x18; // PSH+ACK
        return pkt;
    }

    [Fact]
    public void DecodeIpv4Packet_PreservesRawIpv4Bytes_WithoutFabricatedEthernetHeader()
    {
        using var collector = new PacketCaptureCollector(new BrowserAttributionCollector());
        var ipv4 = MakeSyntheticIpv4TcpPacket(64);
        var rec = collector.DecodeIpv4Packet(ipv4, 1, DateTimeOffset.UtcNow, "Ethernet");

        Assert.NotNull(rec);
        var decodedBytes = Convert.FromBase64String(rec!.RawFrameBase64);
        Assert.Equal(ipv4.Length, decodedBytes.Length);
        Assert.Equal(0x45, decodedBytes[0]); // Raw IPv4, NOT 00:00:00:00:00:00 Ethernet header
        Assert.Equal("10.0.0.10", rec.SrcIp);
        Assert.Equal("93.184.216.34", rec.DstIp);
    }

    [Fact]
    public void AutoPcapngCaptureManager_RotatesAt10MbAndEnforces25MbCap_WithValidLinkType228AndSha256()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_pcap_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var mgr = new AutoPcapngCaptureManager(tempDir);
            mgr.UpdateConfig(new AutoCaptureConfig
            {
                Enabled = true,
                SegmentMaxMb = 1, // Test exact rotation threshold cleanly (clamped 1..25 MB)
                ScheduledExportMinutes = 15,
                MaxLocalStorageMb = 25
            });

            var pkt = MakeSyntheticIpv4TcpPacket(1400); // ~1476 bytes per EPB
            PcapngSegmentRecord? rotated = null;
            for (int i = 0; i < 800; i++)
            {
                var r = mgr.IngestIpv4Packet(pkt, DateTimeOffset.UtcNow.AddMilliseconds(i), "ep-test", "TEST-HOST", 0);
                if (r != null)
                {
                    rotated = r;
                    break;
                }
            }

            Assert.NotNull(rotated);
            Assert.True(rotated!.FileSizeBytes <= 1024L * 1024L, $"Segment {rotated.FileSizeBytes} exceeded 1 MB threshold");
            Assert.True(rotated.FileSizeBytes <= AutoPcapngCaptureManager.HardMaxSegmentBytes);
            Assert.Equal(64, rotated.Sha256.Length);
            Assert.Equal("Pending", rotated.DeliveryStatus);
            Assert.True(File.Exists(rotated.EncryptedFilePath));

            // Verify DPAPI-encrypted file decrypts to valid LINKTYPE_IPV4 (228) PCAPNG matching SHA-256
            var encBytes = File.ReadAllBytes(rotated.EncryptedFilePath);
            var plainPcapng = OperatingSystem.IsWindows()
                ? System.Security.Cryptography.ProtectedData.Unprotect(encBytes, null, System.Security.Cryptography.DataProtectionScope.LocalMachine)
                : encBytes;

            Assert.True(AutoPcapngCaptureManager.ValidatePcapngHeader(plainPcapng));
            Assert.Equal((ushort)228, BinaryPrimitives.ReadUInt16LittleEndian(plainPcapng.AsSpan(36, 2)));
            var actualSha = Convert.ToHexString(SHA256.HashData(plainPcapng)).ToLowerInvariant();
            Assert.Equal(rotated.Sha256, actualSha);

            // Verify 25 MB config clamping (30 MB requested -> clamped to 25 MB)
            mgr.UpdateConfig(new AutoCaptureConfig { Enabled = true, SegmentMaxMb = 30 });
            Assert.Equal(25, mgr.CurrentConfig.SegmentMaxMb);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void AutoPcapngCaptureManager_ScheduledExportAndDuplicatePrevention()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_sched_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var mgr = new AutoPcapngCaptureManager(tempDir);
            var pkt = MakeSyntheticIpv4TcpPacket(100);
            mgr.IngestIpv4Packet(pkt, DateTimeOffset.UtcNow, "ep-test", "TEST-HOST", 0);

            var exp1 = mgr.RotateIfScheduledOrManual("ep-test", "TEST-HOST", 0, force: true);
            Assert.NotNull(exp1);
            // Second immediate rotation with no new packets must NOT create duplicate empty export
            var exp2 = mgr.RotateIfScheduledOrManual("ep-test", "TEST-HOST", 0, force: true);
            Assert.Null(exp2);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void FirebaseQuotaGuard_ProjectBudgetAnd429ExhaustionBackoff()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_quota_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            // Default project-wide budget: 10 endpoints sharing 20,000/day Spark quota -> 1,800/day soft budget
            var defaultGuard = new FirebaseQuotaGuard(Path.Combine(tempDir, "default"));
            var defSnap = defaultGuard.GetSnapshot();
            Assert.Equal(1800, defSnap.SoftDailyLimit);
            Assert.Equal(10, defSnap.EstimatedFleetSize);

            var guard = new FirebaseQuotaGuard(tempDir, softLimit: 500, hardLimit: 1000);
            for (int i = 0; i < 500; i++)
            {
                Assert.True(guard.CanPerformWrite(FirestoreWritePriority.Optional, out _));
                guard.RecordWriteSuccess(FirestoreWritePriority.Optional);
            }

            // Soft limit reached: Optional writes paused, Essential writes still permitted until project 429
            Assert.False(guard.CanPerformWrite(FirestoreWritePriority.Optional, out var reason));
            Assert.False(string.IsNullOrWhiteSpace(reason));
            Assert.True(guard.CanPerformWrite(FirestoreWritePriority.Essential, out _));

            // 429 RESOURCE_EXHAUSTED (project-wide exhaustion): backs off ALL writes into durable local queue
            guard.RecordQuotaExceeded("429 RESOURCE_EXHAUSTED");
            var snap = guard.GetSnapshot();
            Assert.True(snap.CircuitOpen);
            Assert.True(snap.ProjectQuotaExhausted);
            Assert.NotNull(snap.CooldownUntilUtc);
            Assert.False(guard.CanPerformWrite(FirestoreWritePriority.Essential, out var essReason));
            Assert.Contains("durable local queue", essReason);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public async Task ConcurrentFimAndPacketCapture_PreservesAllFimAndPcapngEvidence()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_concurrent_test_{Guid.NewGuid():N}");
        var watchDir = Path.Combine(tempDir, "watched");
        Directory.CreateDirectory(watchDir);
        try
        {
            using var store = new DurableQueueStore(Path.Combine(tempDir, "q.db"));
            using var fim = new FileIntegrityMonitor(store);
            using var pcapMgr = new AutoPcapngCaptureManager(tempDir);
            pcapMgr.UpdateConfig(new AutoCaptureConfig { Enabled = true, SegmentMaxMb = 10, MaxLocalStorageMb = 100 });

            fim.ScanConfiguredDirectories("ep-conc", new[] { watchDir });
            fim.StartRealtimeWatchers(new[] { watchDir });
            await Task.Delay(300);

            var pkt = MakeSyntheticIpv4TcpPacket(500);
            var fimTask = Task.Run(() =>
            {
                for (int i = 0; i < 15; i++)
                {
                    File.WriteAllText(Path.Combine(watchDir, $"drop_{i}.ps1"), $"echo {i}");
                    Thread.Sleep(15);
                }
            });
            var pktTask = Task.Run(() =>
            {
                for (int i = 0; i < 1500; i++)
                {
                    pcapMgr.IngestIpv4Packet(pkt, DateTimeOffset.UtcNow.AddMilliseconds(i), "ep-conc", "CONC-PC", 0);
                }
            });

            await Task.WhenAll(fimTask, pktTask);

            var deadline = DateTime.UtcNow.AddSeconds(6);
            while (fim.BufferedEventCount < 15 && DateTime.UtcNow < deadline)
                await Task.Delay(50);

            var fimAlerts = fim.DrainBufferedEvents("ep-conc");
            Assert.Single(fimAlerts);
            Assert.Equal("FIM-BURST-ACTIVITY", fimAlerts[0].RuleId);
            Assert.True(
                int.TryParse(fimAlerts[0].Evidence.GetValueOrDefault("affectedFileCount"), out var affectedCount) && affectedCount == 15,
                $"Expected affectedFileCount == 15 during concurrent packet capture, got {fimAlerts[0].Evidence.GetValueOrDefault("affectedFileCount")}");

            var exported = pcapMgr.RotateIfScheduledOrManual("ep-conc", "CONC-PC", 0, force: true);
            Assert.NotNull(exported);
            Assert.Equal(1500, exported!.PacketCount);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void AutoPcapngCaptureManager_Real10MbAnd25MbRotation_AndSimultaneousTriggerSafety()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_10_25mb_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var mgr = new AutoPcapngCaptureManager(tempDir);
            mgr.UpdateConfig(new AutoCaptureConfig
            {
                Enabled = true,
                SegmentMaxMb = 10,
                ScheduledExportMinutes = 15,
                MaxLocalStorageMb = 100
            });

            var pkt = MakeSyntheticIpv4TcpPacket(1400); // ~1476B per EPB
            PcapngSegmentRecord? rot10 = null;
            for (int i = 0; i < 8000; i++)
            {
                var r = mgr.IngestIpv4Packet(pkt, DateTimeOffset.UtcNow.AddMilliseconds(i), "ep-10", "HOST-10", 0);
                if (r != null)
                {
                    rot10 = r;
                    break;
                }
            }
            Assert.NotNull(rot10);
            Assert.InRange(rot10!.FileSizeBytes, 9L * 1024 * 1024, 10L * 1024 * 1024);
            Assert.Equal("size_threshold", rot10.RotationReason);

            // Now test 25 MB rotation
            mgr.UpdateConfig(new AutoCaptureConfig
            {
                Enabled = true,
                SegmentMaxMb = 25,
                ScheduledExportMinutes = 15,
                MaxLocalStorageMb = 100
            });

            PcapngSegmentRecord? rot25 = null;
            for (int i = 0; i < 19000; i++)
            {
                var r = mgr.IngestIpv4Packet(pkt, DateTimeOffset.UtcNow.AddMilliseconds(i), "ep-25", "HOST-25", 0);
                if (r != null)
                {
                    rot25 = r;
                    break;
                }
            }
            Assert.NotNull(rot25);
            Assert.InRange(rot25!.FileSizeBytes, 24L * 1024 * 1024, 25L * 1024 * 1024);
            Assert.NotEqual(rot10.CaptureId, rot25.CaptureId);

            // Simultaneous manual/scheduled triggers must never produce duplicate CaptureIds
            mgr.IngestIpv4Packet(pkt, DateTimeOffset.UtcNow, "ep-sim", "HOST-SIM", 0);
            var t1 = Task.Run(() => mgr.RotateIfScheduledOrManual("ep-sim", "HOST-SIM", 0, force: true));
            var t2 = Task.Run(() => mgr.RotateIfScheduledOrManual("ep-sim", "HOST-SIM", 0, force: true));
            Task.WaitAll(t1, t2);
            var nonNull = new[] { t1.Result, t2.Result }.Count(x => x != null);
            Assert.Equal(1, nonNull);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void AutoPcapngCaptureManager_RecoversInterruptedSegmentOnRestart_AndTracksDiskOverflow()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sentinel_recover_test_{Guid.NewGuid():N}");
        var queueDir = Path.Combine(tempDir, "pcapng_queue");
        Directory.CreateDirectory(queueDir);
        try
        {
            // Simulate crash leaving active_segment.pcapng.part on disk
            var shb = AutoPcapngCaptureManager.BuildSectionHeaderBlock();
            var idb = AutoPcapngCaptureManager.BuildInterfaceDescriptionBlock();
            var epb1 = AutoPcapngCaptureManager.BuildEnhancedPacketBlock(MakeSyntheticIpv4TcpPacket(200), DateTimeOffset.UtcNow);
            var epb2 = AutoPcapngCaptureManager.BuildEnhancedPacketBlock(MakeSyntheticIpv4TcpPacket(200), DateTimeOffset.UtcNow);
            var partBytes = shb.Concat(idb).Concat(epb1).Concat(epb2).ToArray();
            File.WriteAllBytes(Path.Combine(queueDir, "active_segment.pcapng.part"), partBytes);
            File.WriteAllText(Path.Combine(queueDir, "active_meta.json"), "{\"EndpointId\":\"ep-crash\",\"EndpointName\":\"CRASH-PC\"}");

            using var mgr = new AutoPcapngCaptureManager(tempDir);
            var queue = mgr.GetQueueSnapshot();
            Assert.Single(queue);
            Assert.Equal("interrupted_recovery", queue[0].RotationReason);
            Assert.Equal(2, queue[0].PacketCount);
            Assert.Equal("ep-crash", queue[0].EndpointId);
            Assert.Equal(partBytes.LongLength, queue[0].FileSizeBytes);

            // Verify disk exhaustion tracking with small 25 MB disk cap and 10 MB segments
            mgr.UpdateConfig(new AutoCaptureConfig
            {
                Enabled = true,
                SegmentMaxMb = 10,
                MaxLocalStorageMb = 25
            });
            var pkt = MakeSyntheticIpv4TcpPacket(1400);
            int rotations = 0;
            for (int i = 0; i < 24000; i++)
            {
                var r = mgr.IngestIpv4Packet(pkt, DateTimeOffset.UtcNow.AddMilliseconds(i), "ep-disk", "DISK-PC", 0);
                if (r != null)
                {
                    rotations++;
                    if (rotations >= 3) break; // 3 x 10 MB > 25 MB cap -> triggers overflow tracking
                }
            }
            Assert.True(mgr.QueueOverflowCount > 0);
            Assert.False(string.IsNullOrWhiteSpace(mgr.LastError));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }
}
