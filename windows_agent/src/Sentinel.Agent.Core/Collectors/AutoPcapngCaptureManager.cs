using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Firebase;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Collectors;

public sealed class AutoCaptureConfig
{
    public bool Enabled { get; set; } = true;
    public int SegmentMaxMb { get; set; } = 10;          // Default 10 MB, max 25 MB
    public int ScheduledExportMinutes { get; set; } = 15; // Scheduled rotation interval
    public int MaxLocalStorageMb { get; set; } = 200;     // Bounded local encrypted disk cache
    public int RetentionHours { get; set; } = 24;
    public string RelayUrl { get; set; } = string.Empty;  // Authenticated server-side Telegram relay URL
}

public sealed class PcapngSegmentRecord
{
    public string CaptureId { get; set; } = string.Empty;
    public long SegmentSeq { get; set; }
    public string EndpointId { get; set; } = string.Empty;
    public string EndpointName { get; set; } = string.Empty;
    public DateTimeOffset StartedAtUtc { get; set; }
    public DateTimeOffset StoppedAtUtc { get; set; }
    public int DurationSec { get; set; }
    public long FileSizeBytes { get; set; }
    public long PacketCount { get; set; }
    public long DroppedCount { get; set; }
    public string ProtocolsSummary { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public string DeliveryStatus { get; set; } = "Pending"; // Pending | Sending | Delivered | Failed
    public string TelegramMessageId { get; set; } = string.Empty;
    public string ErrorMessage { get; set; } = string.Empty;
    public int RetryCount { get; set; }
    public string EncryptedFilePath { get; set; } = string.Empty;
    public string RotationReason { get; set; } = "scheduled"; // size_threshold | scheduled | manual
}

/// <summary>
/// Automatically captures raw IPv4 packets into bounded, rotated LINKTYPE_IPV4 (228)
/// PCAPNG segments, encrypts completed segments locally with DPAPI, computes SHA-256,
/// and delivers them to an authenticated server-side Telegram relay without exposing secrets.
/// </summary>
public sealed class AutoPcapngCaptureManager : IDisposable
{
    public const int LinkTypeIpv4 = 228;
    public const long HardMaxSegmentBytes = 25L * 1024 * 1024; // 25 MB application limit

    private readonly string _queueDir;
    private readonly string _manifestPath;
    private readonly string _activePartPath;
    private readonly string _activeMetaPath;
    private readonly ILogger<AutoPcapngCaptureManager>? _logger;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(90) };
    private readonly object _segLock = new();
    private readonly object _queueLock = new();

    private AutoCaptureConfig _config = new();
    private FileStream? _activeStream;
    private string _activeEndpointId = string.Empty;
    private string _activeEndpointName = string.Empty;
    private DateTimeOffset _activeStartedAt;
    private long _activePacketCount;
    private long _activeDroppedAtStart;
    private long _segmentSeq;
    private readonly HashSet<string> _activeProtocols = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<PcapngSegmentRecord> _queue = new();

    public long QueueOverflowCount { get; private set; }
    public string LastError { get; private set; } = string.Empty;

    private sealed class ActivePartMeta
    {
        public string EndpointId { get; set; } = string.Empty;
        public string EndpointName { get; set; } = string.Empty;
        public DateTimeOffset StartedAtUtc { get; set; }
    }

    public AutoPcapngCaptureManager(string dataDir, ILogger<AutoPcapngCaptureManager>? logger = null)
    {
        _logger = logger;
        _queueDir = Path.Combine(dataDir, "pcapng_queue");
        Directory.CreateDirectory(_queueDir);
        _manifestPath = Path.Combine(_queueDir, "queue_manifest.json");
        _activePartPath = Path.Combine(_queueDir, "active_segment.pcapng.part");
        _activeMetaPath = Path.Combine(_queueDir, "active_meta.json");
        LoadQueue();
        RecoverInterruptedSegmentIfAny();
    }

    public AutoCaptureConfig CurrentConfig
    {
        get { lock (_segLock) return _config; }
    }

    public void UpdateConfig(AutoCaptureConfig cfg)
    {
        lock (_segLock)
        {
            _config = new AutoCaptureConfig
            {
                Enabled = cfg.Enabled,
                SegmentMaxMb = Math.Clamp(cfg.SegmentMaxMb <= 0 ? 10 : cfg.SegmentMaxMb, 1, 25),
                ScheduledExportMinutes = Math.Clamp(cfg.ScheduledExportMinutes <= 0 ? 15 : cfg.ScheduledExportMinutes, 1, 1440),
                MaxLocalStorageMb = Math.Clamp(cfg.MaxLocalStorageMb <= 0 ? 200 : cfg.MaxLocalStorageMb, 25, 2048),
                RetentionHours = Math.Clamp(cfg.RetentionHours <= 0 ? 24 : cfg.RetentionHours, 1, 168),
                RelayUrl = (cfg.RelayUrl ?? string.Empty).Trim()
            };
        }
    }

    public List<PcapngSegmentRecord> GetQueueSnapshot()
    {
        lock (_queueLock)
        {
            return _queue.OrderByDescending(x => x.SegmentSeq).Take(30).ToList();
        }
    }

    public long GetCurrentDiskUsageBytes()
    {
        try
        {
            if (!Directory.Exists(_queueDir)) return 0;
            return Directory.GetFiles(_queueDir, "*.pcapng.enc")
                .Sum(f => new FileInfo(f).Length);
        }
        catch { return 0; }
    }

    /// <summary>
    /// Appends a single real IPv4 packet to the active PCAPNG segment and rotates
    /// automatically before exceeding SegmentMaxMb (default 10 MB, hard cap 25 MB).
    /// </summary>
    public PcapngSegmentRecord? IngestIpv4Packet(
        byte[] ipBytes,
        DateTimeOffset timestampUtc,
        string endpointId,
        string endpointName,
        long totalDroppedCount)
    {
        if (ipBytes.Length < 20) return null;
        var version = (ipBytes[0] >> 4) & 0x0F;
        if (version != 4) return null;

        PcapngSegmentRecord? finalized = null;
        lock (_segLock)
        {
            if (!_config.Enabled) return null;

            long maxBytes = Math.Min(HardMaxSegmentBytes, (long)_config.SegmentMaxMb * 1024 * 1024);
            var epb = BuildEnhancedPacketBlock(ipBytes, timestampUtc);

            if (_activeStream == null)
            {
                StartNewSegmentLocked(timestampUtc, endpointId, endpointName, totalDroppedCount);
            }
            else if (_activeStream.Length + epb.Length > maxBytes && _activePacketCount > 0)
            {
                finalized = FinalizeActiveSegmentLocked(
                    timestampUtc, endpointId, endpointName, totalDroppedCount, "size_threshold");
                StartNewSegmentLocked(timestampUtc, endpointId, endpointName, totalDroppedCount);
            }

            _activeStream!.Write(epb, 0, epb.Length);
            _activePacketCount++;
            if (_activePacketCount % 25 == 0) _activeStream.Flush();
            _activeProtocols.Add(ResolveProtocolLabel(ipBytes));
        }

        if (finalized != null)
        {
            EnqueueFinalizedSegment(finalized);
        }
        return finalized;
    }

    public PcapngSegmentRecord? RotateIfScheduledOrManual(
        string endpointId,
        string endpointName,
        long totalDroppedCount,
        bool force = false)
    {
        PcapngSegmentRecord? finalized = null;
        lock (_segLock)
        {
            if (_activeStream == null || _activePacketCount == 0) return null;

            var now = DateTimeOffset.UtcNow;
            var elapsedMin = (now - _activeStartedAt).TotalMinutes;
            if (!force && elapsedMin < _config.ScheduledExportMinutes)
                return null;

            finalized = FinalizeActiveSegmentLocked(
                now,
                endpointId,
                endpointName,
                totalDroppedCount,
                force ? "manual" : "scheduled");
        }

        if (finalized != null)
        {
            EnqueueFinalizedSegment(finalized);
        }
        return finalized;
    }

    private void StartNewSegmentLocked(
        DateTimeOffset startedAtUtc,
        string endpointId,
        string endpointName,
        long totalDroppedCount)
    {
        _activeStream?.Dispose();
        _activeEndpointId = endpointId;
        _activeEndpointName = endpointName;
        _activeStream = new FileStream(_activePartPath, FileMode.Create, FileAccess.ReadWrite, FileShare.Read);
        var shb = BuildSectionHeaderBlock();
        var idb = BuildInterfaceDescriptionBlock(LinkTypeIpv4);
        _activeStream.Write(shb, 0, shb.Length);
        _activeStream.Write(idb, 0, idb.Length);
        _activeStream.Flush();
        _activeStartedAt = startedAtUtc;
        _activePacketCount = 0;
        _activeDroppedAtStart = totalDroppedCount;
        _activeProtocols.Clear();

        try
        {
            File.WriteAllText(
                _activeMetaPath,
                JsonSerializer.Serialize(new ActivePartMeta
                {
                    EndpointId = endpointId,
                    EndpointName = endpointName,
                    StartedAtUtc = startedAtUtc
                }));
        }
        catch { /* ignore */ }
    }

    private PcapngSegmentRecord FinalizeActiveSegmentLocked(
        DateTimeOffset stoppedAtUtc,
        string endpointId,
        string endpointName,
        long totalDroppedCount,
        string reason)
    {
        _activeStream!.Flush();
        _activeStream.Position = 0;
        var rawPcapng = new byte[_activeStream.Length];
        _activeStream.ReadExactly(rawPcapng, 0, rawPcapng.Length);
        _activeStream.Dispose();
        _activeStream = null;
        TryDelete(_activePartPath);
        TryDelete(_activeMetaPath);

        if (!ValidatePcapngHeader(rawPcapng))
            throw new InvalidDataException("Generated PCAPNG failed SHB/IDB structural validation.");

        var sha256 = Convert.ToHexString(SHA256.HashData(rawPcapng)).ToLowerInvariant();
        var seq = Interlocked.Increment(ref _segmentSeq);
        var captureId = $"pcap_{endpointId}_{seq}_{stoppedAtUtc:yyyyMMddHHmmss}";
        var encPath = Path.Combine(_queueDir, $"{captureId}.pcapng.enc");

        var protectedBytes = ProtectLocalBytes(rawPcapng);
        File.WriteAllBytes(encPath, protectedBytes);

        var dur = Math.Max(1, (int)(stoppedAtUtc - _activeStartedAt).TotalSeconds);
        return new PcapngSegmentRecord
        {
            CaptureId = captureId,
            SegmentSeq = seq,
            EndpointId = endpointId,
            EndpointName = endpointName,
            StartedAtUtc = _activeStartedAt,
            StoppedAtUtc = stoppedAtUtc,
            DurationSec = dur,
            FileSizeBytes = rawPcapng.LongLength,
            PacketCount = _activePacketCount,
            DroppedCount = Math.Max(0, totalDroppedCount - _activeDroppedAtStart),
            ProtocolsSummary = string.Join(", ", _activeProtocols.Take(8)),
            Sha256 = sha256,
            DeliveryStatus = "Pending",
            EncryptedFilePath = encPath,
            RotationReason = reason
        };
    }

    private void EnqueueFinalizedSegment(PcapngSegmentRecord record)
    {
        lock (_queueLock)
        {
            EnforceDiskCapLocked(record.FileSizeBytes);
            _queue.Add(record);
            SaveQueueLocked();
        }
    }

    private void EnforceDiskCapLocked(long incomingBytes)
    {
        long maxDiskBytes = (long)CurrentConfig.MaxLocalStorageMb * 1024 * 1024;
        long current = GetCurrentDiskUsageBytes();
        if (current + incomingBytes <= maxDiskBytes) return;

        // Only remove already-delivered records first; never silently drop Pending unless forced by hard cap
        var delivered = _queue.Where(x => x.DeliveryStatus == "Delivered").OrderBy(x => x.SegmentSeq).ToList();
        foreach (var d in delivered)
        {
            TryDelete(d.EncryptedFilePath);
            _queue.Remove(d);
            current = GetCurrentDiskUsageBytes();
            if (current + incomingBytes <= maxDiskBytes) return;
        }

        while (current + incomingBytes > maxDiskBytes && _queue.Count > 0)
        {
            var oldest = _queue.OrderBy(x => x.SegmentSeq).First();
            TryDelete(oldest.EncryptedFilePath);
            _queue.Remove(oldest);
            QueueOverflowCount++;
            LastError = $"Local PCAPNG disk cap ({CurrentConfig.MaxLocalStorageMb} MB) exceeded; evicted {oldest.CaptureId} ({oldest.DeliveryStatus}).";
            _logger?.LogWarning("{Error}", LastError);
            current = GetCurrentDiskUsageBytes();
        }
    }

    public async Task ProcessPendingDeliveriesAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        FirebaseQuotaGuard quotaGuard,
        CancellationToken ct)
    {
        List<PcapngSegmentRecord> pending;
        lock (_queueLock)
        {
            CleanupDeliveredAndExpiredLocked();
            pending = _queue
                .Where(x => x.DeliveryStatus is "Pending" or "Failed" && x.RetryCount < 8)
                .OrderBy(x => x.SegmentSeq)
                .Take(3)
                .ToList();
        }

        var relayUrl = CurrentConfig.RelayUrl;
        if (pending.Count == 0) return;

        foreach (var item in pending)
        {
            if (ct.IsCancellationRequested) break;

            if (item.FileSizeBytes > HardMaxSegmentBytes)
            {
                MarkFailed(item, $"Segment exceeds 25 MB limit ({item.FileSizeBytes} bytes); never truncated.");
                continue;
            }

            if (string.IsNullOrWhiteSpace(relayUrl))
            {
                // Local-only mode until authenticated server-side Telegram relay URL is configured
                continue;
            }

            if (!File.Exists(item.EncryptedFilePath))
            {
                MarkFailed(item, "Encrypted local PCAPNG file missing.");
                continue;
            }

            try
            {
                UpdateStatus(item, "Sending", "");
                var rawPcapng = UnprotectLocalBytes(await File.ReadAllBytesAsync(item.EncryptedFilePath, ct));
                var actualSha = Convert.ToHexString(SHA256.HashData(rawPcapng)).ToLowerInvariant();
                if (!string.Equals(actualSha, item.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    MarkFailed(item, "Local SHA-256 integrity verification failed before upload.");
                    continue;
                }

                using var form = new MultipartFormDataContent();
                var fileContent = new ByteArrayContent(rawPcapng);
                fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/vnd.tcpdump.pcap");
                form.Add(fileContent, "pcapng", $"{item.CaptureId}.pcapng");
                form.Add(new StringContent(item.CaptureId), "captureId");
                form.Add(new StringContent(item.EndpointId), "endpointId");
                form.Add(new StringContent(item.EndpointName), "endpointName");
                form.Add(new StringContent(item.StartedAtUtc.ToString("O")), "startedAt");
                form.Add(new StringContent(item.StoppedAtUtc.ToString("O")), "stoppedAt");
                form.Add(new StringContent(item.DurationSec.ToString()), "durationSec");
                form.Add(new StringContent(item.FileSizeBytes.ToString()), "fileSizeBytes");
                form.Add(new StringContent(item.PacketCount.ToString()), "packetCount");
                form.Add(new StringContent(item.DroppedCount.ToString()), "droppedCount");
                form.Add(new StringContent(item.ProtocolsSummary), "protocols");
                form.Add(new StringContent(item.Sha256), "sha256");

                using var req = new HttpRequestMessage(HttpMethod.Post, relayUrl) { Content = form };
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);

                using var resp = await _http.SendAsync(req, ct);
                var body = await resp.Content.ReadAsStringAsync(ct);
                if (!resp.IsSuccessStatusCode)
                {
                    MarkFailed(item, $"Relay HTTP {(int)resp.StatusCode}: {body}");
                    continue;
                }

                using var doc = JsonDocument.Parse(body);
                var ok = doc.RootElement.TryGetProperty("ok", out var okEl) && okEl.GetBoolean();
                var msgId = doc.RootElement.TryGetProperty("telegramMessageId", out var midEl) ? midEl.GetString() ?? "" : "";
                if (!ok || string.IsNullOrWhiteSpace(msgId))
                {
                    MarkFailed(item, $"Telegram delivery unconfirmed: {body}");
                    continue;
                }

                lock (_queueLock)
                {
                    item.DeliveryStatus = "Delivered";
                    item.TelegramMessageId = msgId;
                    item.ErrorMessage = string.Empty;
                    TryDelete(item.EncryptedFilePath);
                    SaveQueueLocked();
                }

                if (quotaGuard.CanPerformWrite(FirestoreWritePriority.Optional, out _))
                {
                    await firebase.UploadEvidenceExportMetadataAsync(identity, idToken, item, ct);
                    quotaGuard.RecordWriteSuccess(FirestoreWritePriority.Optional);
                }
            }
            catch (Exception ex)
            {
                MarkFailed(item, ex.Message);
            }
        }
    }

    private void UpdateStatus(PcapngSegmentRecord item, string status, string err)
    {
        lock (_queueLock)
        {
            item.DeliveryStatus = status;
            item.ErrorMessage = err;
            SaveQueueLocked();
        }
    }

    private void MarkFailed(PcapngSegmentRecord item, string err)
    {
        lock (_queueLock)
        {
            item.DeliveryStatus = "Failed";
            item.RetryCount++;
            item.ErrorMessage = err;
            LastError = err;
            SaveQueueLocked();
        }
    }

    private void CleanupDeliveredAndExpiredLocked()
    {
        var cutoff = DateTimeOffset.UtcNow.AddHours(-CurrentConfig.RetentionHours);
        var toRemove = _queue
            .Where(x => (x.DeliveryStatus == "Delivered" && x.StoppedAtUtc < cutoff) ||
                        (!File.Exists(x.EncryptedFilePath) && x.DeliveryStatus == "Delivered"))
            .ToList();
        foreach (var r in toRemove)
        {
            TryDelete(r.EncryptedFilePath);
            _queue.Remove(r);
        }
        if (toRemove.Count > 0) SaveQueueLocked();
    }

    public static byte[] BuildSectionHeaderBlock()
    {
        var buf = new byte[28];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), 0x0A0D0D0A);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8, 4), 0x1A2B3C4D);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(12, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(14, 2), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(16, 4), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(20, 4), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(24, 4), 28);
        return buf;
    }

    public static byte[] BuildInterfaceDescriptionBlock(int linkType = LinkTypeIpv4)
    {
        var buf = new byte[32];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), 0x00000001);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(8, 2), (ushort)linkType);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(10, 2), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12, 4), 65535);
        // Option if_tsresol (9): 10^-6s
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(16, 2), 9);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(18, 2), 1);
        buf[20] = 6;
        // opt_endofopt
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(24, 2), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(26, 2), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(28, 4), 32);
        return buf;
    }

    public static byte[] BuildEnhancedPacketBlock(byte[] rawIpv4Bytes, DateTimeOffset timestampUtc)
    {
        int capLen = rawIpv4Bytes.Length;
        int pad = (4 - (capLen % 4)) % 4;
        int totalLen = 32 + capLen + pad;
        var buf = new byte[totalLen];
        ulong micros = (ulong)Math.Max(0, timestampUtc.ToUnixTimeMilliseconds()) * 1000UL;
        uint tsHigh = (uint)(micros >> 32);
        uint tsLow = (uint)(micros & 0xFFFFFFFF);

        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), 0x00000006);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), (uint)totalLen);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8, 4), 0); // Interface 0
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12, 4), tsHigh);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(16, 4), tsLow);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(20, 4), (uint)capLen);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(24, 4), (uint)capLen);
        Buffer.BlockCopy(rawIpv4Bytes, 0, buf, 28, capLen);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(totalLen - 4, 4), (uint)totalLen);
        return buf;
    }

    public static bool ValidatePcapngHeader(byte[] bytes)
    {
        if (bytes.Length < 60) return false;
        uint shbType = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(0, 4));
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(8, 4));
        uint idbType = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(28, 4));
        ushort linkType = BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(36, 2));
        return shbType == 0x0A0D0D0A && magic == 0x1A2B3C4D && idbType == 1 && linkType == LinkTypeIpv4;
    }

    private static string ResolveProtocolLabel(byte[] ipBytes)
    {
        if (ipBytes.Length < 20) return "IPv4";
        return ipBytes[9] switch
        {
            6 => "TCP",
            17 => "UDP",
            1 => "ICMP",
            _ => $"IP-{ipBytes[9]}"
        };
    }

    private static byte[] ProtectLocalBytes(byte[] plain)
    {
        if (OperatingSystem.IsWindows())
            return ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
        return plain;
    }

    private static byte[] UnprotectLocalBytes(byte[] cipher)
    {
        if (OperatingSystem.IsWindows())
            return ProtectedData.Unprotect(cipher, null, DataProtectionScope.LocalMachine);
        return cipher;
    }

    private void LoadQueue()
    {
        try
        {
            if (!File.Exists(_manifestPath)) return;
            var loaded = JsonSerializer.Deserialize<List<PcapngSegmentRecord>>(File.ReadAllText(_manifestPath));
            if (loaded != null)
            {
                _queue.AddRange(loaded);
                _segmentSeq = _queue.Count > 0 ? _queue.Max(x => x.SegmentSeq) : 0;
            }
        }
        catch { /* ignore corrupt manifest */ }
    }

    private void SaveQueueLocked()
    {
        try
        {
            File.WriteAllText(_manifestPath, JsonSerializer.Serialize(_queue));
        }
        catch { /* ignore */ }
    }

    private static void TryDelete(string path)
    {
        try { if (!string.IsNullOrWhiteSpace(path) && File.Exists(path)) File.Delete(path); } catch { /* ignore */ }
    }

    private void RecoverInterruptedSegmentIfAny()
    {
        try
        {
            if (!File.Exists(_activePartPath)) return;
            var rawPcapng = File.ReadAllBytes(_activePartPath);
            TryDelete(_activePartPath);

            ActivePartMeta? meta = null;
            if (File.Exists(_activeMetaPath))
            {
                try { meta = JsonSerializer.Deserialize<ActivePartMeta>(File.ReadAllText(_activeMetaPath)); } catch { /* ignore */ }
                TryDelete(_activeMetaPath);
            }

            if (rawPcapng.Length <= 60 || !ValidatePcapngHeader(rawPcapng)) return;

            long pktCount = CountEnhancedPacketBlocks(rawPcapng);
            if (pktCount <= 0) return;

            var sha256 = Convert.ToHexString(SHA256.HashData(rawPcapng)).ToLowerInvariant();
            var seq = Interlocked.Increment(ref _segmentSeq);
            var epId = string.IsNullOrWhiteSpace(meta?.EndpointId) ? "recovered" : meta!.EndpointId;
            var epName = string.IsNullOrWhiteSpace(meta?.EndpointName) ? Environment.MachineName : meta!.EndpointName;
            var startedAt = meta?.StartedAtUtc ?? DateTimeOffset.UtcNow;
            var stoppedAt = DateTimeOffset.UtcNow;
            var captureId = $"pcap_{epId}_{seq}_{stoppedAt:yyyyMMddHHmmss}";
            var encPath = Path.Combine(_queueDir, $"{captureId}.pcapng.enc");
            File.WriteAllBytes(encPath, ProtectLocalBytes(rawPcapng));

            EnqueueFinalizedSegment(new PcapngSegmentRecord
            {
                CaptureId = captureId,
                SegmentSeq = seq,
                EndpointId = epId,
                EndpointName = epName,
                StartedAtUtc = startedAt,
                StoppedAtUtc = stoppedAt,
                DurationSec = Math.Max(1, (int)(stoppedAt - startedAt).TotalSeconds),
                FileSizeBytes = rawPcapng.LongLength,
                PacketCount = pktCount,
                DroppedCount = 0,
                ProtocolsSummary = "IPv4 (Recovered)",
                Sha256 = sha256,
                DeliveryStatus = "Pending",
                EncryptedFilePath = encPath,
                RotationReason = "interrupted_recovery"
            });
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to recover interrupted PCAPNG segment.");
        }
    }

    public static long CountEnhancedPacketBlocks(byte[] pcapngBytes)
    {
        long count = 0;
        int offset = 0;
        while (offset + 12 <= pcapngBytes.Length)
        {
            uint blockType = BinaryPrimitives.ReadUInt32LittleEndian(pcapngBytes.AsSpan(offset, 4));
            uint totalLen = BinaryPrimitives.ReadUInt32LittleEndian(pcapngBytes.AsSpan(offset + 4, 4));
            if (totalLen < 12 || offset + totalLen > pcapngBytes.Length) break;
            if (blockType == 0x00000006) count++;
            offset += (int)totalLen;
        }
        return count;
    }

    public void Dispose()
    {
        PcapngSegmentRecord? flushed = null;
        lock (_segLock)
        {
            if (_activeStream != null && _activePacketCount > 0)
            {
                flushed = FinalizeActiveSegmentLocked(
                    DateTimeOffset.UtcNow,
                    string.IsNullOrWhiteSpace(_activeEndpointId) ? "shutdown" : _activeEndpointId,
                    string.IsNullOrWhiteSpace(_activeEndpointName) ? Environment.MachineName : _activeEndpointName,
                    _activeDroppedAtStart,
                    "service_shutdown");
            }
            else
            {
                _activeStream?.Dispose();
                _activeStream = null;
            }
        }
        if (flushed != null) EnqueueFinalizedSegment(flushed);
        _http.Dispose();
    }
}
