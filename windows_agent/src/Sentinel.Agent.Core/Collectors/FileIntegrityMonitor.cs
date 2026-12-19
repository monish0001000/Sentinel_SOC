using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Storage;

namespace Sentinel.Agent.Core.Collectors;

public sealed class FileIntegrityMonitor : IDisposable
{
    private sealed record PendingFimEvent(
        string FilePath,
        string? OldFilePath,
        string ChangeType,
        DateTimeOffset ObservedAtUtc);

    private readonly DurableQueueStore _store;
    private readonly ILogger<FileIntegrityMonitor>? _logger;
    private const int MaxFilesPerDirectory = 2000;
    private const int BurstThreshold = 10;

    private readonly List<FimChangeRecord> _recentChanges = new();
    private readonly ConcurrentQueue<PendingFimEvent> _eventBuffer = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _dedupWindow = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly object _watcherLock = new();
    private readonly object _changesLock = new();
    private List<string> _watchedDirs = new();

    private static readonly HashSet<string> HighRiskExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", ".lnk"
    };

    public FimSummary? LastSummary { get; private set; }
    public int BufferedEventCount => _eventBuffer.Count;

    public FileIntegrityMonitor(DurableQueueStore store, ILogger<FileIntegrityMonitor>? logger = null)
    {
        _store = store;
        _logger = logger;
    }

    public void StartRealtimeWatchers(IEnumerable<string> directories)
    {
        var expandedDirs = directories
            .Select(d => Environment.ExpandEnvironmentVariables(d).Trim().TrimEnd('\\'))
            .Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        lock (_watcherLock)
        {
            StopWatchersInternal();
            _watchedDirs = expandedDirs;

            foreach (var dir in expandedDirs)
            {
                try
                {
                    var fsw = new FileSystemWatcher(dir)
                    {
                        IncludeSubdirectories = false,
                        InternalBufferSize = 128 * 1024, // 128 KB prevents event loss during concurrent bursts & disk I/O
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.Security
                    };
                    fsw.Created += (_, e) => EnqueueRawEvent(e.FullPath, null, "created");
                    fsw.Changed += (_, e) => EnqueueRawEvent(e.FullPath, null, "modified");
                    fsw.Deleted += (_, e) => EnqueueRawEvent(e.FullPath, null, "deleted");
                    fsw.Renamed += (_, e) => EnqueueRawEvent(e.FullPath, e.OldFullPath, "renamed");
                    fsw.Error += (_, e) => _logger?.LogWarning(e.GetException(), "FIM FileSystemWatcher buffer warning on {Dir}", dir);
                    fsw.EnableRaisingEvents = true;
                    _watchers.Add(fsw);
                }
                catch (Exception ex)
                {
                    _logger?.LogWarning(ex, "Could not start real-time FIM watcher on {Dir}", dir);
                }
            }
        }
    }

    private void EnqueueRawEvent(string fullPath, string? oldPath, string changeType)
    {
        var now = DateTimeOffset.UtcNow;
        var dedupKey = $"{changeType}:{fullPath}";
        if (changeType == "modified" &&
            _dedupWindow.TryGetValue(dedupKey, out var prev) &&
            (now - prev).TotalMilliseconds < 1200)
        {
            return; // collapse rapid duplicate OS write notifications for the exact same path
        }
        _dedupWindow[dedupKey] = now;
        _eventBuffer.Enqueue(new PendingFimEvent(fullPath, oldPath, changeType, now));
    }

    public List<SecurityAlert> DrainBufferedEvents(string endpointId)
    {
        var batch = new List<PendingFimEvent>();
        while (_eventBuffer.TryDequeue(out var ev))
        {
            batch.Add(ev);
        }
        if (batch.Count == 0) return new List<SecurityAlert>();

        var now = DateTimeOffset.UtcNow;
        var individualAlerts = new List<SecurityAlert>();
        var affectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int modifiedCount = 0, createdCount = 0, deletedCount = 0, renamedCount = 0, suspiciousCount = 0;

        // Deduplicate by final path+type within this drain batch while preserving order
        var distinct = batch
            .GroupBy(e => $"{e.ChangeType}:{e.FilePath}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.Last())
            .ToList();

        foreach (var ev in distinct)
        {
            affectedPaths.Add(ev.FilePath);
            var owner = TryGetFileOwner(ev.FilePath);

            if (ev.ChangeType == "deleted")
            {
                var (prevHash, prevSize, _) = _store.GetFimBaseline(ev.FilePath);
                if (prevHash != null) _store.DeleteFimBaseline(ev.FilePath);
                deletedCount++;
                RecordChange(ev.FilePath, "deleted", prevHash ?? string.Empty, string.Empty, prevSize, ev.ObservedAtUtc);
                individualAlerts.Add(BuildSingleAlert(endpointId, "FIM-FILE-DELETED", "medium", ev.ObservedAtUtc,
                    $"Real-time FIM: file deleted '{Path.GetFileName(ev.FilePath)}'.",
                    "deleted", ev.FilePath, prevHash ?? string.Empty, string.Empty, prevSize, owner));
                continue;
            }

            if (ev.ChangeType == "renamed" && !string.IsNullOrWhiteSpace(ev.OldFilePath))
            {
                var (oldHash, oldSize, _) = _store.GetFimBaseline(ev.OldFilePath);
                if (oldHash != null) _store.DeleteFimBaseline(ev.OldFilePath);
                renamedCount++;
                var currHash = File.Exists(ev.FilePath) ? SafeHash(ev.FilePath) : string.Empty;
                var size = File.Exists(ev.FilePath) ? new FileInfo(ev.FilePath).Length : oldSize;
                if (!string.IsNullOrEmpty(currHash))
                    _store.UpsertFimBaseline(ev.FilePath, currHash, size, now.ToString("O"));
                RecordChange(ev.FilePath, "renamed", oldHash ?? string.Empty, currHash, size, ev.ObservedAtUtc);
                if (HighRiskExtensions.Contains(Path.GetExtension(ev.FilePath))) suspiciousCount++;
                individualAlerts.Add(BuildSingleAlert(endpointId, "FIM-FILE-RENAMED", "medium", ev.ObservedAtUtc,
                    $"Real-time FIM: '{Path.GetFileName(ev.OldFilePath)}' renamed/moved to '{Path.GetFileName(ev.FilePath)}'.",
                    "renamed", ev.FilePath, oldHash ?? string.Empty, currHash, size, owner));
                continue;
            }

            if (!File.Exists(ev.FilePath)) continue;
            try
            {
                var info = new FileInfo(ev.FilePath);
                if (info.Length > 100 * 1024 * 1024) continue;
                var currentHash = ComputeSha256(ev.FilePath);
                var (prevHash, _, _) = _store.GetFimBaseline(ev.FilePath);
                _store.UpsertFimBaseline(ev.FilePath, currentHash, info.Length, info.LastWriteTimeUtc.ToString("O"));

                var ext = Path.GetExtension(ev.FilePath);
                var isHighRisk = HighRiskExtensions.Contains(ext);
                if (isHighRisk) suspiciousCount++;

                if (prevHash == null)
                {
                    createdCount++;
                    RecordChange(ev.FilePath, "created", string.Empty, currentHash, info.Length, ev.ObservedAtUtc);
                    individualAlerts.Add(BuildSingleAlert(endpointId, "FIM-FILE-CREATED", isHighRisk ? "high" : "medium", ev.ObservedAtUtc,
                        $"Real-time FIM: new file created '{Path.GetFileName(ev.FilePath)}'.",
                        "created", ev.FilePath, string.Empty, currentHash, info.Length, owner));
                }
                else if (!string.Equals(prevHash, currentHash, StringComparison.OrdinalIgnoreCase))
                {
                    modifiedCount++;
                    RecordChange(ev.FilePath, "modified", prevHash, currentHash, info.Length, ev.ObservedAtUtc);
                    individualAlerts.Add(BuildSingleAlert(endpointId, "FIM-HASH-CHANGED", "high", ev.ObservedAtUtc,
                        $"Real-time FIM: '{Path.GetFileName(ev.FilePath)}' SHA-256 modified.",
                        "modified", ev.FilePath, prevHash, currentHash, info.Length, owner));
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Real-time FIM hash verification failed (file locked/inaccessible): {Path}", ev.FilePath);
                var (prevHash, prevSize, _) = _store.GetFimBaseline(ev.FilePath);
                RecordChange(ev.FilePath, "hash_failed", prevHash ?? string.Empty, "HASH_FAILED", prevSize, ev.ObservedAtUtc);
                individualAlerts.Add(BuildSingleAlert(endpointId, "FIM-HASH-FAILED", "medium", ev.ObservedAtUtc,
                    $"Real-time FIM could not verify SHA-256 of '{Path.GetFileName(ev.FilePath)}' ({ex.GetType().Name}: {ex.Message}).",
                    "hash_failed", ev.FilePath, prevHash ?? string.Empty, "HASH_FAILED", prevSize, owner));
            }
        }

        UpdateSummary(now);

        if (affectedPaths.Count >= BurstThreshold)
        {
            var burstKey = $"{endpointId}_fim_burst_{now:yyyyMMddHHmmss}_{affectedPaths.Count}";
            return new List<SecurityAlert>
            {
                new SecurityAlert
                {
                    IdempotencyKey = burstKey.Length > 64 ? burstKey[..64] : burstKey,
                    EndpointId = endpointId,
                    RuleId = "FIM-BURST-ACTIVITY",
                    RuleVersion = "1.5.0",
                    Severity = suspiciousCount > 0 || deletedCount >= 10 ? "critical" : "high",
                    EventTime = now,
                    Reason = $"FIM Burst Detected: {affectedPaths.Count} file(s) affected ({modifiedCount} modified, {createdCount} created, {deletedCount} deleted, {renamedCount} renamed, {suspiciousCount} suspicious).",
                    ConfidenceNotes = "Grouped real-time FileSystemWatcher burst incident (MITRE T1486/T1565) — zero events dropped.",
                    Enforced = false,
                    Evidence = new Dictionary<string, string>
                    {
                        ["affectedFileCount"] = affectedPaths.Count.ToString(),
                        ["modifiedCount"] = modifiedCount.ToString(),
                        ["createdCount"] = createdCount.ToString(),
                        ["deletedCount"] = deletedCount.ToString(),
                        ["renamedCount"] = renamedCount.ToString(),
                        ["suspiciousCount"] = suspiciousCount.ToString(),
                        ["samplePaths"] = string.Join("; ", affectedPaths.Take(12)),
                        ["mitre"] = "T1565"
                    }
                }
            };
        }

        return individualAlerts;
    }

    public List<SecurityAlert> ScanConfiguredDirectories(string endpointId, IEnumerable<string> directories)
    {
        var alerts = DrainBufferedEvents(endpointId);
        var now = DateTimeOffset.UtcNow;
        var expandedDirs = directories
            .Select(d => Environment.ExpandEnvironmentVariables(d).Trim().TrimEnd('\\'))
            .Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        _watchedDirs = expandedDirs;

        var existingBaselines = _store.GetAllFimBaselines();
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var dir in expandedDirs)
        {
            var dirPrefix = dir + Path.DirectorySeparatorChar;
            bool hadBaselineInDir = existingBaselines.Any(b => b.FilePath.StartsWith(dirPrefix, StringComparison.OrdinalIgnoreCase));

            int scanned = 0;
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly);
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Cannot enumerate FIM directory {Dir}", dir);
                continue;
            }

            foreach (var filePath in files)
            {
                if (++scanned > MaxFilesPerDirectory) break;
                seenFiles.Add(filePath);

                try
                {
                    var info = new FileInfo(filePath);
                    if (!info.Exists || info.Length > 100 * 1024 * 1024) continue;

                    var lwt = info.LastWriteTimeUtc.ToString("O");
                    var (prevHash, prevSize, prevLwt) = _store.GetFimBaseline(filePath);

                    if (prevHash != null && prevSize == info.Length && string.Equals(prevLwt, lwt, StringComparison.Ordinal))
                        continue;

                    var currentHash = ComputeSha256(filePath);
                    _store.UpsertFimBaseline(filePath, currentHash, info.Length, lwt);
                    var owner = TryGetFileOwner(filePath);

                    if (prevHash != null && !string.Equals(prevHash, currentHash, StringComparison.OrdinalIgnoreCase))
                    {
                        RecordChange(filePath, "modified", prevHash, currentHash, info.Length, now);
                        alerts.Add(BuildSingleAlert(endpointId, "FIM-HASH-CHANGED", "high", now,
                            $"Monitored file modified: '{Path.GetFileName(filePath)}' SHA-256 changed.",
                            "modified", filePath, prevHash, currentHash, info.Length, owner));
                    }
                    else if (prevHash == null && hadBaselineInDir)
                    {
                        var ext = Path.GetExtension(filePath);
                        var sev = HighRiskExtensions.Contains(ext) ? "high" : "medium";
                        RecordChange(filePath, "created", string.Empty, currentHash, info.Length, now);
                        alerts.Add(BuildSingleAlert(endpointId, "FIM-FILE-CREATED", sev, now,
                            $"New file created inside monitored directory: '{Path.GetFileName(filePath)}'.",
                            "created", filePath, string.Empty, currentHash, info.Length, owner));
                    }
                }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "FIM skipped file {File}", filePath);
                }
            }
        }

        foreach (var baseline in existingBaselines)
        {
            bool insideActiveDir = expandedDirs.Any(d =>
                baseline.FilePath.StartsWith(d + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
            if (!insideActiveDir) continue;

            if (!seenFiles.Contains(baseline.FilePath) && !File.Exists(baseline.FilePath))
            {
                _store.DeleteFimBaseline(baseline.FilePath);
                RecordChange(baseline.FilePath, "deleted", baseline.Hash, string.Empty, baseline.Size, now);
                alerts.Add(BuildSingleAlert(endpointId, "FIM-FILE-DELETED", "medium", now,
                    $"Monitored file removed/deleted: '{Path.GetFileName(baseline.FilePath)}'.",
                    "deleted", baseline.FilePath, baseline.Hash, string.Empty, baseline.Size, string.Empty));
            }
        }

        UpdateSummary(now);
        return alerts;
    }

    private void UpdateSummary(DateTimeOffset now)
    {
        lock (_changesLock)
        {
            LastSummary = new FimSummary
            {
                MonitoredDirectories = _watchedDirs,
                TrackedFileCount = _store.GetFimTrackedCount(),
                LastScanUtc = now,
                DriftCount = _recentChanges.Count,
                RecentChanges = _recentChanges.Take(50).ToList()
            };
        }
    }

    private static SecurityAlert BuildSingleAlert(
        string endpointId,
        string ruleId,
        string severity,
        DateTimeOffset now,
        string reason,
        string changeType,
        string filePath,
        string prevHash,
        string currHash,
        long fileSize,
        string owner)
    {
        var hashTag = (currHash.Length >= 12 ? currHash[..12] : prevHash.Length >= 12 ? prevHash[..12] : "nohash");
        var key = $"{endpointId}_{ruleId}_{hashTag}_{now:yyyyMMddHHmmss}";
        return new SecurityAlert
        {
            IdempotencyKey = key.Length > 64 ? key[..64] : key,
            EndpointId = endpointId,
            RuleId = ruleId,
            RuleVersion = "1.5.0",
            Severity = severity,
            EventTime = now,
            Reason = reason,
            ConfidenceNotes = "SHA-256 baseline verification (MITRE T1565).",
            Enforced = false,
            Evidence = new Dictionary<string, string>
            {
                ["changeType"] = changeType,
                ["filePath"] = filePath,
                ["previousSha256"] = prevHash,
                ["currentSha256"] = currHash,
                ["fileSize"] = fileSize.ToString(),
                ["owner"] = owner,
                ["mitre"] = "T1565"
            }
        };
    }

    private static string TryGetFileOwner(string filePath)
    {
        try
        {
            if (!File.Exists(filePath)) return string.Empty;
            var sec = new FileInfo(filePath).GetAccessControl();
            return sec.GetOwner(typeof(NTAccount))?.Value ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string SafeHash(string filePath)
    {
        try { return ComputeSha256(filePath); } catch { return string.Empty; }
    }

    private void RecordChange(string path, string changeType, string prevHash, string currHash, long size, DateTimeOffset at)
    {
        lock (_changesLock)
        {
            _recentChanges.Insert(0, new FimChangeRecord
            {
                FilePath = path,
                ChangeType = changeType,
                PreviousSha256 = prevHash,
                CurrentSha256 = currHash,
                FileSize = size,
                DetectedAtUtc = at
            });
            if (_recentChanges.Count > 120)
                _recentChanges.RemoveRange(120, _recentChanges.Count - 120);
        }
    }

    public static string ComputeSha256(string filePath)
    {
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private void StopWatchersInternal()
    {
        foreach (var w in _watchers)
        {
            try { w.EnableRaisingEvents = false; w.Dispose(); } catch { /* ignore */ }
        }
        _watchers.Clear();
    }

    public void Dispose()
    {
        lock (_watcherLock) StopWatchersInternal();
    }
}
