using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Storage;

namespace Sentinel.Agent.Core.Collectors;

public sealed class FileIntegrityMonitor
{
    private readonly DurableQueueStore _store;
    private readonly ILogger<FileIntegrityMonitor>? _logger;
    private const int MaxFilesPerDirectory = 2000;
    private readonly List<FimChangeRecord> _recentChanges = new();

    private static readonly HashSet<string> HighRiskExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", ".lnk"
    };

    public FimSummary? LastSummary { get; private set; }

    public FileIntegrityMonitor(DurableQueueStore store, ILogger<FileIntegrityMonitor>? logger = null)
    {
        _store = store;
        _logger = logger;
    }

    public List<SecurityAlert> ScanConfiguredDirectories(string endpointId, IEnumerable<string> directories)
    {
        var alerts = new List<SecurityAlert>();
        var now = DateTimeOffset.UtcNow;
        var expandedDirs = directories
            .Select(d => Environment.ExpandEnvironmentVariables(d).Trim().TrimEnd('\\'))
            .Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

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

                    if (prevHash != null && !string.Equals(prevHash, currentHash, StringComparison.OrdinalIgnoreCase))
                    {
                        RecordChange(filePath, "modified", prevHash, currentHash, info.Length, now);
                        var key = $"{endpointId}_fim_mod_{currentHash[..16]}_{info.LastWriteTimeUtc:yyyyMMddHHmmss}";
                        alerts.Add(new SecurityAlert
                        {
                            IdempotencyKey = key.Length > 64 ? key[..64] : key,
                            EndpointId = endpointId,
                            RuleId = "FIM-HASH-CHANGED",
                            RuleVersion = "1.3.0",
                            Severity = "high",
                            EventTime = now,
                            Reason = $"Monitored file modified: '{Path.GetFileName(filePath)}' SHA-256 changed.",
                            ConfidenceNotes = "SHA-256 cryptographic mismatch against SQLite FIM baseline (MITRE T1565).",
                            Enforced = false,
                            Evidence = new Dictionary<string, string>
                            {
                                ["changeType"] = "modified",
                                ["filePath"] = filePath,
                                ["previousSha256"] = prevHash,
                                ["currentSha256"] = currentHash,
                                ["fileSize"] = info.Length.ToString()
                            }
                        });
                    }
                    else if (prevHash == null && hadBaselineInDir)
                    {
                        var ext = Path.GetExtension(filePath);
                        var sev = HighRiskExtensions.Contains(ext) ? "high" : "medium";
                        RecordChange(filePath, "created", string.Empty, currentHash, info.Length, now);
                        var key = $"{endpointId}_fim_add_{currentHash[..16]}_{now:yyyyMMddHHmmss}";
                        alerts.Add(new SecurityAlert
                        {
                            IdempotencyKey = key.Length > 64 ? key[..64] : key,
                            EndpointId = endpointId,
                            RuleId = "FIM-FILE-CREATED",
                            RuleVersion = "1.3.0",
                            Severity = sev,
                            EventTime = now,
                            Reason = $"New file created inside monitored directory: '{Path.GetFileName(filePath)}'.",
                            ConfidenceNotes = "New file appeared inside baselined FIM directory.",
                            Enforced = false,
                            Evidence = new Dictionary<string, string>
                            {
                                ["changeType"] = "created",
                                ["filePath"] = filePath,
                                ["currentSha256"] = currentHash,
                                ["fileSize"] = info.Length.ToString()
                            }
                        });
                    }
                }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "FIM skipped file {File}", filePath);
                }
            }
        }

        // Detect deleted baseline files inside currently monitored directories
        foreach (var baseline in existingBaselines)
        {
            bool insideActiveDir = expandedDirs.Any(d =>
                baseline.FilePath.StartsWith(d + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
            if (!insideActiveDir) continue;

            if (!seenFiles.Contains(baseline.FilePath) && !File.Exists(baseline.FilePath))
            {
                _store.DeleteFimBaseline(baseline.FilePath);
                RecordChange(baseline.FilePath, "deleted", baseline.Hash, string.Empty, baseline.Size, now);
                var shortHash = baseline.Hash.Length >= 16 ? baseline.Hash[..16] : baseline.Hash;
                var key = $"{endpointId}_fim_del_{shortHash}_{now:yyyyMMddHHmmss}";
                alerts.Add(new SecurityAlert
                {
                    IdempotencyKey = key.Length > 64 ? key[..64] : key,
                    EndpointId = endpointId,
                    RuleId = "FIM-FILE-DELETED",
                    RuleVersion = "1.3.0",
                    Severity = "medium",
                    EventTime = now,
                    Reason = $"Monitored file removed/deleted: '{Path.GetFileName(baseline.FilePath)}'.",
                    ConfidenceNotes = "Previously baselined file no longer exists on disk.",
                    Enforced = false,
                    Evidence = new Dictionary<string, string>
                    {
                        ["changeType"] = "deleted",
                        ["filePath"] = baseline.FilePath,
                        ["previousSha256"] = baseline.Hash
                    }
                });
            }
        }

        LastSummary = new FimSummary
        {
            MonitoredDirectories = expandedDirs,
            TrackedFileCount = _store.GetFimTrackedCount(),
            LastScanUtc = now,
            DriftCount = _recentChanges.Count,
            RecentChanges = _recentChanges.Take(15).ToList()
        };

        return alerts;
    }

    private void RecordChange(string path, string changeType, string prevHash, string currHash, long size, DateTimeOffset at)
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
        if (_recentChanges.Count > 20)
            _recentChanges.RemoveRange(20, _recentChanges.Count - 20);
    }

    public static string ComputeSha256(string filePath)
    {
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
