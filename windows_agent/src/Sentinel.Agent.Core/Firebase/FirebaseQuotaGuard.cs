using System.Text.Json;

namespace Sentinel.Agent.Core.Firebase;

public enum FirestoreWritePriority
{
    Essential, // Auth, heartbeats, security alerts, policy acks, isolation
    Optional   // Telemetry history samples, packet metadata summaries, non-critical UI caches
}

public sealed class QuotaStatusSnapshot
{
    public string DateUtc { get; set; } = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd");
    public int WritesToday { get; set; }
    public int EssentialWritesToday { get; set; }
    public int OptionalWritesToday { get; set; }
    public int OptionalBlockedToday { get; set; }
    public int SoftDailyLimit { get; set; } = 1800;
    public int HardDailyLimit { get; set; } = 2400;
    public int EstimatedFleetSize { get; set; } = 10;
    public int ProjectDailyWriteLimit { get; set; } = 20000;
    public bool ProjectQuotaExhausted { get; set; }
    public bool CircuitOpen { get; set; }
    public string CircuitReason { get; set; } = string.Empty;
    public DateTimeOffset? CooldownUntilUtc { get; set; }
}

/// <summary>
/// Protects Firestore Spark/free-tier quotas with per-day write tracking,
/// priority gating, and exponential backoff circuit-breaking on 429/limit thresholds.
/// </summary>
public sealed class FirebaseQuotaGuard
{
    private readonly string _statePath;
    private readonly object _lock = new();
    private QuotaStatusSnapshot _state;
    private int _consecutive429Count;

    // Conservative project-wide budgeting: Spark allows 20,000 writes/day across ALL endpoints + dashboard.
    // Default assumes 10 endpoints + 2,000 dashboard writes margin -> 1,800 writes/day per endpoint.
    public FirebaseQuotaGuard(string dataDir, int? softLimit = null, int? hardLimit = null, int estimatedFleetSize = 10, int projectDailyLimit = 20000)
    {
        Directory.CreateDirectory(dataDir);
        _statePath = Path.Combine(dataDir, "firestore_quota_guard.json");
        int fleet = Math.Clamp(estimatedFleetSize, 1, 500);
        int computedSoft = softLimit ?? Math.Max(300, (projectDailyLimit - 2000) / fleet);
        int computedHard = hardLimit ?? Math.Max(computedSoft + 200, (int)(computedSoft * 1.3));
        _state = LoadOrInit(computedSoft, computedHard);
        _state.EstimatedFleetSize = fleet;
        _state.ProjectDailyWriteLimit = projectDailyLimit;
    }

    public QuotaStatusSnapshot GetSnapshot()
    {
        lock (_lock)
        {
            RollDayIfNeeded();
            EvaluateCircuitState();
            return new QuotaStatusSnapshot
            {
                DateUtc = _state.DateUtc,
                WritesToday = _state.WritesToday,
                EssentialWritesToday = _state.EssentialWritesToday,
                OptionalWritesToday = _state.OptionalWritesToday,
                OptionalBlockedToday = _state.OptionalBlockedToday,
                SoftDailyLimit = _state.SoftDailyLimit,
                HardDailyLimit = _state.HardDailyLimit,
                EstimatedFleetSize = _state.EstimatedFleetSize,
                ProjectDailyWriteLimit = _state.ProjectDailyWriteLimit,
                ProjectQuotaExhausted = _state.ProjectQuotaExhausted,
                CircuitOpen = _state.CircuitOpen,
                CircuitReason = _state.CircuitReason,
                CooldownUntilUtc = _state.CooldownUntilUtc
            };
        }
    }

    public void UpdateLimits(int softLimit, int hardLimit)
    {
        lock (_lock)
        {
            _state.SoftDailyLimit = Math.Clamp(softLimit, 500, 100_000);
            _state.HardDailyLimit = Math.Clamp(Math.Max(hardLimit, _state.SoftDailyLimit + 500), 1000, 150_000);
            EvaluateCircuitState();
            Save();
        }
    }

    public bool CanPerformWrite(FirestoreWritePriority priority, out string? blockReason)
    {
        lock (_lock)
        {
            RollDayIfNeeded();
            EvaluateCircuitState();

            if (_state.CooldownUntilUtc.HasValue && DateTimeOffset.UtcNow < _state.CooldownUntilUtc.Value)
            {
                if (_state.ProjectQuotaExhausted)
                {
                    // Project-wide 429/QuotaExceeded: back off ALL writes (queue into durable SQLite)
                    // rather than falsely assuming essential writes can succeed on an exhausted project.
                    _state.OptionalBlockedToday++;
                    Save();
                    blockReason = $"Project-wide quota cooldown active until {_state.CooldownUntilUtc.Value:HH:mm:ss}Z; buffering in durable local queue.";
                    return false;
                }
                if (priority == FirestoreWritePriority.Optional)
                {
                    _state.OptionalBlockedToday++;
                    Save();
                    blockReason = $"Circuit breaker cooldown active until {_state.CooldownUntilUtc.Value:HH:mm:ss}Z ({_state.CircuitReason}).";
                    return false;
                }
            }

            if (priority == FirestoreWritePriority.Optional && _state.CircuitOpen)
            {
                _state.OptionalBlockedToday++;
                Save();
                blockReason = _state.CircuitReason;
                return false;
            }

            if (priority == FirestoreWritePriority.Essential && _state.WritesToday >= _state.HardDailyLimit)
            {
                // Still allow emergency isolation/auth/heartbeat but warn loudly
                blockReason = null;
                return true;
            }

            blockReason = null;
            return true;
        }
    }

    public void RecordWriteSuccess(FirestoreWritePriority priority)
    {
        lock (_lock)
        {
            RollDayIfNeeded();
            _state.WritesToday++;
            if (priority == FirestoreWritePriority.Essential) _state.EssentialWritesToday++;
            else _state.OptionalWritesToday++;
            _state.ProjectQuotaExhausted = false;
            _consecutive429Count = 0;
            EvaluateCircuitState();
            if (_state.WritesToday % 10 == 0 || _state.CircuitOpen)
            {
                Save();
            }
        }
    }

    public void RecordQuotaExceeded(string? detail = null)
    {
        lock (_lock)
        {
            RollDayIfNeeded();
            _consecutive429Count = Math.Min(_consecutive429Count + 1, 6);
            var backoffSec = Math.Min(900, 60 * (1 << (_consecutive429Count - 1)));
            _state.CircuitOpen = true;
            _state.ProjectQuotaExhausted = true;
            _state.CooldownUntilUtc = DateTimeOffset.UtcNow.AddSeconds(backoffSec);
            _state.CircuitReason = string.IsNullOrWhiteSpace(detail)
                ? $"Firestore 429/QuotaExceeded backoff ({backoffSec}s)"
                : detail;
            Save();
        }
    }

    private void RollDayIfNeeded()
    {
        var today = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd");
        if (!string.Equals(_state.DateUtc, today, StringComparison.Ordinal))
        {
            _state.DateUtc = today;
            _state.WritesToday = 0;
            _state.EssentialWritesToday = 0;
            _state.OptionalWritesToday = 0;
            _state.OptionalBlockedToday = 0;
            _state.CircuitOpen = false;
            _state.ProjectQuotaExhausted = false;
            _state.CircuitReason = string.Empty;
            _state.CooldownUntilUtc = null;
            _state.ProjectQuotaExhausted = false;
            _consecutive429Count = 0;
            Save();
        }
    }

    private void EvaluateCircuitState()
    {
        if (_state.CooldownUntilUtc.HasValue && DateTimeOffset.UtcNow < _state.CooldownUntilUtc.Value)
        {
            _state.CircuitOpen = true;
            return;
        }
        _state.ProjectQuotaExhausted = false;

        if (_state.WritesToday >= _state.SoftDailyLimit)
        {
            _state.CircuitOpen = true;
            _state.CircuitReason = $"Soft daily write threshold reached ({_state.WritesToday}/{_state.SoftDailyLimit}); optional ingestion paused.";
        }
        else
        {
            _state.CircuitOpen = false;
            _state.ProjectQuotaExhausted = false;
            _state.CircuitReason = string.Empty;
            _state.CooldownUntilUtc = null;
        }
    }

    private QuotaStatusSnapshot LoadOrInit(int softLimit, int hardLimit)
    {
        try
        {
            if (File.Exists(_statePath))
            {
                var loaded = JsonSerializer.Deserialize<QuotaStatusSnapshot>(File.ReadAllText(_statePath));
                if (loaded != null)
                {
                    loaded.SoftDailyLimit = softLimit;
                    loaded.HardDailyLimit = hardLimit;
                    return loaded;
                }
            }
        }
        catch { /* ignore corrupt quota file */ }

        return new QuotaStatusSnapshot
        {
            DateUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd"),
            SoftDailyLimit = softLimit,
            HardDailyLimit = hardLimit
        };
    }

    private void Save()
    {
        try
        {
            File.WriteAllText(_statePath, JsonSerializer.Serialize(_state));
        }
        catch { /* ignore */ }
    }
}
