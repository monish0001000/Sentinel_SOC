using System.Net;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Detection;

/// <summary>
/// Stateful sliding-window login anomaly detector for Windows Security Event Log 4624/4625/4648 records.
/// </summary>
public sealed class LoginAnomalyDetector
{
    private readonly object _gate = new();
    private readonly List<(DateTimeOffset Time, string Username, string SourceIp, bool Success)> _window = new();
    private readonly List<LoginEventSummary> _recentEvents = new();

    private const int BruteForceThreshold = 5;
    private const int SuccessAfterFailThreshold = 3;
    private static readonly TimeSpan FailWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan CompromiseWindow = TimeSpan.FromMinutes(10);

    public SecurityAlert? RecordLogon(
        string endpointId,
        int eventId,
        DateTimeOffset eventTime,
        string username,
        int logonType,
        string sourceIp,
        long recordId = 0)
    {
        var userClean = string.IsNullOrWhiteSpace(username) ? "unknown" : username.Trim();
        var ipClean = string.IsNullOrWhiteSpace(sourceIp) ? "-" : sourceIp.Trim();
        var isSuccess = eventId == 4624 || eventId == 4648;
        var logonLabel = MapLogonType(logonType);

        lock (_gate)
        {
            var cutoff = eventTime - CompromiseWindow;
            _window.RemoveAll(x => x.Time < cutoff);
            _window.Add((eventTime, userClean, ipClean, isSuccess));

            string anomalyRule = string.Empty;
            string severity = isSuccess ? "info" : "medium";
            SecurityAlert? alert = null;

            if (!isSuccess && eventId == 4625)
            {
                var recentFails = _window.Count(x =>
                    !x.Success &&
                    x.Time >= eventTime - FailWindow &&
                    (string.Equals(x.Username, userClean, StringComparison.OrdinalIgnoreCase) ||
                     (ipClean != "-" && string.Equals(x.SourceIp, ipClean, StringComparison.OrdinalIgnoreCase))));

                if (recentFails >= BruteForceThreshold)
                {
                    anomalyRule = "AUTH-BRUTE-FORCE";
                    severity = "high";
                    alert = BuildAlert(
                        endpointId,
                        recordId,
                        eventTime,
                        anomalyRule,
                        "high",
                        $"Brute-force login burst: {recentFails} failed logons within 5 min for '{userClean}' from {ipClean}.",
                        "T1110",
                        userClean,
                        logonLabel,
                        ipClean,
                        recentFails);
                }
            }
            else if (eventId == 4624)
            {
                var priorFails = _window.Count(x =>
                    !x.Success &&
                    x.Time >= eventTime - CompromiseWindow &&
                    string.Equals(x.Username, userClean, StringComparison.OrdinalIgnoreCase));

                if (priorFails >= SuccessAfterFailThreshold && !IsSystemOrServiceAccount(userClean))
                {
                    anomalyRule = "AUTH-BRUTE-SUCCESS";
                    severity = "critical";
                    alert = BuildAlert(
                        endpointId,
                        recordId,
                        eventTime,
                        anomalyRule,
                        "critical",
                        $"Possible credential compromise: '{userClean}' succeeded logging on ({logonLabel}) after {priorFails} failed attempts.",
                        "T1110",
                        userClean,
                        logonLabel,
                        ipClean,
                        priorFails);
                }
                else if (logonType is 10 or 3 && IsPublicRoutableIp(ipClean))
                {
                    anomalyRule = "AUTH-RDP-EXTERNAL";
                    severity = "high";
                    alert = BuildAlert(
                        endpointId,
                        recordId,
                        eventTime,
                        anomalyRule,
                        "high",
                        $"External {logonLabel} logon accepted for '{userClean}' from public IP {ipClean}.",
                        "T1021.001",
                        userClean,
                        logonLabel,
                        ipClean,
                        0);
                }
                else if (logonType is 2 or 7 or 10 && !IsSystemOrServiceAccount(userClean) && IsOffHoursLocal(eventTime))
                {
                    anomalyRule = "AUTH-OFFHOURS-LOGON";
                    severity = "medium";
                    alert = BuildAlert(
                        endpointId,
                        recordId,
                        eventTime,
                        anomalyRule,
                        "medium",
                        $"Off-hours {logonLabel} logon by '{userClean}' at {eventTime.ToLocalTime():HH:mm} local time.",
                        "T1078",
                        userClean,
                        logonLabel,
                        ipClean,
                        0);
                }
            }

            // Skip noisy internal SYSTEM/DWM/UMFD background logons from UI login feed unless anomalous
            if (!IsSystemOrServiceAccount(userClean) || !string.IsNullOrEmpty(anomalyRule) || !isSuccess)
            {
                _recentEvents.Insert(0, new LoginEventSummary
                {
                    EventId = eventId,
                    EventTime = eventTime,
                    Username = userClean,
                    LogonType = logonType,
                    LogonTypeLabel = logonLabel,
                    SourceIp = ipClean,
                    Status = isSuccess ? "Success" : "Failed",
                    AnomalyRule = anomalyRule,
                    Severity = severity
                });
                if (_recentEvents.Count > 25)
                    _recentEvents.RemoveRange(25, _recentEvents.Count - 25);
            }

            return alert;
        }
    }

    public List<LoginEventSummary> GetRecentEvents()
    {
        lock (_gate)
        {
            return _recentEvents.ToList();
        }
    }

    public static string MapLogonType(int logonType) => logonType switch
    {
        2 => "Interactive (Console)",
        3 => "Network",
        4 => "Batch",
        5 => "Service",
        7 => "Workstation Unlock",
        8 => "NetworkCleartext",
        10 => "RemoteInteractive (RDP)",
        11 => "CachedInteractive",
        _ => $"Type-{logonType}"
    };

    public static bool IsSystemOrServiceAccount(string username)
    {
        if (string.IsNullOrWhiteSpace(username)) return true;
        var u = username.Trim();
        return u.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)
            || u.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase)
            || u.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase)
            || u.Equals("ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase)
            || u.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase)
            || u.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase)
            || u.EndsWith("$", StringComparison.Ordinal);
    }

    public static bool IsPublicRoutableIp(string ipStr)
    {
        if (string.IsNullOrWhiteSpace(ipStr) || ipStr is "-" or "::1" or "127.0.0.1")
            return false;
        if (!IPAddress.TryParse(ipStr, out var ip))
            return false;
        if (IPAddress.IsLoopback(ip))
            return false;
        var bytes = ip.GetAddressBytes();
        if (bytes.Length == 4)
        {
            if (bytes[0] == 10 || bytes[0] == 127 || bytes[0] == 0) return false;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return false;
            if (bytes[0] == 192 && bytes[1] == 168) return false;
            if (bytes[0] == 169 && bytes[1] == 254) return false;
            return true;
        }
        return !ip.IsIPv6LinkLocal && !ip.IsIPv6SiteLocal;
    }

    private static bool IsOffHoursLocal(DateTimeOffset eventTime)
    {
        var hour = eventTime.ToLocalTime().Hour;
        return hour is >= 0 and < 5;
    }

    private static SecurityAlert BuildAlert(
        string endpointId,
        long recordId,
        DateTimeOffset eventTime,
        string ruleId,
        string severity,
        string reason,
        string mitre,
        string username,
        string logonLabel,
        string sourceIp,
        int failCount)
    {
        var key = $"{endpointId}_auth_{ruleId}_{recordId}_{eventTime.ToUnixTimeSeconds()}";
        return new SecurityAlert
        {
            IdempotencyKey = key.Length > 64 ? key[..64] : key,
            EndpointId = endpointId,
            RuleId = ruleId,
            RuleVersion = "1.3.0",
            Severity = severity,
            EventTime = eventTime,
            Reason = reason,
            ConfidenceNotes = $"Correlated Windows Security logon anomaly ({mitre}).",
            Enforced = false,
            Evidence = new Dictionary<string, string>
            {
                ["mitre"] = mitre,
                ["username"] = username,
                ["logonType"] = logonLabel,
                ["sourceIp"] = sourceIp,
                ["recentFailures"] = failCount.ToString()
            }
        };
    }
}
