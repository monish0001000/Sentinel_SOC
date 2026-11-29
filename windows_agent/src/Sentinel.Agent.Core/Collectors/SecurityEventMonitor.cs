using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Detection;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Collectors;

public sealed class SecurityEventMonitor : IDisposable
{
    private readonly string _endpointId;
    private readonly ILogger<SecurityEventMonitor>? _logger;
    private readonly Action<SecurityAlert> _onAlert;
    private readonly List<EventLogWatcher> _watchers = new();
    private readonly List<string> _suspiciousTempDirs;
    private readonly LoginAnomalyDetector _loginAnomalyDetector = new();

    public SecurityEventMonitor(
        string endpointId,
        Action<SecurityAlert> onAlert,
        IEnumerable<string>? suspiciousTempDirs = null,
        ILogger<SecurityEventMonitor>? logger = null)
    {
        _endpointId = endpointId;
        _onAlert = onAlert;
        _logger = logger;
        _suspiciousTempDirs = (suspiciousTempDirs ?? DefaultTempDirs())
            .Select(d => Environment.ExpandEnvironmentVariables(d).TrimEnd('\\'))
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .ToList();
    }

    public IReadOnlyList<string> SuspiciousTempDirs => _suspiciousTempDirs;

    public List<LoginEventSummary> GetRecentLoginEvents() => _loginAnomalyDetector.GetRecentEvents();

    private static IEnumerable<string> DefaultTempDirs() => new[]
    {
        @"%TEMP%",
        @"C:\Windows\Temp",
        @"C:\Users\Public"
    };

    public void StartWatchers()
    {
        // 1. Windows Security Log: Logons (4624/4625/4648), Account/Priv changes (4720/4726/4732), Firewall (4946-4948), Log clear (1102), Service install (4697)
        TryAttachWatcher("Security", "*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4697 or EventID=4720 or EventID=4726 or EventID=4732 or EventID=4946 or EventID=4947 or EventID=4948 or EventID=1102)]]");

        // 2. Windows System Log (Service state/install 7040/7045, unexpected shutdown 6008)
        TryAttachWatcher("System", "*[System[(EventID=7040 or EventID=7045 or EventID=6008)]]");

        // 3. Windows Defender Operational Log
        TryAttachWatcher("Microsoft-Windows-Windows Defender/Operational", "*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5010 or EventID=5012)]]");
    }

    private void TryAttachWatcher(string logName, string xpathQuery)
    {
        try
        {
            var query = new EventLogQuery(logName, PathType.LogName, xpathQuery);
            var watcher = new EventLogWatcher(query);
            watcher.EventRecordWritten += (_, args) => HandleEventRecord(logName, args);
            watcher.Enabled = true;
            _watchers.Add(watcher);
            _logger?.LogInformation("Attached event-driven Windows EventLogWatcher on {LogName}", logName);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or EventLogNotFoundException or EventLogException)
        {
            _logger?.LogWarning("Could not attach EventLogWatcher on {LogName}: {Reason}", logName, ex.Message);
        }
    }

    private void HandleEventRecord(string logName, EventRecordWrittenEventArgs args)
    {
        if (args.EventException != null || args.EventRecord == null) return;

        try
        {
            using var rec = args.EventRecord;
            var eventId = rec.Id;
            var time = rec.TimeCreated.HasValue
                ? new DateTimeOffset(rec.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero)
                : DateTimeOffset.UtcNow;

            if (logName == "Security" && eventId is 4624 or 4625 or 4648)
            {
                var fields = ParseEventDataXml(rec);
                fields.TryGetValue("TargetUserName", out var user);
                fields.TryGetValue("IpAddress", out var ip);
                var logonType = fields.TryGetValue("LogonType", out var ltStr) && int.TryParse(ltStr, out var lt) ? lt : 2;

                var anomalyAlert = _loginAnomalyDetector.RecordLogon(
                    _endpointId,
                    eventId,
                    time,
                    user ?? "unknown",
                    logonType,
                    ip ?? "-",
                    rec.RecordId ?? 0);

                if (anomalyAlert != null)
                {
                    _onAlert(anomalyAlert);
                }

                // Do not emit an alert for every normal 4624; always emit failed 4625 record individually too
                if (eventId != 4625)
                    return;
            }

            var (ruleId, severity, reason) = ClassifyEvent(logName, eventId);
            var key = $"{_endpointId}_evt_{logName.Replace(" ", "")}_{eventId}_{rec.RecordId ?? 0}";

            _onAlert(new SecurityAlert
            {
                IdempotencyKey = key.Length > 64 ? key[..64] : key,
                EndpointId = _endpointId,
                RuleId = ruleId,
                RuleVersion = "1.3.0",
                Severity = severity,
                EventTime = time,
                Reason = reason,
                ConfidenceNotes = "Direct Windows Event Log record; deterministic rule match.",
                Enforced = false,
                Evidence = new Dictionary<string, string>
                {
                    ["logName"] = logName,
                    ["eventId"] = eventId.ToString(),
                    ["recordId"] = (rec.RecordId ?? 0).ToString(),
                    ["provider"] = rec.ProviderName ?? "unknown"
                }
            });
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Error processing Windows EventRecord from {LogName}", logName);
        }
    }

    private static Dictionary<string, string> ParseEventDataXml(EventRecord rec)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var xml = rec.ToXml();
            if (string.IsNullOrWhiteSpace(xml)) return dict;
            var doc = XDocument.Parse(xml);
            foreach (var dataEl in doc.Descendants().Where(e => e.Name.LocalName == "Data"))
            {
                var name = dataEl.Attribute("Name")?.Value;
                if (!string.IsNullOrWhiteSpace(name))
                    dict[name] = dataEl.Value ?? string.Empty;
            }
        }
        catch
        {
            // Ignore malformed XML
        }
        return dict;
    }

    public static (string RuleId, string Severity, string Reason) ClassifyEvent(string logName, int eventId) =>
        (logName, eventId) switch
        {
            ("Security", 4625) => ("WIN-SEC-4625", "medium", "Failed Windows logon attempt detected (Event ID 4625)."),
            ("Security", 4697) => ("WIN-PERSIST-4697", "high", "New service installed on endpoint (Security Event ID 4697)."),
            ("Security", 4720) => ("WIN-SEC-4720", "medium", "Local user account created (Event ID 4720)."),
            ("Security", 4726) => ("WIN-SEC-4726", "medium", "Local user account deleted (Event ID 4726)."),
            ("Security", 4732) => ("WIN-PRIV-4732", "high", "Member added to privileged security-enabled local group (Event ID 4732)."),
            ("Security", 4946 or 4947 or 4948) => ("WIN-FW-CHANGE", "medium", $"Windows Firewall exception list modified (Event ID {eventId})."),
            ("Security", 1102) => ("WIN-SEC-1102", "critical", "Windows Security Audit Log was cleared (Event ID 1102)."),
            ("System", 7040) => ("WIN-SVC-7040", "low", "Windows service start type changed (Event ID 7040)."),
            ("System", 7045) => ("WIN-PERSIST-7045", "high", "New Windows service installed in System log (Event ID 7045)."),
            ("System", 6008) => ("WIN-SYS-6008", "medium", "Previous system shutdown was unexpected (Event ID 6008)."),
            (_, 1116 or 1117) => ("WIN-DEF-THREAT", "high", $"Windows Defender detected/acted on a threat (Event ID {eventId})."),
            (_, 5001 or 5010 or 5012) => ("WIN-DEF-DISABLED", "high", $"Windows Defender real-time or antispyware protection disabled (Event ID {eventId})."),
            _ => ($"WIN-EVT-{eventId}", "low", $"Windows event {eventId} recorded in {logName}.")
        };

    public List<SecurityAlert> ScanSuspiciousTempProcesses()
    {
        var alerts = new List<SecurityAlert>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var path = proc.MainModule?.FileName;
                if (string.IsNullOrEmpty(path)) continue;

                foreach (var dir in _suspiciousTempDirs)
                {
                    if (path.StartsWith(dir, StringComparison.OrdinalIgnoreCase))
                    {
                        var key = $"{_endpointId}_proc_{proc.Id}_{proc.StartTime.ToUniversalTime():yyyyMMddHHmmss}";
                        alerts.Add(new SecurityAlert
                        {
                            IdempotencyKey = key.Length > 64 ? key[..64] : key,
                            EndpointId = _endpointId,
                            RuleId = "PROC-TEMP-EXEC",
                            RuleVersion = "1.3.0",
                            Severity = "medium",
                            EventTime = DateTimeOffset.UtcNow,
                            Reason = $"Process '{proc.ProcessName}' executing from user-writable/temp directory.",
                            ConfidenceNotes = "Metadata-only heuristic; legitimate installers also run from temp directories.",
                            Enforced = false,
                            Evidence = new Dictionary<string, string>
                            {
                                ["processName"] = proc.ProcessName,
                                ["pid"] = proc.Id.ToString(),
                                ["executablePath"] = path
                            }
                        });
                        break;
                    }
                }
            }
            catch
            {
                // Protected process access denied
            }
            finally
            {
                proc.Dispose();
            }
        }
        return alerts;
    }

    public void Dispose()
    {
        foreach (var watcher in _watchers)
        {
            try
            {
                watcher.Enabled = false;
                watcher.Dispose();
            }
            catch
            {
                // Ignore
            }
        }
        _watchers.Clear();
    }
}
