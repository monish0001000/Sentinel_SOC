using System.Text.RegularExpressions;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Detection;

/// <summary>
/// Deterministic endpoint detection engine (v1.3) evaluating real process trees,
/// command lines, writable temp execution, and C2 socket behavior.
/// </summary>
public static partial class DetectionEngine
{
    private static readonly HashSet<string> RiskyParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
        "onenote.exe", "msaccess.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "chrome.exe", "msedge.exe", "firefox.exe"
    };

    private static readonly HashSet<string> RiskyChildren = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wmic.exe",
        "certutil.exe", "bitsadmin.exe", "mshta.exe", "rundll32.exe",
        "regsvr32.exe", "cscript.exe", "wscript.exe"
    };

    private static readonly HashSet<int> HighRiskC2Ports = new()
    {
        4444, 1337, 31337, 9001, 9050, 6667, 5555
    };

    [GeneratedRegex(@"(?i)\b(bearer|token|password|apikey|api_key|secret)\s*[:=]\s*[^\s""']+", RegexOptions.Compiled)]
    private static partial Regex SecretParamRegex();

    [GeneratedRegex(@"(?i)(?:^|\s)-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}", RegexOptions.Compiled)]
    private static partial Regex EncodedPsRegex();

    public static string SanitizeCommandLine(string? cmdLine)
    {
        if (string.IsNullOrWhiteSpace(cmdLine)) return string.Empty;
        var clean = SecretParamRegex().Replace(cmdLine.Trim(), "$1=[REDACTED]");
        return clean.Length > 220 ? clean[..220] + "..." : clean;
    }

    public static (string RiskLevel, string RiskReason, string? RuleId, string? MitreTechnique) EvaluateProcess(
        ProcessNodeSummary proc,
        IEnumerable<string> suspiciousTempDirs)
    {
        var name = proc.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? proc.Name
            : $"{proc.Name}.exe";
        var parentName = string.IsNullOrWhiteSpace(proc.ParentName)
            ? string.Empty
            : (proc.ParentName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? proc.ParentName
                : $"{proc.ParentName}.exe");

        // Never self-trigger on Sentinel agent binaries
        if (name.StartsWith("Sentinel.Agent", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("SentinelAgentSetup.exe", StringComparison.OrdinalIgnoreCase))
        {
            return ("clean", string.Empty, null, null);
        }

        // 1. Suspicious parent -> child living-off-the-land spawn (MITRE T1059)
        if (!string.IsNullOrEmpty(parentName) && RiskyParents.Contains(parentName) && RiskyChildren.Contains(name))
        {
            return (
                "high",
                $"Suspicious lineage: '{parentName}' spawned interpreter '{name}' (MITRE T1059).",
                "LOTL-PARENT-CHILD",
                "T1059"
            );
        }

        // 2. Obfuscated / encoded or remote-fetch script execution (MITRE T1027 / T1059.001)
        var cmd = proc.CommandLine ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(cmd))
        {
            var hasEncodedFlag = EncodedPsRegex().IsMatch(cmd);
            var hasScriptMarker =
                cmd.Contains("FromBase64String", StringComparison.OrdinalIgnoreCase) ||
                cmd.Contains("Invoke-Expression", StringComparison.OrdinalIgnoreCase) ||
                cmd.Contains("DownloadString(", StringComparison.OrdinalIgnoreCase) ||
                cmd.Contains("iex(", StringComparison.OrdinalIgnoreCase) ||
                (cmd.Contains("-WindowStyle Hidden", StringComparison.OrdinalIgnoreCase) &&
                 cmd.Contains("http", StringComparison.OrdinalIgnoreCase));

            if (hasEncodedFlag || hasScriptMarker)
            {
                return (
                    "high",
                    $"Obfuscated or download-cradle command line detected on '{name}' (MITRE T1027).",
                    "ENC-CMD-EXEC",
                    "T1027"
                );
            }
        }

        // 3. Execution from user-writable or temporary directories (MITRE T1204)
        var exe = proc.ExecutablePath ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(exe))
        {
            foreach (var dir in suspiciousTempDirs)
            {
                if (!string.IsNullOrWhiteSpace(dir) && exe.StartsWith(dir, StringComparison.OrdinalIgnoreCase))
                {
                    return (
                        "suspicious",
                        $"Process '{name}' executing from user-writable/temp path '{dir}' (MITRE T1204).",
                        "PROC-TEMP-EXEC",
                        "T1204"
                    );
                }
            }
        }

        return ("clean", string.Empty, null, null);
    }

    public static List<SecurityAlert> EvaluateProcessesAndConnections(
        string endpointId,
        IEnumerable<ProcessNodeSummary> processes,
        IEnumerable<NetworkConnectionSummary> connections,
        IEnumerable<string> suspiciousTempDirs)
    {
        var alerts = new List<SecurityAlert>();
        var seenKeys = new HashSet<string>(StringComparer.Ordinal);
        var now = DateTimeOffset.UtcNow;

        foreach (var proc in processes)
        {
            var (risk, reason, ruleId, mitre) = EvaluateProcess(proc, suspiciousTempDirs);
            if (ruleId == null) continue;

            proc.RiskLevel = risk;
            proc.RiskReason = reason;

            var key = $"{endpointId}_det_{ruleId}_{proc.Pid}_{now:yyyyMMddHHmm}";
            if (!seenKeys.Add(key)) continue;

            alerts.Add(new SecurityAlert
            {
                IdempotencyKey = key.Length > 64 ? key[..64] : key,
                EndpointId = endpointId,
                RuleId = ruleId,
                RuleVersion = "1.3.0",
                Severity = risk == "high" ? "high" : "medium",
                EventTime = now,
                Reason = reason,
                ConfidenceNotes = $"Deterministic Detection Engine v1.3 rule ({mitre}).",
                Enforced = false,
                Evidence = new Dictionary<string, string>
                {
                    ["mitre"] = mitre ?? "T1059",
                    ["pid"] = proc.Pid.ToString(),
                    ["parentPid"] = proc.ParentPid.ToString(),
                    ["processName"] = proc.Name,
                    ["parentName"] = proc.ParentName,
                    ["executablePath"] = proc.ExecutablePath,
                    ["commandLine"] = proc.CommandLine
                }
            });
        }

        foreach (var conn in connections)
        {
            if (!string.Equals(conn.State, "Established", StringComparison.OrdinalIgnoreCase))
                continue;
            if (conn.RemoteAddress is "127.0.0.1" or "::1" or "0.0.0.0")
                continue;
            if (!HighRiskC2Ports.Contains(conn.RemotePort))
                continue;

            var key = $"{endpointId}_c2_{conn.ProcessId ?? 0}_{conn.RemoteAddress}_{conn.RemotePort}_{now:yyyyMMddHH}";
            if (!seenKeys.Add(key)) continue;

            alerts.Add(new SecurityAlert
            {
                IdempotencyKey = key.Length > 64 ? key[..64] : key,
                EndpointId = endpointId,
                RuleId = "NET-C2-PORT-EXFIL",
                RuleVersion = "1.3.0",
                Severity = "high",
                EventTime = now,
                Reason = $"Process '{conn.ProcessName ?? "unknown"}' (PID {conn.ProcessId ?? 0}) has established connection to high-risk port {conn.RemoteAddress}:{conn.RemotePort}.",
                ConfidenceNotes = "Non-loopback Established socket on known reverse-shell / C2 / Tor port (MITRE T1571).",
                Enforced = false,
                Evidence = new Dictionary<string, string>
                {
                    ["mitre"] = "T1571",
                    ["processName"] = conn.ProcessName ?? "unknown",
                    ["pid"] = (conn.ProcessId ?? 0).ToString(),
                    ["remoteAddress"] = conn.RemoteAddress,
                    ["remotePort"] = conn.RemotePort.ToString(),
                    ["remoteHost"] = conn.RemoteHost ?? string.Empty
                }
            });
        }

        return alerts;
    }
}
