using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Firewall;

public sealed partial class SafeFirewallManager
{
    public const string RulePrefix = "SentinelSOC_Managed_";
    private readonly AgentConfig _config;
    private readonly ILogger<SafeFirewallManager>? _logger;

    public bool IsHostIsolated { get; private set; }

    private static readonly HashSet<string> AllowedActions = new(StringComparer.Ordinal)
    {
        "block_ip",
        "unblock_ip",
        "block_port",
        "unblock_port",
        "block_app",
        "unblock_app",
        "enable_rule",
        "disable_rule",
        "enable_firewall_profile",
        "isolate_host",
        "unisolate_host",
        "query_status",
        "sync_now",
        "unenroll_agent",
        "lock_screen",
        "configure_telegram",
        "run_fim_scan",
        "update_fim_paths",
        "configure_nex_key",
        "refresh_inventory",
        "update_agent",
        "start_screen_monitor",
        "stop_screen_monitor",
        "capture_screenshot_now"
    };

    private static readonly HashSet<string> LifecycleOrTelemetryActions = new(StringComparer.Ordinal)
    {
        "sync_now",
        "unenroll_agent",
        "lock_screen",
        "configure_telegram",
        "run_fim_scan",
        "update_fim_paths",
        "configure_nex_key",
        "refresh_inventory",
        "update_agent",
        "start_screen_monitor",
        "stop_screen_monitor",
        "capture_screenshot_now"
    };

    [GeneratedRegex("^[A-Za-z0-9_.-]{1,64}$")]
    private static partial Regex SafeRuleSuffixRegex();

    [GeneratedRegex(@"^[A-Za-z]:\\[A-Za-z0-9 _().\\-]{3,220}\.exe$", RegexOptions.IgnoreCase)]
    private static partial Regex SafeExePathRegex();

    public SafeFirewallManager(AgentConfig config, ILogger<SafeFirewallManager>? logger = null)
    {
        _config = config;
        _logger = logger;
    }

    public (bool Valid, string Reason) ValidatePolicy(FirewallPolicy policy, string currentEndpointId)
    {
        if (!policy.Approved)
            return (false, "Policy is not approved.");

        if (!string.Equals(policy.TargetEndpointId, currentEndpointId, StringComparison.Ordinal))
            return (false, "Policy targetEndpointId does not match this endpoint.");

        if (policy.ExpiresAt <= DateTimeOffset.UtcNow)
            return (false, "Policy has expired.");

        if (!AllowedActions.Contains(policy.Action))
            return (false, $"Action '{policy.Action}' is not in the strict allowlist.");

        if (!LifecycleOrTelemetryActions.Contains(policy.Action) && !_config.EnableRemoteFirewallControl)
            return (false, "Remote firewall control is disabled in agent configuration.");

        if (policy.Action is "block_ip" or "unblock_ip")
        {
            if (string.IsNullOrWhiteSpace(policy.TargetIp))
                return (false, "Target IP or CIDR is required.");
            if (!IsAllowedTargetIp(policy.TargetIp, _config.AllowLabPrivateIpExceptions, out var ipReason))
                return (false, ipReason);
        }

        if (policy.Action is "block_port" or "unblock_port")
        {
            if (!policy.TargetPort.HasValue || policy.TargetPort.Value < 1 || policy.TargetPort.Value > 65535)
                return (false, "TargetPort must be between 1 and 65535.");
            var proto = (policy.Protocol ?? "TCP").ToUpperInvariant();
            if (proto is not ("TCP" or "UDP"))
                return (false, "Protocol must be TCP or UDP.");
        }

        if (policy.Action is "block_app" or "unblock_app")
        {
            if (!IsSafeProgramPath(policy.ProgramPath, out var appReason))
                return (false, appReason);
        }

        if (policy.Action is "enable_rule" or "disable_rule")
        {
            if (string.IsNullOrWhiteSpace(policy.RuleName) || !SafeRuleSuffixRegex().IsMatch(policy.RuleName))
                return (false, "Invalid managed rule name.");
        }

        if (policy.Action == "enable_firewall_profile")
        {
            var prof = (policy.ProfileName ?? "all").ToLowerInvariant();
            if (prof is not ("domain" or "private" or "public" or "all"))
                return (false, "Invalid firewall profile name.");
        }

        return (true, "Valid");
    }

    public static bool IsSafeProgramPath(string? rawPath, out string reason)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            reason = "ProgramPath is required.";
            return false;
        }
        var trimmed = rawPath.Trim();
        if (trimmed.Contains("..") || !SafeExePathRegex().IsMatch(trimmed))
        {
            reason = "ProgramPath must be a rooted Windows .exe path without shell metacharacters or '..' traversal.";
            return false;
        }
        reason = "OK";
        return true;
    }

    public static bool IsAllowedTargetIp(string rawIp, bool allowLabPrivate, out string reason)
    {
        var ipPart = rawIp.Trim();
        int? cidrPrefix = null;
        var slashIdx = ipPart.IndexOf('/');
        if (slashIdx >= 0)
        {
            if (!int.TryParse(ipPart[(slashIdx + 1)..], out var prefix))
            {
                reason = "Invalid CIDR prefix syntax.";
                return false;
            }
            cidrPrefix = prefix;
            ipPart = ipPart[..slashIdx];
        }

        if (!IPAddress.TryParse(ipPart, out var ip))
        {
            reason = "Invalid IP address syntax.";
            return false;
        }

        if (cidrPrefix.HasValue)
        {
            int maxPrefix = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            int minPrefix = ip.AddressFamily == AddressFamily.InterNetwork ? 8 : 32;
            if (cidrPrefix.Value < minPrefix || cidrPrefix.Value > maxPrefix)
            {
                reason = $"CIDR prefix /{cidrPrefix.Value} is out of safe bounds ({minPrefix}..{maxPrefix}).";
                return false;
            }
        }

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.Broadcast) || IPAddress.IsLoopback(ip))
        {
            reason = "Wildcard, broadcast, and loopback addresses are forbidden.";
            return false;
        }

        if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal)
        {
            reason = "Link-local, site-local, and multicast IPv6 addresses are forbidden.";
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] == 127 || b[0] >= 224)
            {
                reason = "Reserved/multicast/loopback IPv4 range is forbidden.";
                return false;
            }
            if (b[0] == 169 && b[1] == 254)
            {
                reason = "Link-local IPv4 range (169.254.0.0/16) is forbidden.";
                return false;
            }
            bool isPrivate = b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168);
            if (isPrivate && !allowLabPrivate)
            {
                reason = "Private RFC1918 IPv4 addresses are blocked unless lab exception is explicitly enabled.";
                return false;
            }
        }

        reason = "OK";
        return true;
    }

    public async Task<PolicyAck> ExecutePolicyAsync(FirewallPolicy policy, string currentEndpointId, CancellationToken ct)
    {
        var (valid, reason) = ValidatePolicy(policy, currentEndpointId);
        if (!valid)
        {
            var state = policy.ExpiresAt <= DateTimeOffset.UtcNow ? "expired" : "rejected";
            return new PolicyAck
            {
                AckId = $"{policy.PolicyId}_{state}",
                PolicyId = policy.PolicyId,
                EndpointId = currentEndpointId,
                State = state,
                Message = reason,
                AcknowledgedAt = DateTimeOffset.UtcNow
            };
        }

        try
        {
            var dirs = ParseDirections(policy.Direction);
            string message = policy.Action switch
            {
                "block_ip" => await AddIpBlockRulesAsync(policy.TargetIp!, dirs, ct),
                "unblock_ip" => await RemoveIpBlockRulesAsync(policy.TargetIp!, dirs, ct),
                "block_port" => await AddPortBlockRulesAsync(policy.TargetPort!.Value, (policy.Protocol ?? "TCP").ToUpperInvariant(), dirs, ct),
                "unblock_port" => await RemovePortBlockRulesAsync(policy.TargetPort!.Value, (policy.Protocol ?? "TCP").ToUpperInvariant(), dirs, ct),
                "block_app" => await AddAppBlockRulesAsync(policy.ProgramPath!.Trim(), dirs, ct),
                "unblock_app" => await RemoveAppBlockRulesAsync(policy.ProgramPath!.Trim(), dirs, ct),
                "enable_rule" => await SetRuleEnabledAsync(policy.RuleName!, true, ct),
                "disable_rule" => await SetRuleEnabledAsync(policy.RuleName!, false, ct),
                "enable_firewall_profile" => await EnableFirewallProfileAsync(policy.ProfileName ?? "all", ct),
                "isolate_host" => await IsolateHostAsync(ct),
                "unisolate_host" => await UnisolateHostAsync(ct),
                "query_status" => await QueryManagedRulesAndProfilesAsync(ct),
                _ => throw new InvalidOperationException("Unsupported action")
            };

            return new PolicyAck
            {
                AckId = $"{policy.PolicyId}_applied",
                PolicyId = policy.PolicyId,
                EndpointId = currentEndpointId,
                State = "applied",
                Message = message,
                AcknowledgedAt = DateTimeOffset.UtcNow
            };
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Failed to apply firewall policy {PolicyId}", policy.PolicyId);
            return new PolicyAck
            {
                AckId = $"{policy.PolicyId}_failed",
                PolicyId = policy.PolicyId,
                EndpointId = currentEndpointId,
                State = "failed",
                Message = ex.Message,
                AcknowledgedAt = DateTimeOffset.UtcNow
            };
        }
    }

    private static string[] ParseDirections(string? raw) => (raw ?? "Outbound").ToLowerInvariant() switch
    {
        "inbound" => new[] { "in" },
        "both" => new[] { "out", "in" },
        _ => new[] { "out" }
    };

    private static string SanitizeToken(string v) =>
        Regex.Replace(v, "[^A-Za-z0-9_.-]", "_");

    private static Task<string> AddIpBlockRulesAsync(string ip, string[] dirs, CancellationToken ct) =>
        RunMultiAsync(dirs.Select(dir => new[]
        {
            "advfirewall", "firewall", "add", "rule",
            $"name={RulePrefix}BlockIP_{dir}_{SanitizeToken(ip)}",
            $"dir={dir}", "action=block", $"remoteip={ip.Trim()}", "enable=yes"
        }), ct);

    private static Task<string> RemoveIpBlockRulesAsync(string ip, string[] dirs, CancellationToken ct) =>
        RunMultiBestEffortDeleteAsync(dirs.SelectMany(dir => new[]
        {
            new[] { "advfirewall", "firewall", "delete", "rule", $"name={RulePrefix}BlockIP_{dir}_{SanitizeToken(ip)}" },
            new[] { "advfirewall", "firewall", "delete", "rule", $"name={RulePrefix}Block_{ip.Replace(':', '_').Replace('.', '_')}" }
        }), ct);

    private static Task<string> AddPortBlockRulesAsync(int port, string proto, string[] dirs, CancellationToken ct) =>
        RunMultiAsync(dirs.Select(dir => new[]
        {
            "advfirewall", "firewall", "add", "rule",
            $"name={RulePrefix}BlockPort_{dir}_{proto}_{port}",
            $"dir={dir}", "action=block", $"protocol={proto}",
            dir == "in" ? $"localport={port}" : $"remoteport={port}",
            "enable=yes"
        }), ct);

    private static Task<string> RemovePortBlockRulesAsync(int port, string proto, string[] dirs, CancellationToken ct) =>
        RunMultiAsync(dirs.Select(dir => new[]
        {
            "advfirewall", "firewall", "delete", "rule",
            $"name={RulePrefix}BlockPort_{dir}_{proto}_{port}"
        }), ct);

    private static Task<string> AddAppBlockRulesAsync(string exePath, string[] dirs, CancellationToken ct)
    {
        var appName = SanitizeToken(Path.GetFileNameWithoutExtension(exePath));
        return RunMultiAsync(dirs.Select(dir => new[]
        {
            "advfirewall", "firewall", "add", "rule",
            $"name={RulePrefix}BlockApp_{dir}_{appName}",
            $"dir={dir}", "action=block", $"program={exePath}", "enable=yes"
        }), ct);
    }

    private static Task<string> RemoveAppBlockRulesAsync(string exePath, string[] dirs, CancellationToken ct)
    {
        var appName = SanitizeToken(Path.GetFileNameWithoutExtension(exePath));
        return RunMultiAsync(dirs.Select(dir => new[]
        {
            "advfirewall", "firewall", "delete", "rule",
            $"name={RulePrefix}BlockApp_{dir}_{appName}"
        }), ct);
    }

    private static Task<string> SetRuleEnabledAsync(string suffix, bool enabled, CancellationToken ct)
    {
        var ruleName = suffix.StartsWith(RulePrefix, StringComparison.Ordinal) ? suffix : $"{RulePrefix}{suffix}";
        return RunNetshAsync(new[]
        {
            "advfirewall", "firewall", "set", "rule", $"name={ruleName}", "new", $"enable={(enabled ? "yes" : "no")}"
        }, ct);
    }

    private static Task<string> EnableFirewallProfileAsync(string profile, CancellationToken ct)
    {
        var target = profile.ToLowerInvariant() switch
        {
            "domain" => "domainprofile",
            "private" => "privateprofile",
            "public" => "publicprofile",
            _ => "allprofiles"
        };
        return RunNetshAsync(new[] { "advfirewall", "set", target, "state", "on" }, ct);
    }

    private async Task<string> IsolateHostAsync(CancellationToken ct)
    {
        var selfExe = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(selfExe))
        {
            await RunNetshIgnoreErrorAsync(new[]
            {
                "advfirewall", "firewall", "add", "rule",
                $"name={RulePrefix}Isolation_AllowAgent",
                "dir=out", "action=allow", $"program={selfExe}", "enable=yes"
            }, ct);
        }
        await RunNetshIgnoreErrorAsync(new[]
        {
            "advfirewall", "firewall", "add", "rule",
            $"name={RulePrefix}Isolation_AllowDNS",
            "dir=out", "action=allow", "protocol=UDP", "remoteport=53", "enable=yes"
        }, ct);
        var res = await RunNetshAsync(new[] { "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound" }, ct);
        IsHostIsolated = true;
        return $"Host isolated (inbound & non-agent outbound blocked; Firebase C2 + DNS preserved): {res}";
    }

    private async Task<string> UnisolateHostAsync(CancellationToken ct)
    {
        var res = await RunNetshAsync(new[] { "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound" }, ct);
        await RunNetshIgnoreErrorAsync(new[] { "advfirewall", "firewall", "delete", "rule", $"name={RulePrefix}Isolation_AllowAgent" }, ct);
        await RunNetshIgnoreErrorAsync(new[] { "advfirewall", "firewall", "delete", "rule", $"name={RulePrefix}Isolation_AllowDNS" }, ct);
        IsHostIsolated = false;
        return $"Host network restored to blockinbound,allowoutbound: {res}";
    }

    private static async Task<string> QueryManagedRulesAndProfilesAsync(CancellationToken ct)
    {
        var profiles = await RunNetshAsync(new[] { "advfirewall", "show", "allprofiles", "state" }, ct);
        var rules = await RunNetshAsync(new[] { "advfirewall", "firewall", "show", "rule", "name=all" }, ct);
        var managedLines = new StringBuilder();
        foreach (var line in rules.Split('\n'))
        {
            if (line.Contains(RulePrefix, StringComparison.OrdinalIgnoreCase) ||
                line.TrimStart().StartsWith("Action:", StringComparison.OrdinalIgnoreCase) ||
                line.TrimStart().StartsWith("Direction:", StringComparison.OrdinalIgnoreCase) ||
                line.TrimStart().StartsWith("Enabled:", StringComparison.OrdinalIgnoreCase))
            {
                managedLines.AppendLine(line.Trim());
                if (managedLines.Length > 550) break;
            }
        }
        var summary = $"Profiles:\n{profiles}\n\nManaged Rules:\n{(managedLines.Length > 0 ? managedLines.ToString() : "None active")}";
        return summary.Length > 850 ? summary[..850] : summary;
    }

    private static async Task<string> RunMultiAsync(IEnumerable<string[]> commands, CancellationToken ct)
    {
        var outputs = new List<string>();
        foreach (var args in commands)
            outputs.Add(await RunNetshAsync(args, ct));
        return string.Join(" | ", outputs);
    }

    private static async Task<string> RunMultiBestEffortDeleteAsync(IEnumerable<string[]> commands, CancellationToken ct)
    {
        var successes = 0;
        string lastErr = string.Empty;
        foreach (var args in commands)
        {
            try
            {
                await RunNetshAsync(args, ct);
                successes++;
            }
            catch (Exception ex)
            {
                lastErr = ex.Message;
            }
        }
        if (successes == 0 && !string.IsNullOrEmpty(lastErr))
            throw new InvalidOperationException(lastErr);
        return $"Removed {successes} matching managed rule(s).";
    }

    private static async Task RunNetshIgnoreErrorAsync(string[] args, CancellationToken ct)
    {
        try { await RunNetshAsync(args, ct); } catch { }
    }

    private static async Task<string> RunNetshAsync(IEnumerable<string> args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "netsh.exe"),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start netsh.exe");
        var stdout = await proc.StandardOutput.ReadToEndAsync(ct);
        var stderr = await proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);

        if (proc.ExitCode != 0)
            throw new InvalidOperationException($"netsh exited {proc.ExitCode}: {stderr} {stdout}".Trim());

        return string.IsNullOrWhiteSpace(stdout) ? "OK" : stdout.Trim()[..Math.Min(stdout.Trim().Length, 400)];
    }
}
