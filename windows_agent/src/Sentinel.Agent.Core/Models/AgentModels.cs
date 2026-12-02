using System.Text.Json.Serialization;

namespace Sentinel.Agent.Core.Models;

public sealed class AgentConfig
{
    public string FirebaseProjectId { get; set; } = string.Empty;
    public string FirebaseWebApiKey { get; set; } = string.Empty;
    public string OwnerUid { get; set; } = string.Empty;
    public string? EnrollmentToken { get; set; }
    public string? FirestoreEmulatorHost { get; set; }
    public string? AuthEmulatorHost { get; set; }

    public int HeartbeatIntervalSeconds { get; set; } = 15;
    public int HistoricalSampleIntervalSeconds { get; set; } = 300;
    public int FimScanIntervalSeconds { get; set; } = 180;
    public int PolicyPollIntervalSeconds { get; set; } = 60;

    public int MaxQueueItems { get; set; } = 5000;
    public long MaxQueueSizeBytes { get; set; } = 50 * 1024 * 1024; // 50 MB
    public long MinFreeDiskBytes { get; set; } = 256 * 1024 * 1024; // 256 MB

    public bool EnableRemoteFirewallControl { get; set; } = false;
    public bool AllowLabPrivateIpExceptions { get; set; } = false;
    public List<string> FimMonitoredDirectories { get; set; } = new();
    public List<string> SuspiciousTempDirectories { get; set; } = new();
    public string? NexSigningKey { get; set; }

    public List<string> GetEffectiveFimDirectories()
    {
        if (FimMonitoredDirectories.Count > 0)
            return FimMonitoredDirectories;

        var defaults = new List<string>
        {
            @"C:\Windows\System32\drivers\etc",
            @"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
        };
        return defaults.Where(Directory.Exists).ToList();
    }
}

public sealed class AgentIdentity
{
    public string EndpointId { get; set; } = string.Empty;
    public string OwnerUid { get; set; } = string.Empty;
    public string AgentUid { get; set; } = string.Empty;
    public string RefreshToken { get; set; } = string.Empty;
    public string EnrollmentTokenHash { get; set; } = string.Empty;
    public DateTimeOffset EnrolledAt { get; set; }
    public string? TelegramBotToken { get; set; }
    public string? TelegramChatId { get; set; }
    public bool CaptureUnlockPhotos { get; set; } = true;
    public string? NexSigningKey { get; set; }
}

public sealed class SystemTelemetrySnapshot
{
    public string IdempotencyKey { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public DateTimeOffset CapturedAt { get; set; }
    public string Hostname { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public string OsBuild { get; set; } = string.Empty;
    public string AgentVersion { get; set; } = string.Empty;
    public string AgentIntegrityHash { get; set; } = string.Empty;

    public double CpuPercent { get; set; }
    public double MemoryPercent { get; set; }
    public long MemoryUsedMb { get; set; }
    public long MemoryAvailableMb { get; set; }
    public long MemoryTotalMb { get; set; }

    public double DiskPercent { get; set; }
    public long DiskFreeGb { get; set; }
    public long DiskTotalGb { get; set; }

    public long UptimeSeconds { get; set; }
    public int ProcessCount { get; set; }
    public bool FirewallEnabled { get; set; }

    public int? BatteryPercent { get; set; }
    public bool? IsCharging { get; set; }
    public string PowerSource { get; set; } = "Unknown";
    public bool CameraInUse { get; set; }
    public string CameraApp { get; set; } = string.Empty;
    public bool MicrophoneInUse { get; set; }
    public string MicrophoneApp { get; set; } = string.Empty;
    public string LocationStatus { get; set; } = "Unknown";
    public string FirewallProfilesSummary { get; set; } = string.Empty;
    public bool HostIsolated { get; set; }

    public long NetworkBytesSentPerSec { get; set; }
    public long NetworkBytesReceivedPerSec { get; set; }
    public List<NetworkInterfaceSummary> NetworkInterfaces { get; set; } = new();
    public List<NetworkConnectionSummary> ActiveConnections { get; set; } = new();
    public List<ProcessNodeSummary> ProcessTree { get; set; } = new();
    public List<LoginEventSummary> LoginEvents { get; set; } = new();
    public FimSummary? FimSummary { get; set; }
    public ScreenMonitorState? ScreenMonitorState { get; set; }
}

public sealed class ProcessNodeSummary
{
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public string Name { get; set; } = string.Empty;
    public string ParentName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public int SessionId { get; set; }
    public long MemoryMb { get; set; }
    public string RiskLevel { get; set; } = "clean"; // clean, suspicious, high
    public string RiskReason { get; set; } = string.Empty;
}

public sealed class LoginEventSummary
{
    public int EventId { get; set; }
    public DateTimeOffset EventTime { get; set; }
    public string Username { get; set; } = string.Empty;
    public int LogonType { get; set; }
    public string LogonTypeLabel { get; set; } = string.Empty;
    public string SourceIp { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty; // Success, Failed
    public string AnomalyRule { get; set; } = string.Empty;
    public string Severity { get; set; } = "info";
}

public sealed class FimChangeRecord
{
    public string FilePath { get; set; } = string.Empty;
    public string ChangeType { get; set; } = string.Empty; // modified, created, deleted
    public string PreviousSha256 { get; set; } = string.Empty;
    public string CurrentSha256 { get; set; } = string.Empty;
    public long FileSize { get; set; }
    public DateTimeOffset DetectedAtUtc { get; set; }
}

public sealed class FimSummary
{
    public List<string> MonitoredDirectories { get; set; } = new();
    public int TrackedFileCount { get; set; }
    public DateTimeOffset LastScanUtc { get; set; }
    public int DriftCount { get; set; }
    public List<FimChangeRecord> RecentChanges { get; set; } = new();
}

public sealed class NetworkInterfaceSummary
{
    public string Name { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    public long SpeedMbps { get; set; }
}

public sealed class NetworkConnectionSummary
{
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = string.Empty;
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string State { get; set; } = string.Empty;
    public int? ProcessId { get; set; }
    public string? ProcessName { get; set; }
    public string? RemoteHost { get; set; }
    public string BrowserUrl { get; set; } = "UNKNOWN";
    public string BrowserDomain { get; set; } = string.Empty;
    public string UrlSource { get; set; } = "unavailable";
}

public sealed class SecurityAlert
{
    public string IdempotencyKey { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;
    public string RuleVersion { get; set; } = "1.0.0";
    public string Severity { get; set; } = "medium"; // low, medium, high, critical
    public DateTimeOffset EventTime { get; set; }
    public string Reason { get; set; } = string.Empty;
    public string ConfidenceNotes { get; set; } = string.Empty;
    public bool Enforced { get; set; }
    public string Status { get; set; } = "open";
    public Dictionary<string, string> Evidence { get; set; } = new();
}

public sealed class FirewallPolicy
{
    public string PolicyId { get; set; } = string.Empty;
    public string TargetEndpointId { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string? TargetIp { get; set; }
    public int? TargetPort { get; set; }
    public string? Protocol { get; set; }
    public string? ProgramPath { get; set; }
    public string? ProfileName { get; set; }
    public string? Direction { get; set; } = "Outbound";
    public string? RuleName { get; set; }
    public string Reason { get; set; } = string.Empty;
    public string CreatedBy { get; set; } = string.Empty;
    public int Version { get; set; } = 1;
    public bool Approved { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public bool CaptureUnlockPhotos { get; set; }
    public int PhotoCount { get; set; } = 3;
    public string? TelegramBotToken { get; set; }
    public string? TelegramChatId { get; set; }
    public int IntervalSeconds { get; set; } = 5;
    public List<string> TargetPaths { get; set; } = new();
}

public sealed class ScreenMonitorState
{
    public bool Active { get; set; }
    public string SessionId { get; set; } = string.Empty;
    public int IntervalSeconds { get; set; } = 5;
    public DateTimeOffset? StartedAt { get; set; }
    public DateTimeOffset? LastFrameAt { get; set; }
    public DateTimeOffset? LastCaptureAt { get; set; }
    public string TelegramStatus { get; set; } = "unconfigured";
    public int TelegramDeliveredCount { get; set; }
    public string? LastError { get; set; }
}

public sealed class ScreenCaptureRecord
{
    public string CaptureId { get; set; } = string.Empty;
    public string SessionId { get; set; } = string.Empty;
    public string TriggerType { get; set; } = "periodic"; // periodic | on_demand
    public DateTimeOffset CapturedAt { get; set; }
    public string TelegramDeliveryState { get; set; } = "pending"; // pending | delivering | retrying | delivered | failed | unconfigured
    public string? TelegramMessageId { get; set; }
    public int RetryCount { get; set; }
    public string? ErrorMessage { get; set; }
}

public sealed class PolicyAck
{
    public string AckId { get; set; } = string.Empty;
    public string PolicyId { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public string State { get; set; } = "received"; // received, applied, rejected, expired, failed
    public string Message { get; set; } = string.Empty;
    public DateTimeOffset AcknowledgedAt { get; set; }
}

public enum QueueItemType
{
    Heartbeat = 1,
    Alert = 2,
    PolicyAck = 3,
    TelemetrySample = 4,
    NexAck = 5
}

public sealed class QueuedTelemetryItem
{
    public long Id { get; set; }
    public string IdempotencyKey { get; set; } = string.Empty;
    public QueueItemType ItemType { get; set; }
    public int Priority { get; set; }
    public string PayloadJson { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public int AttemptCount { get; set; }
}

public static class AgentHealthStates
{
    public const string Online = "online";
    public const string Reconnecting = "reconnecting";
    public const string Offline = "offline";
    public const string NeverConnected = "never_connected";
    public const string AuthFailure = "auth_failure";
    public const string Unhealthy = "unhealthy";
}

public static class AgentSyncStates
{
    public const string Synced = "synced";
    public const string QueuedOffline = "queued_offline";
    public const string Syncing = "syncing";
    public const string Error = "error";
}

public sealed class CapturedPacketRecord
{
    public long PacketNo { get; set; }
    public DateTimeOffset CapturedAtUtc { get; set; }
    public string SrcIp { get; set; } = string.Empty;
    public string DstIp { get; set; } = string.Empty;
    public int SrcPort { get; set; }
    public int DstPort { get; set; }
    public string Protocol { get; set; } = "TCP";
    public string TransportLayer { get; set; } = "TCP";
    public int LengthBytes { get; set; }
    public int? ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string InterfaceName { get; set; } = string.Empty;
    public string TcpFlags { get; set; } = string.Empty;
    public string ConnectionState { get; set; } = string.Empty;
    public uint? SeqNum { get; set; }
    public uint? AckNum { get; set; }
    public int Ttl { get; set; }
    public string DnsQuery { get; set; } = string.Empty;
    public string DnsAnswers { get; set; } = string.Empty;
    public string TlsSni { get; set; } = string.Empty;
    public string TlsVersion { get; set; } = string.Empty;
    public string BrowserUrl { get; set; } = "UNKNOWN";
    public string BrowserDomain { get; set; } = string.Empty;
    public string UrlSource { get; set; } = "unavailable";
    public string PayloadPreview { get; set; } = string.Empty;
    public string RawFrameBase64 { get; set; } = string.Empty;
}

public sealed class BrowserNavigationEvent
{
    public string BrowserName { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public DateTimeOffset VisitedAtUtc { get; set; }
}

public sealed class IsolationVerificationResult
{
    public bool Isolated { get; set; }
    public bool SocReachable { get; set; }
    public bool ExternalBlocked { get; set; }
    public string SocTestTarget { get; set; } = "firestore.googleapis.com:443";
    public string ExternalTestTarget { get; set; } = "1.1.1.1:443";
    public DateTimeOffset VerifiedAtUtc { get; set; }
    public string Detail { get; set; } = string.Empty;
}

public sealed class EndpointRiskAssessment
{
    public int Score { get; set; }
    public string Category { get; set; } = "low"; // low | medium | high | critical
    public List<string> Reasons { get; set; } = new();
    public List<string> Recommendations { get; set; } = new();
    public DateTimeOffset CalculatedAtUtc { get; set; }
}
