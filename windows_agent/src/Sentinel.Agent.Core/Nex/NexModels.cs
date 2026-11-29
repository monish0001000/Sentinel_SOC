using System.Text.Json.Serialization;

namespace Sentinel.Agent.Core.Nex;

public sealed class InstalledAppRecord
{
    public string PackageId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string Category { get; set; } = "Other";
    public string ExecutablePath { get; set; } = string.Empty;
    public string InstallLocation { get; set; } = string.Empty;
    public string Platform { get; set; } = "windows";
    public bool IsSystemApp { get; set; }
    public bool Launchable { get; set; } = true;
    public string IconBase64 { get; set; } = string.Empty;
}

public sealed class NexAppRule
{
    public string PackageId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public string Category { get; set; } = "Other";
    public bool Visible { get; set; } = true;
    public bool Allowed { get; set; } = true;
    public bool Blocked { get; set; }
    public int Order { get; set; }
    public bool ScheduleEnabled { get; set; }
    public List<int> ScheduleDays { get; set; } = new(); // 0=Sun..6=Sat
    public string ScheduleStartHHmm { get; set; } = "00:00";
    public string ScheduleEndHHmm { get; set; } = "23:59";
}

public sealed class NexSystemRestrictions
{
    public bool DisableTaskManager { get; set; }
    public bool DisableControlPanel { get; set; }
    public bool DisableRegistryTools { get; set; }
    public bool DisableRunDialog { get; set; }
    public bool BlockUsbStorage { get; set; }
    public bool RestrictBrowser { get; set; }
    public List<string> BrowserAllowedDomains { get; set; } = new();
    public List<string> BrowserBlockedDomains { get; set; } = new();
    public string KioskTitle { get; set; } = "Sentinel NEX Protected Workspace";
    public string BannerMessage { get; set; } = "This device is managed by Sentinel NEX. Only approved applications are permitted.";
    public bool AllowLocalRecovery { get; set; } = true;
}

public sealed class NexCanonicalPayload
{
    [JsonPropertyName("policyId")]
    public string PolicyId { get; set; } = string.Empty;

    [JsonPropertyName("policyVersion")]
    public int PolicyVersion { get; set; } = 1;

    [JsonPropertyName("rollbackAuthorized")]
    public bool RollbackAuthorized { get; set; }

    [JsonPropertyName("targetEndpointId")]
    public string TargetEndpointId { get; set; } = string.Empty;

    [JsonPropertyName("targetPlatform")]
    public string TargetPlatform { get; set; } = "windows";

    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "normal"; // normal | protected

    [JsonPropertyName("nonce")]
    public string Nonce { get; set; } = string.Empty;

    [JsonPropertyName("issuedAtIso")]
    public string IssuedAtIso { get; set; } = string.Empty;

    [JsonPropertyName("expiresAtIso")]
    public string ExpiresAtIso { get; set; } = string.Empty;

    [JsonPropertyName("recoveryPinSha256")]
    public string RecoveryPinSha256 { get; set; } = string.Empty;

    [JsonPropertyName("apps")]
    public List<NexAppRule> Apps { get; set; } = new();

    [JsonPropertyName("restrictions")]
    public NexSystemRestrictions Restrictions { get; set; } = new();
}

public sealed class NexDeploymentRecord
{
    public string DeploymentId { get; set; } = string.Empty;
    public string PolicyId { get; set; } = string.Empty;
    public int PolicyVersion { get; set; }
    public bool RollbackAuthorized { get; set; }
    public string TargetEndpointId { get; set; } = string.Empty;
    public string Mode { get; set; } = "normal";
    public string Nonce { get; set; } = string.Empty;
    public string PayloadSha256 { get; set; } = string.Empty;
    public string SignatureHmac { get; set; } = string.Empty;
    public string CanonicalPayload { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public string CreatedBy { get; set; } = string.Empty;
}

public sealed class NexCapabilityReport
{
    public string Platform { get; set; } = "windows";
    public string WindowsEdition { get; set; } = string.Empty;
    public string EditionFamily { get; set; } = "Home"; // Home | Pro | Enterprise | Education
    public bool IsElevatedService { get; set; }
    public bool AppLockerSupported { get; set; }
    public bool AppIdSvcRunning { get; set; }
    public bool ShellLauncherSupported { get; set; }
    public bool RegistryPoliciesSupported { get; set; } = true;
    public bool ProcessGuardSupported { get; set; } = true;
    public string SummaryNote { get; set; } = string.Empty;
}

public sealed class NexEndpointState
{
    public string Mode { get; set; } = "normal"; // normal | protected
    public string RequestedMode { get; set; } = string.Empty;
    public string ActivePolicyId { get; set; } = string.Empty;
    public int ActivePolicyVersion { get; set; }
    public string LastDeploymentId { get; set; } = string.Empty;
    public string EnforcementStatus { get; set; } = "normal"; // normal | enforced | partial | failed
    public string EnforcementMethod { get; set; } = string.Empty;
    public string ComplianceDetail { get; set; } = string.Empty;
    public int AppCount { get; set; }
    public string InventoryHash { get; set; } = string.Empty;
    public DateTimeOffset? InventoryUpdatedAt { get; set; }
    public DateTimeOffset? LastTransitionAt { get; set; }
    public NexCapabilityReport Capabilities { get; set; } = new();
}

public sealed class AgentReleaseManifest
{
    public string Platform { get; set; } = "windows";
    public string Version { get; set; } = string.Empty;
    public int BuildNumber { get; set; }
    public string FileName { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public string DownloadUrl { get; set; } = string.Empty;
    public string ReleaseNotes { get; set; } = string.Empty;
}

public sealed class AgentUpdateStatus
{
    public string AvailableVersion { get; set; } = string.Empty;
    public string UpdateState { get; set; } = "up_to_date"; // up_to_date | update_available | downloading | installing | updated | failed
    public DateTimeOffset LastCheckedAt { get; set; } = DateTimeOffset.UtcNow;
    public string ErrorMessage { get; set; } = string.Empty;
}

public sealed class NexComplianceAck
{
    public string AckId { get; set; } = string.Empty;
    public string DeploymentId { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public string PolicyId { get; set; } = string.Empty;
    public int PolicyVersion { get; set; }
    public string Mode { get; set; } = "normal";
    public string State { get; set; } = "received"; // pending_offline | received | enforced | partial | rejected | expired | failed | rolled_back
    public string EnforcementMethod { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public int BlockedAppCount { get; set; }
    public int AllowedAppCount { get; set; }
    public DateTimeOffset AcknowledgedAt { get; set; }
}

public sealed class NexWorkspaceStateFile
{
    public string Mode { get; set; } = "normal";
    public string EndpointId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string PolicyId { get; set; } = string.Empty;
    public int PolicyVersion { get; set; }
    public string RecoveryPinSha256 { get; set; } = string.Empty;
    public string EnforcementMethod { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public NexSystemRestrictions Restrictions { get; set; } = new();
    public List<NexAppRule> Apps { get; set; } = new();
}
