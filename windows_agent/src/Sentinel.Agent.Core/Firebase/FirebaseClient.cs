using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Nex;

namespace Sentinel.Agent.Core.Firebase;

public sealed class FirebaseClient : IDisposable
{
    private readonly AgentConfig _config;
    private readonly HttpClient _http;
    private readonly ILogger<FirebaseClient>? _logger;

    private string? _idToken;
    private DateTimeOffset _idTokenExpiresAt = DateTimeOffset.MinValue;

    public FirebaseClient(AgentConfig config, ILogger<FirebaseClient>? logger = null, HttpMessageHandler? customHandler = null)
    {
        _config = config;
        _logger = logger;

        var handler = customHandler ?? new SocketsHttpHandler
        {
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            },
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };

        _http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
    }

    private string AuthBaseUrl => string.IsNullOrWhiteSpace(_config.AuthEmulatorHost)
        ? "https://identitytoolkit.googleapis.com"
        : $"http://{_config.AuthEmulatorHost}/identitytoolkit.googleapis.com";

    private string TokenBaseUrl => string.IsNullOrWhiteSpace(_config.AuthEmulatorHost)
        ? "https://securetoken.googleapis.com"
        : $"http://{_config.AuthEmulatorHost}/securetoken.googleapis.com";

    private string FirestoreBaseUrl => string.IsNullOrWhiteSpace(_config.FirestoreEmulatorHost)
        ? $"https://firestore.googleapis.com/v1/projects/{_config.FirebaseProjectId}/databases/(default)/documents"
        : $"http://{_config.FirestoreEmulatorHost}/v1/projects/{_config.FirebaseProjectId}/databases/(default)/documents";

    public static string ComputeSha256Hex(string input)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public async Task<(string AgentUid, string RefreshToken, string IdToken)> SignInAnonymouslyAsync(CancellationToken ct)
    {
        var url = $"{AuthBaseUrl}/v1/accounts:signUp?key={Uri.EscapeDataString(_config.FirebaseWebApiKey)}";
        using var content = new StringContent("{\"returnSecureToken\":true}", Encoding.UTF8, "application/json");
        using var resp = await _http.PostAsync(url, content, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);

        if (!resp.IsSuccessStatusCode)
            throw new FirebaseAuthException($"Anonymous sign-in failed ({(int)resp.StatusCode}): {body}");

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var uid = root.GetProperty("localId").GetString()!;
        var refresh = root.GetProperty("refreshToken").GetString()!;
        var idToken = root.GetProperty("idToken").GetString()!;
        var expiresIn = int.TryParse(root.GetProperty("expiresIn").GetString(), out var sec) ? sec : 3600;

        _idToken = idToken;
        _idTokenExpiresAt = DateTimeOffset.UtcNow.AddSeconds(expiresIn - 60);
        return (uid, refresh, idToken);
    }

    public async Task<string> EnsureValidIdTokenAsync(AgentIdentity identity, Action<AgentIdentity>? onRotated, CancellationToken ct)
    {
        if (!string.IsNullOrEmpty(_idToken) && DateTimeOffset.UtcNow < _idTokenExpiresAt)
            return _idToken;

        var url = $"{TokenBaseUrl}/v1/token?key={Uri.EscapeDataString(_config.FirebaseWebApiKey)}";
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = identity.RefreshToken
        });

        using var resp = await _http.PostAsync(url, form, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);

        if (!resp.IsSuccessStatusCode)
        {
            if (resp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                throw new FirebaseAuthException($"Refresh token rejected ({(int)resp.StatusCode})");
            throw new HttpRequestException($"Token refresh transient error ({(int)resp.StatusCode})");
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        _idToken = root.GetProperty("id_token").GetString()!;
        var newRefresh = root.GetProperty("refresh_token").GetString()!;
        var expiresIn = int.TryParse(root.GetProperty("expires_in").GetString(), out var sec) ? sec : 3600;
        _idTokenExpiresAt = DateTimeOffset.UtcNow.AddSeconds(expiresIn - 60);

        if (!string.Equals(newRefresh, identity.RefreshToken, StringComparison.Ordinal))
        {
            identity.RefreshToken = newRefresh;
            onRotated?.Invoke(identity);
        }

        return _idToken;
    }

    public async Task<AgentIdentity> EnrollEndpointAsync(string endpointId, string pairingToken, string osVersion, string agentVersion, CancellationToken ct)
    {
        var tokenHash = ComputeSha256Hex(pairingToken);
        var (agentUid, refreshToken, idToken) = await SignInAnonymouslyAsync(ct);

        // 1. Atomically claim single-use enrollment token
        var claimUrl = $"{FirestoreBaseUrl}/enrollments/{Uri.EscapeDataString(tokenHash)}" +
                       "?updateMask.fieldPaths=used&updateMask.fieldPaths=claimedByAgentUid&updateMask.fieldPaths=claimedEndpointId&currentDocument.exists=true";

        var claimPayload = new
        {
            fields = new
            {
                used = BoolVal(true),
                claimedByAgentUid = StringVal(agentUid),
                claimedEndpointId = StringVal(endpointId)
            }
        };

        await SendFirestoreRequestAsync(HttpMethod.Patch, claimUrl, idToken, claimPayload, ct);

        // 2. Create endpoint document bound to this agentUid & enrollmentTokenHash
        var endpointUrl = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(_config.OwnerUid)}/endpoints?documentId={Uri.EscapeDataString(endpointId)}";
        var endpointPayload = new
        {
            fields = new
            {
                endpointId = StringVal(endpointId),
                ownerUid = StringVal(_config.OwnerUid),
                agentUid = StringVal(agentUid),
                enrollmentTokenHash = StringVal(tokenHash),
                hostname = StringVal(Environment.MachineName),
                osVersion = StringVal(osVersion),
                agentVersion = StringVal(agentVersion),
                revoked = BoolVal(false),
                status = StringVal(AgentHealthStates.Online),
                healthState = StringVal(AgentHealthStates.Online),
                syncState = StringVal(AgentSyncStates.Synced),
                lastSeenAt = TimestampVal(DateTimeOffset.UtcNow)
            }
        };

        await SendFirestoreRequestAsync(HttpMethod.Post, endpointUrl, idToken, endpointPayload, ct);

        return new AgentIdentity
        {
            EndpointId = endpointId,
            OwnerUid = _config.OwnerUid,
            AgentUid = agentUid,
            RefreshToken = refreshToken,
            EnrollmentTokenHash = tokenHash,
            EnrolledAt = DateTimeOffset.UtcNow
        };
    }

    public async Task UploadHeartbeatAsync(
        AgentIdentity identity,
        string idToken,
        SystemTelemetrySnapshot snap,
        int pendingQueueCount,
        string syncState,
        CancellationToken ct,
        List<InstalledAppRecord>? installedApps = null,
        NexEndpointState? nexState = null,
        AgentUpdateStatus? updateStatus = null)
    {
        var maskFields = new List<string>
        {
            "hostname", "osVersion", "osBuild", "agentVersion", "lastSeenAt",
            "uptimeSeconds", "status", "healthState", "syncState",
            "pendingQueueCount", "latestMetrics", "activeConnections", "firewallEnabled", "agentIntegrityHash", "deviceSensors",
            "processTree", "fimSummary", "loginEvents"
        };
        if (nexState != null) maskFields.Add("nexState");
        if (updateStatus != null) maskFields.Add("updateStatus");
        if (snap.ScreenMonitorState != null) maskFields.Add("screenMonitorState");

        var mask = string.Join("&", maskFields.Select(f => $"updateMask.fieldPaths={f}"));

        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}?{mask}";

        var connectionValues = snap.ActiveConnections
            .Take(25)
            .Select(c => new
            {
                mapValue = new
                {
                    fields = new
                    {
                        protocol = StringVal(c.Protocol),
                        localAddress = StringVal(c.LocalAddress),
                        localPort = IntVal(c.LocalPort),
                        remoteAddress = StringVal(c.RemoteAddress),
                        remotePort = IntVal(c.RemotePort),
                        remoteHost = StringVal(c.RemoteHost ?? string.Empty),
                        state = StringVal(c.State),
                        processId = IntVal(c.ProcessId ?? 0),
                        processName = StringVal(c.ProcessName ?? string.Empty),
                        browserUrl = StringVal(c.BrowserUrl),
                        browserDomain = StringVal(c.BrowserDomain),
                        urlSource = StringVal(c.UrlSource)
                    }
                }
            })
            .ToArray();

        var processValues = snap.ProcessTree
            .Take(60)
            .Select(p => new
            {
                mapValue = new
                {
                    fields = new
                    {
                        pid = IntVal(p.Pid),
                        parentPid = IntVal(p.ParentPid),
                        name = StringVal(p.Name),
                        parentName = StringVal(p.ParentName),
                        executablePath = StringVal(p.ExecutablePath),
                        commandLine = StringVal(p.CommandLine),
                        sessionId = IntVal(p.SessionId),
                        memoryMb = IntVal(p.MemoryMb),
                        riskLevel = StringVal(p.RiskLevel),
                        riskReason = StringVal(p.RiskReason)
                    }
                }
            })
            .ToArray();

        var loginValues = snap.LoginEvents
            .Take(20)
            .Select(le => new
            {
                mapValue = new
                {
                    fields = new
                    {
                        eventId = IntVal(le.EventId),
                        eventTime = TimestampVal(le.EventTime),
                        username = StringVal(le.Username),
                        logonType = IntVal(le.LogonType),
                        logonTypeLabel = StringVal(le.LogonTypeLabel),
                        sourceIp = StringVal(le.SourceIp),
                        status = StringVal(le.Status),
                        anomalyRule = StringVal(le.AnomalyRule),
                        severity = StringVal(le.Severity)
                    }
                }
            })
            .ToArray();

        var fimDirs = (snap.FimSummary?.MonitoredDirectories ?? new List<string>())
            .Select(StringVal)
            .ToArray();
        var fimChanges = (snap.FimSummary?.RecentChanges ?? new List<FimChangeRecord>())
            .Take(15)
            .Select(fc => new
            {
                mapValue = new
                {
                    fields = new
                    {
                        filePath = StringVal(fc.FilePath),
                        changeType = StringVal(fc.ChangeType),
                        previousSha256 = StringVal(fc.PreviousSha256),
                        currentSha256 = StringVal(fc.CurrentSha256),
                        fileSize = IntVal(fc.FileSize),
                        detectedAt = TimestampVal(fc.DetectedAtUtc)
                    }
                }
            })
            .ToArray();

        var fimFields = new Dictionary<string, object>
        {
            ["monitoredDirectories"] = new { arrayValue = new { values = fimDirs } },
            ["trackedFileCount"] = IntVal(snap.FimSummary?.TrackedFileCount ?? 0),
            ["lastScanAt"] = TimestampVal(snap.FimSummary?.LastScanUtc ?? snap.CapturedAt),
            ["driftCount"] = IntVal(snap.FimSummary?.DriftCount ?? 0),
            ["recentChanges"] = new { arrayValue = new { values = fimChanges } }
        };

        var payloadFields = new Dictionary<string, object>
        {
            ["hostname"] = StringVal(snap.Hostname),
            ["osVersion"] = StringVal(snap.OsVersion),
            ["osBuild"] = StringVal(snap.OsBuild),
            ["agentVersion"] = StringVal(snap.AgentVersion),
            ["agentIntegrityHash"] = StringVal(snap.AgentIntegrityHash),
            ["lastSeenAt"] = TimestampVal(snap.CapturedAt),
            ["uptimeSeconds"] = IntVal(snap.UptimeSeconds),
            ["status"] = StringVal(AgentHealthStates.Online),
            ["healthState"] = StringVal(AgentHealthStates.Online),
            ["syncState"] = StringVal(syncState),
            ["pendingQueueCount"] = IntVal(pendingQueueCount),
            ["firewallEnabled"] = BoolVal(snap.FirewallEnabled),
            ["deviceSensors"] = new
            {
                mapValue = new
                {
                    fields = new Dictionary<string, object>
                    {
                        ["batteryPercent"] = snap.BatteryPercent.HasValue ? IntVal(snap.BatteryPercent.Value) : new { nullValue = (string?)null },
                        ["isCharging"] = snap.IsCharging.HasValue ? BoolVal(snap.IsCharging.Value) : new { nullValue = (string?)null },
                        ["powerSource"] = StringVal(snap.PowerSource),
                        ["cameraInUse"] = BoolVal(snap.CameraInUse),
                        ["cameraApp"] = StringVal(snap.CameraApp),
                        ["microphoneInUse"] = BoolVal(snap.MicrophoneInUse),
                        ["microphoneApp"] = StringVal(snap.MicrophoneApp),
                        ["locationStatus"] = StringVal(snap.LocationStatus),
                        ["firewallProfilesSummary"] = StringVal(snap.FirewallProfilesSummary),
                        ["hostIsolated"] = BoolVal(snap.HostIsolated)
                    }
                }
            },
            ["activeConnections"] = new { arrayValue = new { values = connectionValues } },
            ["processTree"] = new { arrayValue = new { values = processValues } },
            ["loginEvents"] = new { arrayValue = new { values = loginValues } },
            ["fimSummary"] = new { mapValue = new { fields = fimFields } },
            ["latestMetrics"] = new
            {
                mapValue = new
                {
                    fields = new
                    {
                        cpuPercent = DoubleVal(snap.CpuPercent),
                        memoryPercent = DoubleVal(snap.MemoryPercent),
                        memoryUsedMb = IntVal(snap.MemoryUsedMb),
                        memoryTotalMb = IntVal(snap.MemoryTotalMb),
                        diskPercent = DoubleVal(snap.DiskPercent),
                        diskFreeGb = IntVal(snap.DiskFreeGb),
                        diskTotalGb = IntVal(snap.DiskTotalGb),
                        processCount = IntVal(snap.ProcessCount),
                        networkTxBytesPerSec = IntVal(snap.NetworkBytesSentPerSec),
                        networkRxBytesPerSec = IntVal(snap.NetworkBytesReceivedPerSec)
                    }
                }
            }
        };

        if (nexState != null)
        {
            payloadFields["nexState"] = new
            {
                mapValue = new
                {
                    fields = new Dictionary<string, object>
                    {
                        ["mode"] = StringVal(nexState.Mode),
                        ["requestedMode"] = StringVal(nexState.RequestedMode),
                        ["activePolicyId"] = StringVal(nexState.ActivePolicyId),
                        ["activePolicyVersion"] = IntVal(nexState.ActivePolicyVersion),
                        ["lastDeploymentId"] = StringVal(nexState.LastDeploymentId),
                        ["enforcementStatus"] = StringVal(nexState.EnforcementStatus),
                        ["enforcementMethod"] = StringVal(nexState.EnforcementMethod),
                        ["complianceDetail"] = StringVal(nexState.ComplianceDetail),
                        ["appCount"] = IntVal(nexState.AppCount),
                        ["inventoryHash"] = StringVal(nexState.InventoryHash),
                        ["lastTransitionAt"] = TimestampVal(nexState.LastTransitionAt ?? DateTimeOffset.UtcNow),
                        ["capabilities"] = new
                        {
                            mapValue = new
                            {
                                fields = new
                                {
                                    platform = StringVal(nexState.Capabilities.Platform),
                                    windowsEdition = StringVal(nexState.Capabilities.WindowsEdition),
                                    editionFamily = StringVal(nexState.Capabilities.EditionFamily),
                                    isElevatedService = BoolVal(nexState.Capabilities.IsElevatedService),
                                    appLockerSupported = BoolVal(nexState.Capabilities.AppLockerSupported),
                                    appIdSvcRunning = BoolVal(nexState.Capabilities.AppIdSvcRunning),
                                    shellLauncherSupported = BoolVal(nexState.Capabilities.ShellLauncherSupported),
                                    registryPoliciesSupported = BoolVal(nexState.Capabilities.RegistryPoliciesSupported),
                                    processGuardSupported = BoolVal(nexState.Capabilities.ProcessGuardSupported),
                                    summaryNote = StringVal(nexState.Capabilities.SummaryNote)
                                }
                            }
                        }
                    }
                }
            };
        }

        if (updateStatus != null)
        {
            payloadFields["updateStatus"] = new
            {
                mapValue = new
                {
                    fields = new
                    {
                        availableVersion = StringVal(updateStatus.AvailableVersion),
                        updateState = StringVal(updateStatus.UpdateState),
                        lastCheckedAt = TimestampVal(updateStatus.LastCheckedAt),
                        errorMessage = StringVal(updateStatus.ErrorMessage)
                    }
                }
            };
        }

        if (snap.ScreenMonitorState != null)
        {
            var ms = snap.ScreenMonitorState;
            var msFields = new Dictionary<string, object>
            {
                ["active"] = BoolVal(ms.Active),
                ["sessionId"] = StringVal(ms.SessionId),
                ["intervalSeconds"] = IntVal(ms.IntervalSeconds),
                ["telegramStatus"] = StringVal(ms.TelegramStatus),
                ["telegramDeliveredCount"] = IntVal(ms.TelegramDeliveredCount)
            };
            if (ms.StartedAt.HasValue) msFields["startedAt"] = TimestampVal(ms.StartedAt.Value);
            if (ms.LastFrameAt.HasValue) msFields["lastFrameAt"] = TimestampVal(ms.LastFrameAt.Value);
            if (ms.LastCaptureAt.HasValue) msFields["lastCaptureAt"] = TimestampVal(ms.LastCaptureAt.Value);
            if (!string.IsNullOrWhiteSpace(ms.LastError)) msFields["lastError"] = StringVal(ms.LastError);

            payloadFields["screenMonitorState"] = new
            {
                mapValue = new { fields = msFields }
            };
        }

        _ = installedApps; // Uploaded via dedicated lightweight subcollection /inventory/apps
        var payload = new { fields = payloadFields };

        await SendFirestoreRequestAsync(HttpMethod.Patch, url, idToken, payload, ct);
    }

    public async Task UploadInventoryAsync(
        AgentIdentity identity,
        string idToken,
        string inventoryHash,
        List<InstalledAppRecord> apps,
        CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/inventory/apps";
        var appVals = apps.Take(120).Select(a => new
        {
            mapValue = new
            {
                fields = new
                {
                    packageId = StringVal(a.PackageId),
                    name = StringVal(a.Name),
                    version = StringVal(a.Version),
                    publisher = StringVal(a.Publisher),
                    category = StringVal(a.Category),
                    executablePath = StringVal(a.ExecutablePath),
                    installLocation = StringVal(a.InstallLocation),
                    platform = StringVal(a.Platform),
                    isSystemApp = BoolVal(a.IsSystemApp),
                    launchable = BoolVal(a.Launchable),
                    iconBase64 = StringVal(a.IconBase64)
                }
            }
        }).ToArray();

        var payload = new
        {
            fields = new
            {
                endpointId = StringVal(identity.EndpointId),
                inventoryHash = StringVal(inventoryHash),
                updatedAt = TimestampVal(DateTimeOffset.UtcNow),
                apps = new { arrayValue = new { values = appVals } }
            }
        };

        await SendFirestoreRequestAsync(HttpMethod.Patch, url, idToken, payload, ct);
    }

    public async Task<AgentReleaseManifest?> FetchReleaseManifestAsync(string platform, string idToken, CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/releases/{Uri.EscapeDataString(platform)}";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);

        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;

        var json = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("fields", out var f)) return null;

        return new AgentReleaseManifest
        {
            Platform = GetStr(f, "platform"),
            Version = GetStr(f, "version"),
            BuildNumber = GetOptInt(f, "buildNumber") ?? 0,
            FileName = GetStr(f, "fileName"),
            Sha256 = GetStr(f, "sha256"),
            DownloadUrl = GetStr(f, "downloadUrl"),
            ReleaseNotes = GetStr(f, "releaseNotes")
        };
    }

    public async Task UploadTelemetrySampleAsync(AgentIdentity identity, string idToken, SystemTelemetrySnapshot snap, CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/telemetry?documentId={Uri.EscapeDataString(snap.IdempotencyKey)}";
        var payload = new
        {
            fields = new
            {
                endpointId = StringVal(snap.EndpointId),
                idempotencyKey = StringVal(snap.IdempotencyKey),
                capturedAt = TimestampVal(snap.CapturedAt),
                cpuPercent = DoubleVal(snap.CpuPercent),
                memoryPercent = DoubleVal(snap.MemoryPercent),
                diskPercent = DoubleVal(snap.DiskPercent),
                uptimeSeconds = IntVal(snap.UptimeSeconds),
                processCount = IntVal(snap.ProcessCount),
                networkTxBytesPerSec = IntVal(snap.NetworkBytesSentPerSec),
                networkRxBytesPerSec = IntVal(snap.NetworkBytesReceivedPerSec)
            }
        };

        await SendFirestoreCreateIdempotentAsync(url, idToken, payload, ct);
    }

    public async Task UploadAlertAsync(AgentIdentity identity, string idToken, SecurityAlert alert, CancellationToken ct)
    {
        var safeKey = string.IsNullOrWhiteSpace(alert.IdempotencyKey)
            ? $"alert_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}"
            : alert.IdempotencyKey.Replace("/", "_").Replace("\\", "_").Trim();
        if (safeKey.Length > 64) safeKey = safeKey[..64];

        var safeSeverity = alert.Severity?.ToLowerInvariant() switch
        {
            "critical" or "high" or "medium" or "low" => alert.Severity.ToLowerInvariant(),
            _ => "low"
        };

        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/alerts?documentId={Uri.EscapeDataString(safeKey)}";
        var evidenceFields = alert.Evidence.ToDictionary(kv => kv.Key, kv => (object)StringVal(kv.Value ?? string.Empty));

        var payload = new
        {
            fields = new
            {
                endpointId = StringVal(identity.EndpointId),
                idempotencyKey = StringVal(safeKey),
                ruleId = StringVal(string.IsNullOrWhiteSpace(alert.RuleId) ? "SENTINEL-RULE" : alert.RuleId),
                ruleVersion = StringVal(string.IsNullOrWhiteSpace(alert.RuleVersion) ? "1.5.2" : alert.RuleVersion),
                severity = StringVal(safeSeverity),
                eventTime = TimestampVal(alert.EventTime == default ? DateTimeOffset.UtcNow : alert.EventTime),
                reason = StringVal(alert.Reason.Length > 1000 ? alert.Reason[..1000] : alert.Reason),
                confidenceNotes = StringVal(alert.ConfidenceNotes ?? string.Empty),
                enforced = BoolVal(alert.Enforced),
                status = StringVal("open"),
                evidence = new { mapValue = new { fields = evidenceFields } }
            }
        };

        await SendFirestoreCreateIdempotentAsync(url, idToken, payload, ct);
    }

    public async Task UploadPolicyAckAsync(AgentIdentity identity, string idToken, PolicyAck ack, CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/policyAcks?documentId={Uri.EscapeDataString(ack.AckId)}";
        var payload = new
        {
            fields = new
            {
                endpointId = StringVal(ack.EndpointId),
                policyId = StringVal(ack.PolicyId),
                state = StringVal(ack.State),
                message = StringVal(ack.Message),
                acknowledgedAt = TimestampVal(ack.AcknowledgedAt)
            }
        };

        await SendFirestoreCreateIdempotentAsync(url, idToken, payload, ct);
    }

    public async Task<List<FirewallPolicy>> FetchPoliciesAsync(AgentIdentity identity, string idToken, CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/policies?pageSize=25";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);

        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode)
        {
            if (resp.StatusCode == HttpStatusCode.Unauthorized)
                throw new FirebaseAuthException("Unauthorized fetching policies.");
            return new();
        }

        var json = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("documents", out var docs))
            return new();

        var policies = new List<FirewallPolicy>();
        foreach (var d in docs.EnumerateArray())
        {
            try
            {
                var name = d.GetProperty("name").GetString()!;
                var policyId = name.Split('/').Last();
                var f = d.GetProperty("fields");

                policies.Add(new FirewallPolicy
                {
                    PolicyId = policyId,
                    TargetEndpointId = GetStr(f, "targetEndpointId"),
                    Action = GetStr(f, "action"),
                    TargetIp = GetOptStr(f, "targetIp"),
                    TargetPort = GetOptInt(f, "targetPort"),
                    Protocol = GetOptStr(f, "protocol"),
                    ProgramPath = GetOptStr(f, "programPath"),
                    ProfileName = GetOptStr(f, "profileName"),
                    Direction = GetOptStr(f, "direction") ?? "Outbound",
                    RuleName = GetOptStr(f, "ruleName"),
                    Reason = GetStr(f, "reason"),
                    CreatedBy = GetStr(f, "createdBy"),
                    Approved = GetBool(f, "approved"),
                    ExpiresAt = GetTime(f, "expiresAt"),
                    CreatedAt = GetTime(f, "createdAt"),
                    CaptureUnlockPhotos = GetBool(f, "captureUnlockPhotos"),
                    PhotoCount = GetOptInt(f, "photoCount") ?? 3,
                    TelegramBotToken = GetOptStr(f, "telegramBotToken"),
                    TelegramChatId = GetOptStr(f, "telegramChatId"),
                    IntervalSeconds = GetOptInt(f, "intervalSeconds") ?? 5,
                    TargetPaths = GetStrArray(f, "targetPaths")
                });
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "Skipping malformed policy document");
            }
        }
        return policies;
    }

    public async Task<List<NexDeploymentRecord>> FetchNexDeploymentsAsync(AgentIdentity identity, string idToken, CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/nexDeployments?pageSize=15";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);

        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return new();

        var json = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("documents", out var docs))
            return new();

        var list = new List<NexDeploymentRecord>();
        foreach (var d in docs.EnumerateArray())
        {
            try
            {
                var name = d.GetProperty("name").GetString()!;
                var depId = name.Split('/').Last();
                var f = d.GetProperty("fields");
                list.Add(new NexDeploymentRecord
                {
                    DeploymentId = depId,
                    PolicyId = GetStr(f, "policyId"),
                    PolicyVersion = GetOptInt(f, "policyVersion") ?? 1,
                    RollbackAuthorized = GetBool(f, "rollbackAuthorized"),
                    TargetEndpointId = GetStr(f, "targetEndpointId"),
                    Mode = GetStr(f, "mode"),
                    Nonce = GetStr(f, "nonce"),
                    PayloadSha256 = GetStr(f, "payloadSha256"),
                    SignatureHmac = GetStr(f, "signatureHmac"),
                    CanonicalPayload = GetStr(f, "canonicalPayload"),
                    ExpiresAt = GetTime(f, "expiresAt"),
                    CreatedAt = GetTime(f, "createdAt"),
                    CreatedBy = GetStr(f, "createdBy")
                });
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "Skipping malformed nexDeployment document");
            }
        }
        return list;
    }

    public async Task UploadNexAckAsync(AgentIdentity identity, string idToken, NexComplianceAck ack, CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/nexAcks?documentId={Uri.EscapeDataString(ack.AckId)}";
        var payload = new
        {
            fields = new
            {
                endpointId = StringVal(ack.EndpointId),
                deploymentId = StringVal(ack.DeploymentId),
                policyId = StringVal(ack.PolicyId),
                policyVersion = IntVal(ack.PolicyVersion),
                mode = StringVal(ack.Mode),
                state = StringVal(ack.State),
                enforcementMethod = StringVal(ack.EnforcementMethod),
                message = StringVal(ack.Message),
                blockedAppCount = IntVal(ack.BlockedAppCount),
                allowedAppCount = IntVal(ack.AllowedAppCount),
                acknowledgedAt = TimestampVal(ack.AcknowledgedAt)
            }
        };
        await SendFirestoreCreateIdempotentAsync(url, idToken, payload, ct);
    }

    public async Task UploadScreenStreamFrameAsync(
        AgentIdentity identity,
        string idToken,
        string sessionId,
        int seq,
        string frameBase64,
        int width,
        int height,
        CancellationToken ct,
        string? relayBaseUrl = null)
    {
        // Stream to authenticated relay if configured; otherwise write bounded live frame to Firestore
        // so the Spark web console (without a paid relay server) can display live monitoring.
        if (!string.IsNullOrWhiteSpace(relayBaseUrl) && !string.IsNullOrWhiteSpace(frameBase64))
        {
            var relayFrameUrl = $"{relayBaseUrl.TrimEnd('/')}/api/v1/screen/frame";
            var relayBody = JsonSerializer.Serialize(new
            {
                endpointId = identity.EndpointId,
                sessionId,
                seq,
                width,
                height,
                frameBase64
            });
            using var relayReq = new HttpRequestMessage(HttpMethod.Post, relayFrameUrl)
            {
                Content = new StringContent(relayBody, Encoding.UTF8, "application/json")
            };
            relayReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);
            using var relayResp = await _http.SendAsync(relayReq, ct);
        }

        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/screenStream/current";
        var fields = new Dictionary<string, object>
        {
            ["endpointId"] = StringVal(identity.EndpointId),
            ["sessionId"] = StringVal(sessionId),
            ["seq"] = IntVal(seq),
            ["streamTransport"] = StringVal(string.IsNullOrWhiteSpace(relayBaseUrl) ? "firestore" : "relay"),
            ["width"] = IntVal(width),
            ["height"] = IntVal(height),
            ["updatedAt"] = TimestampVal(DateTimeOffset.UtcNow)
        };
        if (string.IsNullOrWhiteSpace(relayBaseUrl) && !string.IsNullOrWhiteSpace(frameBase64))
        {
            fields["frameBase64"] = StringVal(frameBase64);
        }
        var payload = new { fields };
        await SendFirestoreRequestAsync(HttpMethod.Patch, url, idToken, payload, ct);
    }

    public async Task UploadScreenCaptureRecordAsync(
        AgentIdentity identity,
        string idToken,
        ScreenCaptureRecord record,
        CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/screenCaptures/{Uri.EscapeDataString(record.CaptureId)}";
        var fields = new Dictionary<string, object>
        {
            ["endpointId"] = StringVal(identity.EndpointId),
            ["sessionId"] = StringVal(record.SessionId),
            ["triggerType"] = StringVal(record.TriggerType),
            ["capturedAt"] = TimestampVal(record.CapturedAt),
            ["telegramDeliveryState"] = StringVal(record.TelegramDeliveryState),
            ["retryCount"] = IntVal(record.RetryCount)
        };
        if (!string.IsNullOrWhiteSpace(record.TelegramMessageId))
            fields["telegramMessageId"] = StringVal(record.TelegramMessageId);
        if (!string.IsNullOrWhiteSpace(record.ErrorMessage))
            fields["errorMessage"] = StringVal(record.ErrorMessage.Length > 400 ? record.ErrorMessage[..400] : record.ErrorMessage);

        var payload = new { fields };
        await SendFirestoreRequestAsync(HttpMethod.Patch, url, idToken, payload, ct);
    }

    public async Task UploadPacketStreamAsync(
        AgentIdentity identity,
        string idToken,
        string captureMode,
        string interfaceName,
        List<CapturedPacketRecord> packets,
        CancellationToken ct,
        long totalCapturedCount = 0,
        long droppedCount = 0)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/packetStream/latest";
        var packetVals = packets.TakeLast(45).Select(p => new
        {
            mapValue = new
            {
                fields = new
                {
                    packetNo = IntVal(p.PacketNo),
                    capturedAt = TimestampVal(p.CapturedAtUtc),
                    srcIp = StringVal(p.SrcIp),
                    dstIp = StringVal(p.DstIp),
                    srcPort = IntVal(p.SrcPort),
                    dstPort = IntVal(p.DstPort),
                    protocol = StringVal(p.Protocol),
                    transportLayer = StringVal(p.TransportLayer),
                    lengthBytes = IntVal(p.LengthBytes),
                    processId = IntVal(p.ProcessId ?? 0),
                    processName = StringVal(p.ProcessName),
                    interfaceName = StringVal(p.InterfaceName),
                    tcpFlags = StringVal(p.TcpFlags),
                    connectionState = StringVal(p.ConnectionState),
                    seqNum = IntVal(p.SeqNum ?? 0),
                    ackNum = IntVal(p.AckNum ?? 0),
                    ttl = IntVal(p.Ttl),
                    dnsQuery = StringVal(p.DnsQuery),
                    dnsAnswers = StringVal(p.DnsAnswers),
                    tlsSni = StringVal(p.TlsSni),
                    tlsVersion = StringVal(p.TlsVersion),
                    browserUrl = StringVal(p.BrowserUrl),
                    browserDomain = StringVal(p.BrowserDomain),
                    urlSource = StringVal(p.UrlSource),
                    payloadPreview = StringVal(p.PayloadPreview),
                    hasRawCapture = BoolVal(!string.IsNullOrEmpty(p.RawFrameBase64))
                }
            }
        }).ToArray();

        var payload = new
        {
            fields = new
            {
                endpointId = StringVal(identity.EndpointId),
                captureMode = StringVal(captureMode),
                interfaceName = StringVal(interfaceName),
                totalCapturedCount = IntVal(totalCapturedCount),
                droppedCount = IntVal(droppedCount),
                updatedAt = TimestampVal(DateTimeOffset.UtcNow),
                packets = new { arrayValue = new { values = packetVals } }
            }
        };
        await SendFirestoreRequestAsync(HttpMethod.Patch, url, idToken, payload, ct);
    }

    public async Task UploadEvidenceExportMetadataAsync(
        AgentIdentity identity,
        string idToken,
        Collectors.PcapngSegmentRecord record,
        CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/evidenceExports/{Uri.EscapeDataString(record.CaptureId)}";
        var payload = new
        {
            fields = new
            {
                captureId = StringVal(record.CaptureId),
                endpointId = StringVal(identity.EndpointId),
                endpointName = StringVal(record.EndpointName),
                segmentSeq = IntVal(record.SegmentSeq),
                startedAt = TimestampVal(record.StartedAtUtc),
                stoppedAt = TimestampVal(record.StoppedAtUtc),
                durationSec = IntVal(record.DurationSec),
                fileSizeBytes = IntVal(record.FileSizeBytes),
                packetCount = IntVal(record.PacketCount),
                droppedCount = IntVal(record.DroppedCount),
                protocols = StringVal(record.ProtocolsSummary),
                sha256 = StringVal(record.Sha256),
                deliveryStatus = StringVal(record.DeliveryStatus),
                telegramMessageId = StringVal(record.TelegramMessageId),
                errorMessage = StringVal(record.ErrorMessage),
                rotationReason = StringVal(record.RotationReason),
                updatedAt = TimestampVal(DateTimeOffset.UtcNow)
            }
        };
        await SendFirestoreRequestAsync(HttpMethod.Patch, url, idToken, payload, ct);
    }

    public async Task<Collectors.AutoCaptureConfig?> FetchAutoCaptureConfigAsync(
        AgentIdentity identity,
        string idToken,
        CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/autoCaptureConfig/current";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);
        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;

        var json = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("fields", out var fields)) return null;

        return new Collectors.AutoCaptureConfig
        {
            Enabled = !fields.TryGetProperty("enabled", out var en) || !en.TryGetProperty("booleanValue", out var enVal) || enVal.GetBoolean(),
            SegmentMaxMb = fields.TryGetProperty("segmentMaxMb", out var sm) && sm.TryGetProperty("integerValue", out var smVal) && int.TryParse(smVal.GetString(), out var smb) ? smb : 10,
            ScheduledExportMinutes = fields.TryGetProperty("scheduledExportMinutes", out var se) && se.TryGetProperty("integerValue", out var seVal) && int.TryParse(seVal.GetString(), out var sem) ? sem : 15,
            MaxLocalStorageMb = fields.TryGetProperty("maxLocalStorageMb", out var ms) && ms.TryGetProperty("integerValue", out var msVal) && int.TryParse(msVal.GetString(), out var msm) ? msm : 200,
            RelayUrl = fields.TryGetProperty("relayUrl", out var ru) && ru.TryGetProperty("stringValue", out var ruVal) ? ruVal.GetString() ?? string.Empty : string.Empty
        };
    }

    private async Task SendFirestoreCreateIdempotentAsync(string url, string idToken, object payload, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(payload);
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);

        using var resp = await _http.SendAsync(req, ct);
        if (resp.IsSuccessStatusCode || resp.StatusCode == HttpStatusCode.Conflict)
            return; // 409 ALREADY_EXISTS => idempotent success!

        var body = await resp.Content.ReadAsStringAsync(ct);
        if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new FirebaseAuthException($"Firestore rejected write ({(int)resp.StatusCode}): {body}");

        throw new HttpRequestException($"Firestore write failed ({(int)resp.StatusCode}): {body}");
    }

    private async Task SendFirestoreRequestAsync(HttpMethod method, string url, string idToken, object payload, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(payload);
        using var req = new HttpRequestMessage(method, url)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);

        using var resp = await _http.SendAsync(req, ct);
        if (resp.IsSuccessStatusCode) return;

        var body = await resp.Content.ReadAsStringAsync(ct);
        if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new FirebaseAuthException($"Firestore auth/rules error ({(int)resp.StatusCode}): {body}");

        throw new HttpRequestException($"Firestore request failed ({(int)resp.StatusCode}): {body}");
    }

    public async Task<Nex.AdminBroadcastPayload?> FetchAdminBroadcastAsync(
        AgentIdentity identity,
        string idToken,
        CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/adminBroadcast/current";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", idToken);
        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;

        var json = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("fields", out var f)) return null;

        return new Nex.AdminBroadcastPayload
        {
            BroadcastId = GetStr(f, "broadcastId"),
            EndpointId = GetStr(f, "endpointId"),
            MediaType = GetStr(f, "mediaType"),
            Title = GetStr(f, "title"),
            Message = GetStr(f, "message"),
            MediaBase64 = GetStr(f, "mediaBase64"),
            MediaMimeType = GetStr(f, "mediaMimeType"),
            MediaUrl = GetStr(f, "mediaUrl"),
            FileName = GetStr(f, "fileName"),
            Status = GetStr(f, "status")
        };
    }

    public async Task AckAdminBroadcastAsync(
        AgentIdentity identity,
        string idToken,
        string broadcastId,
        CancellationToken ct)
    {
        var url = $"{FirestoreBaseUrl}/users/{Uri.EscapeDataString(identity.OwnerUid)}/endpoints/{Uri.EscapeDataString(identity.EndpointId)}/adminBroadcast/current?updateMask.fieldPaths=acknowledgedAt";
        var payload = new
        {
            fields = new
            {
                endpointId = StringVal(identity.EndpointId),
                broadcastId = StringVal(broadcastId),
                acknowledgedAt = TimestampVal(DateTimeOffset.UtcNow)
            }
        };
        await SendFirestoreRequestAsync(HttpMethod.Patch, url, idToken, payload, ct);
    }

    private static object StringVal(string v) => new { stringValue = v };
    private static object BoolVal(bool v) => new { booleanValue = v };
    private static object IntVal(long v) => new { integerValue = v.ToString() };
    private static object DoubleVal(double v) => new { doubleValue = v };
    private static object TimestampVal(DateTimeOffset v) => new { timestampValue = v.UtcDateTime.ToString("O") };

    private static string GetStr(JsonElement f, string key) =>
        f.TryGetProperty(key, out var p) && p.TryGetProperty("stringValue", out var sv) ? sv.GetString() ?? "" : "";

    private static string? GetOptStr(JsonElement f, string key) =>
        f.TryGetProperty(key, out var p) && p.TryGetProperty("stringValue", out var sv) ? sv.GetString() : null;

    private static List<string> GetStrArray(JsonElement f, string key)
    {
        var list = new List<string>();
        if (f.TryGetProperty(key, out var p) &&
            p.TryGetProperty("arrayValue", out var av) &&
            av.TryGetProperty("values", out var vals))
        {
            foreach (var v in vals.EnumerateArray())
            {
                if (v.TryGetProperty("stringValue", out var sv) && !string.IsNullOrWhiteSpace(sv.GetString()))
                    list.Add(sv.GetString()!);
            }
        }
        return list;
    }

    private static int? GetOptInt(JsonElement f, string key)
    {
        if (f.TryGetProperty(key, out var p) && p.TryGetProperty("integerValue", out var iv) &&
            int.TryParse(iv.ValueKind == JsonValueKind.String ? iv.GetString() : iv.GetRawText(), out var parsed))
            return parsed;
        return null;
    }

    private static bool GetBool(JsonElement f, string key) =>
        f.TryGetProperty(key, out var p) && p.TryGetProperty("booleanValue", out var bv) && bv.GetBoolean();

    private static DateTimeOffset GetTime(JsonElement f, string key) =>
        f.TryGetProperty(key, out var p) && p.TryGetProperty("timestampValue", out var tv) && DateTimeOffset.TryParse(tv.GetString(), out var dt)
            ? dt
            : DateTimeOffset.MinValue;

    public void Dispose() => _http.Dispose();
}

public sealed class FirebaseAuthException : Exception
{
    public FirebaseAuthException(string message) : base(message) { }
}
