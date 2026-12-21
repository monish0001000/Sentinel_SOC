using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Collectors;
using Sentinel.Agent.Core.Detection;
using Sentinel.Agent.Core.Firebase;
using Sentinel.Agent.Core.Firewall;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Nex;
using Sentinel.Agent.Core.Security;
using Sentinel.Agent.Core.Storage;
using Sentinel.Agent.Core.Sync;

namespace Sentinel.Agent.Service;

public sealed class AgentWorker : BackgroundService
{
    private readonly ILogger<AgentWorker> _logger;
    private readonly string _dataDir;
    private readonly string _configPath;
    private readonly HashSet<string> _processedPolicies = new();
    private WindowsScreenMonitorManager? _screenMonitor;

    public AgentWorker(ILogger<AgentWorker> logger)
    {
        _logger = logger;
        _dataDir = DpapiIdentityStore.GetDefaultDataDirectory();
        _configPath = Path.Combine(_dataDir, "config.json");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Sentinel Windows Endpoint Agent starting. DataDir={DataDir}", _dataDir);
        DpapiIdentityStore.SecureDirectoryPermissions(_dataDir);

        var config = LoadConfig();
        if (config == null || string.IsNullOrWhiteSpace(config.FirebaseProjectId) || string.IsNullOrWhiteSpace(config.FirebaseWebApiKey))
        {
            _logger.LogWarning("Agent configuration missing or incomplete at {ConfigPath}. Waiting for configuration.", _configPath);
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
                config = LoadConfig();
                if (config != null && !string.IsNullOrWhiteSpace(config.FirebaseProjectId) && !string.IsNullOrWhiteSpace(config.FirebaseWebApiKey))
                    break;
            }
            if (config == null) return;
        }

        var identityStore = new DpapiIdentityStore(_dataDir);
        using var queueStore = new DurableQueueStore(
            Path.Combine(_dataDir, "queue.db"),
            config.MaxQueueItems,
            config.MaxQueueSizeBytes,
            config.MinFreeDiskBytes);

        using var firebase = new FirebaseClient(config);
        using var screenMonitor = new WindowsScreenMonitorManager();
        _screenMonitor = screenMonitor;
        var telemetryCollector = new SystemTelemetryCollector();
        using var fimMonitor = new FileIntegrityMonitor(queueStore);
        var firewallManager = new SafeFirewallManager(config);
        var installDir = AppContext.BaseDirectory.TrimEnd('\\');
        var nexEnforcer = new WindowsNexEnforcer(_dataDir, installDir);
        nexEnforcer.RestoreCachedPolicyIfAny(queueStore.GetStateValue("nex_active_policy"));
        var backoff = new BackoffPolicy(TimeSpan.FromSeconds(5), TimeSpan.FromMinutes(10));

        AgentIdentity? identity = await EnsureEnrolledAsync(config, identityStore, queueStore, firebase, telemetryCollector, backoff, stoppingToken);
        if (identity == null) return;

        using var secMonitor = new SecurityEventMonitor(
            identity.EndpointId,
            alert =>
            {
                var json = JsonSerializer.Serialize(alert);
                queueStore.Enqueue(QueueItemType.Alert, alert.IdempotencyKey, json);
            },
            config.SuspiciousTempDirectories.Count > 0 ? config.SuspiciousTempDirectories : null);

        secMonitor.StartWatchers();
        fimMonitor.StartRealtimeWatchers(config.GetEffectiveFimDirectories());
        var browserAttribution = new BrowserAttributionCollector();
        using var packetCapture = new PacketCaptureCollector(browserAttribution);
        var quotaGuard = new FirebaseQuotaGuard(_dataDir);
        using var autoPcapng = new AutoPcapngCaptureManager(_dataDir);
        using var broadcastManager = new WindowsBroadcastManager();
        packetCapture.OnPacketCaptured += (ipBytes, ts, _) =>
        {
            autoPcapng.IngestIpv4Packet(ipBytes, ts, identity.EndpointId, Environment.MachineName, packetCapture.DroppedCount);
        };
        packetCapture.Start();

        var lastHistorical = DateTimeOffset.MinValue;
        var lastFimScan = DateTimeOffset.MinValue;
        var lastAppInventory = DateTimeOffset.MinValue;
        List<InstalledAppRecord>? latestInstalledApps = null;
        string lastInstalledHash = string.Empty;
        string lastUploadedInventoryHash = string.Empty;
        var lastReleaseCheck = DateTimeOffset.MinValue;
        AgentUpdateStatus? latestUpdateStatus = null;
        var nextSyncAllowedAt = DateTimeOffset.MinValue;

        // Run initial fast FIM baseline scan immediately on service startup
        var effectiveFimDirs = config.GetEffectiveFimDirectories();
        foreach (var fimAlert in fimMonitor.ScanConfiguredDirectories(identity.EndpointId, effectiveFimDirs))
        {
            queueStore.Enqueue(QueueItemType.Alert, fimAlert.IdempotencyKey, JsonSerializer.Serialize(fimAlert));
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var now = DateTimeOffset.UtcNow;
                var snapshot = telemetryCollector.Collect(identity.EndpointId, true, secMonitor.SuspiciousTempDirs);
                snapshot.HostIsolated = firewallManager.IsHostIsolated;

                // Advanced Detection Engine v1.3: LOTL parent->child, obfuscated cmdlines, temp exec, suspicious C2 sockets
                foreach (var alert in DetectionEngine.EvaluateProcessesAndConnections(
                    identity.EndpointId, snapshot.ProcessTree, snapshot.ActiveConnections, secMonitor.SuspiciousTempDirs))
                {
                    queueStore.Enqueue(QueueItemType.Alert, alert.IdempotencyKey, JsonSerializer.Serialize(alert));
                }

                // Periodic incremental FIM on effective monitored directories
                effectiveFimDirs = config.GetEffectiveFimDirectories();
                if (effectiveFimDirs.Count > 0 &&
                    (now - lastFimScan).TotalSeconds >= config.FimScanIntervalSeconds)
                {
                    lastFimScan = now;
                    foreach (var fimAlert in fimMonitor.ScanConfiguredDirectories(identity.EndpointId, effectiveFimDirs))
                    {
                        queueStore.Enqueue(QueueItemType.Alert, fimAlert.IdempotencyKey, JsonSerializer.Serialize(fimAlert));
                    }
                }

                snapshot.FimSummary = fimMonitor.LastSummary;
                snapshot.LoginEvents = secMonitor.GetRecentLoginEvents();

                // Check Sentinel NEX Local Emergency Recovery signal & active process guard
                if (nexEnforcer.CheckLocalEmergencyRecoverySignal(identity.EndpointId, out var recoveryNote))
                {
                    queueStore.SetStateValue("nex_active_policy", string.Empty);
                    var recAck = new NexComplianceAck
                    {
                        AckId = $"recovery_{now.ToUnixTimeMilliseconds()}",
                        DeploymentId = "local_recovery",
                        EndpointId = identity.EndpointId,
                        PolicyId = "recovery",
                        PolicyVersion = 0,
                        Mode = "normal",
                        State = "rolled_back",
                        EnforcementMethod = "LocalEmergencyRecovery",
                        Message = recoveryNote,
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                    queueStore.Enqueue(QueueItemType.NexAck, recAck.AckId, JsonSerializer.Serialize(recAck));
                }

                foreach (var nexAlert in nexEnforcer.EnforceActiveProcessGuard(identity.EndpointId))
                {
                    queueStore.Enqueue(QueueItemType.Alert, nexAlert.IdempotencyKey, JsonSerializer.Serialize(nexAlert));
                }

                if ((now - lastAppInventory).TotalSeconds >= 120 || latestInstalledApps == null)
                {
                    lastAppInventory = now;
                    latestInstalledApps = WindowsAppInventoryCollector.DiscoverInstalledApps(120);
                    lastInstalledHash = WindowsAppInventoryCollector.ComputeInventoryHash(latestInstalledApps);
                    nexEnforcer.CurrentState.AppCount = latestInstalledApps.Count;
                    nexEnforcer.CurrentState.InventoryHash = lastInstalledHash;
                    nexEnforcer.CurrentState.InventoryUpdatedAt = now;
                }

                foreach (var fimRtAlert in fimMonitor.DrainBufferedEvents(identity.EndpointId))
                {
                    queueStore.Enqueue(QueueItemType.Alert, fimRtAlert.IdempotencyKey, JsonSerializer.Serialize(fimRtAlert));
                }

                // Ingest completed post-lock unlock camera alerts from interactive desktop watcher
                IngestUnlockWatchResults(identity.EndpointId, queueStore);

                // Periodic historical telemetry sample (e.g., every 5 minutes)
                if ((now - lastHistorical).TotalSeconds >= config.HistoricalSampleIntervalSeconds)
                {
                    lastHistorical = now;
                    queueStore.Enqueue(QueueItemType.TelemetrySample, snapshot.IdempotencyKey, JsonSerializer.Serialize(snapshot));
                }

                // Attempt cloud sync if backoff window has elapsed
                if (now >= nextSyncAllowedAt)
                {
                    try
                    {
                        var idToken = await firebase.EnsureValidIdTokenAsync(identity, updated => identityStore.Save(updated), stoppingToken);

                        // 1. Upload current heartbeat & latest metrics FIRST so endpoint online presence is never starved
                        packetCapture.UpdateConnectionsSnapshot(snapshot.ActiveConnections);
                        foreach (var conn in snapshot.ActiveConnections)
                        {
                            var (bUrl, bDom, bSrc) = browserAttribution.MatchNavigation(conn.ProcessName, conn.RemoteHost, snapshot.CapturedAt);
                            conn.BrowserUrl = bUrl;
                            conn.BrowserDomain = bDom;
                            conn.UrlSource = bSrc;
                        }
                        snapshot.ScreenMonitorState = screenMonitor.State;
                        var pending = queueStore.GetPendingCount();
                        var syncState = pending == 0 ? AgentSyncStates.Synced : AgentSyncStates.Syncing;
                        await firebase.UploadHeartbeatAsync(
                            identity,
                            idToken,
                            snapshot,
                            pending,
                            syncState,
                            stoppingToken,
                            null,
                            nexEnforcer.CurrentState,
                            latestUpdateStatus);

                        // 2. Drain durable queue (Alerts, PolicyAcks, Historical Samples)
                        await DrainQueueAsync(firebase, identity, idToken, queueStore, stoppingToken);

                        // 3. Upload lightweight inventory subcollection ONLY when installed apps change
                        if (latestInstalledApps != null && !string.IsNullOrEmpty(lastInstalledHash) &&
                            !string.Equals(lastInstalledHash, lastUploadedInventoryHash, StringComparison.Ordinal))
                        {
                            await firebase.UploadInventoryAsync(identity, idToken, lastInstalledHash, latestInstalledApps, stoppingToken);
                            lastUploadedInventoryHash = lastInstalledHash;
                        }

                        // 3b. Check release manifest periodically (every 10 minutes)
                        if ((now - lastReleaseCheck).TotalSeconds >= 600 || latestUpdateStatus == null)
                        {
                            lastReleaseCheck = now;
                            try
                            {
                                var manifest = await firebase.FetchReleaseManifestAsync("windows", idToken, stoppingToken);
                                latestUpdateStatus = WindowsReleaseUpdater.EvaluateRelease(snapshot.AgentVersion, manifest);
                                WindowsReleaseUpdater.WriteWorkspaceUpdateBanner(_dataDir, snapshot.AgentVersion, latestUpdateStatus, manifest);
                            }
                            catch (Exception relEx)
                            {
                                _logger.LogDebug(relEx, "Non-fatal release check error.");
                            }
                        }

                        try
                        {
                            var remoteAutoCfg = await firebase.FetchAutoCaptureConfigAsync(identity, idToken, stoppingToken);
                            if (remoteAutoCfg != null) autoPcapng.UpdateConfig(remoteAutoCfg);

                            autoPcapng.RotateIfScheduledOrManual(identity.EndpointId, snapshot.Hostname, packetCapture.DroppedCount);
                            await autoPcapng.ProcessPendingDeliveriesAsync(firebase, identity, idToken, quotaGuard, stoppingToken);
                        }
                        catch (Exception autoEx)
                        {
                            _logger.LogWarning(autoEx, "Non-fatal auto-PCAPNG rotation/delivery warning.");
                        }

                        try
                        {
                            if (quotaGuard.CanPerformWrite(FirestoreWritePriority.Optional, out var quotaReason))
                            {
                                var pkts = packetCapture.GetRecentPackets(45);
                                await firebase.UploadPacketStreamAsync(
                                    identity,
                                    idToken,
                                    packetCapture.CaptureMode,
                                    packetCapture.InterfaceName,
                                    pkts,
                                    stoppingToken,
                                    packetCapture.TotalCapturedCount,
                                    packetCapture.DroppedCount);
                                quotaGuard.RecordWriteSuccess(FirestoreWritePriority.Optional);
                            }
                            else
                            {
                                _logger.LogInformation("Packet metadata stream paused by FirebaseQuotaGuard: {Reason}", quotaReason);
                            }
                        }
                        catch (HttpRequestException httpEx) when (httpEx.Message.Contains("429") || httpEx.Message.Contains("RESOURCE_EXHAUSTED"))
                        {
                            quotaGuard.RecordQuotaExceeded(httpEx.Message);
                            _logger.LogWarning(httpEx, "Firestore quota 429 encountered; circuit breaker opened.");
                        }
                        catch (Exception pktEx)
                        {
                            _logger.LogWarning(pktEx, "Non-fatal packet stream upload warning.");
                        }

                        // 3b. Poll & apply Admin System Broadcasts (text/image/audio/video + remote dismiss)
                        try
                        {
                            await broadcastManager.PollAndApplyAsync(firebase, identity, idToken, stoppingToken);
                        }
                        catch (Exception bcastEx)
                        {
                            _logger.LogDebug(bcastEx, "Non-fatal broadcast poll warning.");
                        }

                        // 3. Poll & evaluate Sentinel NEX Managed Environment deployments
                        await PollAndApplyNexDeploymentsAsync(
                            firebase, nexEnforcer, identity, idToken, queueStore, config, stoppingToken);

                        // 3. Poll & evaluate desired firewall / control policies
                        var unenrollRequested = await PollAndApplyPoliciesAsync(
                            firebase, firewallManager, telemetryCollector, fimMonitor, secMonitor, identityStore,
                            identity, idToken, queueStore, config, stoppingToken);
                        if (unenrollRequested)
                        {
                            _logger.LogInformation("Remote unenroll executed cleanly; stopping SentinelSOCAgent loop.");
                            break;
                        }

                        backoff.RecordSuccess();
                        nextSyncAllowedAt = DateTimeOffset.MinValue;
                    }
                    catch (FirebaseAuthException authEx)
                    {
                        _logger.LogError(authEx, "Firebase authentication/rules error. Backing off.");
                        var delay = backoff.RecordFailureAndGetDelay();
                        nextSyncAllowedAt = DateTimeOffset.UtcNow.Add(delay);
                    }
                    catch (Exception netEx) when (netEx is HttpRequestException or TaskCanceledException or OperationCanceledException)
                    {
                        if (stoppingToken.IsCancellationRequested) break;
                        if (firewallManager.IsHostIsolated)
                        {
                            try { await firewallManager.RefreshIsolationSocIpsIfNeededAsync(stoppingToken); } catch { /* ignore */ }
                        }
                        var delay = backoff.RecordFailureAndGetDelay();
                        nextSyncAllowedAt = DateTimeOffset.UtcNow.Add(delay);
                        _logger.LogWarning("Offline or Firebase unreachable ({Message}). PendingQueue={Count}. Next retry in {DelaySeconds:F0}s",
                            netEx.Message, queueStore.GetPendingCount(), delay.TotalSeconds);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error in AgentWorker loop; continuing safely.");
            }

            screenMonitor.UpdateTelegramCredentials(identity.TelegramBotToken, identity.TelegramChatId);
            var waitSeconds = Math.Max(15, config.HeartbeatIntervalSeconds);
            if (screenMonitor.State.Active || screenMonitor.HasPendingOneShot)
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var tickCount = 0;
                while (sw.Elapsed.TotalSeconds < waitSeconds &&
                       (screenMonitor.State.Active || screenMonitor.HasPendingOneShot) &&
                       !stoppingToken.IsCancellationRequested)
                {
                    try
                    {
                        var tok = await firebase.EnsureValidIdTokenAsync(identity, null, stoppingToken);
                        await screenMonitor.TickAsync(firebase, identity, tok, Environment.MachineName, stoppingToken);
                        tickCount++;
                        if (tickCount % 5 == 0)
                        {
                            await PollAndApplyPoliciesAsync(
                                firebase, firewallManager, telemetryCollector, fimMonitor, secMonitor, identityStore,
                                identity, tok, queueStore, config, stoppingToken);
                            screenMonitor.UpdateTelegramCredentials(identity.TelegramBotToken, identity.TelegramChatId);
                        }
                    }
                    catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                    {
                        _logger.LogDebug(ex, "Screen monitor fast-tick warning");
                    }
                    await Task.Delay(TimeSpan.FromMilliseconds(400), stoppingToken);
                }
            }
            else
            {
                // Fast command-poll loop (every 3s) so Start Monitoring / Capture Screenshot Now respond immediately
                var sw = System.Diagnostics.Stopwatch.StartNew();
                while (sw.Elapsed.TotalSeconds < waitSeconds &&
                       !screenMonitor.State.Active &&
                       !screenMonitor.HasPendingOneShot &&
                       !stoppingToken.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromSeconds(3), stoppingToken);
                    if (stoppingToken.IsCancellationRequested) break;
                    try
                    {
                        var tok = await firebase.EnsureValidIdTokenAsync(identity, null, stoppingToken);
                        await PollAndApplyPoliciesAsync(
                            firebase, firewallManager, telemetryCollector, fimMonitor, secMonitor, identityStore,
                            identity, tok, queueStore, config, stoppingToken);
                        await broadcastManager.PollAndApplyAsync(firebase, identity, tok, stoppingToken);
                        if (screenMonitor.State.Active || screenMonitor.HasPendingOneShot)
                        {
                            await screenMonitor.TickAsync(firebase, identity, tok, Environment.MachineName, stoppingToken);
                            break;
                        }
                    }
                    catch
                    {
                        // Non-fatal fast poll error; full heartbeat retry handles offline state
                    }
                }
            }
        }

        screenMonitor.Stop();
        _logger.LogInformation("Sentinel Windows Endpoint Agent stopped cleanly.");
    }

    private async Task<AgentIdentity?> EnsureEnrolledAsync(
        AgentConfig config,
        DpapiIdentityStore identityStore,
        DurableQueueStore queueStore,
        FirebaseClient firebase,
        SystemTelemetryCollector collector,
        BackoffPolicy backoff,
        CancellationToken ct)
    {
        var existing = identityStore.Load();
        if (existing != null && !string.IsNullOrWhiteSpace(existing.RefreshToken))
        {
            var cfgTokenHash = !string.IsNullOrWhiteSpace(config.EnrollmentToken)
                ? Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(config.EnrollmentToken.Trim()))).ToLowerInvariant()
                : string.Empty;

            var tokenChanged = !string.IsNullOrEmpty(cfgTokenHash) &&
                               !string.Equals(cfgTokenHash, existing.EnrollmentTokenHash, StringComparison.OrdinalIgnoreCase);
            var ownerChanged = !string.IsNullOrWhiteSpace(config.OwnerUid) &&
                               !string.Equals(config.OwnerUid.Trim(), existing.OwnerUid, StringComparison.OrdinalIgnoreCase);

            if (!tokenChanged && !ownerChanged)
            {
                _logger.LogInformation("Loaded enrolled endpoint identity. EndpointId={EndpointId}", existing.EndpointId);
                return existing;
            }

            _logger.LogWarning("New EnrollmentToken or OwnerUid detected in config.json; clearing stale identity {EndpointId} for fresh enrollment.", existing.EndpointId);
            identityStore.Delete();
            queueStore.ClearAll();
        }

        if (string.IsNullOrWhiteSpace(config.EnrollmentToken) || string.IsNullOrWhiteSpace(config.OwnerUid))
        {
            _logger.LogError("Endpoint is not enrolled and EnrollmentToken/OwnerUid is missing from config.json.");
            return null;
        }

        var endpointId = Guid.NewGuid().ToString("N");
        var snap = collector.Collect(endpointId, includeConnections: false);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var enrolled = await firebase.EnrollEndpointAsync(endpointId, config.EnrollmentToken!, snap.OsVersion, snap.AgentVersion, ct);
                identityStore.Save(enrolled);

                // Scrub one-time enrollment token from config.json after successful claim
                config.EnrollmentToken = null;
                SaveConfig(config);

                _logger.LogInformation("Successfully enrolled endpoint {EndpointId} for owner {OwnerUid}.", enrolled.EndpointId, enrolled.OwnerUid);
                backoff.RecordSuccess();
                return enrolled;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                var delay = backoff.RecordFailureAndGetDelay();
                _logger.LogWarning(ex, "Enrollment attempt failed; retrying in {DelaySeconds:F0}s", delay.TotalSeconds);
                await Task.Delay(delay, ct);
            }
        }
        return null;
    }

    private async Task DrainQueueAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        DurableQueueStore queueStore,
        CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var batch = queueStore.DequeueBatch(20);
            if (batch.Count == 0) break;

            var completedIds = new List<long>();
            foreach (var item in batch)
            {
                try
                {
                    switch (item.ItemType)
                    {
                        case QueueItemType.Alert:
                            var alert = JsonSerializer.Deserialize<SecurityAlert>(item.PayloadJson);
                            if (alert != null) await firebase.UploadAlertAsync(identity, idToken, alert, ct);
                            break;
                        case QueueItemType.PolicyAck:
                            var ack = JsonSerializer.Deserialize<PolicyAck>(item.PayloadJson);
                            if (ack != null) await firebase.UploadPolicyAckAsync(identity, idToken, ack, ct);
                            break;
                        case QueueItemType.TelemetrySample:
                            var sample = JsonSerializer.Deserialize<SystemTelemetrySnapshot>(item.PayloadJson);
                            if (sample != null) await firebase.UploadTelemetrySampleAsync(identity, idToken, sample, ct);
                            break;
                        case QueueItemType.NexAck:
                            var nexAck = JsonSerializer.Deserialize<NexComplianceAck>(item.PayloadJson);
                            if (nexAck != null) await firebase.UploadNexAckAsync(identity, idToken, nexAck, ct);
                            break;
                    }
                    completedIds.Add(item.Id);
                }
                catch (FirebaseAuthException authEx)
                {
                    _logger.LogWarning(authEx, "Dropping rejected queue item {Id} ({Type}) after heartbeat succeeded so it does not block telemetry.", item.Id, item.ItemType);
                    completedIds.Add(item.Id);
                }
                catch
                {
                    queueStore.IncrementAttempt(item.Id);
                    if (completedIds.Count > 0) queueStore.MarkCompleted(completedIds);
                    throw; // Stop draining on transient network failure so backoff kicks in
                }
            }

            queueStore.MarkCompleted(completedIds);
            if (batch.Count < 20) break;
        }
    }

    private async Task<bool> PollAndApplyPoliciesAsync(
        FirebaseClient firebase,
        SafeFirewallManager firewallManager,
        SystemTelemetryCollector telemetryCollector,
        FileIntegrityMonitor fimMonitor,
        SecurityEventMonitor secMonitor,
        DpapiIdentityStore identityStore,
        AgentIdentity identity,
        string idToken,
        DurableQueueStore queueStore,
        AgentConfig config,
        CancellationToken ct)
    {
        var policies = await firebase.FetchPoliciesAsync(identity, idToken, ct);
        foreach (var policy in policies)
        {
            if (_processedPolicies.Contains(policy.PolicyId)) continue;

            if (policy.Action is "sync_now" or "unenroll_agent" or "lock_screen" or "configure_telegram" or "run_fim_scan" or "update_fim_paths" or "configure_nex_key" or "refresh_inventory" or "update_agent" or "start_screen_monitor" or "stop_screen_monitor" or "capture_screenshot_now")
            {
                var (valid, reason) = firewallManager.ValidatePolicy(policy, identity.EndpointId);
                PolicyAck ack;
                var shouldUnenroll = false;

                if (!valid)
                {
                    var state = policy.ExpiresAt <= DateTimeOffset.UtcNow ? "expired" : "rejected";
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_{state}",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = state,
                        Message = reason,
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else if (policy.Action == "run_fim_scan" || policy.Action == "update_fim_paths")
                {
                    if (policy.Action == "update_fim_paths" && policy.TargetPaths.Count > 0)
                    {
                        config.FimMonitoredDirectories = policy.TargetPaths
                            .Where(p => !string.IsNullOrWhiteSpace(p) && p.Length <= 260)
                            .Distinct(StringComparer.OrdinalIgnoreCase)
                            .Take(20)
                            .ToList();
                        SaveConfig(config);
                    }
                    var dirs = config.GetEffectiveFimDirectories();
                    var fimAlerts = fimMonitor.ScanConfiguredDirectories(identity.EndpointId, dirs);
                    foreach (var fa in fimAlerts)
                        queueStore.Enqueue(QueueItemType.Alert, fa.IdempotencyKey, JsonSerializer.Serialize(fa));

                    var fresh = telemetryCollector.Collect(identity.EndpointId, true, secMonitor.SuspiciousTempDirs);
                    fresh.HostIsolated = firewallManager.IsHostIsolated;
                    fresh.FimSummary = fimMonitor.LastSummary;
                    fresh.LoginEvents = secMonitor.GetRecentLoginEvents();
                    await firebase.UploadHeartbeatAsync(identity, idToken, fresh, queueStore.GetPendingCount(), AgentSyncStates.Synced, ct);

                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_applied",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = "applied",
                        Message = $"FIM scan completed across {dirs.Count} directory(ies): {fimMonitor.LastSummary?.TrackedFileCount ?? 0} tracked files, {fimAlerts.Count} new change(s) detected.",
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else if (policy.Action == "sync_now")
                {
                    var fresh = telemetryCollector.Collect(identity.EndpointId, true, secMonitor.SuspiciousTempDirs);
                    fresh.HostIsolated = firewallManager.IsHostIsolated;
                    fresh.FimSummary = fimMonitor.LastSummary;
                    fresh.LoginEvents = secMonitor.GetRecentLoginEvents();
                    await firebase.UploadHeartbeatAsync(identity, idToken, fresh, queueStore.GetPendingCount(), AgentSyncStates.Synced, ct);
                    await firebase.UploadTelemetrySampleAsync(identity, idToken, fresh, ct);
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_applied",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = "applied",
                        Message = $"Telemetry synced: CPU {fresh.CpuPercent:F1}%, RAM {fresh.MemoryPercent:F1}%, {fresh.ProcessTree.Count} process nodes, {fresh.ActiveConnections.Count} sockets.",
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else if (policy.Action == "refresh_inventory")
                {
                    var freshApps = WindowsAppInventoryCollector.DiscoverInstalledApps(120);
                    var freshHash = WindowsAppInventoryCollector.ComputeInventoryHash(freshApps);
                    await firebase.UploadInventoryAsync(identity, idToken, freshHash, freshApps, ct);
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_applied",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = "applied",
                        Message = $"Refreshed Windows installed application inventory ({freshApps.Count} apps).",
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else if (policy.Action == "update_agent")
                {
                    var manifest = await firebase.FetchReleaseManifestAsync("windows", idToken, ct);
                    var url = policy.TargetPaths.ElementAtOrDefault(0)?.Trim();
                    if (string.IsNullOrWhiteSpace(url)) url = manifest?.DownloadUrl;
                    var sha = policy.TargetPaths.ElementAtOrDefault(1)?.Trim();
                    if (string.IsNullOrWhiteSpace(sha)) sha = manifest?.Sha256;
                    var ver = policy.TargetPaths.ElementAtOrDefault(2)?.Trim();
                    if (string.IsNullOrWhiteSpace(ver)) ver = manifest?.Version ?? "latest";

                    using var dlHttp = new HttpClient { Timeout = TimeSpan.FromMinutes(4) };
                    var (dlOk, stagedExe, dlErr) = await WindowsReleaseUpdater.DownloadAndVerifyInstallerAsync(
                        dlHttp, url ?? string.Empty, sha ?? string.Empty, ver, ct);

                    if (dlOk && WindowsReleaseUpdater.LaunchDetachedSilentUpgrade(stagedExe))
                    {
                        ack = new PolicyAck
                        {
                            AckId = $"{policy.PolicyId}_applied",
                            PolicyId = policy.PolicyId,
                            EndpointId = identity.EndpointId,
                            State = "applied",
                            Message = $"SHA-256 verified Windows installer v{ver}. Silent service upgrade initiated.",
                            AcknowledgedAt = DateTimeOffset.UtcNow
                        };
                    }
                    else
                    {
                        ack = new PolicyAck
                        {
                            AckId = $"{policy.PolicyId}_failed",
                            PolicyId = policy.PolicyId,
                            EndpointId = identity.EndpointId,
                            State = "failed",
                            Message = string.IsNullOrWhiteSpace(dlErr) ? "Failed to stage verified update installer." : dlErr,
                            AcknowledgedAt = DateTimeOffset.UtcNow
                        };
                    }
                }
                else if (policy.Action == "configure_nex_key")
                {
                    var keyVal = policy.TargetPaths.FirstOrDefault() ?? policy.RuleName;
                    if (!string.IsNullOrWhiteSpace(keyVal))
                    {
                        identity.NexSigningKey = keyVal.Trim();
                        identityStore.Save(identity);
                        ack = new PolicyAck
                        {
                            AckId = $"{policy.PolicyId}_applied",
                            PolicyId = policy.PolicyId,
                            EndpointId = identity.EndpointId,
                            State = "applied",
                            Message = "Sentinel NEX HMAC signing key stored inside DPAPI-protected identity.",
                            AcknowledgedAt = DateTimeOffset.UtcNow
                        };
                    }
                    else
                    {
                        ack = new PolicyAck
                        {
                            AckId = $"{policy.PolicyId}_rejected",
                            PolicyId = policy.PolicyId,
                            EndpointId = identity.EndpointId,
                            State = "rejected",
                            Message = "Missing NEX signing key material.",
                            AcknowledgedAt = DateTimeOffset.UtcNow
                        };
                    }
                }
                else if (policy.Action == "start_screen_monitor")
                {
                    if (!string.IsNullOrWhiteSpace(policy.TelegramBotToken) && !string.IsNullOrWhiteSpace(policy.TelegramChatId))
                    {
                        identity.TelegramBotToken = policy.TelegramBotToken.Trim();
                        identity.TelegramChatId = policy.TelegramChatId.Trim();
                        identityStore.Save(identity);
                    }
                    var (ok, msg) = _screenMonitor != null
                        ? _screenMonitor.Start(
                            policy.IntervalSeconds,
                            !string.IsNullOrWhiteSpace(policy.TelegramBotToken) ? policy.TelegramBotToken : identity.TelegramBotToken,
                            !string.IsNullOrWhiteSpace(policy.TelegramChatId) ? policy.TelegramChatId : identity.TelegramChatId)
                        : (false, "Screen monitor not initialized.");
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_{(ok ? "applied" : "failed")}",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = ok ? "applied" : "failed",
                        Message = msg,
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else if (policy.Action == "stop_screen_monitor")
                {
                    var (ok, msg) = _screenMonitor != null
                        ? _screenMonitor.Stop()
                        : (true, "Screen monitor stopped.");
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_{(ok ? "applied" : "failed")}",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = ok ? "applied" : "failed",
                        Message = msg,
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else if (policy.Action == "capture_screenshot_now")
                {
                    if (!string.IsNullOrWhiteSpace(policy.TelegramBotToken) && !string.IsNullOrWhiteSpace(policy.TelegramChatId))
                    {
                        identity.TelegramBotToken = policy.TelegramBotToken.Trim();
                        identity.TelegramChatId = policy.TelegramChatId.Trim();
                        identityStore.Save(identity);
                        _screenMonitor?.UpdateTelegramCredentials(identity.TelegramBotToken, identity.TelegramChatId);
                    }
                    var (ok, msg) = _screenMonitor != null
                        ? _screenMonitor.RequestCaptureNow()
                        : (false, "Screen monitor not initialized.");
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_{(ok ? "applied" : "failed")}",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = ok ? "applied" : "failed",
                        Message = msg,
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else if (policy.Action == "configure_telegram")
                {
                    if (!string.IsNullOrWhiteSpace(policy.TelegramBotToken) && !string.IsNullOrWhiteSpace(policy.TelegramChatId))
                    {
                        identity.TelegramBotToken = policy.TelegramBotToken.Trim();
                        identity.TelegramChatId = policy.TelegramChatId.Trim();
                        identity.CaptureUnlockPhotos = policy.CaptureUnlockPhotos;
                        identityStore.Save(identity);
                        ack = new PolicyAck
                        {
                            AckId = $"{policy.PolicyId}_applied",
                            PolicyId = policy.PolicyId,
                            EndpointId = identity.EndpointId,
                            State = "applied",
                            Message = $"Telegram unlock alert settings saved cleanly inside DPAPI storage (captureOnUnlock={identity.CaptureUnlockPhotos}).",
                            AcknowledgedAt = DateTimeOffset.UtcNow
                        };
                    }
                    else
                    {
                        ack = new PolicyAck
                        {
                            AckId = $"{policy.PolicyId}_rejected",
                            PolicyId = policy.PolicyId,
                            EndpointId = identity.EndpointId,
                            State = "rejected",
                            Message = "Telegram Bot Token and Chat ID are required.",
                            AcknowledgedAt = DateTimeOffset.UtcNow
                        };
                    }
                }
                else if (policy.Action == "lock_screen")
                {
                    if (!string.IsNullOrWhiteSpace(policy.TelegramBotToken) && !string.IsNullOrWhiteSpace(policy.TelegramChatId))
                    {
                        identity.TelegramBotToken = policy.TelegramBotToken.Trim();
                        identity.TelegramChatId = policy.TelegramChatId.Trim();
                        identity.CaptureUnlockPhotos = policy.CaptureUnlockPhotos;
                        identityStore.Save(identity);
                    }

                    var tokenToUse = !string.IsNullOrWhiteSpace(policy.TelegramBotToken) ? policy.TelegramBotToken : identity.TelegramBotToken;
                    var chatToUse = !string.IsNullOrWhiteSpace(policy.TelegramChatId) ? policy.TelegramChatId : identity.TelegramChatId;
                    var shouldCapture = policy.CaptureUnlockPhotos || identity.CaptureUnlockPhotos;

                    UnlockWatchJob? watchJob = null;
                    string? jobsDir = null;
                    if (shouldCapture && !string.IsNullOrWhiteSpace(tokenToUse) && !string.IsNullOrWhiteSpace(chatToUse))
                    {
                        jobsDir = Path.Combine(_dataDir, "unlock_jobs");
                        watchJob = new UnlockWatchJob
                        {
                            JobId = $"job_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}_{Guid.NewGuid():N}"[..24],
                            EndpointId = identity.EndpointId,
                            Hostname = Environment.MachineName,
                            PolicyId = policy.PolicyId,
                            TelegramBotToken = tokenToUse.Trim(),
                            TelegramChatId = chatToUse.Trim(),
                            PhotoCount = Math.Clamp(policy.PhotoCount <= 0 ? 3 : policy.PhotoCount, 1, 5),
                            ResultsDirectory = Path.Combine(_dataDir, "unlock_results"),
                            CreatedAtUtc = DateTimeOffset.UtcNow
                        };
                    }

                    var (locked, lockMsg) = LockWorkstationHelper.TryLockActiveSession(watchJob, jobsDir);
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_{(locked ? "applied" : "failed")}",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = locked ? "applied" : "failed",
                        Message = lockMsg,
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }
                else
                {
                    shouldUnenroll = true;
                    ack = new PolicyAck
                    {
                        AckId = $"{policy.PolicyId}_applied",
                        PolicyId = policy.PolicyId,
                        EndpointId = identity.EndpointId,
                        State = "applied",
                        Message = "Remote unenroll acknowledged. Local DPAPI identity wiped; agent stopped.",
                        AcknowledgedAt = DateTimeOffset.UtcNow
                    };
                }

                _processedPolicies.Add(policy.PolicyId);
                try
                {
                    await firebase.UploadPolicyAckAsync(identity, idToken, ack, ct);
                }
                catch
                {
                    queueStore.Enqueue(QueueItemType.PolicyAck, ack.AckId, JsonSerializer.Serialize(ack));
                }

                if (shouldUnenroll)
                {
                    var identityFile = Path.Combine(_dataDir, "identity.dpapi");
                    if (File.Exists(identityFile)) File.Delete(identityFile);
                    config.EnrollmentToken = null;
                    SaveConfig(config);
                    return true;
                }
                continue;
            }

            var fwAck = await firewallManager.ExecutePolicyAsync(policy, identity.EndpointId, ct);
            _processedPolicies.Add(policy.PolicyId);

            try
            {
                await firebase.UploadPolicyAckAsync(identity, idToken, fwAck, ct);
            }
            catch
            {
                queueStore.Enqueue(QueueItemType.PolicyAck, fwAck.AckId, JsonSerializer.Serialize(fwAck));
            }
        }
        return false;
    }

    private async Task PollAndApplyNexDeploymentsAsync(
        FirebaseClient firebase,
        WindowsNexEnforcer nexEnforcer,
        AgentIdentity identity,
        string idToken,
        DurableQueueStore queueStore,
        AgentConfig config,
        CancellationToken ct)
    {
        var deployments = await firebase.FetchNexDeploymentsAsync(identity, idToken, ct);
        var hmacKey = !string.IsNullOrWhiteSpace(identity.NexSigningKey)
            ? identity.NexSigningKey
            : config.NexSigningKey;

        foreach (var dep in deployments.OrderByDescending(d => d.PolicyVersion).ThenByDescending(d => d.CreatedAt))
        {
            if (_processedPolicies.Contains($"nex:{dep.DeploymentId}")) continue;

            var validation = NexPolicyValidator.ValidateDeployment(
                dep,
                identity.EndpointId,
                nexEnforcer.CurrentState.ActivePolicyVersion,
                hmacKey,
                nonce => queueStore.HasSeenNexNonce(nonce));

            NexComplianceAck ack;
            if (!validation.Valid || validation.Payload == null)
            {
                ack = new NexComplianceAck
                {
                    AckId = $"{dep.DeploymentId}_{validation.State}",
                    DeploymentId = dep.DeploymentId,
                    EndpointId = identity.EndpointId,
                    PolicyId = dep.PolicyId,
                    PolicyVersion = dep.PolicyVersion,
                    Mode = dep.Mode,
                    State = validation.State,
                    EnforcementMethod = "ValidationGate",
                    Message = validation.Reason,
                    AcknowledgedAt = DateTimeOffset.UtcNow
                };
            }
            else
            {
                queueStore.RecordNexNonce(dep.Nonce);
                ack = nexEnforcer.ApplyPolicy(identity.EndpointId, dep.DeploymentId, validation.Payload);
                queueStore.SetStateValue("nex_active_policy", dep.CanonicalPayload);
            }

            _processedPolicies.Add($"nex:{dep.DeploymentId}");
            try
            {
                await firebase.UploadNexAckAsync(identity, idToken, ack, ct);
            }
            catch
            {
                queueStore.Enqueue(QueueItemType.NexAck, ack.AckId, JsonSerializer.Serialize(ack));
            }
        }
    }

    private void IngestUnlockWatchResults(string endpointId, DurableQueueStore queueStore)
    {
        try
        {
            var resultsDir = Path.Combine(_dataDir, "unlock_results");
            if (!Directory.Exists(resultsDir)) return;

            foreach (var file in Directory.GetFiles(resultsDir, "*.json"))
            {
                try
                {
                    var json = File.ReadAllText(file);
                    File.Delete(file);
                    var res = JsonSerializer.Deserialize<UnlockWatchResult>(json);
                    if (res == null) continue;

                    var alert = new SecurityAlert
                    {
                        IdempotencyKey = res.AlertId,
                        EndpointId = endpointId,
                        RuleId = "DEVICE_UNLOCKED_AFTER_REMOTE_LOCK",
                        RuleVersion = "1.2.0",
                        Severity = "high",
                        EventTime = res.UnlockedAtUtc,
                        Reason = $"Device unlocked after admin remote lock ({res.PolicyId}). Captured {res.PhotosCaptured}/{res.PhotosRequested} camera photos; sent {res.PhotosSentToTelegram} to Telegram.",
                        ConfidenceNotes = "Detected Winlogon -> Default desktop session transition after admin lock_screen command.",
                        Enforced = true,
                        Status = "open",
                        Evidence = new Dictionary<string, string>
                        {
                            ["policyId"] = res.PolicyId,
                            ["photosCaptured"] = res.PhotosCaptured.ToString(),
                            ["photosSentToTelegram"] = res.PhotosSentToTelegram.ToString(),
                            ["details"] = res.DiagnosticMessage
                        }
                    };
                    queueStore.Enqueue(QueueItemType.Alert, alert.IdempotencyKey, JsonSerializer.Serialize(alert));
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Skipping unreadable unlock result file {File}", file);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not scan unlock_results directory");
        }
    }

    private AgentConfig? LoadConfig()
    {
        try
        {
            if (!File.Exists(_configPath)) return null;
            var json = File.ReadAllText(_configPath);
            return JsonSerializer.Deserialize<AgentConfig>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to parse config.json at {Path}", _configPath);
            return null;
        }
    }

    private void SaveConfig(AgentConfig config)
    {
        try
        {
            var json = JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_configPath, json);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to update config.json");
        }
    }
}
