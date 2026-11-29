package com.sentinelsoc.agent.service

import android.Manifest
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.sentinelsoc.agent.MainActivity
import com.sentinelsoc.agent.R
import com.sentinelsoc.agent.collector.AndroidTelemetryCollector
import com.sentinelsoc.agent.firebase.FirebaseAuthException
import com.sentinelsoc.agent.firebase.FirebaseRestClient
import com.sentinelsoc.agent.model.AgentIdentity
import com.sentinelsoc.agent.model.PolicyAck
import com.sentinelsoc.agent.model.SecurityAlert
import com.sentinelsoc.agent.model.SystemTelemetrySnapshot
import com.sentinelsoc.agent.policy.PolicyValidator
import com.sentinelsoc.agent.security.TelegramUnlockCapture
import com.sentinelsoc.agent.storage.DurableQueueDb
import com.sentinelsoc.agent.storage.IdentityStore
import com.sentinelsoc.agent.storage.QueueItemType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.IOException
import java.time.Instant
import java.util.UUID
import kotlin.math.min
import kotlin.math.pow

class SentinelAgentService : Service() {

    companion object {
        const val ACTION_START = "com.sentinelsoc.agent.START"
        const val ACTION_STOP = "com.sentinelsoc.agent.STOP"
        const val ACTION_SYNC_NOW = "com.sentinelsoc.agent.SYNC_NOW"
        const val ACTION_UNENROLL = "com.sentinelsoc.agent.UNENROLL"
        private const val CHANNEL_ID = "sentinel_soc_agent"
        private const val NOTIF_ID = 10042
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var workerJob: Job? = null
    private lateinit var identityStore: IdentityStore
    private lateinit var queueDb: DurableQueueDb
    private lateinit var collector: AndroidTelemetryCollector
    private val processedPolicies = HashSet<String>()

    @Volatile
    private var forceSyncRequested = false

    @Volatile
    private var sawKeyguardLocked = false

    private val unlockReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_USER_PRESENT) {
                triggerArmedUnlockCaptureIfReady()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        identityStore = IdentityStore(applicationContext)
        queueDb = DurableQueueDb(applicationContext)
        collector = AndroidTelemetryCollector(applicationContext)
        collector.startSensorMonitors()
        createNotificationChannel()
        val filter = IntentFilter(Intent.ACTION_USER_PRESENT)
        ContextCompat.registerReceiver(this, unlockReceiver, filter, ContextCompat.RECEIVER_EXPORTED)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                AgentRuntimeState.log("Paused Sentinel monitoring service.")
                AgentRuntimeState.update(running = false, statusText = "Stopped by user")
                workerJob?.cancel()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_UNENROLL -> {
                AgentRuntimeState.log("Unenrolling Android endpoint locally...")
                identityStore.clearAll()
                queueDb.clearAll()
                processedPolicies.clear()
                AgentRuntimeState.update(
                    running = false,
                    enrolled = false,
                    endpointId = "",
                    pendingQueueCount = 0,
                    statusText = "Unenrolled & wiped"
                )
                workerJob?.cancel()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_SYNC_NOW -> {
                forceSyncRequested = true
                AgentRuntimeState.log("Manual sync triggered.")
            }
        }

        val notification = buildNotification("Sentinel SOC active — monitoring device")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID, notification)
        }

        if (workerJob?.isActive != true) {
            workerJob = scope.launch { runLoop() }
        }
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        runCatching { unregisterReceiver(unlockReceiver) }
        workerJob?.cancel()
        scope.cancel()
        collector.stopSensorMonitors()
        queueDb.close()
        AgentRuntimeState.update(running = false)
        super.onDestroy()
    }

    private fun triggerArmedUnlockCaptureIfReady() {
        val cfg = identityStore.loadConfig() ?: return
        if (!cfg.armedUnlockCapture) return
        val token = cfg.telegramBotToken?.trim().orEmpty()
        val chatId = cfg.telegramChatId?.trim().orEmpty()
        val policyId = cfg.armedPolicyId ?: "lock_screen"
        val count = cfg.armedPhotoCount.coerceIn(1, 5)
        val identity = identityStore.loadIdentity() ?: return

        // Disarm immediately so normal subsequent unlocks do not re-trigger
        identityStore.saveConfig(cfg.copy(armedUnlockCapture = false, armedPolicyId = null))
        sawKeyguardLocked = false

        scope.launch(Dispatchers.IO) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
                ContextCompat.checkSelfPermission(this@SentinelAgentService, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
            ) {
                runCatching {
                    startForeground(
                        NOTIF_ID,
                        buildNotification("Sentinel SOC: capturing unlock security alert"),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC or ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
                    )
                }
            }

            try {
                if (token.isBlank() || chatId.isBlank()) {
                    AgentRuntimeState.log("Device unlocked after admin lock, but Telegram Bot credentials are not configured.")
                    return@launch
                }

                val report = TelegramUnlockCapture.captureAndSendPhotos(
                    context = applicationContext,
                    botToken = token,
                    chatId = chatId,
                    hostname = Build.MODEL ?: "Android",
                    endpointId = identity.endpointId,
                    policyId = policyId,
                    requestedCount = count
                )
                AgentRuntimeState.log("Unlock alert sent: ${report.photosSent}/${report.photosCaptured} photo(s) → Telegram.")

                val nowIso = Instant.now().toString()
                val alert = SecurityAlert(
                    idempotencyKey = "unlock_${System.currentTimeMillis()}_${UUID.randomUUID().toString().take(8)}",
                    endpointId = identity.endpointId,
                    ruleId = "DEVICE_UNLOCKED_AFTER_REMOTE_LOCK",
                    ruleVersion = "1.2.0",
                    severity = "high",
                    eventTimeIso = nowIso,
                    reason = "Android device unlocked after admin lock ($policyId). Captured ${report.photosCaptured}/$count photo(s); sent ${report.photosSent} to Telegram.",
                    confidenceNotes = "Observed ACTION_USER_PRESENT / keyguard unlock transition after remote lock.",
                    enforced = true,
                    status = "open",
                    evidence = mapOf(
                        "policyId" to policyId,
                        "photosCaptured" to report.photosCaptured.toString(),
                        "photosSentToTelegram" to report.photosSent.toString(),
                        "details" to report.message.take(400)
                    )
                )
                queueDb.enqueue(QueueItemType.ALERT, alert.idempotencyKey, serializeAlert(alert))
                forceSyncRequested = true
            } finally {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    runCatching {
                        startForeground(
                            NOTIF_ID,
                            buildNotification("Sentinel SOC active — monitoring device"),
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                        )
                    }
                }
            }
        }
    }

    private fun pushSnapshotToUi(snap: SystemTelemetrySnapshot, pending: Int, statusText: String) {
        val camMic = when {
            snap.cameraInUse && snap.microphoneInUse -> "Cam & Mic ON"
            snap.cameraInUse -> "Camera ON"
            snap.microphoneInUse -> "Mic ON"
            else -> "Idle / Off"
        }
        AgentRuntimeState.update(
            running = true,
            enrolled = true,
            endpointId = snap.endpointId,
            statusText = statusText,
            pendingQueueCount = pending,
            cpuLabel = "${snap.cpuPercent}%",
            ramLabel = "${snap.memoryPercent}%",
            storageLabel = "${snap.diskPercent}%",
            batteryLabel = snap.batteryPercent?.let { "$it%${if (snap.isCharging == true) " ⚡" else ""}" } ?: "AC",
            cameraMicLabel = camMic,
            locationLabel = snap.locationStatus,
            socketsLabel = snap.activeConnections.size.toString()
        )
    }

    private suspend fun runLoop() {
        val config = identityStore.loadConfig()
        if (config == null) {
            AgentRuntimeState.log("No enrollment configuration found.")
            AgentRuntimeState.update(running = false, enrolled = false, statusText = "Not enrolled")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        val firebase = FirebaseRestClient(config)
        AgentRuntimeState.update(running = true, statusText = "Connecting to monix-soc...")

        var failures = 0
        var identity = identityStore.loadIdentity()

        while (scope.isActive && identity == null) {
            val token = config.enrollmentToken
            if (token.isNullOrBlank()) {
                AgentRuntimeState.log("Enrollment token missing.")
                AgentRuntimeState.update(running = false, enrolled = false, statusText = "Token missing")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }

            try {
                val epId = UUID.randomUUID().toString().replace("-", "")
                val initialSnap = collector.collect(epId, includeConnections = false)
                AgentRuntimeState.log("Enrolling ${initialSnap.hostname}...")
                identity = firebase.enrollEndpoint(epId, token, initialSnap.hostname, initialSnap.osVersion, initialSnap.agentVersion)
                identityStore.saveIdentity(identity)
                identityStore.saveConfig(config.copy(enrollmentToken = null))
                AgentRuntimeState.log("Enrolled cleanly (${identity.endpointId.take(10)}).")
                failures = 0
            } catch (ex: Exception) {
                failures++
                val delayMs = min(600_000L, (5_000.0 * 2.0.pow(min(failures - 1, 7))).toLong())
                AgentRuntimeState.log("Enrollment retry #$failures (${delayMs / 1000}s): ${ex.message}")
                AgentRuntimeState.update(running = true, enrolled = false, statusText = "Retrying enrollment...")
                delay(delayMs)
            }
        }

        val activeIdentity = identity ?: return
        var lastHistoricalMs = 0L
        var nextSyncAllowedMs = 0L

        while (scope.isActive) {
            try {
                val nowMs = System.currentTimeMillis()
                val snap = collector.collect(activeIdentity.endpointId, includeConnections = true)

                for (alert in collector.checkSecurityPosture(activeIdentity.endpointId, snap)) {
                    queueDb.enqueue(QueueItemType.ALERT, alert.idempotencyKey, serializeAlert(alert))
                }

                if (nowMs - lastHistoricalMs >= config.historicalSampleIntervalSeconds * 1000L || forceSyncRequested) {
                    lastHistoricalMs = nowMs
                    queueDb.enqueue(QueueItemType.TELEMETRY_SAMPLE, snap.idempotencyKey, serializeTelemetry(snap))
                }

                if (nowMs >= nextSyncAllowedMs || forceSyncRequested) {
                    forceSyncRequested = false
                    try {
                        val currentId = identityStore.loadIdentity() ?: activeIdentity
                        val idToken = firebase.ensureValidIdToken(currentId) { updated ->
                            identityStore.saveIdentity(updated)
                        }
                        drainQueue(firebase, currentId, idToken)
                        val pending = queueDb.getPendingCount()
                        val syncState = if (pending == 0) "synced" else "syncing"
                        firebase.uploadHeartbeat(currentId, idToken, snap, pending, syncState)
                        pushSnapshotToUi(snap, pending, "Online · Synced")
                        updateNotification("Online · Bat ${snap.batteryPercent ?: "?"}% · ${snap.activeConnections.size} sockets")

                        val unenroll = pollAndHandlePolicies(firebase, currentId, idToken)
                        if (unenroll) {
                            AgentRuntimeState.log("Remote unenroll executed cleanly.")
                            identityStore.clearAll()
                            queueDb.clearAll()
                            AgentRuntimeState.update(running = false, enrolled = false, endpointId = "", pendingQueueCount = 0, statusText = "Remotely unenrolled")
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                            return
                        }
                        failures = 0
                        nextSyncAllowedMs = 0L
                    } catch (authEx: FirebaseAuthException) {
                        failures++
                        val delayMs = min(600_000L, (10_000.0 * 2.0.pow(min(failures - 1, 6))).toLong())
                        nextSyncAllowedMs = System.currentTimeMillis() + delayMs
                        AgentRuntimeState.log("Paused or auth rejected (retry ${delayMs / 1000}s): ${authEx.message}")
                        pushSnapshotToUi(snap, queueDb.getPendingCount(), "Paused / Auth Rejected")
                    } catch (ioEx: IOException) {
                        failures++
                        val delayMs = min(600_000L, (5_000.0 * 2.0.pow(min(failures - 1, 7))).toLong())
                        nextSyncAllowedMs = System.currentTimeMillis() + delayMs
                        AgentRuntimeState.log("Offline (queued=${queueDb.getPendingCount()}, retry ${delayMs / 1000}s)")
                        pushSnapshotToUi(snap, queueDb.getPendingCount(), "Offline · Queue Active")
                    }
                }
            } catch (ex: Exception) {
                AgentRuntimeState.log("Sync loop error: ${ex.message}")
            }

            val stepMs = 1000L
            val totalWait = config.heartbeatIntervalSeconds * 1000L
            var waited = 0L
            while (scope.isActive && waited < totalWait && !forceSyncRequested) {
                val cfgNow = identityStore.loadConfig()
                if (cfgNow?.armedUnlockCapture == true) {
                    val km = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
                    if (km != null) {
                        if (km.isKeyguardLocked) {
                            sawKeyguardLocked = true
                        } else if (sawKeyguardLocked) {
                            triggerArmedUnlockCaptureIfReady()
                        }
                    }
                }
                delay(stepMs)
                waited += stepMs
            }
        }
    }

    private fun drainQueue(firebase: FirebaseRestClient, identity: AgentIdentity, idToken: String) {
        while (true) {
            val batch = queueDb.dequeueBatch(20)
            if (batch.isEmpty()) break
            val doneIds = mutableListOf<Long>()
            for (item in batch) {
                try {
                    when (item.itemType) {
                        QueueItemType.ALERT -> firebase.uploadAlert(identity, idToken, deserializeAlert(item.payloadJson))
                        QueueItemType.POLICY_ACK -> firebase.uploadPolicyAck(identity, idToken, deserializeAck(item.payloadJson))
                        QueueItemType.TELEMETRY_SAMPLE -> firebase.uploadTelemetrySample(identity, idToken, deserializeTelemetry(item.payloadJson))
                    }
                    doneIds.add(item.id)
                } catch (e: Exception) {
                    queueDb.incrementAttempt(item.id)
                    if (doneIds.isNotEmpty()) queueDb.markCompleted(doneIds)
                    throw e
                }
            }
            queueDb.markCompleted(doneIds)
            if (batch.size < 20) break
        }
    }

    private fun pollAndHandlePolicies(
        firebase: FirebaseRestClient,
        identity: AgentIdentity,
        idToken: String
    ): Boolean {
        val policies = firebase.fetchPolicies(identity, idToken)
        for (pol in policies) {
            if (processedPolicies.contains(pol.policyId)) continue
            val validation = PolicyValidator.validate(pol, identity.endpointId)
            var shouldUnenroll = false

            val ack = if (!validation.valid) {
                PolicyAck(
                    ackId = "${pol.policyId}_${validation.state}",
                    policyId = pol.policyId,
                    endpointId = identity.endpointId,
                    state = validation.state,
                    message = validation.reason,
                    acknowledgedAtIso = Instant.now().toString()
                )
            } else {
                when (pol.action) {
                    "run_fim_scan", "update_fim_paths" -> {
                        val fresh = collector.collect(identity.endpointId, includeConnections = true)
                        for (alert in collector.checkSecurityPosture(identity.endpointId, fresh)) {
                            queueDb.enqueue(QueueItemType.ALERT, alert.idempotencyKey, serializeAlert(alert))
                        }
                        firebase.uploadHeartbeat(identity, idToken, fresh, queueDb.getPendingCount(), "synced")
                        PolicyAck(
                            ackId = "${pol.policyId}_applied",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = "applied",
                            message = "Android integrity scan completed (${fresh.fimSummary?.trackedFileCount ?: 0} targets, ${fresh.processTree.size} processes).",
                            acknowledgedAtIso = Instant.now().toString()
                        )
                    }
                    "sync_now" -> {
                        val fresh = collector.collect(identity.endpointId, includeConnections = true)
                        firebase.uploadHeartbeat(identity, idToken, fresh, queueDb.getPendingCount(), "synced")
                        firebase.uploadTelemetrySample(identity, idToken, fresh)
                        pushSnapshotToUi(fresh, queueDb.getPendingCount(), "Online · Synced")
                        PolicyAck(
                            ackId = "${pol.policyId}_applied",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = "applied",
                            message = "Android telemetry & sensors synced: Bat=${fresh.batteryPercent ?: "?"}%, Cam=${fresh.cameraInUse}, Mic=${fresh.microphoneInUse}, ${fresh.activeConnections.size} sockets.",
                            acknowledgedAtIso = Instant.now().toString()
                        )
                    }
                    "configure_telegram" -> {
                        val currentCfg = identityStore.loadConfig()
                        val tok = pol.telegramBotToken?.trim()
                        val chat = pol.telegramChatId?.trim()
                        if (currentCfg != null && !tok.isNullOrBlank() && !chat.isNullOrBlank()) {
                            identityStore.saveConfig(
                                currentCfg.copy(
                                    telegramBotToken = tok,
                                    telegramChatId = chat,
                                    captureOnUnlock = pol.captureUnlockPhotos || currentCfg.captureOnUnlock,
                                    armedPhotoCount = pol.photoCount.coerceIn(1, 5)
                                )
                            )
                            PolicyAck(
                                ackId = "${pol.policyId}_applied",
                                policyId = pol.policyId,
                                endpointId = identity.endpointId,
                                state = "applied",
                                message = "Android Telegram unlock alert settings saved privately.",
                                acknowledgedAtIso = Instant.now().toString()
                            )
                        } else {
                            PolicyAck(
                                ackId = "${pol.policyId}_rejected",
                                policyId = pol.policyId,
                                endpointId = identity.endpointId,
                                state = "rejected",
                                message = "Telegram Bot Token and Chat ID are required.",
                                acknowledgedAtIso = Instant.now().toString()
                            )
                        }
                    }
                    "lock_screen" -> {
                        val dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
                        val adminComp = ComponentName(this, SentinelDeviceAdminReceiver::class.java)
                        if (dpm != null && dpm.isAdminActive(adminComp)) {
                            val currentCfg = identityStore.loadConfig()
                            val tok = pol.telegramBotToken?.trim()?.takeIf { it.isNotBlank() } ?: currentCfg?.telegramBotToken
                            val chat = pol.telegramChatId?.trim()?.takeIf { it.isNotBlank() } ?: currentCfg?.telegramChatId
                            val captureEnabled = (pol.captureUnlockPhotos || (currentCfg?.captureOnUnlock == true)) &&
                                !tok.isNullOrBlank() && !chat.isNullOrBlank()

                            if (currentCfg != null) {
                                identityStore.saveConfig(
                                    currentCfg.copy(
                                        telegramBotToken = tok,
                                        telegramChatId = chat,
                                        captureOnUnlock = captureEnabled || currentCfg.captureOnUnlock,
                                        armedUnlockCapture = captureEnabled,
                                        armedPolicyId = if (captureEnabled) pol.policyId else null,
                                        armedPhotoCount = pol.photoCount.coerceIn(1, 5)
                                    )
                                )
                            }
                            sawKeyguardLocked = false
                            dpm.lockNow()
                            AgentRuntimeState.log(
                                if (captureEnabled) "Remote screen lock executed; armed 3-photo Telegram capture on unlock."
                                else "Remote screen lock executed."
                            )
                            PolicyAck(
                                ackId = "${pol.policyId}_applied",
                                policyId = pol.policyId,
                                endpointId = identity.endpointId,
                                state = "applied",
                                message = if (captureEnabled) {
                                    "Android device locked via DevicePolicyManager. Armed unlock camera capture (${pol.photoCount.coerceIn(1, 5)} photos → Telegram)."
                                } else {
                                    "Android device screen locked immediately via DevicePolicyManager."
                                },
                                acknowledgedAtIso = Instant.now().toString()
                            )
                        } else {
                            AgentRuntimeState.log("Screen lock rejected: Device Admin not enabled.")
                            PolicyAck(
                                ackId = "${pol.policyId}_rejected",
                                policyId = pol.policyId,
                                endpointId = identity.endpointId,
                                state = "rejected",
                                message = "Remote screen lock requires enabling Device Admin inside the Sentinel Android app.",
                                acknowledgedAtIso = Instant.now().toString()
                            )
                        }
                    }
                    "query_status" -> PolicyAck(
                        ackId = "${pol.policyId}_applied",
                        policyId = pol.policyId,
                        endpointId = identity.endpointId,
                        state = "applied",
                        message = collector.getPostureSummary(),
                        acknowledgedAtIso = Instant.now().toString()
                    )
                    "unenroll_agent" -> {
                        shouldUnenroll = true
                        PolicyAck(
                            ackId = "${pol.policyId}_applied",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = "applied",
                            message = "Android endpoint wiped local identity and stopped foreground service.",
                            acknowledgedAtIso = Instant.now().toString()
                        )
                    }
                    else -> PolicyAck(
                        ackId = "${pol.policyId}_rejected",
                        policyId = pol.policyId,
                        endpointId = identity.endpointId,
                        state = "rejected",
                        message = "Unsupported Android action '${pol.action}'.",
                        acknowledgedAtIso = Instant.now().toString()
                    )
                }
            }

            processedPolicies.add(pol.policyId)
            runCatching { firebase.uploadPolicyAck(identity, idToken, ack) }
                .onFailure { queueDb.enqueue(QueueItemType.POLICY_ACK, ack.ackId, serializeAck(ack)) }

            if (shouldUnenroll) return true
        }
        return false
    }

    private fun serializeTelemetry(s: SystemTelemetrySnapshot): String = JSONObject().apply {
        put("idempotencyKey", s.idempotencyKey)
        put("endpointId", s.endpointId)
        put("capturedAtIso", s.capturedAtIso)
        put("cpuPercent", s.cpuPercent)
        put("memoryPercent", s.memoryPercent)
        put("diskPercent", s.diskPercent)
        put("uptimeSeconds", s.uptimeSeconds)
        put("processCount", s.processCount)
        put("networkTxBytesPerSec", s.networkTxBytesPerSec)
        put("networkRxBytesPerSec", s.networkRxBytesPerSec)
    }.toString()

    private fun deserializeTelemetry(json: String): SystemTelemetrySnapshot {
        val o = JSONObject(json)
        return SystemTelemetrySnapshot(
            idempotencyKey = o.getString("idempotencyKey"),
            endpointId = o.getString("endpointId"),
            capturedAtIso = o.getString("capturedAtIso"),
            hostname = "",
            osVersion = "",
            osBuild = "",
            agentVersion = "1.1.0",
            agentIntegrityHash = "",
            uptimeSeconds = o.getLong("uptimeSeconds"),
            cpuPercent = o.getDouble("cpuPercent"),
            memoryPercent = o.getDouble("memoryPercent"),
            memoryUsedMb = 0L,
            memoryTotalMb = 0L,
            diskPercent = o.getDouble("diskPercent"),
            diskFreeGb = 0.0,
            diskTotalGb = 0.0,
            processCount = o.getInt("processCount"),
            firewallEnabled = false,
            activeConnections = emptyList(),
            networkTxBytesPerSec = o.optLong("networkTxBytesPerSec", 0L),
            networkRxBytesPerSec = o.optLong("networkRxBytesPerSec", 0L)
        )
    }

    private fun serializeAlert(a: SecurityAlert): String = JSONObject().apply {
        put("idempotencyKey", a.idempotencyKey)
        put("endpointId", a.endpointId)
        put("ruleId", a.ruleId)
        put("ruleVersion", a.ruleVersion)
        put("severity", a.severity)
        put("eventTimeIso", a.eventTimeIso)
        put("reason", a.reason)
        put("confidenceNotes", a.confidenceNotes)
        put("enforced", a.enforced)
        put("status", a.status)
        put("evidence", JSONObject(a.evidence))
    }.toString()

    private fun deserializeAlert(json: String): SecurityAlert {
        val o = JSONObject(json)
        val evObj = o.optJSONObject("evidence")
        val ev = mutableMapOf<String, String>()
        evObj?.keys()?.forEach { k -> ev[k] = evObj.optString(k, "") }
        return SecurityAlert(
            idempotencyKey = o.getString("idempotencyKey"),
            endpointId = o.getString("endpointId"),
            ruleId = o.getString("ruleId"),
            ruleVersion = o.getString("ruleVersion"),
            severity = o.getString("severity"),
            eventTimeIso = o.getString("eventTimeIso"),
            reason = o.getString("reason"),
            confidenceNotes = o.optString("confidenceNotes", ""),
            enforced = o.optBoolean("enforced", false),
            status = o.optString("status", "open"),
            evidence = ev
        )
    }

    private fun serializeAck(a: PolicyAck): String = JSONObject().apply {
        put("ackId", a.ackId)
        put("policyId", a.policyId)
        put("endpointId", a.endpointId)
        put("state", a.state)
        put("message", a.message)
        put("acknowledgedAtIso", a.acknowledgedAtIso)
    }.toString()

    private fun deserializeAck(json: String): PolicyAck {
        val o = JSONObject(json)
        return PolicyAck(
            ackId = o.getString("ackId"),
            policyId = o.getString("policyId"),
            endpointId = o.getString("endpointId"),
            state = o.getString("state"),
            message = o.getString("message"),
            acknowledgedAtIso = o.getString("acknowledgedAtIso")
        )
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val ch = NotificationChannel(CHANNEL_ID, "Sentinel SOC Monitoring", NotificationManager.IMPORTANCE_LOW)
        ch.description = "Persistent Sentinel SOC endpoint telemetry & command channel"
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(content: String): Notification {
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Sentinel SOC Agent")
            .setContentText(content)
            .setSmallIcon(R.drawable.ic_sentinel_shield)
            .setOngoing(true)
            .setContentIntent(pi)
            .build()
    }

    private fun updateNotification(content: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIF_ID, buildNotification(content))
    }
}
