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
import com.sentinelsoc.agent.nex.AgentUpdateStatus
import com.sentinelsoc.agent.nex.AndroidAppInventoryCollector
import com.sentinelsoc.agent.nex.AndroidNexEnforcer
import com.sentinelsoc.agent.nex.NexComplianceAck
import com.sentinelsoc.agent.nex.NexPolicyValidator
import com.sentinelsoc.agent.nex.ReleaseVersionComparer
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
        const val ACTION_NEX_LOCAL_RECOVERY = "com.sentinelsoc.agent.NEX_LOCAL_RECOVERY"
        const val ACTION_MEDIA_PROJECTION_RESULT = "com.sentinelsoc.agent.MEDIA_PROJECTION_RESULT"
        const val ACTION_STOP_SCREEN_MONITOR = "com.sentinelsoc.agent.STOP_SCREEN_MONITOR"
        const val EXTRA_MP_RESULT_CODE = "mp_result_code"
        const val EXTRA_MP_DATA_INTENT = "mp_data_intent"
        private const val CHANNEL_ID = "sentinel_soc_agent"
        private const val NOTIF_ID = 10042
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var workerJob: Job? = null
    private lateinit var identityStore: IdentityStore
    private lateinit var queueDb: DurableQueueDb
    private lateinit var collector: AndroidTelemetryCollector
    private lateinit var nexEnforcer: AndroidNexEnforcer
    private lateinit var screenMonitor: com.sentinelsoc.agent.nex.AndroidScreenMonitorManager

    @Volatile
    private var activeFirebaseClient: FirebaseRestClient? = null

    @Volatile
    private var activeIdToken: String? = null
    private val processedPolicies = HashSet<String>()
    private val processedNexDeployments = HashSet<String>()
    private var lastAppInventoryAtMs = 0L
    private var lastUploadedInventoryHash = ""
    private var cachedAppCount = 0
    private var lastReleaseCheckMs = 0L
    private var latestUpdateStatus: AgentUpdateStatus? = null

    @Volatile
    private var forceSyncRequested = false

    @Volatile
    private var sawKeyguardLocked = false
    @Volatile
    private var activeBroadcastId: String = ""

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
        nexEnforcer = AndroidNexEnforcer(applicationContext)
        screenMonitor = com.sentinelsoc.agent.nex.AndroidScreenMonitorManager(applicationContext)
        nexEnforcer.loadCachedState()?.let {
            AgentRuntimeState.log("Restored offline Sentinel NEX state: ${it.mode.uppercase()} (v${it.policyVersion})")
        }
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
                if (nexEnforcer.currentState.mode == "protected") {
                    nexEnforcer.restoreNormalMode(
                        endpointId = identityStore.loadIdentity()?.endpointId ?: "local",
                        deploymentId = "unenroll_${System.currentTimeMillis()}",
                        policyId = nexEnforcer.currentState.activePolicyId,
                        policyVersion = nexEnforcer.currentState.activePolicyVersion
                    )
                }
                identityStore.clearAll()
                queueDb.clearAll()
                processedPolicies.clear()
                processedNexDeployments.clear()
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
            ACTION_NEX_LOCAL_RECOVERY -> {
                val prev = nexEnforcer.currentState
                val epId = identityStore.loadIdentity()?.endpointId ?: "local"
                val ack = nexEnforcer.restoreNormalMode(
                    endpointId = epId,
                    deploymentId = "local_recovery_${System.currentTimeMillis()}",
                    policyId = prev.activePolicyId.ifBlank { "local_recovery" },
                    policyVersion = prev.activePolicyVersion,
                    stateOverride = "rolled_back"
                )
                queueDb.enqueue(QueueItemType.NEX_ACK, ack.ackId, serializeNexAck(ack))
                AgentRuntimeState.log("NEX Local Recovery PIN verified — Normal Mode restored.")
                forceSyncRequested = true
            }
            ACTION_SYNC_NOW -> {
                forceSyncRequested = true
                lastAppInventoryAtMs = 0L
                AgentRuntimeState.log("Manual sync triggered.")
            }
            ACTION_STOP_SCREEN_MONITOR -> {
                screenMonitor.stop()
                forceSyncRequested = true
                AgentRuntimeState.log("Screen monitoring stopped.")
            }
            ACTION_MEDIA_PROJECTION_RESULT -> {
                val resCode = intent?.getIntExtra(EXTRA_MP_RESULT_CODE, android.app.Activity.RESULT_CANCELED)
                    ?: android.app.Activity.RESULT_CANCELED
                @Suppress("DEPRECATION")
                val resData = intent?.getParcelableExtra<Intent>(EXTRA_MP_DATA_INTENT)
                if (resCode == android.app.Activity.RESULT_OK && resData != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    runCatching {
                        startForeground(
                            NOTIF_ID,
                            buildNotification("Sentinel SOC: screen monitoring active"),
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
                        )
                    }
                }
                val cfg = identityStore.loadConfig()
                val fb = activeFirebaseClient ?: cfg?.let { FirebaseRestClient(it) }
                if (fb != null) {
                    screenMonitor.handleConsentResult(
                        resultCode = resCode,
                        data = resData,
                        firebase = fb,
                        identityProvider = { identityStore.loadIdentity() },
                        tokenProvider = { activeIdToken },
                        hostname = Build.MODEL
                    )
                }
                forceSyncRequested = true
                return START_STICKY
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
        runCatching { screenMonitor.stop() }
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
                        activeFirebaseClient = firebase
                        activeIdToken = idToken
                        val pending = queueDb.getPendingCount()
                        val syncState = if (pending == 0) "synced" else "syncing"
                        firebase.uploadHeartbeat(currentId, idToken, snap, pending, syncState, screenMonitor.state)
                        drainQueue(firebase, currentId, idToken)

                        // Execute NEX deployments and control policies FIRST so heavy inventory uploads never delay ACKs
                        runCatching { pollAndHandleNexDeployments(firebase, currentId, idToken) }
                            .onFailure { AgentRuntimeState.log("NEX poll error: ${it.message}") }

                        val unenroll = runCatching { pollAndHandlePolicies(firebase, currentId, idToken) }
                            .onFailure { AgentRuntimeState.log("Policy poll error: ${it.message}") }
                            .getOrDefault(false)
                        if (unenroll) {
                            AgentRuntimeState.log("Remote unenroll executed cleanly.")
                            if (nexEnforcer.currentState.mode == "protected") {
                                nexEnforcer.restoreNormalMode(
                                    currentId.endpointId,
                                    "remote_unenroll_${System.currentTimeMillis()}",
                                    nexEnforcer.currentState.activePolicyId,
                                    nexEnforcer.currentState.activePolicyVersion
                                )
                            }
                            identityStore.clearAll()
                            queueDb.clearAll()
                            AgentRuntimeState.update(running = false, enrolled = false, endpointId = "", pendingQueueCount = 0, statusText = "Remotely unenrolled")
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                            return
                        }

                        runCatching {
                            firebase.uploadPacketStreamFromConnections(currentId, idToken, snap.activeConnections, snap.capturedAtIso)
                        }

                        if (lastAppInventoryAtMs == 0L || nowMs - lastAppInventoryAtMs >= 120_000L) {
                            lastAppInventoryAtMs = nowMs
                            runCatching {
                                val freshApps = AndroidAppInventoryCollector.discoverInstalledApps(applicationContext)
                                val invHash = AndroidAppInventoryCollector.computeInventoryHash(freshApps)
                                cachedAppCount = freshApps.size
                                if (invHash != lastUploadedInventoryHash) {
                                    firebase.uploadInventory(currentId, idToken, invHash, freshApps)
                                    lastUploadedInventoryHash = invHash
                                }
                            }.onFailure { AgentRuntimeState.log("Inventory sync deferred: ${it.message}") }
                        }
                        if (lastReleaseCheckMs == 0L || nowMs - lastReleaseCheckMs >= 600_000L) {
                            lastReleaseCheckMs = nowMs
                            runCatching {
                                val manifest = firebase.fetchReleaseManifest("android", idToken)
                                val evaluated = ReleaseVersionComparer.evaluateRelease(snap.agentVersion, manifest)
                                latestUpdateStatus = evaluated
                                AgentRuntimeState.update(
                                    updateAvailableVersion = if (evaluated.updateState == "update_available") evaluated.availableVersion else "",
                                    updateDownloadUrl = evaluated.availableUrl,
                                    updateSha256 = evaluated.availableSha256
                                )
                            }
                        }
                        val statePayload = nexEnforcer.currentState.copy(
                            appCount = cachedAppCount,
                            inventoryHash = lastUploadedInventoryHash
                        )
                        runCatching { firebase.uploadNexSnapshot(currentId, idToken, null, statePayload, latestUpdateStatus) }
                        AgentRuntimeState.update(nexMode = nexEnforcer.currentState.mode)
                        val nexTag = if (nexEnforcer.currentState.mode == "protected") "PROTECTED" else "UNPROTECTED"
                        pushSnapshotToUi(snap, pending, "Online · $nexTag")
                        updateNotification("Online · $nexTag · Bat ${snap.batteryPercent ?: "?"}%")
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
                if (waited > 0L && waited % 3000L == 0L && identity != null) {
                    runCatching {
                        val tokNow = firebase.ensureValidIdToken(identity!!) { updated ->
                            identityStore.saveIdentity(updated)
                            identity = updated
                        }
                        pollAdminBroadcast(firebase, identity!!, tokNow)
                        pollAndHandlePolicies(firebase, identity!!, tokNow)
                    }
                }
                delay(stepMs)
                waited += stepMs
            }
        }
    }

    private fun pollAdminBroadcast(firebase: FirebaseRestClient, identity: AgentIdentity, idToken: String) {
        val doc = firebase.fetchAdminBroadcast(identity, idToken)
        if (doc == null || doc.status != "active") {
            if (activeBroadcastId.isNotEmpty()) {
                activeBroadcastId = ""
                sendBroadcast(Intent(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.ACTION_DISMISS_BROADCAST).apply {
                    setPackage(packageName)
                })
            }
            return
        }
        if (doc.broadcastId == activeBroadcastId) return

        // Close any prior broadcast first
        if (activeBroadcastId.isNotEmpty()) {
            sendBroadcast(Intent(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.ACTION_DISMISS_BROADCAST).apply {
                setPackage(packageName)
            })
        }

        val dir = java.io.File(filesDir, "sentinel_broadcast").apply { mkdirs() }
        var mediaPath: String? = null
        if (doc.mediaType != "text" && doc.mediaBase64.isNotBlank()) {
            val ext = when {
                doc.fileName.contains('.') -> "." + doc.fileName.substringAfterLast('.')
                doc.mediaType == "image" -> ".jpg"
                doc.mediaType == "audio" -> ".mp3"
                doc.mediaType == "video" -> ".mp4"
                else -> ".bin"
            }
            val out = java.io.File(dir, "media_${doc.broadcastId}$ext")
            out.writeBytes(android.util.Base64.decode(doc.mediaBase64, android.util.Base64.DEFAULT))
            mediaPath = out.absolutePath
        }

        if (doc.mediaType == "text") {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val chId = "sentinel_admin_alert_high"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                nm.createNotificationChannel(
                    NotificationChannel(chId, "Sentinel System Alerts", NotificationManager.IMPORTANCE_HIGH)
                )
            }
            val notif = NotificationCompat.Builder(this, chId)
                .setContentTitle(doc.title)
                .setContentText(doc.message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(doc.message))
                .setSmallIcon(R.mipmap.ic_launcher)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setAutoCancel(true)
                .build()
            nm.notify(10099, notif)
        }

        val actIntent = Intent(this, com.sentinelsoc.agent.nex.BroadcastFullscreenActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.EXTRA_BROADCAST_ID, doc.broadcastId)
            putExtra(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.EXTRA_MEDIA_TYPE, doc.mediaType)
            putExtra(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.EXTRA_TITLE, doc.title)
            putExtra(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.EXTRA_MESSAGE, doc.message)
            putExtra(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.EXTRA_MEDIA_PATH, mediaPath)
            putExtra(com.sentinelsoc.agent.nex.BroadcastFullscreenActivity.EXTRA_MEDIA_URL, doc.mediaUrl)
        }
        startActivity(actIntent)
        activeBroadcastId = doc.broadcastId
        firebase.ackAdminBroadcast(identity, idToken, doc.broadcastId)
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
                        QueueItemType.NEX_ACK -> firebase.uploadNexAck(identity, idToken, deserializeNexAck(item.payloadJson))
                    }
                    doneIds.add(item.id)
                } catch (authEx: com.sentinelsoc.agent.firebase.FirebaseAuthException) {
                    AgentRuntimeState.log("Dropped rejected queue item ${item.id} (${item.itemType}): ${authEx.message}")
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
                    "start_screen_monitor" -> {
                        val cfg = identityStore.loadConfig()
                        val tok = pol.telegramBotToken?.trim()?.takeIf { it.isNotEmpty() } ?: cfg?.telegramBotToken
                        val chat = pol.telegramChatId?.trim()?.takeIf { it.isNotEmpty() } ?: cfg?.telegramChatId
                        if (cfg != null && !tok.isNullOrBlank() && !chat.isNullOrBlank()) {
                            identityStore.saveConfig(cfg.copy(telegramBotToken = tok, telegramChatId = chat))
                        }
                        val (_, msg) = screenMonitor.startSessionRequest(
                            intervalSeconds = pol.intervalSeconds,
                            token = tok,
                            chat = chat
                        )
                        PolicyAck(
                            ackId = "${pol.policyId}_applied",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = "applied",
                            message = msg,
                            acknowledgedAtIso = Instant.now().toString()
                        )
                    }
                    "stop_screen_monitor" -> {
                        val (_, msg) = screenMonitor.stop()
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            runCatching {
                                startForeground(
                                    NOTIF_ID,
                                    buildNotification("Sentinel SOC active — monitoring device"),
                                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                                )
                            }
                        }
                        PolicyAck(
                            ackId = "${pol.policyId}_applied",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = "applied",
                            message = msg,
                            acknowledgedAtIso = Instant.now().toString()
                        )
                    }
                    "capture_screenshot_now" -> {
                        val cfg = identityStore.loadConfig()
                        val tok = pol.telegramBotToken?.trim()?.takeIf { it.isNotEmpty() } ?: cfg?.telegramBotToken
                        val chat = pol.telegramChatId?.trim()?.takeIf { it.isNotEmpty() } ?: cfg?.telegramChatId
                        if (cfg != null && !tok.isNullOrBlank() && !chat.isNullOrBlank()) {
                            identityStore.saveConfig(cfg.copy(telegramBotToken = tok, telegramChatId = chat))
                            screenMonitor.updateTelegramCredentials(tok, chat)
                        }
                        val (ok, msg) = screenMonitor.requestCaptureNow()
                        PolicyAck(
                            ackId = "${pol.policyId}_${if (ok) "applied" else "failed"}",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = if (ok) "applied" else "failed",
                            message = msg,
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
                    "refresh_inventory" -> {
                        val freshApps = AndroidAppInventoryCollector.discoverInstalledApps(applicationContext)
                        val invHash = AndroidAppInventoryCollector.computeInventoryHash(freshApps)
                        cachedAppCount = freshApps.size
                        firebase.uploadInventory(identity, idToken, invHash, freshApps)
                        lastUploadedInventoryHash = invHash
                        PolicyAck(
                            ackId = "${pol.policyId}_applied",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = "applied",
                            message = "Refreshed Android installed application inventory (${freshApps.size} packages).",
                            acknowledgedAtIso = Instant.now().toString()
                        )
                    }
                    "update_agent" -> {
                        val manifest = firebase.fetchReleaseManifest("android", idToken)
                        val ver = pol.targetPaths.getOrNull(2)?.takeIf { it.isNotBlank() } ?: manifest?.version ?: ""
                        val url = pol.targetPaths.getOrNull(0)?.takeIf { it.isNotBlank() } ?: manifest?.downloadUrl ?: ""
                        val sha = pol.targetPaths.getOrNull(1)?.takeIf { it.isNotBlank() } ?: manifest?.sha256 ?: ""
                        if (ver.isNotBlank() && url.isNotBlank()) {
                            AgentRuntimeState.update(
                                updateAvailableVersion = ver,
                                updateDownloadUrl = url,
                                updateSha256 = sha
                            )
                        }
                        PolicyAck(
                            ackId = "${pol.policyId}_applied",
                            policyId = pol.policyId,
                            endpointId = identity.endpointId,
                            state = "applied",
                            message = "Android update notification queued in Sentinel app (user confirmation required by Android OS).",
                            acknowledgedAtIso = Instant.now().toString()
                        )
                    }
                    "configure_nex_key" -> {
                        val currentCfg = identityStore.loadConfig()
                        val keyVal = pol.targetPaths.firstOrNull()?.trim() ?: pol.ruleName?.trim().orEmpty()
                        if (currentCfg != null && keyVal.isNotBlank()) {
                            identityStore.saveConfig(currentCfg.copy(nexSigningKey = keyVal))
                            PolicyAck(
                                ackId = "${pol.policyId}_applied",
                                policyId = pol.policyId,
                                endpointId = identity.endpointId,
                                state = "applied",
                                message = "Android NEX HMAC signing key provisioned locally.",
                                acknowledgedAtIso = Instant.now().toString()
                            )
                        } else {
                            PolicyAck(
                                ackId = "${pol.policyId}_rejected",
                                policyId = pol.policyId,
                                endpointId = identity.endpointId,
                                state = "rejected",
                                message = "Missing NEX signing key value.",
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

    private fun pollAndHandleNexDeployments(
        firebase: FirebaseRestClient,
        identity: AgentIdentity,
        idToken: String
    ) {
        val deployments = firebase.fetchNexDeployments(identity, idToken)
            .sortedByDescending { it.policyVersion }
        for (dep in deployments) {
            if (processedNexDeployments.contains(dep.deploymentId)) continue

            val activeVersion = nexEnforcer.currentState.activePolicyVersion
            val currentCfg = identityStore.loadConfig()
            val validation = NexPolicyValidator.validate(
                deployment = dep,
                currentEndpointId = identity.endpointId,
                activeVersion = activeVersion,
                hmacKeyHex = currentCfg?.nexSigningKey,
                hasSeenNonce = { nonce -> queueDb.hasSeenNexNonce(nonce) }
            )

            val ack = if (!validation.valid || validation.payload == null) {
                NexComplianceAck(
                    ackId = "${dep.deploymentId}_${validation.state}",
                    deploymentId = dep.deploymentId,
                    endpointId = identity.endpointId,
                    policyId = dep.policyId,
                    policyVersion = dep.policyVersion,
                    mode = dep.mode,
                    state = validation.state,
                    enforcementMethod = "Android Validation Gate",
                    message = validation.reason,
                    blockedAppCount = 0,
                    allowedAppCount = 0,
                    acknowledgedAtIso = Instant.now().toString()
                )
            } else {
                queueDb.recordNexNonce(dep.nonce)
                val applied = nexEnforcer.applyPolicy(
                    endpointId = identity.endpointId,
                    deploymentId = dep.deploymentId,
                    payload = validation.payload,
                    rawCanonicalJson = dep.canonicalPayload
                )
                AgentRuntimeState.log("NEX -> ${applied.mode.uppercase()} (${applied.state}): ${applied.enforcementMethod}")
                runCatching { firebase.uploadNexSnapshot(identity, idToken, null, nexEnforcer.currentState) }
                applied
            }

            runCatching { firebase.uploadNexAck(identity, idToken, ack) }
                .onFailure { queueDb.enqueue(QueueItemType.NEX_ACK, ack.ackId, serializeNexAck(ack)) }

            processedNexDeployments.add(dep.deploymentId)
        }
    }

    private fun serializeNexAck(a: NexComplianceAck): String = JSONObject().apply {
        put("ackId", a.ackId)
        put("deploymentId", a.deploymentId)
        put("endpointId", a.endpointId)
        put("policyId", a.policyId)
        put("policyVersion", a.policyVersion)
        put("mode", a.mode)
        put("state", a.state)
        put("enforcementMethod", a.enforcementMethod)
        put("message", a.message)
        put("blockedAppCount", a.blockedAppCount)
        put("allowedAppCount", a.allowedAppCount)
        put("acknowledgedAtIso", a.acknowledgedAtIso)
    }.toString()

    private fun deserializeNexAck(json: String): NexComplianceAck {
        val o = JSONObject(json)
        return NexComplianceAck(
            ackId = o.getString("ackId"),
            deploymentId = o.getString("deploymentId"),
            endpointId = o.getString("endpointId"),
            policyId = o.getString("policyId"),
            policyVersion = o.optInt("policyVersion", 1),
            mode = o.optString("mode", "normal"),
            state = o.optString("state", "enforced"),
            enforcementMethod = o.optString("enforcementMethod", ""),
            message = o.optString("message", ""),
            blockedAppCount = o.optInt("blockedAppCount", 0),
            allowedAppCount = o.optInt("allowedAppCount", 0),
            acknowledgedAtIso = o.optString("acknowledgedAtIso", Instant.now().toString())
        )
    }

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
