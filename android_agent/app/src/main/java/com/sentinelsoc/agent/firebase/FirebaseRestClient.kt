package com.sentinelsoc.agent.firebase

import com.sentinelsoc.agent.model.AgentConfig
import com.sentinelsoc.agent.model.AgentIdentity
import com.sentinelsoc.agent.model.FirewallPolicy
import com.sentinelsoc.agent.model.PolicyAck
import com.sentinelsoc.agent.model.SecurityAlert
import com.sentinelsoc.agent.model.SystemTelemetrySnapshot
import com.sentinelsoc.agent.nex.AgentReleaseManifest
import com.sentinelsoc.agent.nex.AgentUpdateStatus
import com.sentinelsoc.agent.nex.InstalledAndroidApp
import com.sentinelsoc.agent.nex.NexComplianceAck
import com.sentinelsoc.agent.nex.NexDeploymentRecord
import com.sentinelsoc.agent.nex.NexEndpointState
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.time.Instant

class FirebaseAuthException(message: String) : IOException(message)

class FirebaseRestClient(private val config: AgentConfig) {
    private val firestoreBaseUrl =
        "https://firestore.googleapis.com/v1/projects/${config.firebaseProjectId}/databases/(default)/documents"

    private var cachedIdToken: String? = null
    private var idTokenExpiresAtMs: Long = 0L

    fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun ensureValidIdToken(identity: AgentIdentity, onRefreshUpdate: (AgentIdentity) -> Unit): String {
        if (!cachedIdToken.isNullOrBlank() && System.currentTimeMillis() + 60_000L < idTokenExpiresAtMs) {
            return cachedIdToken!!
        }
        val url = "https://securetoken.googleapis.com/v1/token?key=${config.firebaseWebApiKey}"
        val body = JSONObject().apply {
            put("grant_type", "refresh_token")
            put("refresh_token", identity.refreshToken)
        }
        val resp = sendJsonRequest("POST", url, null, body)
        val newIdToken = resp.optString("id_token", "")
        if (newIdToken.isBlank()) throw FirebaseAuthException("Failed to refresh Firebase ID token.")
        val expiresIn = resp.optString("expires_in", "3600").toLongOrNull() ?: 3600L
        val newRefresh = resp.optString("refresh_token", identity.refreshToken)

        cachedIdToken = newIdToken
        idTokenExpiresAtMs = System.currentTimeMillis() + expiresIn * 1000L

        if (newRefresh != identity.refreshToken) {
            onRefreshUpdate(identity.copy(refreshToken = newRefresh))
        }
        return newIdToken
    }

    fun enrollEndpoint(
        endpointId: String,
        pairingToken: String,
        hostname: String,
        osVersion: String,
        agentVersion: String
    ): AgentIdentity {
        val signUpUrl = "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${config.firebaseWebApiKey}"
        val authResp = sendJsonRequest("POST", signUpUrl, null, JSONObject().put("returnSecureToken", true))
        val agentUid = authResp.getString("localId")
        val refreshToken = authResp.getString("refreshToken")
        val idToken = authResp.getString("idToken")
        val expiresIn = authResp.optString("expiresIn", "3600").toLongOrNull() ?: 3600L
        cachedIdToken = idToken
        idTokenExpiresAtMs = System.currentTimeMillis() + expiresIn * 1000L

        val tokenHash = sha256Hex(pairingToken)

        val claimUrl = "$firestoreBaseUrl/enrollments/$tokenHash" +
            "?updateMask.fieldPaths=used&updateMask.fieldPaths=claimedByAgentUid&updateMask.fieldPaths=claimedEndpointId&currentDocument.exists=true"
        val claimPayload = JSONObject().put(
            "fields",
            JSONObject()
                .put("used", boolVal(true))
                .put("claimedByAgentUid", strVal(agentUid))
                .put("claimedEndpointId", strVal(endpointId))
        )
        sendJsonRequest("PATCH", claimUrl, idToken, claimPayload)

        val nowIso = Instant.now().toString()
        val endpointUrl = "$firestoreBaseUrl/users/${config.ownerUid}/endpoints?documentId=$endpointId"
        val endpointPayload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(endpointId))
                .put("ownerUid", strVal(config.ownerUid))
                .put("agentUid", strVal(agentUid))
                .put("enrollmentTokenHash", strVal(tokenHash))
                .put("hostname", strVal(hostname))
                .put("osVersion", strVal(osVersion))
                .put("agentVersion", strVal(agentVersion))
                .put("revoked", boolVal(false))
                .put("status", strVal("online"))
                .put("healthState", strVal("online"))
                .put("syncState", strVal("synced"))
                .put("lastSeenAt", tsVal(nowIso))
        )
        sendJsonRequest("POST", endpointUrl, idToken, endpointPayload)

        return AgentIdentity(
            endpointId = endpointId,
            ownerUid = config.ownerUid,
            agentUid = agentUid,
            refreshToken = refreshToken,
            enrollmentTokenHash = tokenHash,
            enrolledAtIso = nowIso
        )
    }

    fun uploadHeartbeat(
        identity: AgentIdentity,
        idToken: String,
        snap: SystemTelemetrySnapshot,
        pendingQueueCount: Int,
        syncState: String,
        screenMonitorState: com.sentinelsoc.agent.model.ScreenMonitorState? = null
    ) {
        val fields = mutableListOf(
            "hostname", "osVersion", "osBuild", "agentVersion", "lastSeenAt",
            "uptimeSeconds", "status", "healthState", "syncState",
            "pendingQueueCount", "latestMetrics", "activeConnections", "firewallEnabled", "agentIntegrityHash", "deviceSensors",
            "processTree", "fimSummary"
        )
        if (screenMonitorState != null) fields.add("screenMonitorState")
        val mask = fields.joinToString("&") { "updateMask.fieldPaths=$it" }
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}?$mask"

        val processValues = JSONArray()
        snap.processTree.take(55).forEach { p ->
            processValues.put(
                JSONObject().put(
                    "mapValue",
                    JSONObject().put(
                        "fields",
                        JSONObject()
                            .put("pid", intVal(p.pid.toLong()))
                            .put("parentPid", intVal(p.parentPid.toLong()))
                            .put("name", strVal(p.name))
                            .put("parentName", strVal(p.parentName))
                            .put("executablePath", strVal(p.executablePath))
                            .put("commandLine", strVal(p.commandLine))
                            .put("sessionId", intVal(p.sessionId.toLong()))
                            .put("memoryMb", intVal(p.memoryMb))
                            .put("riskLevel", strVal(p.riskLevel))
                            .put("riskReason", strVal(p.riskReason))
                    )
                )
            )
        }

        val fimDirValues = JSONArray()
        snap.fimSummary?.monitoredDirectories?.forEach { fimDirValues.put(strVal(it)) }
        val fimChangeValues = JSONArray()
        snap.fimSummary?.recentChanges?.take(15)?.forEach { ch ->
            fimChangeValues.put(
                JSONObject().put(
                    "mapValue",
                    JSONObject().put(
                        "fields",
                        JSONObject()
                            .put("filePath", strVal(ch.filePath))
                            .put("changeType", strVal(ch.changeType))
                            .put("previousSha256", strVal(ch.previousSha256))
                            .put("currentSha256", strVal(ch.currentSha256))
                            .put("fileSize", intVal(ch.fileSize))
                            .put("detectedAt", tsVal(ch.detectedAtIso))
                    )
                )
            )
        }
        val fimFields = JSONObject()
            .put("monitoredDirectories", JSONObject().put("arrayValue", JSONObject().put("values", fimDirValues)))
            .put("trackedFileCount", intVal((snap.fimSummary?.trackedFileCount ?: 0).toLong()))
            .put("lastScanAt", tsVal(snap.fimSummary?.lastScanIso ?: snap.capturedAtIso))
            .put("driftCount", intVal((snap.fimSummary?.driftCount ?: 0).toLong()))
            .put("recentChanges", JSONObject().put("arrayValue", JSONObject().put("values", fimChangeValues)))

        val connValues = JSONArray()
        snap.activeConnections.take(25).forEach { c ->
            connValues.put(
                JSONObject().put(
                    "mapValue",
                    JSONObject().put(
                        "fields",
                        JSONObject()
                            .put("protocol", strVal(c.protocol))
                            .put("localAddress", strVal(c.localAddress))
                            .put("localPort", intVal(c.localPort.toLong()))
                            .put("remoteAddress", strVal(c.remoteAddress))
                            .put("remotePort", intVal(c.remotePort.toLong()))
                            .put("remoteHost", strVal(c.remoteHost ?: ""))
                            .put("state", strVal(c.state))
                            .put("processId", intVal(c.processId.toLong()))
                            .put("processName", strVal(c.processName))
                    )
                )
            )
        }

        val metricsFields = JSONObject()
            .put("cpuPercent", doubleVal(snap.cpuPercent))
            .put("memoryPercent", doubleVal(snap.memoryPercent))
            .put("memoryUsedMb", intVal(snap.memoryUsedMb))
            .put("memoryTotalMb", intVal(snap.memoryTotalMb))
            .put("diskPercent", doubleVal(snap.diskPercent))
            .put("diskFreeGb", doubleVal(snap.diskFreeGb))
            .put("diskTotalGb", doubleVal(snap.diskTotalGb))
            .put("processCount", intVal(snap.processCount.toLong()))
            .put("networkTxBytesPerSec", intVal(snap.networkTxBytesPerSec))
            .put("networkRxBytesPerSec", intVal(snap.networkRxBytesPerSec))

        val sensorsFields = JSONObject()
            .put("batteryPercent", snap.batteryPercent?.let { intVal(it.toLong()) } ?: nullVal())
            .put("isCharging", snap.isCharging?.let { boolVal(it) } ?: nullVal())
            .put("powerSource", strVal(snap.powerSource))
            .put("cameraInUse", boolVal(snap.cameraInUse))
            .put("cameraApp", strVal(snap.cameraApp))
            .put("microphoneInUse", boolVal(snap.microphoneInUse))
            .put("microphoneApp", strVal(snap.microphoneApp))
            .put("locationStatus", strVal(snap.locationStatus))
            .put("firewallProfilesSummary", strVal(snap.firewallProfilesSummary))
            .put("hostIsolated", boolVal(snap.hostIsolated))

        val rootFields = JSONObject()
            .put("hostname", strVal(snap.hostname))
            .put("osVersion", strVal(snap.osVersion))
            .put("osBuild", strVal(snap.osBuild))
            .put("agentVersion", strVal(snap.agentVersion))
            .put("agentIntegrityHash", strVal(snap.agentIntegrityHash))
            .put("lastSeenAt", tsVal(snap.capturedAtIso))
            .put("uptimeSeconds", intVal(snap.uptimeSeconds))
            .put("status", strVal("online"))
            .put("healthState", strVal("online"))
            .put("syncState", strVal(syncState))
            .put("pendingQueueCount", intVal(pendingQueueCount.toLong()))
            .put("firewallEnabled", boolVal(snap.firewallEnabled))
            .put("deviceSensors", JSONObject().put("mapValue", JSONObject().put("fields", sensorsFields)))
            .put("processTree", JSONObject().put("arrayValue", JSONObject().put("values", processValues)))
            .put("fimSummary", JSONObject().put("mapValue", JSONObject().put("fields", fimFields)))
            .put("activeConnections", JSONObject().put("arrayValue", JSONObject().put("values", connValues)))
            .put("latestMetrics", JSONObject().put("mapValue", JSONObject().put("fields", metricsFields)))

        if (screenMonitorState != null) {
            val monFields = JSONObject()
                .put("active", boolVal(screenMonitorState.active))
                .put("sessionId", strVal(screenMonitorState.sessionId))
                .put("intervalSeconds", intVal(screenMonitorState.intervalSeconds.toLong()))
                .put("telegramStatus", strVal(screenMonitorState.telegramStatus))
                .put("telegramDeliveredCount", intVal(screenMonitorState.telegramDeliveredCount.toLong()))
            screenMonitorState.startedAtIso?.let { monFields.put("startedAt", tsVal(it)) }
            screenMonitorState.lastFrameAtIso?.let { monFields.put("lastFrameAt", tsVal(it)) }
            screenMonitorState.lastCaptureAtIso?.let { monFields.put("lastCaptureAt", tsVal(it)) }
            screenMonitorState.lastError?.takeIf { it.isNotBlank() }?.let { monFields.put("lastError", strVal(it)) }
            rootFields.put("screenMonitorState", JSONObject().put("mapValue", JSONObject().put("fields", monFields)))
        }

        val payload = JSONObject().put("fields", rootFields)

        sendJsonRequest("PATCH", url, idToken, payload)
    }

    fun uploadTelemetrySample(identity: AgentIdentity, idToken: String, snap: SystemTelemetrySnapshot) {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/telemetry?documentId=${snap.idempotencyKey}"
        val payload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(snap.endpointId))
                .put("idempotencyKey", strVal(snap.idempotencyKey))
                .put("capturedAt", tsVal(snap.capturedAtIso))
                .put("cpuPercent", doubleVal(snap.cpuPercent))
                .put("memoryPercent", doubleVal(snap.memoryPercent))
                .put("diskPercent", doubleVal(snap.diskPercent))
                .put("uptimeSeconds", intVal(snap.uptimeSeconds))
                .put("processCount", intVal(snap.processCount.toLong()))
                .put("networkTxBytesPerSec", intVal(snap.networkTxBytesPerSec))
                .put("networkRxBytesPerSec", intVal(snap.networkRxBytesPerSec))
        )
        sendIdempotentCreate(url, idToken, payload)
    }

    fun uploadAlert(identity: AgentIdentity, idToken: String, alert: SecurityAlert) {
        val safeKey = alert.idempotencyKey.replace("/", "_").replace("\\", "_").trim().take(64)
            .ifBlank { "alert_${System.currentTimeMillis()}" }
        val safeSev = when (alert.severity.lowercase()) {
            "critical", "high", "medium", "low" -> alert.severity.lowercase()
            else -> "low"
        }
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/alerts?documentId=$safeKey"
        val evFields = JSONObject()
        alert.evidence.forEach { (k, v) -> evFields.put(k, strVal(v)) }

        val payload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(identity.endpointId))
                .put("idempotencyKey", strVal(safeKey))
                .put("ruleId", strVal(alert.ruleId.ifBlank { "SENTINEL-ANDROID" }))
                .put("ruleVersion", strVal(alert.ruleVersion.ifBlank { "1.5.2" }))
                .put("severity", strVal(safeSev))
                .put("eventTime", tsVal(alert.eventTimeIso))
                .put("reason", strVal(alert.reason.take(1000)))
                .put("confidenceNotes", strVal(alert.confidenceNotes))
                .put("enforced", boolVal(alert.enforced))
                .put("status", strVal("open"))
                .put("evidence", JSONObject().put("mapValue", JSONObject().put("fields", evFields)))
        )
        sendIdempotentCreate(url, idToken, payload)
    }

    fun uploadPolicyAck(identity: AgentIdentity, idToken: String, ack: PolicyAck) {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/policyAcks?documentId=${ack.ackId}"
        val payload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(ack.endpointId))
                .put("policyId", strVal(ack.policyId))
                .put("state", strVal(ack.state))
                .put("message", strVal(ack.message))
                .put("acknowledgedAt", tsVal(ack.acknowledgedAtIso))
        )
        sendIdempotentCreate(url, idToken, payload)
    }

    fun fetchPolicies(identity: AgentIdentity, idToken: String): List<FirewallPolicy> {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/policies?pageSize=25"
        val resp = runCatching { sendJsonRequest("GET", url, idToken, null) }.getOrNull() ?: return emptyList()
        val docs = resp.optJSONArray("documents") ?: return emptyList()
        val list = mutableListOf<FirewallPolicy>()
        for (i in 0 until docs.length()) {
            val d = docs.getJSONObject(i)
            val name = d.optString("name", "")
            val policyId = name.substringAfterLast("/")
            val f = d.optJSONObject("fields") ?: continue
            list.add(
                FirewallPolicy(
                    policyId = policyId,
                    targetEndpointId = getStr(f, "targetEndpointId"),
                    action = getStr(f, "action"),
                    targetIp = getOptStr(f, "targetIp"),
                    direction = getOptStr(f, "direction") ?: "Outbound",
                    reason = getStr(f, "reason"),
                    createdBy = getStr(f, "createdBy"),
                    approved = getBool(f, "approved"),
                    expiresAtIso = getTime(f, "expiresAt"),
                    captureUnlockPhotos = getBool(f, "captureUnlockPhotos"),
                    photoCount = f.optJSONObject("photoCount")?.optString("integerValue")?.toIntOrNull() ?: 3,
                    telegramBotToken = getOptStr(f, "telegramBotToken"),
                    telegramChatId = getOptStr(f, "telegramChatId"),
                    intervalSeconds = f.optJSONObject("intervalSeconds")?.optString("integerValue")?.toIntOrNull() ?: 5,
                    ruleName = getOptStr(f, "ruleName"),
                    targetPaths = getStrArray(f, "targetPaths")
                )
            )
        }
        return list
    }

    fun uploadNexSnapshot(
        identity: AgentIdentity,
        idToken: String,
        installedApps: List<InstalledAndroidApp>?,
        nexState: NexEndpointState,
        updateStatus: AgentUpdateStatus? = null
    ) {
        val fieldsToUpdate = mutableListOf("nexState")
        if (updateStatus != null) fieldsToUpdate.add("updateStatus")
        val mask = fieldsToUpdate.joinToString("&") { "updateMask.fieldPaths=$it" }
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}?$mask"

        val cap = nexState.capabilities
        val capFields = JSONObject()
            .put("platform", strVal(cap.platform))
            .put("windowsEdition", strVal(cap.windowsEdition))
            .put("editionFamily", strVal(cap.editionFamily))
            .put("isDeviceOwner", boolVal(cap.isDeviceOwner))
            .put("isProfileOwner", boolVal(cap.isProfileOwner))
            .put("isDeviceAdmin", boolVal(cap.isDeviceAdmin))
            .put("lockTaskPermitted", boolVal(cap.lockTaskPermitted))
            .put("packageSuspensionSupported", boolVal(cap.packageSuspensionSupported))
            .put("persistentHomeSupported", boolVal(cap.persistentHomeSupported))
            .put("summaryNote", strVal(cap.summaryNote))

        val nexFields = JSONObject()
            .put("mode", strVal(nexState.mode))
            .put("requestedMode", strVal(nexState.requestedMode))
            .put("activePolicyId", strVal(nexState.activePolicyId))
            .put("activePolicyVersion", intVal(nexState.activePolicyVersion.toLong()))
            .put("lastDeploymentId", strVal(nexState.lastDeploymentId))
            .put("enforcementStatus", strVal(nexState.enforcementStatus))
            .put("enforcementMethod", strVal(nexState.enforcementMethod))
            .put("complianceDetail", strVal(nexState.complianceDetail))
            .put("appCount", intVal(nexState.appCount.toLong()))
            .put("inventoryHash", strVal(nexState.inventoryHash))
            .put("lastTransitionAt", tsVal(nexState.lastTransitionIso.ifBlank { Instant.now().toString() }))
            .put("capabilities", JSONObject().put("mapValue", JSONObject().put("fields", capFields)))

        val bodyFields = JSONObject()
            .put("nexState", JSONObject().put("mapValue", JSONObject().put("fields", nexFields)))

        if (updateStatus != null) {
            bodyFields.put(
                "updateStatus",
                JSONObject().put(
                    "mapValue",
                    JSONObject().put(
                        "fields",
                        JSONObject()
                            .put("availableVersion", strVal(updateStatus.availableVersion))
                            .put("updateState", strVal(updateStatus.updateState))
                            .put("lastCheckedAt", tsVal(updateStatus.lastCheckedIso.ifBlank { Instant.now().toString() }))
                            .put("errorMessage", strVal(updateStatus.errorMessage))
                    )
                )
            )
        }

        // Large app inventory lives in /inventory/apps subcollection via uploadInventory()
        sendJsonRequest("PATCH", url, idToken, JSONObject().put("fields", bodyFields))
    }

    fun uploadInventory(
        identity: AgentIdentity,
        idToken: String,
        inventoryHash: String,
        apps: List<InstalledAndroidApp>
    ) {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/inventory/apps"
        val appArr = JSONArray()
        apps.take(120).forEach { app ->
            appArr.put(
                JSONObject().put(
                    "mapValue",
                    JSONObject().put(
                        "fields",
                        JSONObject()
                            .put("packageId", strVal(app.packageId))
                            .put("name", strVal(app.name))
                            .put("version", strVal(app.version))
                            .put("publisher", strVal(app.publisher))
                            .put("category", strVal(app.category))
                            .put("executablePath", strVal(app.packageId))
                            .put("installLocation", strVal("Android PackageManager"))
                            .put("platform", strVal("android"))
                            .put("isSystemApp", boolVal(app.isSystemApp))
                            .put("launchable", boolVal(app.launchable))
                            .put("iconBase64", strVal(app.iconBase64))
                    )
                )
            )
        }

        val payload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(identity.endpointId))
                .put("inventoryHash", strVal(inventoryHash))
                .put("updatedAt", tsVal(Instant.now().toString()))
                .put("apps", JSONObject().put("arrayValue", JSONObject().put("values", appArr)))
        )
        sendJsonRequest("PATCH", url, idToken, payload)
    }

    fun fetchReleaseManifest(platform: String, idToken: String): AgentReleaseManifest? {
        val url = "$firestoreBaseUrl/releases/$platform"
        val resp = runCatching { sendJsonRequest("GET", url, idToken, null) }.getOrNull() ?: return null
        val f = resp.optJSONObject("fields") ?: return null
        val ver = getStr(f, "version")
        if (ver.isBlank()) return null
        return AgentReleaseManifest(
            platform = getStr(f, "platform").ifBlank { platform },
            version = ver,
            buildNumber = f.optJSONObject("buildNumber")?.optString("integerValue")?.toIntOrNull() ?: 0,
            fileName = getStr(f, "fileName"),
            sha256 = getStr(f, "sha256"),
            downloadUrl = getStr(f, "downloadUrl"),
            releaseNotes = getStr(f, "releaseNotes")
        )
    }

    fun fetchNexDeployments(identity: AgentIdentity, idToken: String): List<NexDeploymentRecord> {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/nexDeployments?pageSize=15"
        val resp = runCatching { sendJsonRequest("GET", url, idToken, null) }.getOrNull() ?: return emptyList()
        val docs = resp.optJSONArray("documents") ?: return emptyList()
        val list = mutableListOf<NexDeploymentRecord>()
        for (i in 0 until docs.length()) {
            val d = docs.optJSONObject(i) ?: continue
            val name = d.optString("name", "")
            val depId = name.substringAfterLast("/")
            val f = d.optJSONObject("fields") ?: continue
            list.add(
                NexDeploymentRecord(
                    deploymentId = depId,
                    policyId = getStr(f, "policyId"),
                    policyVersion = f.optJSONObject("policyVersion")?.optString("integerValue")?.toIntOrNull() ?: 1,
                    rollbackAuthorized = getBool(f, "rollbackAuthorized"),
                    targetEndpointId = getStr(f, "targetEndpointId"),
                    mode = getStr(f, "mode"),
                    nonce = getStr(f, "nonce"),
                    payloadSha256 = getStr(f, "payloadSha256"),
                    signatureHmac = getStr(f, "signatureHmac"),
                    canonicalPayload = getStr(f, "canonicalPayload"),
                    expiresAtIso = getTime(f, "expiresAt"),
                    createdBy = getStr(f, "createdBy")
                )
            )
        }
        return list
    }

    fun uploadNexAck(identity: AgentIdentity, idToken: String, ack: NexComplianceAck) {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/nexAcks?documentId=${ack.ackId}"
        val payload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(ack.endpointId))
                .put("deploymentId", strVal(ack.deploymentId))
                .put("policyId", strVal(ack.policyId))
                .put("policyVersion", intVal(ack.policyVersion.toLong()))
                .put("mode", strVal(ack.mode))
                .put("state", strVal(ack.state))
                .put("enforcementMethod", strVal(ack.enforcementMethod))
                .put("message", strVal(ack.message))
                .put("blockedAppCount", intVal(ack.blockedAppCount.toLong()))
                .put("allowedAppCount", intVal(ack.allowedAppCount.toLong()))
                .put("acknowledgedAt", tsVal(ack.acknowledgedAtIso))
        )
        sendIdempotentCreate(url, idToken, payload)
    }

    private fun getStrArray(f: JSONObject, k: String): List<String> {
        val arr = f.optJSONObject(k)?.optJSONObject("arrayValue")?.optJSONArray("values") ?: return emptyList()
        return (0 until arr.length()).mapNotNull { idx ->
            arr.optJSONObject(idx)?.optString("stringValue")?.takeIf { it.isNotBlank() }
        }
    }

    fun uploadScreenStreamFrame(
        identity: AgentIdentity,
        idToken: String,
        sessionId: String,
        seq: Int,
        frameBase64: String,
        width: Int,
        height: Int,
        relayBaseUrl: String? = null
    ) {
        // Stream raw JPEG frame ONLY to authenticated server-side relay (never to Firestore!)
        if (!relayBaseUrl.isNullOrBlank() && frameBase64.isNotBlank()) {
            runCatching {
                val relayObj = JSONObject()
                    .put("endpointId", identity.endpointId)
                    .put("sessionId", sessionId)
                    .put("seq", seq)
                    .put("width", width)
                    .put("height", height)
                    .put("frameBase64", frameBase64)
                sendJsonRequest("POST", "${relayBaseUrl.trimEnd('/')}/api/v1/screen/frame", idToken, relayObj)
            }
        }

        // Write screenStream/current (includes frameBase64 when no external relay is configured)
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/screenStream/current"
        val fields = JSONObject()
            .put("endpointId", strVal(identity.endpointId))
            .put("sessionId", strVal(sessionId))
            .put("seq", intVal(seq.toLong()))
            .put("streamTransport", strVal(if (relayBaseUrl.isNullOrBlank()) "firestore" else "relay"))
            .put("width", intVal(width.toLong()))
            .put("height", intVal(height.toLong()))
            .put("updatedAt", tsVal(Instant.now().toString()))
        if (relayBaseUrl.isNullOrBlank() && frameBase64.isNotBlank()) {
            fields.put("frameBase64", strVal(frameBase64))
        }
        val payload = JSONObject().put("fields", fields)
        sendJsonRequest("PATCH", url, idToken, payload)
    }

    fun uploadScreenCaptureRecord(
        identity: AgentIdentity,
        idToken: String,
        record: com.sentinelsoc.agent.model.ScreenCaptureRecord
    ) {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/screenCaptures/${record.captureId}"
        val fields = JSONObject()
            .put("endpointId", strVal(identity.endpointId))
            .put("sessionId", strVal(record.sessionId))
            .put("triggerType", strVal(record.triggerType))
            .put("capturedAt", tsVal(record.capturedAtIso))
            .put("telegramDeliveryState", strVal(record.telegramDeliveryState))
            .put("retryCount", intVal(record.retryCount.toLong()))
        record.telegramMessageId?.takeIf { it.isNotBlank() }?.let { fields.put("telegramMessageId", strVal(it)) }
        record.errorMessage?.takeIf { it.isNotBlank() }?.let { fields.put("errorMessage", strVal(it.take(400))) }
        sendJsonRequest("PATCH", url, idToken, JSONObject().put("fields", fields))
    }

    fun uploadPacketStreamFromConnections(
        identity: AgentIdentity,
        idToken: String,
        connections: List<com.sentinelsoc.agent.model.NetworkConnectionSummary>,
        capturedAtIso: String
    ) {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/packetStream/latest"
        val arr = JSONArray()
        connections.take(50).forEachIndexed { idx, c ->
            arr.put(
                JSONObject().put(
                    "mapValue",
                    JSONObject().put(
                        "fields",
                        JSONObject()
                            .put("packetNo", intVal((idx + 1).toLong()))
                            .put("capturedAt", tsVal(capturedAtIso))
                            .put("srcIp", strVal(c.localAddress))
                            .put("dstIp", strVal(c.remoteAddress))
                            .put("srcPort", intVal(c.localPort.toLong()))
                            .put("dstPort", intVal(c.remotePort.toLong()))
                            .put("protocol", strVal(c.protocol))
                            .put("transportLayer", strVal(c.protocol))
                            .put("lengthBytes", intVal(0))
                            .put("processId", intVal(c.processId.toLong()))
                            .put("processName", strVal(c.processName))
                            .put("interfaceName", strVal("wlan0/rmnet"))
                            .put("tcpFlags", strVal(c.state))
                            .put("connectionState", strVal(c.state))
                            .put("seqNum", intVal(0))
                            .put("ackNum", intVal(0))
                            .put("ttl", intVal(64))
                            .put("dnsQuery", strVal(""))
                            .put("dnsAnswers", strVal(""))
                            .put("tlsSni", strVal(c.remoteHost ?: ""))
                            .put("tlsVersion", strVal(""))
                            .put("browserUrl", strVal("UNKNOWN"))
                            .put("browserDomain", strVal(c.remoteHost ?: ""))
                            .put("urlSource", strVal("unavailable_non_root"))
                            .put("payloadPreview", strVal(""))
                            .put("rawFrameBase64", strVal(""))
                    )
                )
            )
        }
        val payload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(identity.endpointId))
                .put("captureMode", strVal("socket_flow_attribution_non_root"))
                .put("interfaceName", strVal("android_proc_net"))
                .put("updatedAt", tsVal(Instant.now().toString()))
                .put("packets", JSONObject().put("arrayValue", JSONObject().put("values", arr)))
        )
        sendJsonRequest("PATCH", url, idToken, payload)
    }

    data class AdminBroadcastDoc(
        val broadcastId: String,
        val endpointId: String,
        val mediaType: String,
        val title: String,
        val message: String,
        val mediaBase64: String,
        val mediaMimeType: String,
        val mediaUrl: String,
        val fileName: String,
        val status: String
    )

    fun fetchAdminBroadcast(identity: AgentIdentity, idToken: String): AdminBroadcastDoc? {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/adminBroadcast/current"
        val doc = runCatching { sendJsonRequest("GET", url, idToken, null) }.getOrNull() ?: return null
        val f = doc.optJSONObject("fields") ?: return null
        return AdminBroadcastDoc(
            broadcastId = strField(f, "broadcastId"),
            endpointId = strField(f, "endpointId"),
            mediaType = strField(f, "mediaType").ifBlank { "text" },
            title = strField(f, "title").ifBlank { "SENTINEL SYSTEM ALERT" },
            message = strField(f, "message"),
            mediaBase64 = strField(f, "mediaBase64"),
            mediaMimeType = strField(f, "mediaMimeType"),
            mediaUrl = strField(f, "mediaUrl"),
            fileName = strField(f, "fileName"),
            status = strField(f, "status").ifBlank { "dismissed" }
        )
    }

    fun ackAdminBroadcast(identity: AgentIdentity, idToken: String, broadcastId: String) {
        val url = "$firestoreBaseUrl/users/${identity.ownerUid}/endpoints/${identity.endpointId}/adminBroadcast/current?updateMask.fieldPaths=acknowledgedAt"
        val payload = JSONObject().put(
            "fields",
            JSONObject()
                .put("endpointId", strVal(identity.endpointId))
                .put("broadcastId", strVal(broadcastId))
                .put("acknowledgedAt", tsVal(Instant.now().toString()))
        )
        runCatching { sendJsonRequest("PATCH", url, idToken, payload) }
    }

    private fun sendIdempotentCreate(url: String, idToken: String, payload: JSONObject) {
        val conn = openConn("POST", url, idToken)
        conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
        val code = conn.responseCode
        if (code in 200..299 || code == 409) {
            conn.disconnect()
            return
        }
        val err = conn.errorStream?.bufferedReader()?.readText() ?: ""
        conn.disconnect()
        if (code == 401 || code == 403) throw FirebaseAuthException("Firestore rejected write ($code): $err")
        throw IOException("Firestore write failed ($code): $err")
    }

    private fun sendJsonRequest(method: String, urlStr: String, idToken: String?, payload: JSONObject?): JSONObject {
        val conn = openConn(method, urlStr, idToken)
        if (payload != null) {
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader()?.readText() ?: "{}"
        conn.disconnect()

        if (code in 200..299) {
            return if (text.isBlank()) JSONObject() else JSONObject(text)
        }
        if (code == 401 || code == 403) throw FirebaseAuthException("Firebase auth/rules error ($code): $text")
        throw IOException("HTTP $code from Firebase: $text")
    }

    private fun openConn(method: String, urlStr: String, idToken: String?): HttpURLConnection {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection)
        // HttpURLConnection handles PATCH smoothly when overridden cleanly or via X-HTTP-Method-Override fallback
        if (method == "PATCH") {
            conn.requestMethod = "POST"
            conn.setRequestProperty("X-HTTP-Method-Override", "PATCH")
        } else {
            conn.requestMethod = method
        }
        conn.connectTimeout = 15_000
        conn.readTimeout = 20_000
        conn.setRequestProperty("Accept", "application/json")
        if (idToken != null) {
            conn.setRequestProperty("Authorization", "Bearer $idToken")
        }
        if (method != "GET") {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8")
        }
        return conn
    }

    private fun strVal(v: String) = JSONObject().put("stringValue", v)
    private fun boolVal(v: Boolean) = JSONObject().put("booleanValue", v)
    private fun intVal(v: Long) = JSONObject().put("integerValue", v.toString())
    private fun doubleVal(v: Double) = JSONObject().put("doubleValue", v)
    private fun tsVal(v: String) = JSONObject().put("timestampValue", v)
    private fun nullVal() = JSONObject().put("nullValue", JSONObject.NULL)

    private fun getStr(f: JSONObject, k: String) = f.optJSONObject(k)?.optString("stringValue", "") ?: ""
    private fun getOptStr(f: JSONObject, k: String) = f.optJSONObject(k)?.optString("stringValue")?.takeIf { it.isNotBlank() }
    private fun getBool(f: JSONObject, k: String) = f.optJSONObject(k)?.optBoolean("booleanValue", false) ?: false
    private fun getTime(f: JSONObject, k: String) = f.optJSONObject(k)?.optString("timestampValue", "") ?: ""
}
