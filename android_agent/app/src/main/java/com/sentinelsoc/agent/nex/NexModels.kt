package com.sentinelsoc.agent.nex

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.time.Instant
import java.time.LocalDateTime
import java.time.LocalTime
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class NexAppRule(
    val packageId: String,
    val name: String,
    val executablePath: String = "",
    val category: String = "Application",
    val visible: Boolean = true,
    val allowed: Boolean = true,
    val blocked: Boolean = false,
    val order: Int = 0,
    val scheduleEnabled: Boolean = false,
    val scheduleDays: List<Int> = emptyList(), // 0=Sun..6=Sat
    val scheduleStartHHmm: String = "00:00",
    val scheduleEndHHmm: String = "23:59"
)

data class NexSystemRestrictions(
    val disableTaskManager: Boolean = false,
    val disableControlPanel: Boolean = false,
    val disableRegistryTools: Boolean = false,
    val disableRunDialog: Boolean = false,
    val blockUsbStorage: Boolean = false,
    val restrictBrowser: Boolean = false,
    val kioskTitle: String = "Sentinel NEX Protected Workspace",
    val bannerMessage: String = "Managed by Sentinel NEX. Only approved applications are permitted.",
    val allowLocalRecovery: Boolean = true
)

data class NexCanonicalPayload(
    val policyId: String,
    val policyVersion: Int,
    val rollbackAuthorized: Boolean,
    val targetEndpointId: String,
    val targetPlatform: String,
    val mode: String,
    val nonce: String,
    val issuedAtIso: String,
    val expiresAtIso: String,
    val recoveryPinSha256: String,
    val apps: List<NexAppRule>,
    val restrictions: NexSystemRestrictions
)

data class NexDeploymentRecord(
    val deploymentId: String,
    val policyId: String,
    val policyVersion: Int,
    val rollbackAuthorized: Boolean,
    val targetEndpointId: String,
    val mode: String,
    val nonce: String,
    val payloadSha256: String,
    val signatureHmac: String,
    val canonicalPayload: String,
    val expiresAtIso: String,
    val createdBy: String
)

data class NexCapabilityReport(
    val platform: String = "android",
    val windowsEdition: String = "",
    val editionFamily: String = "Personal",
    val isDeviceOwner: Boolean = false,
    val isProfileOwner: Boolean = false,
    val isDeviceAdmin: Boolean = false,
    val lockTaskPermitted: Boolean = false,
    val packageSuspensionSupported: Boolean = true,
    val persistentHomeSupported: Boolean = false,
    val summaryNote: String = ""
)

data class NexEndpointState(
    val mode: String = "normal",
    val requestedMode: String = "",
    val activePolicyId: String = "",
    val activePolicyVersion: Int = 0,
    val lastDeploymentId: String = "",
    val enforcementStatus: String = "normal",
    val enforcementMethod: String = "",
    val complianceDetail: String = "",
    val appCount: Int = 0,
    val inventoryHash: String = "",
    val lastTransitionIso: String = "",
    val capabilities: NexCapabilityReport = NexCapabilityReport()
)

data class AgentReleaseManifest(
    val platform: String = "android",
    val version: String = "",
    val buildNumber: Int = 0,
    val fileName: String = "SentinelAgent.apk",
    val sha256: String = "",
    val downloadUrl: String = "",
    val releaseNotes: String = ""
)

data class AgentUpdateStatus(
    val availableVersion: String = "",
    val availableUrl: String = "",
    val availableSha256: String = "",
    val updateState: String = "up_to_date",
    val lastCheckedIso: String = "",
    val errorMessage: String = ""
)

object ReleaseVersionComparer {
    fun compareSemver(a: String, b: String): Int {
        val cleanA = a.replace(Regex("[^0-9.]"), "").split(".").filter { it.isNotBlank() }.map { it.toIntOrNull() ?: 0 }
        val cleanB = b.replace(Regex("[^0-9.]"), "").split(".").filter { it.isNotBlank() }.map { it.toIntOrNull() ?: 0 }
        val len = maxOf(cleanA.size, cleanB.size, 3)
        for (i in 0 until len) {
            val va = cleanA.getOrElse(i) { 0 }
            val vb = cleanB.getOrElse(i) { 0 }
            if (va != vb) return if (va > vb) 1 else -1
        }
        return 0
    }

    fun evaluateRelease(installedVersion: String, manifest: AgentReleaseManifest?): AgentUpdateStatus {
        val nowIso = Instant.now().toString()
        if (manifest == null || manifest.version.isBlank()) {
            return AgentUpdateStatus(availableVersion = installedVersion, updateState = "up_to_date", lastCheckedIso = nowIso)
        }
        return if (compareSemver(manifest.version, installedVersion) > 0) {
            AgentUpdateStatus(
                availableVersion = manifest.version,
                availableUrl = manifest.downloadUrl,
                availableSha256 = manifest.sha256,
                updateState = "update_available",
                lastCheckedIso = nowIso
            )
        } else {
            AgentUpdateStatus(availableVersion = manifest.version, updateState = "up_to_date", lastCheckedIso = nowIso)
        }
    }
}

data class NexComplianceAck(
    val ackId: String,
    val deploymentId: String,
    val endpointId: String,
    val policyId: String,
    val policyVersion: Int,
    val mode: String,
    val state: String,
    val enforcementMethod: String,
    val message: String,
    val blockedAppCount: Int,
    val allowedAppCount: Int,
    val acknowledgedAtIso: String
)

object NexScheduleEvaluator {
    fun isAllowedNow(rule: NexAppRule, nowLocal: LocalDateTime = LocalDateTime.now()): Boolean {
        if (rule.blocked || !rule.allowed) return false
        if (!rule.scheduleEnabled) return true

        // Convert java.time DayOfWeek (Mon=1..Sun=7) to 0=Sun..6=Sat
        val sunZero = nowLocal.dayOfWeek.value % 7
        if (rule.scheduleDays.isNotEmpty() && sunZero !in rule.scheduleDays) return false

        val start = parseTimeOrNull(rule.scheduleStartHHmm) ?: return true
        val end = parseTimeOrNull(rule.scheduleEndHHmm) ?: return true
        val cur = nowLocal.toLocalTime()

        return if (!start.isAfter(end)) {
            !cur.isBefore(start) && !cur.isAfter(end)
        } else {
            !cur.isBefore(start) || !cur.isAfter(end)
        }
    }

    private fun parseTimeOrNull(s: String): LocalTime? = runCatching {
        val parts = s.trim().split(":")
        LocalTime.of(parts[0].toInt(), parts[1].toInt())
    }.getOrNull()
}

data class NexValidationResult(
    val valid: Boolean,
    val state: String,
    val reason: String,
    val payload: NexCanonicalPayload? = null
)

object NexPolicyValidator {
    fun validate(
        deployment: NexDeploymentRecord,
        currentEndpointId: String,
        activeVersion: Int,
        hmacKeyHex: String?,
        hasSeenNonce: (String) -> Boolean,
        now: Instant = Instant.now()
    ): NexValidationResult {
        if (deployment.targetEndpointId != currentEndpointId) {
            return NexValidationResult(false, "rejected", "Deployment targetEndpointId mismatch.")
        }
        val exp = runCatching { Instant.parse(deployment.expiresAtIso) }.getOrNull()
        if (exp == null || !exp.isAfter(now)) {
            return NexValidationResult(false, "expired", "NEX deployment expired.")
        }
        if (deployment.nonce.length < 12) {
            return NexValidationResult(false, "rejected", "Invalid deployment replay nonce.")
        }
        if (hasSeenNonce(deployment.nonce)) {
            return NexValidationResult(false, "rejected", "Replay detected: nonce already used.")
        }
        if (deployment.canonicalPayload.isBlank() || deployment.payloadSha256.isBlank()) {
            return NexValidationResult(false, "rejected", "Missing canonical payload or SHA-256 digest.")
        }

        val actualHash = sha256Hex(deployment.canonicalPayload)
        if (!MessageDigest.isEqual(actualHash.toByteArray(), deployment.payloadSha256.trim().lowercase().toByteArray())) {
            return NexValidationResult(false, "rejected", "Canonical payload SHA-256 mismatch.")
        }

        if (!hmacKeyHex.isNullOrBlank()) {
            if (deployment.signatureHmac.isBlank()) {
                return NexValidationResult(false, "rejected", "Missing HMAC signature required by provisioned NEX key.")
            }
            val expectedMac = hmacSha256Hex(hmacKeyHex, deployment.canonicalPayload)
            if (!MessageDigest.isEqual(expectedMac.toByteArray(), deployment.signatureHmac.trim().lowercase().toByteArray())) {
                return NexValidationResult(false, "rejected", "Cryptographic HMAC verification failed.")
            }
        }

        val payload = runCatching { parseCanonicalPayload(deployment.canonicalPayload) }.getOrNull()
            ?: return NexValidationResult(false, "rejected", "Malformed canonical payload JSON.")

        if (payload.targetEndpointId != currentEndpointId || payload.nonce != deployment.nonce) {
            return NexValidationResult(false, "rejected", "Signed payload binding mismatch.")
        }
        if (payload.mode !in setOf("normal", "protected")) {
            return NexValidationResult(false, "rejected", "Invalid mode '${payload.mode}'.")
        }
        if (payload.policyVersion < activeVersion && !payload.rollbackAuthorized) {
            return NexValidationResult(false, "rejected", "Rollback blocked: v${payload.policyVersion} < active v$activeVersion.")
        }

        return NexValidationResult(true, "received", "Verified.", payload)
    }

    fun parseCanonicalPayload(jsonStr: String): NexCanonicalPayload {
        val obj = JSONObject(jsonStr)
        val appsArr = obj.optJSONArray("apps") ?: JSONArray()
        val apps = mutableListOf<NexAppRule>()
        for (i in 0 until appsArr.length()) {
            val a = appsArr.getJSONObject(i)
            val daysArr = a.optJSONArray("scheduleDays") ?: JSONArray()
            val days = (0 until daysArr.length()).mapNotNull { idx -> daysArr.optInt(idx, -1).takeIf { it in 0..6 } }
            apps.add(
                NexAppRule(
                    packageId = a.optString("packageId", ""),
                    name = a.optString("name", ""),
                    executablePath = a.optString("executablePath", ""),
                    category = a.optString("category", "Application"),
                    visible = a.optBoolean("visible", true),
                    allowed = a.optBoolean("allowed", true),
                    blocked = a.optBoolean("blocked", false),
                    order = a.optInt("order", i),
                    scheduleEnabled = a.optBoolean("scheduleEnabled", false),
                    scheduleDays = days,
                    scheduleStartHHmm = a.optString("scheduleStartHHmm", "00:00"),
                    scheduleEndHHmm = a.optString("scheduleEndHHmm", "23:59")
                )
            )
        }
        val rObj = obj.optJSONObject("restrictions") ?: JSONObject()
        val restrictions = NexSystemRestrictions(
            disableTaskManager = rObj.optBoolean("disableTaskManager", false),
            disableControlPanel = rObj.optBoolean("disableControlPanel", false),
            disableRegistryTools = rObj.optBoolean("disableRegistryTools", false),
            disableRunDialog = rObj.optBoolean("disableRunDialog", false),
            blockUsbStorage = rObj.optBoolean("blockUsbStorage", false),
            restrictBrowser = rObj.optBoolean("restrictBrowser", false),
            kioskTitle = rObj.optString("kioskTitle", "Sentinel NEX Protected Workspace"),
            bannerMessage = rObj.optString("bannerMessage", "Managed by Sentinel NEX."),
            allowLocalRecovery = rObj.optBoolean("allowLocalRecovery", true)
        )
        return NexCanonicalPayload(
            policyId = obj.optString("policyId", ""),
            policyVersion = obj.optInt("policyVersion", 1),
            rollbackAuthorized = obj.optBoolean("rollbackAuthorized", false),
            targetEndpointId = obj.optString("targetEndpointId", ""),
            targetPlatform = obj.optString("targetPlatform", "android"),
            mode = obj.optString("mode", "normal"),
            nonce = obj.optString("nonce", ""),
            issuedAtIso = obj.optString("issuedAtIso", ""),
            expiresAtIso = obj.optString("expiresAtIso", ""),
            recoveryPinSha256 = obj.optString("recoveryPinSha256", ""),
            apps = apps,
            restrictions = restrictions
        )
    }

    fun sha256Hex(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun hmacSha256Hex(hexOrUtf8Key: String, data: String): String {
        val clean = hexOrUtf8Key.trim()
        val keyBytes = if (clean.length % 2 == 0 && clean.matches(Regex("^[0-9a-fA-F]+$"))) {
            clean.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        } else {
            clean.toByteArray(Charsets.UTF_8)
        }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
        return mac.doFinal(data.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }
}
