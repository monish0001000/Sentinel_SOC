package com.sentinelsoc.agent.nex

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import androidx.core.app.NotificationCompat
import com.sentinelsoc.agent.R
import com.sentinelsoc.agent.service.SentinelDeviceAdminReceiver
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant

class AndroidNexEnforcer(private val context: Context) {

    companion object {
        const val ACTION_NEX_STATE_CHANGED = "com.sentinelsoc.agent.NEX_STATE_CHANGED"
        private const val NEX_CHANNEL_ID = "sentinel_nex_mode"
        private const val NEX_NOTIF_ID = 10044
        private val PROTECTED_SYSTEM_KEEP_LIST = setOf(
            "com.android.systemui",
            "com.android.settings",
            "com.android.phone",
            "com.android.dialer"
        )
    }

    private val baseDir = File(context.filesDir, "sentinel_nex").apply { mkdirs() }
    private val stateFile = File(baseDir, "nex_workspace_state.json")
    private val suspendedFile = File(baseDir, "nex_suspended_pkgs.json")
    private val restrictionsFile = File(baseDir, "nex_applied_restrictions.json")

    @Volatile
    var currentState: NexEndpointState = NexEndpointState(capabilities = AndroidAppInventoryCollector.detectCapabilities(context))
        private set

    fun loadCachedState(): NexCanonicalPayload? {
        if (!stateFile.exists()) return null
        return runCatching {
            val payload = NexPolicyValidator.parseCanonicalPayload(stateFile.readText())
            currentState = currentState.copy(
                mode = payload.mode,
                activePolicyId = payload.policyId,
                activePolicyVersion = payload.policyVersion,
                enforcementStatus = if (payload.mode == "protected") "enforced" else "normal",
                capabilities = AndroidAppInventoryCollector.detectCapabilities(context)
            )
            payload
        }.getOrNull()
    }

    fun applyPolicy(endpointId: String, deploymentId: String, payload: NexCanonicalPayload, rawCanonicalJson: String): NexComplianceAck {
        val cap = AndroidAppInventoryCollector.detectCapabilities(context)
        currentState = currentState.copy(capabilities = cap)

        if (payload.mode == "normal") {
            return restoreNormalMode(endpointId, deploymentId, payload.policyId, payload.policyVersion, stateOverride = "enforced")
        }

        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val adminComp = ComponentName(context, SentinelDeviceAdminReceiver::class.java)
        val launcherComp = ComponentName(context, SentinelNexLauncherActivity::class.java)
        val pm = context.packageManager

        stateFile.writeText(rawCanonicalJson)

        val methods = mutableListOf<String>()
        val notes = mutableListOf<String>()
        val allowedPkgs = payload.apps.filter { it.allowed && !it.blocked }.map { it.packageId }.toMutableSet()
        allowedPkgs.add(context.packageName)

        val blockedPkgs = payload.apps
            .filter { it.blocked || !it.allowed }
            .map { it.packageId }
            .filter { it.isNotBlank() && it != context.packageName && it !in PROTECTED_SYSTEM_KEEP_LIST }

        runCatching {
            pm.setComponentEnabledSetting(
                launcherComp,
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP
            )
            methods.add("Sentinel NEX Launcher Enabled")
        }

        val stateStr: String
        if (cap.isDeviceOwner && dpm != null) {
            runCatching {
                val homeFilter = IntentFilter(Intent.ACTION_MAIN).apply {
                    addCategory(Intent.CATEGORY_HOME)
                    addCategory(Intent.CATEGORY_DEFAULT)
                }
                dpm.addPersistentPreferredActivity(adminComp, homeFilter, launcherComp)
                methods.add("Persistent Home Launcher")
            }.onFailure { notes.add("Persistent Home error: ${it.message}") }

            runCatching {
                dpm.setLockTaskPackages(adminComp, allowedPkgs.toTypedArray())
                methods.add("LockTask Allowlist (${allowedPkgs.size} pkgs)")
            }.onFailure { notes.add("LockTask error: ${it.message}") }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && blockedPkgs.isNotEmpty()) {
                runCatching {
                    val notSuspended = dpm.setPackagesSuspended(adminComp, blockedPkgs.toTypedArray(), true)
                    val actuallySuspended = blockedPkgs.filterNot { it in notSuspended }
                    suspendedFile.writeText(JSONArray(actuallySuspended).toString())
                    methods.add("Suspended ${actuallySuspended.size} blocked pkg(s)")
                }.onFailure { notes.add("Package suspension error: ${it.message}") }
            }

            applyDeviceOwnerUserRestrictions(dpm, adminComp, payload.restrictions, methods, notes)
            stateStr = if (notes.isEmpty()) "enforced" else "partial"
        } else {
            stateStr = "partial"
            notes.add(cap.summaryNote)
        }

        // Launch Sentinel NEX Workspace immediately + post tap-to-open notification for Android 10+ BAL
        val launchIntent = Intent(context, SentinelNexLauncherActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        runCatching { context.startActivity(launchIntent) }
            .onFailure { notes.add("Launcher start warning: ${it.message}") }
        postProtectedWorkspaceNotification(launchIntent, payload.apps.count { it.visible && it.allowed && !it.blocked })

        context.sendBroadcast(Intent(ACTION_NEX_STATE_CHANGED).setPackage(context.packageName))

        val methodSummary = methods.joinToString(" + ").ifEmpty { "Workspace Soft Mode" }
        val detail = "Protected Mode active ($methodSummary)." + if (notes.isNotEmpty()) " ${notes.joinToString(" | ")}" else ""

        currentState = NexEndpointState(
            mode = "protected",
            activePolicyId = payload.policyId,
            activePolicyVersion = payload.policyVersion,
            lastDeploymentId = deploymentId,
            enforcementStatus = stateStr,
            enforcementMethod = methodSummary,
            complianceDetail = detail,
            lastTransitionIso = Instant.now().toString(),
            capabilities = cap
        )

        return NexComplianceAck(
            ackId = "${deploymentId}_$stateStr",
            deploymentId = deploymentId,
            endpointId = endpointId,
            policyId = payload.policyId,
            policyVersion = payload.policyVersion,
            mode = "protected",
            state = stateStr,
            enforcementMethod = methodSummary,
            message = detail,
            blockedAppCount = blockedPkgs.size,
            allowedAppCount = allowedPkgs.size - 1,
            acknowledgedAtIso = Instant.now().toString()
        )
    }

    fun restoreNormalMode(
        endpointId: String,
        deploymentId: String,
        policyId: String,
        policyVersion: Int,
        stateOverride: String = "enforced"
    ): NexComplianceAck {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val adminComp = ComponentName(context, SentinelDeviceAdminReceiver::class.java)
        val launcherComp = ComponentName(context, SentinelNexLauncherActivity::class.java)
        val cap = AndroidAppInventoryCollector.detectCapabilities(context)

        if (cap.isDeviceOwner && dpm != null) {
            runCatching { dpm.setLockTaskPackages(adminComp, emptyArray()) }
            runCatching { dpm.clearPackagePersistentPreferredActivities(adminComp, context.packageName) }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && suspendedFile.exists()) {
                val arr = runCatching { JSONArray(suspendedFile.readText()) }.getOrNull()
                if (arr != null && arr.length() > 0) {
                    val pkgs = (0 until arr.length()).map { arr.getString(it) }.toTypedArray()
                    runCatching { dpm.setPackagesSuspended(adminComp, pkgs, false) }
                }
            }
            if (restrictionsFile.exists()) {
                val rArr = runCatching { JSONArray(restrictionsFile.readText()) }.getOrNull()
                if (rArr != null) {
                    for (i in 0 until rArr.length()) {
                        runCatching { dpm.clearUserRestriction(adminComp, rArr.getString(i)) }
                    }
                }
            }
        }

        runCatching {
            context.packageManager.setComponentEnabledSetting(
                launcherComp,
                PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                PackageManager.DONT_KILL_APP
            )
        }
        runCatching { stateFile.delete() }
        runCatching { suspendedFile.delete() }
        runCatching { restrictionsFile.delete() }
        runCatching {
            val nm = context.getSystemService(NotificationManager::class.java)
            nm?.cancel(NEX_NOTIF_ID)
        }

        context.sendBroadcast(Intent(ACTION_NEX_STATE_CHANGED).setPackage(context.packageName))

        currentState = NexEndpointState(
            mode = "normal",
            activePolicyId = policyId,
            activePolicyVersion = policyVersion,
            lastDeploymentId = deploymentId,
            enforcementStatus = "normal",
            enforcementMethod = "Normal Android Restored",
            complianceDetail = "Sentinel NEX Protected Mode deactivated cleanly.",
            lastTransitionIso = Instant.now().toString(),
            capabilities = AndroidAppInventoryCollector.detectCapabilities(context)
        )

        return NexComplianceAck(
            ackId = "${deploymentId}_$stateOverride",
            deploymentId = deploymentId,
            endpointId = endpointId,
            policyId = policyId,
            policyVersion = policyVersion,
            mode = "normal",
            state = stateOverride,
            enforcementMethod = "Normal Android Restored",
            message = currentState.complianceDetail,
            blockedAppCount = 0,
            allowedAppCount = 0,
            acknowledgedAtIso = Instant.now().toString()
        )
    }

    private fun applyDeviceOwnerUserRestrictions(
        dpm: DevicePolicyManager,
        adminComp: ComponentName,
        r: NexSystemRestrictions,
        methods: MutableList<String>,
        notes: MutableList<String>
    ) {
        val applied = mutableListOf<String>()
        val targets = mutableListOf<String>()
        if (r.blockUsbStorage) targets.add(UserManager.DISALLOW_USB_FILE_TRANSFER)
        if (r.disableControlPanel) targets.add(UserManager.DISALLOW_CONFIG_WIFI)
        if (r.disableTaskManager) targets.add(UserManager.DISALLOW_SAFE_BOOT)

        for (key in targets) {
            runCatching {
                dpm.addUserRestriction(adminComp, key)
                applied.add(key)
            }.onFailure { notes.add("Restriction $key skipped: ${it.message}") }
        }
        restrictionsFile.writeText(JSONArray(applied).toString())
        if (applied.isNotEmpty()) methods.add("DeviceOwner Restrictions (${applied.size})")
    }

    private fun postProtectedWorkspaceNotification(launchIntent: Intent, approvedCount: Int) {
        runCatching {
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val ch = NotificationChannel(NEX_CHANNEL_ID, "Sentinel NEX Protected Mode", NotificationManager.IMPORTANCE_HIGH)
                nm.createNotificationChannel(ch)
            }
            val pi = PendingIntent.getActivity(
                context,
                NEX_NOTIF_ID,
                launchIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val notif = NotificationCompat.Builder(context, NEX_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_sentinel_shield)
                .setContentTitle("Sentinel NEX Protected Mode Active")
                .setContentText("$approvedCount approved app(s) available — tap to open Protected Launcher")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setOngoing(true)
                .setContentIntent(pi)
                .build()
            nm.notify(NEX_NOTIF_ID, notif)
        }
    }
}
