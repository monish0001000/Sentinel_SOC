package com.sentinelsoc.agent.nex

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import com.sentinelsoc.agent.service.SentinelDeviceAdminReceiver

data class InstalledAndroidApp(
    val packageId: String,
    val name: String,
    val version: String,
    val publisher: String,
    val category: String,
    val isSystemApp: Boolean
)

object AndroidAppInventoryCollector {

    fun detectCapabilities(context: Context): NexCapabilityReport {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val adminComp = ComponentName(context, SentinelDeviceAdminReceiver::class.java)
        val pkg = context.packageName
        val isDo = dpm?.isDeviceOwnerApp(pkg) == true
        val isPo = dpm?.isProfileOwnerApp(pkg) == true
        val isAdmin = dpm?.isAdminActive(adminComp) == true
        val lockTaskOk = isDo || (dpm?.isLockTaskPermitted(pkg) == true)

        val family = when {
            isDo -> "DeviceOwner"
            isPo -> "ProfileOwner"
            isAdmin -> "DeviceAdmin"
            else -> "Personal"
        }

        val note = if (isDo) {
            "Android Enterprise Device Owner active: Lock Task Mode, persistent Home launcher, package suspension, and OS user restrictions supported."
        } else {
            "Personal/Standard Android ($family, Android ${Build.VERSION.RELEASE}): Software Sentinel Workspace + schedule controls active. Full OS LockTask, persistent Home, and package blocking require Device Owner provisioning."
        }

        return NexCapabilityReport(
            platform = "android",
            windowsEdition = "Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}) · ${Build.MANUFACTURER} ${Build.MODEL}",
            editionFamily = family,
            isDeviceOwner = isDo,
            isProfileOwner = isPo,
            isDeviceAdmin = isAdmin,
            lockTaskPermitted = lockTaskOk,
            packageSuspensionSupported = isDo,
            persistentHomeSupported = isDo,
            summaryNote = note
        )
    }

    fun discoverInstalledApps(context: Context, maxCount: Int = 120): List<InstalledAndroidApp> {
        val pm = context.packageManager
        val seen = linkedMapOf<String, InstalledAndroidApp>()

        val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = runCatching { pm.queryIntentActivities(launchIntent, 0) }.getOrDefault(emptyList())
        for (ri in resolved) {
            val ai = ri.activityInfo?.applicationInfo ?: continue
            val pkg = ai.packageName ?: continue
            if (pkg == context.packageName || seen.containsKey(pkg)) continue
            val label = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(pkg)
            val version = runCatching { pm.getPackageInfo(pkg, 0).versionName ?: "" }.getOrDefault("")
            val isSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            seen[pkg] = InstalledAndroidApp(
                packageId = pkg,
                name = label,
                version = version,
                publisher = pkg.substringBefore(".").uppercase(),
                category = categorizePackage(pkg, label, ai),
                isSystemApp = isSys
            )
        }

        // Also include user-installed non-launcher apps cleanly up to cap
        val allApps = runCatching { pm.getInstalledApplications(PackageManager.GET_META_DATA) }.getOrDefault(emptyList())
        for (ai in allApps) {
            if (seen.size >= maxCount) break
            val pkg = ai.packageName ?: continue
            if (pkg == context.packageName || seen.containsKey(pkg)) continue
            val isSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSys) continue
            val label = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(pkg)
            val version = runCatching { pm.getPackageInfo(pkg, 0).versionName ?: "" }.getOrDefault("")
            seen[pkg] = InstalledAndroidApp(
                packageId = pkg,
                name = label,
                version = version,
                publisher = pkg.substringBefore(".").uppercase(),
                category = categorizePackage(pkg, label, ai),
                isSystemApp = false
            )
        }

        return seen.values.sortedBy { it.name.lowercase() }.take(maxCount)
    }

    private fun categorizePackage(pkg: String, label: String, ai: ApplicationInfo): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            when (ai.category) {
                ApplicationInfo.CATEGORY_PRODUCTIVITY -> return "Productivity"
                ApplicationInfo.CATEGORY_SOCIAL -> return "Communication"
                ApplicationInfo.CATEGORY_VIDEO, ApplicationInfo.CATEGORY_AUDIO -> return "Media"
                ApplicationInfo.CATEGORY_GAME -> return "Game"
            }
        }
        val text = "$pkg $label".lowercase()
        return when {
            "chrome" in text || "browser" in text || "firefox" in text -> "Browser"
            "whatsapp" in text || "telegram" in text || "teams" in text || "meet" in text -> "Communication"
            "docs" in text || "sheets" in text || "office" in text || "notes" in text -> "Productivity"
            "camera" in text || "gallery" in text || "youtube" in text -> "Media"
            else -> "Application"
        }
    }
}
