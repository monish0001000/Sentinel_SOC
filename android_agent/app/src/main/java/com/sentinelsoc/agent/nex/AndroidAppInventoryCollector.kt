package com.sentinelsoc.agent.nex

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.Base64
import com.sentinelsoc.agent.service.SentinelDeviceAdminReceiver
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

data class InstalledAndroidApp(
    val packageId: String,
    val name: String,
    val version: String,
    val publisher: String,
    val category: String,
    val isSystemApp: Boolean,
    val launchable: Boolean = true,
    val iconBase64: String = ""
)

object AndroidAppInventoryCollector {

    private val iconCache = ConcurrentHashMap<String, String>()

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
            "Personal Android phone compatible ($family, Android ${Build.VERSION.RELEASE}): Custom Sentinel NEX Home Launcher displays approved apps without factory reset. Hiding apps does not block launching via Settings or default Home."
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
                isSystemApp = isSys,
                launchable = true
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
            val hasLaunch = pm.getLaunchIntentForPackage(pkg) != null
            seen[pkg] = InstalledAndroidApp(
                packageId = pkg,
                name = label,
                version = version,
                publisher = pkg.substringBefore(".").uppercase(),
                category = categorizePackage(pkg, label, ai),
                isSystemApp = false,
                launchable = hasLaunch
            )
        }

        val sorted = seen.values
            .sortedWith(compareByDescending<InstalledAndroidApp> { it.launchable }.thenBy { it.isSystemApp }.thenBy { it.name.lowercase() })
            .take(maxCount)

        var iconsCount = 0
        return sorted.map { app ->
            if (app.launchable && iconsCount < 80) {
                val b64 = extractPngIconBase64(pm, app.packageId)
                if (b64.isNotEmpty()) iconsCount++
                app.copy(iconBase64 = b64)
            } else app
        }
    }

    fun computeInventoryHash(apps: List<InstalledAndroidApp>): String {
        val raw = apps.sortedBy { it.packageId }.joinToString("\n") { "${it.packageId}|${it.name}|${it.version}|${it.launchable}" }
        val bytes = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun extractPngIconBase64(pm: PackageManager, pkg: String): String {
        iconCache[pkg]?.let { return it }
        val b64 = runCatching {
            val d: Drawable = pm.getApplicationIcon(pkg)
            val bmp = Bitmap.createBitmap(24, 24, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            d.setBounds(0, 0, canvas.width, canvas.height)
            d.draw(canvas)
            val baos = ByteArrayOutputStream()
            bmp.compress(Bitmap.CompressFormat.PNG, 90, baos)
            val bytes = baos.toByteArray()
            if (bytes.size <= 4096) Base64.encodeToString(bytes, Base64.NO_WRAP) else ""
        }.getOrDefault("")
        iconCache[pkg] = b64
        return b64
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
