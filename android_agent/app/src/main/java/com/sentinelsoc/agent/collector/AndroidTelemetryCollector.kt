package com.sentinelsoc.agent.collector

import android.Manifest
import android.app.ActivityManager
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.camera2.CameraManager
import android.location.Location
import android.location.LocationManager
import android.media.AudioManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.HandlerThread
import android.os.StatFs
import android.os.SystemClock
import android.provider.Settings
import androidx.core.content.ContextCompat
import com.sentinelsoc.agent.model.FimChangeRecord
import com.sentinelsoc.agent.model.FimSummary
import com.sentinelsoc.agent.model.NetworkConnectionSummary
import com.sentinelsoc.agent.model.ProcessNodeSummary
import com.sentinelsoc.agent.model.SecurityAlert
import com.sentinelsoc.agent.model.SystemTelemetrySnapshot
import java.io.File
import java.net.InetAddress
import java.time.Instant
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.roundToInt

class AndroidTelemetryCollector(private val context: Context) {

    private var prevCpuTotal: Long = 0L
    private var prevCpuIdle: Long = 0L
    private var prevTxBytes: Long = -1L
    private var prevRxBytes: Long = -1L
    private var prevNetSampleMs: Long = 0L

    private val dnsCache = ConcurrentHashMap<String, String>()
    private val activeCameras = ConcurrentHashMap.newKeySet<String>()
    private val fimBaselines = ConcurrentHashMap<String, String>()
    private val fimRecentChanges = mutableListOf<FimChangeRecord>()
    private var sensorThread: HandlerThread? = null
    private var cameraCallback: CameraManager.AvailabilityCallback? = null

    private val agentVersion: String = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "1.1.0"
    }.getOrDefault("1.1.0")

    fun startSensorMonitors() {
        if (cameraCallback != null) return
        val cm = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager ?: return
        val thread = HandlerThread("SentinelCameraWatch").apply { start() }
        sensorThread = thread
        val handler = Handler(thread.looper)

        val cb = object : CameraManager.AvailabilityCallback() {
            override fun onCameraAvailable(cameraId: String) {
                activeCameras.remove(cameraId)
            }

            override fun onCameraUnavailable(cameraId: String) {
                activeCameras.add(cameraId)
            }
        }
        cameraCallback = cb
        runCatching { cm.registerAvailabilityCallback(cb, handler) }
    }

    fun stopSensorMonitors() {
        val cm = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
        cameraCallback?.let { cb -> runCatching { cm?.unregisterAvailabilityCallback(cb) } }
        cameraCallback = null
        activeCameras.clear()
        sensorThread?.quitSafely()
        sensorThread = null
    }

    fun collect(endpointId: String, includeConnections: Boolean = true): SystemTelemetrySnapshot {
        val now = Instant.now()

        val (memPct, memUsedMb, memTotalMb) = readMemoryInfo()
        val (diskPct, diskFreeGb, diskTotalGb) = readStorageInfo()
        val cpuPct = readRealCpuPercent()
        val (txRate, rxRate) = readNetworkRates()
        val vpnActive = isVpnActive()
        val (batPct, isCharging, powerSrc) = readBatteryStatus()
        val camInUse = activeCameras.isNotEmpty()
        val micInUse = isMicrophoneActive()
        val locationText = readLocationState()
        val connections = if (includeConnections) collectTcpConnections() else emptyList()
        val processTree = collectVisibleProcessTree()
        val fimSummary = buildFimSummary()

        val manufacturer = Build.MANUFACTURER.replaceFirstChar { it.uppercase() }
        val model = Build.MODEL
        val hostname = if (model.startsWith(manufacturer, ignoreCase = true)) model else "$manufacturer $model"

        return SystemTelemetrySnapshot(
            idempotencyKey = "tel_${now.epochSecond}_${UUID.randomUUID().toString().take(8)}",
            endpointId = endpointId,
            capturedAtIso = now.toString(),
            hostname = hostname.take(200),
            osVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            osBuild = Build.DISPLAY ?: Build.ID,
            agentVersion = agentVersion,
            agentIntegrityHash = computeApkIntegrityDigest(),
            uptimeSeconds = SystemClock.elapsedRealtime() / 1000L,
            cpuPercent = cpuPct,
            memoryPercent = memPct,
            memoryUsedMb = memUsedMb,
            memoryTotalMb = memTotalMb,
            diskPercent = diskPct,
            diskFreeGb = diskFreeGb,
            diskTotalGb = diskTotalGb,
            processCount = processTree.size.coerceAtLeast(countVisibleProcesses()),
            firewallEnabled = vpnActive,
            batteryPercent = batPct,
            isCharging = isCharging,
            powerSource = powerSrc,
            cameraInUse = camInUse,
            cameraApp = if (camInUse) "Camera#${activeCameras.first()}" else "",
            microphoneInUse = micInUse,
            microphoneApp = if (micInUse) "Active Audio Capture" else "",
            locationStatus = locationText,
            firewallProfilesSummary = if (vpnActive) "VPN Tunnel Active (Non-Root Sandbox)" else "Android Sandbox (No Root)",
            hostIsolated = false,
            activeConnections = connections,
            networkTxBytesPerSec = txRate,
            networkRxBytesPerSec = rxRate,
            processTree = processTree,
            fimSummary = fimSummary
        )
    }

    fun checkSecurityPosture(endpointId: String, snap: SystemTelemetrySnapshot? = null): List<SecurityAlert> {
        val alerts = mutableListOf<SecurityAlert>()
        val now = Instant.now()

        // 1. Check critical Android system integrity paths (hosts + agent APK)
        val integrityFiles = listOf("/system/etc/hosts", context.applicationInfo.sourceDir)
        integrityFiles.forEach { path ->
            val file = File(path)
            if (file.exists() && file.canRead() && file.length() <= 50 * 1024 * 1024) {
                val digest = computeFileSha256(file)
                if (digest.isNotEmpty()) {
                    val prev = fimBaselines.put(path, digest)
                    if (prev != null && prev != digest) {
                        val rec = FimChangeRecord(path, "modified", prev, digest, file.length(), now.toString())
                        synchronized(fimRecentChanges) {
                            fimRecentChanges.add(0, rec)
                            if (fimRecentChanges.size > 15) fimRecentChanges.removeAt(fimRecentChanges.lastIndex)
                        }
                        alerts.add(
                            SecurityAlert(
                                idempotencyKey = "android_fim_${digest.take(16)}_${now.epochSecond}",
                                endpointId = endpointId,
                                ruleId = "FIM-HASH-CHANGED",
                                ruleVersion = "1.3.0",
                                severity = "high",
                                eventTimeIso = now.toString(),
                                reason = "Android integrity hash changed for ${file.name}.",
                                confidenceNotes = "Cryptographic SHA-256 mismatch against baseline.",
                                evidence = mapOf(
                                    "filePath" to path,
                                    "previousSha256" to prev,
                                    "currentSha256" to digest
                                )
                            )
                        )
                    }
                }
            }
        }

        // 2. C2 socket detection across real /proc/net/tcp entries
        val c2Ports = setOf(4444, 1337, 31337, 9001, 9050, 6667, 5555)
        snap?.activeConnections?.forEach { conn ->
            if (conn.state.equals("Established", ignoreCase = true) &&
                conn.remoteAddress !in setOf("127.0.0.1", "::1", "0.0.0.0") &&
                conn.remotePort in c2Ports
            ) {
                alerts.add(
                    SecurityAlert(
                        idempotencyKey = "android_c2_${conn.processId}_${conn.remotePort}_${now.epochSecond / 600}",
                        endpointId = endpointId,
                        ruleId = "NET-C2-PORT-EXFIL",
                        ruleVersion = "1.3.0",
                        severity = "high",
                        eventTimeIso = now.toString(),
                        reason = "Android package '${conn.processName}' connected to high-risk port ${conn.remoteAddress}:${conn.remotePort}.",
                        confidenceNotes = "Observed in /proc/net/tcp Established state (MITRE T1571).",
                        evidence = mapOf(
                            "processName" to conn.processName,
                            "remoteAddress" to conn.remoteAddress,
                            "remotePort" to conn.remotePort.toString()
                        )
                    )
                )
            }
        }

        val adbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)

        if (adbEnabled) {
            alerts.add(
                SecurityAlert(
                    idempotencyKey = "android_adb_${now.epochSecond / 3600}",
                    endpointId = endpointId,
                    ruleId = "ANDROID_ADB_ENABLED",
                    ruleVersion = "1.0.0",
                    severity = "medium",
                    eventTimeIso = now.toString(),
                    reason = "USB Debugging (ADB) is enabled on this Android device.",
                    confidenceNotes = "Observed directly from Android Settings.Global.ADB_ENABLED = 1.",
                    evidence = mapOf("adbEnabled" to "1", "sdkInt" to Build.VERSION.SDK_INT.toString())
                )
            )
        }

        val kg = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        if (kg != null && !kg.isDeviceSecure) {
            alerts.add(
                SecurityAlert(
                    idempotencyKey = "android_unsecured_lock_${now.epochSecond / 3600}",
                    endpointId = endpointId,
                    ruleId = "ANDROID_NO_DEVICE_LOCK",
                    ruleVersion = "1.0.0",
                    severity = "high",
                    eventTimeIso = now.toString(),
                    reason = "Device lock screen PIN, pattern, or password is not configured.",
                    confidenceNotes = "Observed from Android KeyguardManager.isDeviceSecure = false.",
                    evidence = mapOf("deviceSecure" to "false")
                )
            )
        }

        return alerts
    }

    fun getPostureSummary(): String {
        val kg = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val secureLock = kg?.isDeviceSecure ?: false
        val adbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        val vpn = isVpnActive()
        val (bat, _, _) = readBatteryStatus()
        return "Android ${Build.VERSION.RELEASE} posture: LockSecure=$secureLock, ADB=$adbEnabled, VPN=$vpn, Battery=${bat ?: "?"}%"
    }

    private fun readBatteryStatus(): Triple<Int?, Boolean?, String> {
        val intent = runCatching {
            context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        }.getOrNull() ?: return Triple(null, null, "Unknown")

        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val pct = if (level >= 0 && scale > 0) ((level * 100.0) / scale).roundToInt().coerceIn(0, 100) else null
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
        val label = when {
            pct == null -> "Unknown"
            charging -> "Charging ($pct%)"
            else -> "On Battery ($pct%)"
        }
        return Triple(pct, charging, label)
    }

    private fun isMicrophoneActive(): Boolean {
        val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return false
        return runCatching { am.activeRecordingConfigurations.isNotEmpty() }.getOrDefault(false)
    }

    @Suppress("MissingPermission")
    private fun readLocationState(): String {
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return "Unavailable"
        val enabled = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) lm.isLocationEnabled
            else lm.isProviderEnabled(LocationManager.GPS_PROVIDER) || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
        }.getOrDefault(false)

        if (!enabled) return "Disabled on Device"

        val hasFine = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) return "GPS Enabled (App Permission Off)"

        val best: Location? = listOfNotNull(
            runCatching { lm.getLastKnownLocation(LocationManager.GPS_PROVIDER) }.getOrNull(),
            runCatching { lm.getLastKnownLocation(LocationManager.NETWORK_PROVIDER) }.getOrNull()
        ).maxByOrNull { it.time }

        return if (best != null) {
            String.format(Locale.US, "%.4f, %.4f (±%.0fm)", best.latitude, best.longitude, best.accuracy)
        } else {
            "Enabled (Awaiting Fix)"
        }
    }

    private fun readMemoryInfo(): Triple<Double, Long, Long> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            ?: return Triple(0.0, 0L, 0L)
        val mi = ActivityManager.MemoryInfo()
        am.getMemoryInfo(mi)
        val totalMb = mi.totalMem / (1024L * 1024L)
        val availMb = mi.availMem / (1024L * 1024L)
        val usedMb = (totalMb - availMb).coerceAtLeast(0L)
        val pct = if (totalMb > 0) ((usedMb.toDouble() / totalMb.toDouble()) * 1000.0).roundToInt() / 10.0 else 0.0
        return Triple(pct, usedMb, totalMb)
    }

    private fun readStorageInfo(): Triple<Double, Double, Double> {
        val stat = StatFs(Environment.getDataDirectory().path)
        val totalBytes = stat.totalBytes
        val availBytes = stat.availableBytes
        val usedBytes = (totalBytes - availBytes).coerceAtLeast(0L)
        val gb = 1024.0 * 1024.0 * 1024.0
        val totalGb = ((totalBytes / gb) * 10.0).roundToInt() / 10.0
        val freeGb = ((availBytes / gb) * 10.0).roundToInt() / 10.0
        val pct = if (totalBytes > 0) ((usedBytes.toDouble() / totalBytes.toDouble()) * 1000.0).roundToInt() / 10.0 else 0.0
        return Triple(pct, freeGb, totalGb)
    }

    private fun readRealCpuPercent(): Double {
        val procStat = runCatching { File("/proc/stat").readLines().firstOrNull { it.startsWith("cpu ") } }.getOrNull()
        if (procStat != null) {
            val cols = procStat.trim().split(Regex("\\s+")).drop(1).mapNotNull { it.toLongOrNull() }
            if (cols.size >= 4) {
                val idle = cols[3] + (cols.getOrNull(4) ?: 0L)
                val total = cols.sum()
                if (prevCpuTotal > 0L && total > prevCpuTotal) {
                    val dTotal = total - prevCpuTotal
                    val dIdle = (idle - prevCpuIdle).coerceAtLeast(0L)
                    prevCpuTotal = total
                    prevCpuIdle = idle
                    val busyPct = ((dTotal - dIdle).toDouble() / dTotal.toDouble()) * 100.0
                    return (busyPct.coerceIn(0.0, 100.0) * 10.0).roundToInt() / 10.0
                }
                prevCpuTotal = total
                prevCpuIdle = idle
            }
        }

        val cpuDir = File("/sys/devices/system/cpu")
        val ratios = mutableListOf<Double>()
        cpuDir.listFiles { _, name -> name.matches(Regex("cpu\\d+")) }?.forEach { core ->
            val cur = runCatching { File(core, "cpufreq/scaling_cur_freq").readText().trim().toDouble() }.getOrNull()
            val max = runCatching { File(core, "cpufreq/cpuinfo_max_freq").readText().trim().toDouble() }.getOrNull()
            if (cur != null && max != null && max > 0.0) {
                ratios.add((cur / max).coerceIn(0.0, 1.0) * 100.0)
            }
        }
        if (ratios.isNotEmpty()) {
            return ((ratios.average()) * 10.0).roundToInt() / 10.0
        }
        return 0.0
    }

    private fun readNetworkRates(): Pair<Long, Long> {
        val nowMs = SystemClock.elapsedRealtime()
        val tx = TrafficStats.getTotalTxBytes()
        val rx = TrafficStats.getTotalRxBytes()
        if (tx == TrafficStats.UNSUPPORTED.toLong() || rx == TrafficStats.UNSUPPORTED.toLong()) {
            return 0L to 0L
        }
        if (prevNetSampleMs > 0L && nowMs > prevNetSampleMs) {
            val elapsedSec = ((nowMs - prevNetSampleMs) / 1000.0).coerceAtLeast(0.5)
            val txRate = ((tx - prevTxBytes).coerceAtLeast(0L) / elapsedSec).toLong()
            val rxRate = ((rx - prevRxBytes).coerceAtLeast(0L) / elapsedSec).toLong()
            prevTxBytes = tx
            prevRxBytes = rx
            prevNetSampleMs = nowMs
            return txRate to rxRate
        }
        prevTxBytes = tx
        prevRxBytes = rx
        prevNetSampleMs = nowMs
        return 0L to 0L
    }

    private fun isVpnActive(): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    private fun countVisibleProcesses(): Int {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return 1
        return (am.runningAppProcesses?.size ?: 1).coerceAtLeast(1)
    }

    private fun collectTcpConnections(): List<NetworkConnectionSummary> {
        val results = mutableListOf<NetworkConnectionSummary>()
        val pm = context.packageManager

        fun scanFile(path: String, isIpv6: Boolean) {
            val file = File(path)
            if (!file.canRead()) return
            val lines = runCatching { file.readLines() }.getOrNull() ?: return
            for (line in lines.drop(1)) {
                val parsed = SocketTableParser.parseProcNetLine(line, isIpv6) ?: continue
                val pkgs = runCatching { pm.getPackagesForUid(parsed.uid) }.getOrNull()
                val procName = when {
                    !pkgs.isNullOrEmpty() -> pkgs.first()
                    parsed.uid == 1000 -> "android.system"
                    else -> "uid:${parsed.uid}"
                }
                val host = resolveHostCached(parsed.remoteAddress)
                results.add(
                    NetworkConnectionSummary(
                        protocol = parsed.protocol,
                        localAddress = parsed.localAddress,
                        localPort = parsed.localPort,
                        remoteAddress = parsed.remoteAddress,
                        remotePort = parsed.remotePort,
                        remoteHost = host,
                        state = parsed.state,
                        processId = parsed.uid,
                        processName = procName
                    )
                )
                if (results.size >= 25) break
            }
        }

        scanFile("/proc/net/tcp", isIpv6 = false)
        if (results.size < 25) scanFile("/proc/net/tcp6", isIpv6 = true)
        return results
    }

    private fun resolveHostCached(ip: String): String {
        dnsCache[ip]?.let { return it }
        val resolved = runCatching {
            val addr = InetAddress.getByName(ip)
            val host = addr.canonicalHostName
            if (host != ip) host else ""
        }.getOrDefault("")
        if (dnsCache.size < 256) {
            dnsCache[ip] = resolved
        }
        return resolved
    }

    private fun collectVisibleProcessTree(): List<ProcessNodeSummary> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return emptyList()
        val running = am.runningAppProcesses ?: return emptyList()
        val list = mutableListOf<ProcessNodeSummary>()
        list.add(
            ProcessNodeSummary(
                pid = 1,
                parentPid = 0,
                name = "zygote / init",
                parentName = "",
                executablePath = "/system/bin/app_process",
                commandLine = "Android System Root",
                sessionId = 0,
                memoryMb = 0L,
                riskLevel = "clean",
                riskReason = ""
            )
        )
        running.take(55).forEach { p ->
            val role = when (p.importance) {
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND -> "foreground"
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE -> "foreground_service"
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_SERVICE -> "service"
                else -> "background"
            }
            list.add(
                ProcessNodeSummary(
                    pid = p.pid,
                    parentPid = 1,
                    name = p.processName,
                    parentName = "zygote / init",
                    executablePath = p.pkgList?.firstOrNull() ?: p.processName,
                    commandLine = "uid=${p.uid} role=$role",
                    sessionId = p.uid,
                    memoryMb = 0L,
                    riskLevel = "clean",
                    riskReason = ""
                )
            )
        }
        return list
    }

    private fun buildFimSummary(): FimSummary {
        val recentCopy = synchronized(fimRecentChanges) { fimRecentChanges.toList() }
        return FimSummary(
            monitoredDirectories = listOf("/system/etc/hosts", context.applicationInfo.sourceDir),
            trackedFileCount = fimBaselines.size,
            lastScanIso = Instant.now().toString(),
            driftCount = recentCopy.size,
            recentChanges = recentCopy
        )
    }

    private fun computeFileSha256(file: File): String {
        return runCatching {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buf = ByteArray(8192)
                var read: Int
                while (input.read(buf).also { read = it } > 0) {
                    md.update(buf, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        }.getOrDefault("")
    }

    private fun computeApkIntegrityDigest(): String {
        return runCatching {
            val apkPath = context.applicationInfo.sourceDir
            val bytes = File(apkPath).inputStream().use { input ->
                val md = java.security.MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(8192)
                var read: Int
                while (input.read(buf).also { read = it } > 0) {
                    md.update(buf, 0, read)
                }
                md.digest()
            }
            bytes.joinToString("") { "%02x".format(it) }
        }.getOrDefault("")
    }
}
