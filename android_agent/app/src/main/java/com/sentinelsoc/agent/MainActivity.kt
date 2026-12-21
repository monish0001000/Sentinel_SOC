package com.sentinelsoc.agent

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.sentinelsoc.agent.model.AgentConfig
import com.sentinelsoc.agent.model.EnrollmentBundleParser
import com.sentinelsoc.agent.service.AgentRuntimeState
import com.sentinelsoc.agent.service.SentinelAgentService
import com.sentinelsoc.agent.service.SentinelDeviceAdminReceiver
import com.sentinelsoc.agent.storage.IdentityStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.URL
import java.security.MessageDigest

class MainActivity : AppCompatActivity() {

    private lateinit var identityStore: IdentityStore
    private lateinit var jsonBox: EditText
    private lateinit var consentBox: CheckBox
    private lateinit var validationText: TextView
    private lateinit var statusSummaryText: TextView
    private lateinit var badgeStatus: TextView
    private lateinit var valCpu: TextView
    private lateinit var valRam: TextView
    private lateinit var valBattery: TextView
    private lateinit var valCamMic: TextView
    private lateinit var valLocation: TextView
    private lateinit var valSockets: TextView
    private lateinit var logText: TextView
    private lateinit var btnLockAdmin: Button
    private lateinit var btnGrantLocation: Button
    private lateinit var btnGrantCamera: Button
    private lateinit var btnSetDefaultLauncher: Button
    private lateinit var textLauncherStatus: TextView
    private lateinit var cardUpdateAvailable: View
    private lateinit var textUpdateDetails: TextView
    private lateinit var btnInstallUpdate: Button
    private var latestUpdateUrl: String = ""
    private var latestUpdateSha256: String = ""
    private var latestUpdateVersion: String = ""

    private val filePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } ?: ""
        }.onSuccess { text ->
            jsonBox.setText(text)
            validateBundleUi()
        }.onFailure { err ->
            Toast.makeText(this, "Import failed: ${err.message}", Toast.LENGTH_LONG).show()
        }
    }

    private val notifPermLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    private val locationPermLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        val granted = res.values.any { it }
        Toast.makeText(
            this,
            if (granted) "Location access granted." else "Location permission declined (reported honestly).",
            Toast.LENGTH_SHORT
        ).show()
        refreshPermissionButtons()
    }

    private val cameraPermLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        Toast.makeText(
            this,
            if (granted) "Camera permission granted for post-lock unlock alerts." else "Camera permission declined.",
            Toast.LENGTH_SHORT
        ).show()
        refreshPermissionButtons()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        identityStore = IdentityStore(applicationContext)
        jsonBox = findViewById(R.id.inputBundleJson)
        consentBox = findViewById(R.id.checkConsent)
        validationText = findViewById(R.id.textValidation)
        statusSummaryText = findViewById(R.id.textStatusSummary)
        badgeStatus = findViewById(R.id.badgeStatus)
        valCpu = findViewById(R.id.valCpu)
        valRam = findViewById(R.id.valRam)
        valBattery = findViewById(R.id.valBattery)
        valCamMic = findViewById(R.id.valCamMic)
        valLocation = findViewById(R.id.valLocation)
        valSockets = findViewById(R.id.valSockets)
        logText = findViewById(R.id.textLogs)
        btnLockAdmin = findViewById(R.id.btnEnableLockAdmin)
        btnGrantLocation = findViewById(R.id.btnGrantLocation)
        btnGrantCamera = findViewById(R.id.btnGrantCamera)
        btnSetDefaultLauncher = findViewById(R.id.btnSetDefaultLauncher)
        textLauncherStatus = findViewById(R.id.textLauncherStatus)
        cardUpdateAvailable = findViewById(R.id.cardUpdateAvailable)
        textUpdateDetails = findViewById(R.id.textUpdateDetails)
        btnInstallUpdate = findViewById(R.id.btnInstallUpdate)

        btnInstallUpdate.setOnClickListener { handleAndroidSelfUpdate() }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        btnLockAdmin.setOnClickListener {
            val comp = ComponentName(this, SentinelDeviceAdminReceiver::class.java)
            val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
                putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, comp)
                putExtra(
                    DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Required only to execute remote Screen Lock commands from your Sentinel SOC console."
                )
            }
            startActivity(intent)
        }

        btnGrantLocation.setOnClickListener {
            locationPermLauncher.launch(
                arrayOf(Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION)
            )
        }

        btnGrantCamera.setOnClickListener {
            cameraPermLauncher.launch(Manifest.permission.CAMERA)
        }

        btnSetDefaultLauncher.setOnClickListener {
            requestDefaultLauncherRole()
        }

        findViewById<Button>(R.id.btnImportJson).setOnClickListener {
            filePicker.launch(arrayOf("application/json", "text/plain", "*/*"))
        }

        findViewById<Button>(R.id.btnValidate).setOnClickListener {
            validateBundleUi()
        }

        findViewById<Button>(R.id.btnEnrollStart).setOnClickListener {
            handleEnrollOrStart()
        }

        findViewById<Button>(R.id.btnSyncNow).setOnClickListener {
            sendServiceAction(SentinelAgentService.ACTION_SYNC_NOW)
        }

        findViewById<Button>(R.id.btnStopService).setOnClickListener {
            sendServiceAction(SentinelAgentService.ACTION_STOP)
        }

        findViewById<Button>(R.id.btnUnenroll).setOnClickListener {
            sendServiceAction(SentinelAgentService.ACTION_UNENROLL)
        }

        val existing = identityStore.loadIdentity()
        if (existing != null) {
            AgentRuntimeState.update(
                enrolled = true,
                endpointId = existing.endpointId,
                statusText = "Enrolled (${existing.endpointId.take(10)})"
            )
            consentBox.isChecked = true
        }

        lifecycleScope.launch {
            AgentRuntimeState.state.collect { snap ->
                badgeStatus.text = when {
                    snap.running && snap.enrolled -> "ONLINE"
                    snap.enrolled -> "ENROLLED"
                    else -> "READY"
                }
                statusSummaryText.text =
                    "${snap.statusText} · Queued: ${snap.pendingQueueCount}${if (snap.endpointId.isNotBlank()) " · ID: ${snap.endpointId.take(10)}" else ""}"
                valCpu.text = snap.cpuLabel
                valRam.text = snap.ramLabel
                valBattery.text = snap.batteryLabel
                valCamMic.text = snap.cameraMicLabel
                valLocation.text = snap.locationLabel
                valSockets.text = snap.socketsLabel
                logText.text = if (snap.logs.isEmpty()) "Waiting for agent activity..." else snap.logs.joinToString("\n")
                latestUpdateVersion = snap.updateAvailableVersion
                latestUpdateUrl = snap.updateDownloadUrl
                latestUpdateSha256 = snap.updateSha256
                if (snap.updateAvailableVersion.isNotBlank() && snap.updateDownloadUrl.isNotBlank()) {
                    cardUpdateAvailable.visibility = View.VISIBLE
                    val installedVer = runCatching {
                        packageManager.getPackageInfo(packageName, 0).versionName ?: "1.4.0"
                    }.getOrDefault("1.4.0")
                    textUpdateDetails.text = "Installed v$installedVer → Available v${snap.updateAvailableVersion}"
                } else {
                    cardUpdateAvailable.visibility = View.GONE
                }
            }
        }
    }

    private fun handleAndroidSelfUpdate() {
        val url = latestUpdateUrl.trim()
        if (!url.startsWith("https://")) {
            Toast.makeText(this, "Invalid HTTPS update URL.", Toast.LENGTH_SHORT).show()
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            Toast.makeText(this, "Enable 'Install unknown apps' for Sentinel SOC Agent to apply updates.", Toast.LENGTH_LONG).show()
            startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName")))
            return
        }

        btnInstallUpdate.isEnabled = false
        btnInstallUpdate.text = "Downloading..."
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val dir = File(cacheDir, "updates").apply { mkdirs() }
                    val apkFile = File(dir, "SentinelAgent-${latestUpdateVersion.ifBlank { "latest" }}.apk")
                    URL(url).openStream().use { input ->
                        apkFile.outputStream().use { output -> input.copyTo(output) }
                    }
                    val actualSha = MessageDigest.getInstance("SHA-256")
                        .digest(apkFile.readBytes())
                        .joinToString("") { "%02x".format(it) }
                    if (latestUpdateSha256.length == 64 && !actualSha.equals(latestUpdateSha256, ignoreCase = true)) {
                        apkFile.delete()
                        error("APK SHA-256 mismatch! Aborting update cleanly.")
                    }
                    apkFile
                }
            }
            btnInstallUpdate.isEnabled = true
            btnInstallUpdate.text = "Install Update"
            res.onSuccess { apkFile ->
                val uri = FileProvider.getUriForFile(this@MainActivity, "$packageName.fileprovider", apkFile)
                val installIntent = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, "application/vnd.android.package-archive")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivity(installIntent)
            }.onFailure { err ->
                Toast.makeText(this@MainActivity, "Update failed: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshPermissionButtons()
    }

    private fun refreshPermissionButtons() {
        val dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val comp = ComponentName(this, SentinelDeviceAdminReceiver::class.java)
        val lockEnabled = dpm?.isAdminActive(comp) == true
        btnLockAdmin.text = if (lockEnabled) "Screen Lock Ready ✓" else "Enable Remote Lock"

        val hasLoc = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        btnGrantLocation.text = if (hasLoc) "Location Granted ✓" else "Allow Location"

        val hasCam = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        btnGrantCamera.text = if (hasCam) "Camera Ready ✓" else "Allow Camera (Unlock Capture)"

        val isDefaultHome = isSentinelDefaultLauncher()
        btnSetDefaultLauncher.text = if (isDefaultHome) "Default NEX Launcher Verified ✓" else "SET AS DEFAULT LAUNCHER"
        textLauncherStatus.text = if (isDefaultHome) {
            "NEX Launcher Verified ✓: Sentinel SOC is the active default HOME launcher. Note: On personal non-root devices without Device Owner, users can still change HOME in Android Settings."
        } else {
            "NEX Protected Launcher: Tap 'SET AS DEFAULT LAUNCHER' to grant the Android HOME role so Protected Mode displays only approved apps."
        }
    }

    private fun isSentinelDefaultLauncher(): Boolean {
        val homeIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
        val res = packageManager.resolveActivity(homeIntent, PackageManager.MATCH_DEFAULT_ONLY)
        return res?.activityInfo?.packageName == packageName
    }

    private val homeRoleLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        refreshPermissionButtons()
        if (isSentinelDefaultLauncher()) {
            Toast.makeText(this, "Sentinel NEX verified as default launcher!", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(this, "Sentinel NEX was not selected as default launcher.", Toast.LENGTH_LONG).show()
        }
    }

    private fun requestDefaultLauncherRole() {
        // Ensure SentinelNexLauncherActivity is enabled so Android lists it in HOME chooser
        runCatching {
            packageManager.setComponentEnabledSetting(
                ComponentName(this, com.sentinelsoc.agent.nex.SentinelNexLauncherActivity::class.java),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP
            )
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val rm = getSystemService(android.app.role.RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(android.app.role.RoleManager.ROLE_HOME) && !rm.isRoleHeld(android.app.role.RoleManager.ROLE_HOME)) {
                homeRoleLauncher.launch(rm.createRequestRoleIntent(android.app.role.RoleManager.ROLE_HOME))
                return
            }
        }
        runCatching {
            homeRoleLauncher.launch(Intent(android.provider.Settings.ACTION_HOME_SETTINGS))
        }.onFailure {
            Toast.makeText(this, "Open Android Settings -> Default Apps -> Home app and select Sentinel SOC.", Toast.LENGTH_LONG).show()
        }
    }

    private fun validateBundleUi(): Boolean {
        val res = EnrollmentBundleParser.parseAndValidate(jsonBox.text.toString())
        return res.fold(
            onSuccess = { b ->
                validationText.text = "Valid enrollment bundle for '${b.firebaseProjectId}'."
                true
            },
            onFailure = { err ->
                validationText.text = "Validation error: ${err.message}"
                false
            }
        )
    }

    private fun handleEnrollOrStart() {
        val existingId = identityStore.loadIdentity()
        val existingCfg = identityStore.loadConfig()

        if (existingId != null && existingCfg != null && jsonBox.text.toString().isBlank()) {
            sendServiceAction(SentinelAgentService.ACTION_START)
            return
        }

        if (!consentBox.isChecked) {
            Toast.makeText(this, "Confirm the telemetry consent checkbox first.", Toast.LENGTH_LONG).show()
            return
        }

        val parsed = EnrollmentBundleParser.parseAndValidate(jsonBox.text.toString())
        parsed.onSuccess { b ->
            val cfg = AgentConfig(
                firebaseProjectId = b.firebaseProjectId,
                firebaseWebApiKey = b.firebaseWebApiKey,
                ownerUid = b.ownerUid,
                enrollmentToken = b.enrollmentToken
            )
            if (existingId != null && (existingCfg?.enrollmentToken != cfg.enrollmentToken || existingCfg?.ownerUid != cfg.ownerUid)) {
                identityStore.clearAll()
            }
            identityStore.saveConfig(cfg)
            validationText.text = "Bundle saved. Starting Sentinel background agent..."
            sendServiceAction(SentinelAgentService.ACTION_START)
        }.onFailure { err ->
            validationText.text = "Validation error: ${err.message}"
            Toast.makeText(this, err.message ?: "Invalid enrollment JSON", Toast.LENGTH_LONG).show()
        }
    }

    private fun sendServiceAction(action: String) {
        val intent = Intent(this, SentinelAgentService::class.java).apply {
            this.action = action
        }
        if (action == SentinelAgentService.ACTION_START || action == SentinelAgentService.ACTION_SYNC_NOW) {
            ContextCompat.startForegroundService(this, intent)
        } else {
            startService(intent)
        }
    }
}
