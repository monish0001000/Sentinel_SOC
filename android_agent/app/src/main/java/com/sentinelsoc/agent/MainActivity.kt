package com.sentinelsoc.agent

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.sentinelsoc.agent.model.AgentConfig
import com.sentinelsoc.agent.model.EnrollmentBundleParser
import com.sentinelsoc.agent.service.AgentRuntimeState
import com.sentinelsoc.agent.service.SentinelAgentService
import com.sentinelsoc.agent.service.SentinelDeviceAdminReceiver
import com.sentinelsoc.agent.storage.IdentityStore
import kotlinx.coroutines.launch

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
