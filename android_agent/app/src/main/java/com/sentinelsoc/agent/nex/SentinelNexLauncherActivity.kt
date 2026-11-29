package com.sentinelsoc.agent.nex

import android.app.AlertDialog
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.GridLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.sentinelsoc.agent.R
import com.sentinelsoc.agent.service.SentinelAgentService
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class SentinelNexLauncherActivity : AppCompatActivity() {

    private lateinit var enforcer: AndroidNexEnforcer
    private lateinit var clockText: TextView
    private lateinit var titleText: TextView
    private lateinit var metaText: TextView
    private lateinit var bannerText: TextView
    private lateinit var searchInput: EditText
    private lateinit var appsGrid: GridLayout
    private lateinit var recoveryBtn: Button
    private lateinit var defaultHomeBtn: Button

    private var activePayload: NexCanonicalPayload? = null
    private val timeHandler = Handler(Looper.getMainLooper())
    private val clockFormat = SimpleDateFormat("HH:mm · EEE dd MMM", Locale.getDefault())

    private val clockRunnable = object : Runnable {
        override fun run() {
            clockText.text = clockFormat.format(Date())
            timeHandler.postDelayed(this, 15_000L)
        }
    }

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            renderActiveWorkspace()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_nex_launcher)

        enforcer = AndroidNexEnforcer(applicationContext)
        clockText = findViewById(R.id.nexClockText)
        titleText = findViewById(R.id.nexLauncherTitle)
        metaText = findViewById(R.id.nexLauncherMeta)
        bannerText = findViewById(R.id.nexLauncherBanner)
        searchInput = findViewById(R.id.nexSearchInput)
        appsGrid = findViewById(R.id.nexAppsGrid)
        recoveryBtn = findViewById(R.id.btnNexRecovery)
        defaultHomeBtn = findViewById(R.id.btnNexSetDefaultHome)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (activePayload?.mode != "protected") {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

        searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                renderAppsGrid()
            }
        })

        recoveryBtn.setOnClickListener { promptRecoveryOrExit() }
        defaultHomeBtn.setOnClickListener {
            runCatching {
                startActivity(Intent(Settings.ACTION_HOME_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }.onFailure {
                Toast.makeText(this, "Open Android Settings > Apps > Default apps > Home app to switch launchers.", Toast.LENGTH_LONG).show()
            }
        }

        ContextCompat.registerReceiver(
            this,
            stateReceiver,
            IntentFilter(AndroidNexEnforcer.ACTION_NEX_STATE_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        renderActiveWorkspace()
    }

    override fun onResume() {
        super.onResume()
        timeHandler.post(clockRunnable)
        renderActiveWorkspace()
    }

    override fun onPause() {
        timeHandler.removeCallbacks(clockRunnable)
        super.onPause()
    }

    override fun onDestroy() {
        timeHandler.removeCallbacks(clockRunnable)
        runCatching { unregisterReceiver(stateReceiver) }
        super.onDestroy()
    }

    private fun renderActiveWorkspace() {
        val cached = enforcer.loadCachedState()
        if (cached == null || cached.mode != "protected") {
            runCatching { stopLockTask() }
            finish()
            return
        }
        activePayload = cached

        val cap = AndroidAppInventoryCollector.detectCapabilities(this)
        val dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        if (cap.isDeviceOwner && dpm?.isLockTaskPermitted(packageName) == true) {
            runCatching { startLockTask() }
        }

        clockText.text = clockFormat.format(Date())
        titleText.text = cached.restrictions.kioskTitle.ifBlank { "SENTINEL NEX · PROTECTED" }
        bannerText.text = cached.restrictions.bannerMessage.ifBlank {
            "Protected Mode active on personal Android device. Only approved apps are displayed."
        }
        val modeDesc = if (cap.isDeviceOwner) "Device Owner Enforced" else "Personal Android Custom Launcher"
        metaText.text = "$modeDesc · Policy v${cached.policyVersion}"
        recoveryBtn.visibility = if (cached.restrictions.allowLocalRecovery) Button.VISIBLE else Button.GONE

        renderAppsGrid()
    }

    private fun renderAppsGrid() {
        val cached = activePayload ?: return
        appsGrid.removeAllViews()

        val query = searchInput.text?.toString()?.trim()?.lowercase().orEmpty()
        val visibleApproved = cached.apps
            .filter { it.visible && it.allowed && !it.blocked }
            .filter { query.isEmpty() || it.name.lowercase().contains(query) || it.packageId.lowercase().contains(query) }
            .sortedWith(compareBy<NexAppRule> { it.order }.thenBy { it.name.lowercase() })

        if (visibleApproved.isEmpty()) {
            val emptyTv = TextView(this).apply {
                text = if (query.isEmpty()) "No approved applications are selected for Protected Mode." else "No apps matched '$query'."
                setTextColor(Color.parseColor("#94A3B8"))
                textSize = 13f
                setPadding(16, 36, 16, 36)
                layoutParams = GridLayout.LayoutParams().apply {
                    columnSpec = GridLayout.spec(0, 4)
                    width = GridLayout.LayoutParams.MATCH_PARENT
                }
                gravity = Gravity.CENTER
            }
            appsGrid.addView(emptyTv)
            return
        }

        val density = resources.displayMetrics.density
        val iconPx = (52 * density).toInt()
        val tilePad = (8 * density).toInt()

        for (app in visibleApproved) {
            val allowedNow = NexScheduleEvaluator.isAllowedNow(app)

            val tile = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(tilePad, tilePad, tilePad, tilePad * 2)
                layoutParams = GridLayout.LayoutParams().apply {
                    width = 0
                    columnSpec = GridLayout.spec(GridLayout.UNDEFINED, 1f)
                }
                isClickable = true
                isFocusable = true
                alpha = if (allowedNow) 1f else 0.45f
                setOnClickListener { launchApprovedPackage(app) }
            }

            val iconFrame = LinearLayout(this).apply {
                gravity = Gravity.CENTER
                layoutParams = LinearLayout.LayoutParams((62 * density).toInt(), (62 * density).toInt())
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 18 * density
                    setColor(Color.parseColor("#1E293B"))
                    setStroke((1 * density).toInt(), Color.parseColor(if (allowedNow) "#38BDF8" else "#334155"))
                }
            }

            val iconView = ImageView(this).apply {
                layoutParams = LinearLayout.LayoutParams(iconPx, iconPx)
                scaleType = ImageView.ScaleType.FIT_CENTER
                val realIcon = runCatching { packageManager.getApplicationIcon(app.packageId) }.getOrNull()
                if (realIcon != null) {
                    setImageDrawable(realIcon)
                } else {
                    setImageResource(R.drawable.ic_sentinel_shield)
                }
            }
            iconFrame.addView(iconView)

            val label = TextView(this).apply {
                text = if (allowedNow) app.name else "${app.name} (Off)"
                textSize = 11.5f
                setTextColor(Color.parseColor("#F1F5F9"))
                gravity = Gravity.CENTER
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = (6 * density).toInt() }
            }

            tile.addView(iconFrame)
            tile.addView(label)
            appsGrid.addView(tile)
        }
    }

    private fun launchApprovedPackage(app: NexAppRule) {
        if (!NexScheduleEvaluator.isAllowedNow(app)) {
            Toast.makeText(this, "${app.name} is outside its allowed schedule.", Toast.LENGTH_SHORT).show()
            return
        }
        val launchIntent = packageManager.getLaunchIntentForPackage(app.packageId)
        if (launchIntent == null) {
            Toast.makeText(this, "App '${app.packageId}' has no launch activity on this phone.", Toast.LENGTH_SHORT).show()
            return
        }
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        startActivity(launchIntent)
    }

    private fun promptRecoveryOrExit() {
        val pinHash = activePayload?.recoveryPinSha256.orEmpty()
        if (pinHash.isBlank()) {
            // Standard personal phone without PIN lock -> allow clean return to normal Android environment
            AlertDialog.Builder(this)
                .setTitle("Return to Normal Launcher")
                .setMessage("Exit Sentinel NEX Protected Launcher and return to your normal Android Home screen?")
                .setPositiveButton("Return to Normal") { _, _ ->
                    executeLocalReturn()
                }
                .setNegativeButton("Stay in Protected", null)
                .show()
            return
        }

        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            hint = "Enter Administrator Recovery PIN"
        }

        AlertDialog.Builder(this)
            .setTitle("Sentinel NEX Recovery")
            .setMessage("Enter the authorized Recovery PIN to exit Protected Mode cleanly.")
            .setView(input)
            .setPositiveButton("Verify & Restore") { _, _ ->
                val entered = NexPolicyValidator.sha256Hex(input.text.toString().trim())
                if (!entered.equals(pinHash, ignoreCase = true)) {
                    Toast.makeText(this, "Invalid Recovery PIN.", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                executeLocalReturn()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun executeLocalReturn() {
        runCatching { stopLockTask() }
        val restoreIntent = Intent(this, SentinelAgentService::class.java).apply {
            action = SentinelAgentService.ACTION_NEX_LOCAL_RECOVERY
        }
        startService(restoreIntent)
        finish()
    }
}
