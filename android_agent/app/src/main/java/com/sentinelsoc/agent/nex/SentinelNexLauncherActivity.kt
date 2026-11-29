package com.sentinelsoc.agent.nex

import android.app.AlertDialog
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Color
import android.os.Bundle
import android.text.InputType
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.sentinelsoc.agent.R
import com.sentinelsoc.agent.service.SentinelAgentService

class SentinelNexLauncherActivity : AppCompatActivity() {

    private lateinit var enforcer: AndroidNexEnforcer
    private lateinit var titleText: TextView
    private lateinit var metaText: TextView
    private lateinit var bannerText: TextView
    private lateinit var appsContainer: LinearLayout
    private lateinit var recoveryBtn: Button

    private var activePayload: NexCanonicalPayload? = null

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            renderActiveWorkspace()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_nex_launcher)

        enforcer = AndroidNexEnforcer(applicationContext)
        titleText = findViewById(R.id.nexLauncherTitle)
        metaText = findViewById(R.id.nexLauncherMeta)
        bannerText = findViewById(R.id.nexLauncherBanner)
        appsContainer = findViewById(R.id.nexAppsContainer)
        recoveryBtn = findViewById(R.id.btnNexRecovery)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (activePayload?.mode != "protected") {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

        recoveryBtn.setOnClickListener { promptRecoveryPin() }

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
        renderActiveWorkspace()
    }

    override fun onDestroy() {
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

        titleText.text = cached.restrictions.kioskTitle.ifBlank { "SENTINEL NEX — PROTECTED MODE" }
        bannerText.text = cached.restrictions.bannerMessage.ifBlank {
            "This Android device is managed by Sentinel NEX. Only approved applications are permitted."
        }
        val modeDesc = if (cap.isDeviceOwner) "Device Owner LockTask Enforced" else "Personal Device Workspace (Non-Device Owner)"
        metaText.text = "$modeDesc · Policy v${cached.policyVersion} (${cached.policyId})"
        recoveryBtn.visibility = if (cached.restrictions.allowLocalRecovery) Button.VISIBLE else Button.GONE

        appsContainer.removeAllViews()
        val visibleApproved = cached.apps
            .filter { it.visible && it.allowed && !it.blocked }
            .sortedWith(compareBy<NexAppRule> { it.order }.thenBy { it.name.lowercase() })

        if (visibleApproved.isEmpty()) {
            appsContainer.addView(TextView(this).apply {
                text = "No approved applications are assigned to this Protected Workspace."
                setTextColor(Color.parseColor("#64748B"))
                textSize = 14f
                setPadding(16, 24, 16, 24)
            })
            return
        }

        for (app in visibleApproved) {
            val allowedNow = NexScheduleEvaluator.isAllowedNow(app)
            val card = MaterialCardView(this).apply {
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = 16 }
                setCardBackgroundColor(Color.WHITE)
                radius = 24f
                strokeWidth = 2
                strokeColor = Color.parseColor(if (allowedNow) "#E2E8F0" else "#CBD5E1")
            }

            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(24, 20, 24, 20)
            }

            val infoCol = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            infoCol.addView(TextView(this).apply {
                text = app.name
                textSize = 15f
                setTextColor(Color.parseColor("#0F172A"))
                setTypeface(null, android.graphics.Typeface.BOLD)
            })
            infoCol.addView(TextView(this).apply {
                text = if (app.scheduleEnabled) {
                    "${app.category} · ${app.scheduleStartHHmm}–${app.scheduleEndHHmm}"
                } else {
                    "${app.category} · ${app.packageId}"
                }
                textSize = 12f
                setTextColor(Color.parseColor("#64748B"))
            })

            val openBtn = MaterialButton(this).apply {
                text = if (allowedNow) "Open" else "Scheduled Off"
                isEnabled = allowedNow
                setOnClickListener { launchApprovedPackage(app) }
            }

            row.addView(infoCol)
            row.addView(openBtn)
            card.addView(row)
            appsContainer.addView(card)
        }
    }

    private fun launchApprovedPackage(app: NexAppRule) {
        if (!NexScheduleEvaluator.isAllowedNow(app)) {
            Toast.makeText(this, "${app.name} is outside its allowed schedule.", Toast.LENGTH_SHORT).show()
            return
        }
        val launchIntent = packageManager.getLaunchIntentForPackage(app.packageId)
        if (launchIntent == null) {
            Toast.makeText(this, "App '${app.packageId}' is not installed/launchable on this device.", Toast.LENGTH_SHORT).show()
            return
        }
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        startActivity(launchIntent)
    }

    private fun promptRecoveryPin() {
        val pinHash = activePayload?.recoveryPinSha256.orEmpty()
        if (pinHash.isBlank()) {
            Toast.makeText(
                this,
                "No Local Recovery PIN set in this policy. Switch back to Normal Mode from Sentinel SOC.",
                Toast.LENGTH_LONG
            ).show()
            return
        }

        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            hint = "Enter Administrator Recovery PIN"
        }

        AlertDialog.Builder(this)
            .setTitle("Sentinel NEX Local Recovery")
            .setMessage("Enter the authorized Recovery PIN to exit Protected Mode cleanly.")
            .setView(input)
            .setPositiveButton("Verify & Restore") { _, _ ->
                val entered = NexPolicyValidator.sha256Hex(input.text.toString().trim())
                if (!entered.equals(pinHash, ignoreCase = true)) {
                    Toast.makeText(this, "Invalid Recovery PIN.", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                runCatching { stopLockTask() }
                val restoreIntent = Intent(this, SentinelAgentService::class.java).apply {
                    action = SentinelAgentService.ACTION_NEX_LOCAL_RECOVERY
                }
                startService(restoreIntent)
                finish()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }
}
