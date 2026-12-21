package com.sentinelsoc.agent.policy

import com.sentinelsoc.agent.model.FirewallPolicy
import java.time.Instant

data class PolicyValidationResult(
    val valid: Boolean,
    val state: String,
    val reason: String
)

object PolicyValidator {
    private val allowedActions = setOf(
        "sync_now",
        "unenroll_agent",
        "lock_screen",
        "configure_telegram",
        "run_fim_scan",
        "update_fim_paths",
        "configure_nex_key",
        "refresh_inventory",
        "update_agent",
        "start_screen_monitor",
        "stop_screen_monitor",
        "capture_screenshot_now",
        "query_status",
        "block_ip",
        "unblock_ip",
        "block_port",
        "unblock_port",
        "block_app",
        "unblock_app",
        "enable_rule",
        "disable_rule",
        "enable_firewall_profile",
        "isolate_host",
        "unisolate_host"
    )

    fun validate(
        policy: FirewallPolicy,
        currentEndpointId: String,
        now: Instant = Instant.now()
    ): PolicyValidationResult {
        if (!policy.approved) {
            return PolicyValidationResult(false, "rejected", "Policy is not approved.")
        }
        if (policy.targetEndpointId != currentEndpointId) {
            return PolicyValidationResult(false, "rejected", "Policy targetEndpointId does not match this endpoint.")
        }
        val expires = runCatching { Instant.parse(policy.expiresAtIso) }.getOrNull()
        if (expires == null || !expires.isAfter(now)) {
            return PolicyValidationResult(false, "expired", "Policy has expired.")
        }
        if (policy.action !in allowedActions) {
            return PolicyValidationResult(false, "rejected", "Action '${policy.action}' is not allowlisted.")
        }
        if (policy.action in setOf(
                "block_ip", "unblock_ip", "block_port", "unblock_port",
                "block_app", "unblock_app", "enable_rule", "disable_rule",
                "enable_firewall_profile", "isolate_host", "unisolate_host"
            )
        ) {
            return PolicyValidationResult(
                valid = false,
                state = "rejected",
                reason = "Non-root Android OS sandbox does not allow host kernel iptables modification."
            )
        }
        return PolicyValidationResult(true, "applied", "Valid")
    }
}
