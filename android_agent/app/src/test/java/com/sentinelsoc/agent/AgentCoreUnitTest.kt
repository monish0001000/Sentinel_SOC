package com.sentinelsoc.agent

import com.sentinelsoc.agent.collector.SocketTableParser
import com.sentinelsoc.agent.model.EnrollmentBundleParser
import com.sentinelsoc.agent.model.FirewallPolicy
import com.sentinelsoc.agent.nex.NexAppRule
import com.sentinelsoc.agent.nex.NexDeploymentRecord
import com.sentinelsoc.agent.nex.NexPolicyValidator
import com.sentinelsoc.agent.nex.NexScheduleEvaluator
import com.sentinelsoc.agent.nex.ReleaseVersionComparer
import com.sentinelsoc.agent.policy.PolicyValidator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.LocalDateTime

class AgentCoreUnitTest {

    @Test
    fun parseBundle_validatesRequiredFieldsAndExpiry() {
        val future = Instant.now().plusSeconds(3600).toString()
        val json = """
            {
              "FirebaseProjectId": "monix-soc",
              "FirebaseWebApiKey": "test-api-key",
              "OwnerUid": "owner-123",
              "EnrollmentToken": "abcdef1234567890abcdef1234567890",
              "ExpiresAt": "$future"
            }
        """.trimIndent()
        val parsed = EnrollmentBundleParser.parseAndValidate(json)
        assertTrue(parsed.isSuccess)
        assertEquals("monix-soc", parsed.getOrThrow().firebaseProjectId)

        val expired = EnrollmentBundleParser.parseAndValidate(
            json.replace(future, Instant.now().minusSeconds(60).toString())
        )
        assertTrue(expired.isFailure)
    }

    @Test
    fun socketParser_decodesProcNetTcpIpv4AndIgnoresListen() {
        val line = "   0: 0A00020F:C350 327100CB:01BB 01 00000000:00000000 00:00000000 00000000 10142 0 12345"
        val sock = SocketTableParser.parseProcNetLine(line, isIpv6 = false)
        assertNotNull(sock)
        assertEquals("15.2.0.10", sock!!.localAddress)
        assertEquals(50000, sock.localPort)
        assertEquals("203.0.113.50", sock.remoteAddress)
        assertEquals(443, sock.remotePort)
        assertEquals("Established", sock.state)
        assertEquals(10142, sock.uid)

        val listenLine = "   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 99"
        assertNull(SocketTableParser.parseProcNetLine(listenLine, isIpv6 = false))
    }

    @Test
    fun policyValidator_handlesControlAndFirewallBoundaries() {
        val future = Instant.now().plusSeconds(600).toString()
        val sync = FirewallPolicy("p1", "ep1", "sync_now", null, "Outbound", "Sync", "owner", true, future)
        assertTrue(PolicyValidator.validate(sync, "ep1").valid)

        val unenroll = FirewallPolicy("p2", "ep1", "unenroll_agent", null, "Outbound", "Remove", "owner", true, future)
        assertTrue(PolicyValidator.validate(unenroll, "ep1").valid)

        val lockScreen = FirewallPolicy(
            "p2b", "ep1", "lock_screen", null, "Outbound", "Lock", "owner", true, future,
            captureUnlockPhotos = true, photoCount = 3
        )
        assertTrue(PolicyValidator.validate(lockScreen, "ep1").valid)

        val cfgTg = FirewallPolicy("p2c", "ep1", "configure_telegram", null, "Outbound", "Telegram", "owner", true, future)
        assertTrue(PolicyValidator.validate(cfgTg, "ep1").valid)

        listOf("start_screen_monitor", "stop_screen_monitor", "capture_screenshot_now").forEach { act ->
            val p = FirewallPolicy("p_$act", "ep1", act, null, "Outbound", "Monitor", "owner", true, future, intervalSeconds = 6)
            assertTrue("Expected $act valid", PolicyValidator.validate(p, "ep1").valid)
        }

        val blockIp = FirewallPolicy("p3", "ep1", "block_ip", "203.0.113.50", "Outbound", "Block", "owner", true, future)
        val blockRes = PolicyValidator.validate(blockIp, "ep1")
        assertFalse(blockRes.valid)
        assertEquals("rejected", blockRes.state)

        val isolate = FirewallPolicy("p3b", "ep1", "isolate_host", null, "Outbound", "Isolate", "owner", true, future)
        assertFalse(PolicyValidator.validate(isolate, "ep1").valid)

        val expired = sync.copy(expiresAtIso = Instant.now().minusSeconds(10).toString())
        assertEquals("expired", PolicyValidator.validate(expired, "ep1").state)
    }

    @Test
    fun nexPolicyValidator_enforcesSha256HmacReplayRollbackAndExpiry() {
        val future = Instant.now().plusSeconds(900).toString()
        val now = Instant.now().toString()
        val keyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        val canonical = """
            {"policyId":"pol-nex-1","policyVersion":3,"rollbackAuthorized":false,"targetEndpointId":"ep-android-1","targetPlatform":"android","mode":"protected","nonce":"nonce-1234567890","issuedAtIso":"$now","expiresAtIso":"$future","recoveryPinSha256":"","apps":[{"packageId":"com.android.chrome","name":"Chrome","visible":true,"allowed":true,"blocked":false,"order":0}],"restrictions":{"kioskTitle":"NEX Lab"}}
        """.trimIndent()
        val sha = NexPolicyValidator.sha256Hex(canonical)
        val mac = NexPolicyValidator.hmacSha256Hex(keyHex, canonical)

        val validDep = NexDeploymentRecord(
            deploymentId = "dep-1",
            policyId = "pol-nex-1",
            policyVersion = 3,
            rollbackAuthorized = false,
            targetEndpointId = "ep-android-1",
            mode = "protected",
            nonce = "nonce-1234567890",
            payloadSha256 = sha,
            signatureHmac = mac,
            canonicalPayload = canonical,
            expiresAtIso = future,
            createdBy = "owner-1"
        )

        val ok = NexPolicyValidator.validate(validDep, "ep-android-1", activeVersion = 2, hmacKeyHex = keyHex, hasSeenNonce = { false })
        assertTrue(ok.valid)
        assertEquals("protected", ok.payload?.mode)

        // Replay blocked
        val replay = NexPolicyValidator.validate(validDep, "ep-android-1", activeVersion = 2, hmacKeyHex = keyHex, hasSeenNonce = { true })
        assertFalse(replay.valid)
        assertTrue(replay.reason.contains("Replay"))

        // Tampered HMAC rejected
        val badMac = NexPolicyValidator.validate(validDep.copy(signatureHmac = "deadbeef"), "ep-android-1", activeVersion = 2, hmacKeyHex = keyHex, hasSeenNonce = { false })
        assertFalse(badMac.valid)
        assertTrue(badMac.reason.contains("HMAC"))

        // Rollback blocked when activeVersion > policyVersion and rollbackAuthorized=false
        val rollbackBlocked = NexPolicyValidator.validate(validDep, "ep-android-1", activeVersion = 5, hmacKeyHex = keyHex, hasSeenNonce = { false })
        assertFalse(rollbackBlocked.valid)
        assertTrue(rollbackBlocked.reason.contains("Rollback"))
    }

    @Test
    fun nexScheduleEvaluator_respectsAllowedWindowAndDayOfWeek() {
        // 2026-11-30 is Monday (dayOfWeek.value = 1 -> sunZero = 1)
        val mondayNoon = LocalDateTime.of(2026, 11, 30, 12, 0)
        val mondayNight = LocalDateTime.of(2026, 11, 30, 22, 0)

        val rule = NexAppRule(
            packageId = "com.example.work",
            name = "Work",
            allowed = true,
            blocked = false,
            scheduleEnabled = true,
            scheduleDays = listOf(1, 2, 3, 4, 5),
            scheduleStartHHmm = "09:00",
            scheduleEndHHmm = "18:00"
        )
        assertTrue(NexScheduleEvaluator.isAllowedNow(rule, mondayNoon))
        assertFalse(NexScheduleEvaluator.isAllowedNow(rule, mondayNight))
        assertFalse(NexScheduleEvaluator.isAllowedNow(rule.copy(blocked = true), mondayNoon))
    }

    @Test
    fun releaseVersionComparer_detectsUpgradesCorrectly() {
        assertTrue(ReleaseVersionComparer.compareSemver("1.4.0", "1.3.0") > 0)
        assertEquals(0, ReleaseVersionComparer.compareSemver("1.4.0", "1.4.0"))
        assertTrue(ReleaseVersionComparer.compareSemver("1.3.9", "1.4.0") < 0)
    }
}
