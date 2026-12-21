package com.sentinelsoc.agent.nex

import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.util.Base64
import android.util.DisplayMetrics
import android.view.WindowManager
import androidx.core.app.NotificationCompat
import com.sentinelsoc.agent.firebase.FirebaseRestClient
import com.sentinelsoc.agent.model.AgentIdentity
import com.sentinelsoc.agent.model.ScreenCaptureRecord
import com.sentinelsoc.agent.model.ScreenMonitorState
import com.sentinelsoc.agent.service.SentinelAgentService
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class AndroidScreenMonitorManager(private val context: Context) {

    companion object {
        private const val CONSENT_CHANNEL_ID = "sentinel_screen_consent_channel"
        private const val CONSENT_NOTIF_ID = 10055
    }

    private data class PendingPhoto(
        val record: ScreenCaptureRecord,
        val jpegBytes: ByteArray
    )

    @Volatile
    var state: ScreenMonitorState = ScreenMonitorState()
        private set

    @Volatile
    private var botToken: String? = null

    @Volatile
    private var chatId: String? = null

    private var mediaProjection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var imageReader: ImageReader? = null
    private var captureThread: HandlerThread? = null
    private var captureHandler: Handler? = null

    private val telegramQueue = ConcurrentLinkedQueue<PendingPhoto>()
    private val telegramExecutor = Executors.newSingleThreadExecutor()
    private val streamExecutor = Executors.newSingleThreadExecutor()
    private val telegramRunning = AtomicBoolean(false)
    private val captureNowFlag = AtomicBoolean(false)

    @Volatile
    private var seq = 0

    @Volatile
    private var lastPeriodicMs = 0L

    @Volatile
    private var lastLiveFrameMs = 0L

    @Volatile
    private var lastUploadedBytes: ByteArray? = null

    @Volatile
    private var frameWidth = 0

    @Volatile
    private var frameHeight = 0

    fun updateTelegramCredentials(token: String?, chat: String?) {
        botToken = token?.trim()?.takeIf { it.isNotEmpty() }
        chatId = chat?.trim()?.takeIf { it.isNotEmpty() }
        if (!state.active) {
            state = state.copy(telegramStatus = if (hasTelegram()) "ready" else "unconfigured")
        }
    }

    private fun hasTelegram(): Boolean = !botToken.isNullOrBlank() && !chatId.isNullOrBlank()

    fun startSessionRequest(intervalSeconds: Int, token: String?, chat: String?): Pair<Boolean, String> {
        updateTelegramCredentials(token, chat)
        val clamped = intervalSeconds.coerceIn(3, 300)
        val sessionId = UUID.randomUUID().toString().replace("-", "").take(12)

        seq = 0
        lastPeriodicMs = System.currentTimeMillis()
        lastLiveFrameMs = 0L
        captureNowFlag.set(false)

        state = ScreenMonitorState(
            active = true,
            sessionId = sessionId,
            intervalSeconds = clamped,
            startedAtIso = Instant.now().toString(),
            telegramStatus = if (hasTelegram()) "ready" else "unconfigured",
            telegramDeliveredCount = 0,
            lastError = null
        )

        if (mediaProjection != null && virtualDisplay != null) {
            return true to "Screen monitoring session $sessionId active immediately using existing permission."
        }
        launchConsentPrompt()
        return true to "Screen monitoring session $sessionId started."
    }

    fun requestCaptureNow(): Pair<Boolean, String> {
        if (mediaProjection == null) {
            // If permission hasn't been granted yet in this process, request once; otherwise capture immediately
            if (!state.active) {
                state = state.copy(active = true, sessionId = state.sessionId.ifBlank { "snap_${System.currentTimeMillis()}" })
            }
            captureNowFlag.set(true)
            launchConsentPrompt()
            return true to "One-time screen capture permission requested for screenshot."
        }
        captureNowFlag.set(true)
        return true to "On-demand screenshot requested."
    }

    fun stop(): Pair<Boolean, String> {
        state = state.copy(
            active = false,
            telegramStatus = "stopped",
            lastError = null
        )
        captureNowFlag.set(false)
        telegramQueue.clear()
        // Keep mediaProjection/virtualDisplay cached so user isn't re-prompted on next start or screenshot
        cancelConsentNotification()
        return true to "Screen monitoring stopped."
    }

    fun handleConsentResult(
        resultCode: Int,
        data: Intent?,
        firebase: FirebaseRestClient,
        identityProvider: () -> AgentIdentity?,
        tokenProvider: () -> String?,
        hostname: String
    ) {
        cancelConsentNotification()
        if (!state.active) return

        if (resultCode != Activity.RESULT_OK || data == null) {
            state = state.copy(
                active = false,
                telegramStatus = "stopped",
                lastError = "User declined Android MediaProjection screen-sharing consent."
            )
            return
        }

        val mpm = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
        if (mpm == null) {
            state = state.copy(active = false, lastError = "MediaProjectionManager unavailable.")
            return
        }

        try {
            stopCaptureObjectsOnly()
            val projection = mpm.getMediaProjection(resultCode, data)
            if (projection == null) {
                state = state.copy(active = false, lastError = "MediaProjection returned null.")
                return
            }
            mediaProjection = projection

            val (w, h, dpi) = resolveCaptureMetrics()
            frameWidth = w
            frameHeight = h

            val thread = HandlerThread("SentinelScreenCapture").apply { start() }
            captureThread = thread
            val handler = Handler(thread.looper)
            captureHandler = handler

            projection.registerCallback(object : MediaProjection.Callback() {
                override fun onStop() {
                    if (state.active) {
                        stop()
                    }
                }
            }, handler)

            val reader = ImageReader.newInstance(w, h, PixelFormat.RGBA_8888, 2)
            imageReader = reader

            reader.setOnImageAvailableListener({ r ->
                val img = runCatching { r.acquireLatestImage() }.getOrNull() ?: return@setOnImageAvailableListener
                try {
                    if (!state.active && !captureNowFlag.get()) return@setOnImageAvailableListener
                    val nowMs = System.currentTimeMillis()
                    val onDemand = captureNowFlag.getAndSet(false)
                    val periodicDue = state.active && (nowMs - lastPeriodicMs) >= state.intervalSeconds * 1000L
                    val liveDue = state.active && (nowMs - lastLiveFrameMs) >= 450L

                    if (!onDemand && !periodicDue && !liveDue) return@setOnImageAvailableListener

                    val bmp = imageToBitmap(img, w, h) ?: return@setOnImageAvailableListener
                    try {
                        if (liveDue || onDemand) {
                            lastLiveFrameMs = nowMs
                            val liveBytes = compressBitmap(bmp, 680, 48)
                            if (liveBytes.size <= 650_000) {
                                lastUploadedBytes = liveBytes
                                seq++
                                val curSeq = seq
                                val curSession = state.sessionId.ifBlank { "oneshot" }
                                streamExecutor.execute {
                                    uploadLiveFrameSafe(firebase, identityProvider, tokenProvider, curSession, curSeq, liveBytes, w, h)
                                }
                            }
                        }

                        if (onDemand || periodicDue) {
                            if (periodicDue && !onDemand) lastPeriodicMs = nowMs
                            val trigger = if (onDemand) "on_demand" else "periodic"
                            val snapBytes = compressBitmap(bmp, 1080, 72)
                            enqueueScreenshot(snapBytes, trigger, firebase, identityProvider, tokenProvider, hostname)
                        }
                    } finally {
                        bmp.recycle()
                    }
                } finally {
                    img.close()
                }
            }, handler)

            virtualDisplay = projection.createVirtualDisplay(
                "SentinelScreenMonitor",
                w,
                h,
                dpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.surface,
                null,
                handler
            )
            state = state.copy(lastError = null)
        } catch (ex: Exception) {
            state = state.copy(active = false, lastError = "MediaProjection init failed: ${ex.message}")
            stopCaptureObjectsOnly()
        }
    }

    private fun uploadLiveFrameSafe(
        firebase: FirebaseRestClient,
        identityProvider: () -> AgentIdentity?,
        tokenProvider: () -> String?,
        sessionId: String,
        frameSeq: Int,
        jpegBytes: ByteArray,
        w: Int,
        h: Int
    ) {
        if (!state.active) return
        val identity = identityProvider() ?: return
        val idToken = tokenProvider() ?: return
        runCatching {
            val b64 = Base64.encodeToString(jpegBytes, Base64.NO_WRAP)
            firebase.uploadScreenStreamFrame(identity, idToken, sessionId, frameSeq, b64, w, h)
            state = state.copy(lastFrameAtIso = Instant.now().toString(), lastError = null)
        }
    }

    private fun enqueueScreenshot(
        jpegBytes: ByteArray,
        trigger: String,
        firebase: FirebaseRestClient,
        identityProvider: () -> AgentIdentity?,
        tokenProvider: () -> String?,
        hostname: String
    ) {
        val captureId = "${state.sessionId}_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        val nowIso = Instant.now().toString()
        val configured = hasTelegram()
        val record = ScreenCaptureRecord(
            captureId = captureId,
            sessionId = state.sessionId,
            triggerType = trigger,
            capturedAtIso = nowIso,
            telegramDeliveryState = if (configured) "pending" else "unconfigured"
        )
        state = state.copy(lastCaptureAtIso = nowIso)

        if (configured) {
            telegramQueue.add(PendingPhoto(record, jpegBytes))
        }

        telegramExecutor.execute {
            val identity = identityProvider()
            val idToken = tokenProvider()
            if (identity != null && idToken != null) {
                runCatching { firebase.uploadScreenCaptureRecord(identity, idToken, record) }
            }
            if (configured && telegramRunning.compareAndSet(false, true)) {
                try {
                    drainTelegramQueue(firebase, identityProvider, tokenProvider, hostname)
                } finally {
                    telegramRunning.set(false)
                }
            }
        }
    }

    private fun drainTelegramQueue(
        firebase: FirebaseRestClient,
        identityProvider: () -> AgentIdentity?,
        tokenProvider: () -> String?,
        hostname: String
    ) {
        while (state.active) {
            val item = telegramQueue.poll() ?: break
            val token = botToken
            val chat = chatId
            if (token.isNullOrBlank() || chat.isNullOrBlank()) {
                val updated = item.record.copy(telegramDeliveryState = "unconfigured")
                safeUploadRecord(firebase, identityProvider, tokenProvider, updated)
                continue
            }

            val backoffMs = longArrayOf(2000L, 5000L, 15000L)
            var delivered = false
            var lastErr: String? = null

            for (attempt in 0..backoffMs.size) {
                if (!state.active) break
                val recState = if (attempt == 0) "delivering" else "retrying"
                state = state.copy(telegramStatus = recState)
                safeUploadRecord(
                    firebase, identityProvider, tokenProvider,
                    item.record.copy(telegramDeliveryState = recState, retryCount = attempt)
                )

                val (ok, msgId, err) = sendTelegramPhoto(token, chat, item.jpegBytes, hostname, item.record)
                if (ok && !msgId.isNullOrBlank()) {
                    state = state.copy(
                        telegramStatus = "delivered",
                        telegramDeliveredCount = state.telegramDeliveredCount + 1
                    )
                    safeUploadRecord(
                        firebase, identityProvider, tokenProvider,
                        item.record.copy(
                            telegramDeliveryState = "delivered",
                            telegramMessageId = msgId,
                            retryCount = attempt,
                            errorMessage = null
                        )
                    )
                    delivered = true
                    break
                }
                lastErr = err
                if (attempt < backoffMs.size) {
                    runCatching { Thread.sleep(backoffMs[attempt]) }
                }
            }

            if (!delivered && state.active) {
                state = state.copy(telegramStatus = "error")
                safeUploadRecord(
                    firebase, identityProvider, tokenProvider,
                    item.record.copy(
                        telegramDeliveryState = "failed",
                        retryCount = backoffMs.size,
                        errorMessage = lastErr ?: "Telegram delivery failed"
                    )
                )
            }
        }
    }

    private fun safeUploadRecord(
        firebase: FirebaseRestClient,
        identityProvider: () -> AgentIdentity?,
        tokenProvider: () -> String?,
        record: ScreenCaptureRecord
    ) {
        val identity = identityProvider() ?: return
        val idToken = tokenProvider() ?: return
        runCatching { firebase.uploadScreenCaptureRecord(identity, idToken, record) }
    }

    private fun sendTelegramPhoto(
        token: String,
        chat: String,
        jpegBytes: ByteArray,
        hostname: String,
        record: ScreenCaptureRecord
    ): Triple<Boolean, String?, String?> {
        return try {
            val boundary = "----SentinelBoundary${System.currentTimeMillis()}"
            val url = URL("https://api.telegram.org/bot$token/sendPhoto")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 15_000
                readTimeout = 25_000
                setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
            }

            DataOutputStream(conn.outputStream).use { out ->
                fun writeField(name: String, value: String) {
                    out.writeBytes("--$boundary\r\n")
                    out.writeBytes("Content-Disposition: form-data; name=\"$name\"\r\n\r\n")
                    out.write(value.toByteArray(Charsets.UTF_8))
                    out.writeBytes("\r\n")
                }
                writeField("chat_id", chat)
                writeField("caption", "Sentinel SOC Monitor | $hostname | ${record.triggerType} | ${record.capturedAtIso}")

                out.writeBytes("--$boundary\r\n")
                out.writeBytes("Content-Disposition: form-data; name=\"photo\"; filename=\"screen.jpg\"\r\n")
                out.writeBytes("Content-Type: image/jpeg\r\n\r\n")
                out.write(jpegBytes)
                out.writeBytes("\r\n")
                out.writeBytes("--$boundary--\r\n")
                out.flush()
            }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.readText() ?: "{}"
            conn.disconnect()

            if (code !in 200..299) return Triple(false, null, "Telegram HTTP $code")
            val json = JSONObject(body)
            if (!json.optBoolean("ok", false)) {
                return Triple(false, null, json.optString("description", "Telegram ok=false"))
            }
            val msgId = json.optJSONObject("result")?.opt("message_id")?.toString()
            Triple(true, msgId, null)
        } catch (ex: Exception) {
            Triple(false, null, ex.message ?: "Telegram network error")
        }
    }

    private fun launchConsentPrompt() {
        val intent = Intent(context, ScreenCaptureConsentActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        runCatching { context.startActivity(intent) }

        // High-priority notification fallback for Android 10+ BAL
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val ch = NotificationChannel(
            CONSENT_CHANNEL_ID,
            "Sentinel Screen Monitor Consent",
            NotificationManager.IMPORTANCE_HIGH
        )
        nm.createNotificationChannel(ch)
        val pi = PendingIntent.getActivity(
            context,
            CONSENT_NOTIF_ID,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = Intent(context, SentinelAgentService::class.java).apply {
            action = SentinelAgentService.ACTION_STOP_SCREEN_MONITOR
        }
        val stopPi = PendingIntent.getService(
            context,
            CONSENT_NOTIF_ID + 1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notif = NotificationCompat.Builder(context, CONSENT_CHANNEL_ID)
            .setContentTitle("Sentinel Screen Monitoring Requested")
            .setContentText("Tap to approve or decline screen sharing with Sentinel SOC.")
            .setSmallIcon(android.R.drawable.ic_menu_camera)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Decline", stopPi)
            .build()
        nm.notify(CONSENT_NOTIF_ID, notif)
    }

    private fun cancelConsentNotification() {
        runCatching {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.cancel(CONSENT_NOTIF_ID)
        }
    }

    private fun resolveCaptureMetrics(): Triple<Int, Int, Int> {
        val wm = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION")
        wm.defaultDisplay.getRealMetrics(metrics)
        val scale = if (metrics.widthPixels > 720) 720.0 / metrics.widthPixels else 1.0
        val w = (metrics.widthPixels * scale).toInt().coerceAtLeast(360)
        val h = (metrics.heightPixels * scale).toInt().coerceAtLeast(640)
        return Triple(w, h, metrics.densityDpi)
    }

    private fun imageToBitmap(image: android.media.Image, width: Int, height: Int): Bitmap? {
        val plane = image.planes.firstOrNull() ?: return null
        val buffer = plane.buffer
        val pixelStride = plane.pixelStride
        val rowStride = plane.rowStride
        val rowPadding = rowStride - pixelStride * width
        val fullBmp = Bitmap.createBitmap(width + rowPadding / pixelStride, height, Bitmap.Config.ARGB_8888)
        fullBmp.copyPixelsFromBuffer(buffer)
        return if (rowPadding == 0) {
            fullBmp
        } else {
            val cropped = Bitmap.createBitmap(fullBmp, 0, 0, width, height)
            fullBmp.recycle()
            cropped
        }
    }

    private fun compressBitmap(bmp: Bitmap, maxWidth: Int, quality: Int): ByteArray {
        val out = ByteArrayOutputStream()
        if (bmp.width <= maxWidth) {
            bmp.compress(Bitmap.CompressFormat.JPEG, quality, out)
            return out.toByteArray()
        }
        val targetH = ((bmp.height.toDouble() / bmp.width) * maxWidth).toInt().coerceAtLeast(1)
        val scaled = Bitmap.createScaledBitmap(bmp, maxWidth, targetH, true)
        scaled.compress(Bitmap.CompressFormat.JPEG, quality, out)
        scaled.recycle()
        return out.toByteArray()
    }

    private fun stopCaptureObjectsOnly() {
        runCatching { virtualDisplay?.release() }
        virtualDisplay = null
        runCatching { imageReader?.close() }
        imageReader = null
        runCatching { mediaProjection?.stop() }
        mediaProjection = null
        runCatching { captureThread?.quitSafely() }
        captureThread = null
        captureHandler = null
    }
}
