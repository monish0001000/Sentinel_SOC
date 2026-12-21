package com.sentinelsoc.agent.security

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

data class UnlockCaptureReport(
    val photosCaptured: Int,
    val photosSent: Int,
    val message: String
)

object TelegramUnlockCapture {

    fun captureAndSendPhotos(
        context: Context,
        botToken: String,
        chatId: String,
        hostname: String,
        endpointId: String,
        policyId: String,
        requestedCount: Int = 3
    ): UnlockCaptureReport {
        val count = requestedCount.coerceIn(1, 5)
        val (photos, captureNote) = captureFrontCameraJpegs(context, count)
        val notes = mutableListOf(captureNote)

        val summaryText = buildString {
            appendLine("Sentinel SOC Android Unlock Alert")
            appendLine("Device: $hostname")
            appendLine("Endpoint: ${endpointId.take(12)}")
            appendLine("Trigger: Unlocked after admin remote lock (${policyId.take(12)})")
            appendLine("Camera: ${photos.size}/$count photo(s) captured ($captureNote)")
        }

        val (_, msgNote) = sendTelegramMessage(botToken, chatId, summaryText)
        notes.add(msgNote)

        var sent = 0
        photos.forEachIndexed { idx, bytes ->
            val caption = "[$hostname] Post-Lock Unlock Photo ${idx + 1}/${photos.size}"
            val (ok, photoNote) = sendTelegramPhoto(
                botToken = botToken,
                chatId = chatId,
                jpegBytes = bytes,
                fileName = "sentinel_android_unlock_${idx + 1}.jpg",
                caption = caption
            )
            if (ok) sent++
            notes.add(photoNote)
        }

        return UnlockCaptureReport(
            photosCaptured = photos.size,
            photosSent = sent,
            message = notes.joinToString(" | ")
        )
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun captureFrontCameraJpegs(context: Context, count: Int): Pair<List<ByteArray>, String> {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            return emptyList<ByteArray>() to "Camera permission not granted in Sentinel Android app."
        }

        val cm = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            ?: return emptyList<ByteArray>() to "CameraManager unavailable."

        val cameraId = selectPreferredCameraId(cm)
            ?: return emptyList<ByteArray>() to "No physical camera sensor reported by Android."

        val targetSize = pickJpegSize(cm, cameraId)
        val thread = HandlerThread("SentinelUnlockCam").apply { start() }
        val handler = Handler(thread.looper)

        var device: CameraDevice? = null
        var session: CameraCaptureSession? = null
        var reader: ImageReader? = null
        val photos = mutableListOf<ByteArray>()

        return try {
            val pendingFrame = AtomicReference<CountDownLatch?>()
            val pendingBytes = AtomicReference<ByteArray?>()

            reader = ImageReader.newInstance(targetSize.width, targetSize.height, ImageFormat.JPEG, 2)
            reader.setOnImageAvailableListener({ ir ->
                val img = ir.acquireLatestImage() ?: return@setOnImageAvailableListener
                try {
                    val buf = img.planes.firstOrNull()?.buffer ?: return@setOnImageAvailableListener
                    val arr = ByteArray(buf.remaining())
                    buf.get(arr)
                    pendingBytes.set(arr)
                } finally {
                    img.close()
                    pendingFrame.get()?.countDown()
                }
            }, handler)

            val openLatch = CountDownLatch(1)
            val openError = AtomicReference<String?>(null)
            cm.openCamera(cameraId, object : CameraDevice.StateCallback() {
                override fun onOpened(cam: CameraDevice) {
                    device = cam
                    openLatch.countDown()
                }

                override fun onDisconnected(cam: CameraDevice) {
                    openError.set("Camera disconnected.")
                    cam.close()
                    openLatch.countDown()
                }

                override fun onError(cam: CameraDevice, error: Int) {
                    openError.set("Camera open error code $error.")
                    cam.close()
                    openLatch.countDown()
                }
            }, handler)

            if (!openLatch.await(8, TimeUnit.SECONDS) || device == null) {
                return emptyList<ByteArray>() to (openError.get() ?: "Timed out opening camera.")
            }

            val cam = device!!
            val sessionLatch = CountDownLatch(1)
            cam.createCaptureSession(listOf(reader.surface), object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(capSession: CameraCaptureSession) {
                    session = capSession
                    sessionLatch.countDown()
                }

                override fun onConfigureFailed(capSession: CameraCaptureSession) {
                    openError.set("Camera capture session configuration failed.")
                    sessionLatch.countDown()
                }
            }, handler)

            if (!sessionLatch.await(6, TimeUnit.SECONDS) || session == null) {
                return emptyList<ByteArray>() to (openError.get() ?: "Timed out creating camera session.")
            }

            val activeSession = session!!
            Thread.sleep(350)

            for (i in 0 until count) {
                val frameLatch = CountDownLatch(1)
                pendingBytes.set(null)
                pendingFrame.set(frameLatch)

                val req = cam.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE).apply {
                    addTarget(reader.surface)
                    set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO)
                    set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                    set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                }.build()

                activeSession.capture(req, null, handler)
                if (frameLatch.await(5, TimeUnit.SECONDS)) {
                    pendingBytes.get()?.let { if (it.isNotEmpty()) photos.add(it) }
                }
                if (i + 1 < count) {
                    Thread.sleep(650)
                }
            }

            photos to "Captured ${photos.size} frame(s) from camera $cameraId (${targetSize.width}x${targetSize.height})."
        } catch (ex: Exception) {
            photos to "Android camera capture failed: ${ex.message}"
        } finally {
            runCatching { session?.close() }
            runCatching { device?.close() }
            runCatching { reader?.close() }
            runCatching { thread.quitSafely() }
        }
    }

    private fun selectPreferredCameraId(cm: CameraManager): String? {
        val ids = runCatching { cm.cameraIdList }.getOrNull() ?: return null
        var fallback: String? = null
        for (id in ids) {
            val facing = runCatching {
                cm.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING)
            }.getOrNull()
            if (facing == CameraCharacteristics.LENS_FACING_FRONT) return id
            if (fallback == null) fallback = id
        }
        return fallback
    }

    private fun pickJpegSize(cm: CameraManager, cameraId: String): Size {
        val map = runCatching {
            cm.getCameraCharacteristics(cameraId).get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
        }.getOrNull()
        val sizes = map?.getOutputSizes(ImageFormat.JPEG)?.toList().orEmpty()
        return sizes
            .filter { it.width in 480..1280 && it.height in 360..960 }
            .maxByOrNull { it.width * it.height }
            ?: sizes.minByOrNull { it.width * it.height }
            ?: Size(640, 480)
    }

    fun sendTelegramMessage(botToken: String, chatId: String, text: String): Pair<Boolean, String> {
        return runCatching {
            val url = "https://api.telegram.org/bot${URLEncoder.encode(botToken.trim(), "UTF-8")}/sendMessage"
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 15_000
                readTimeout = 20_000
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            }
            val bodyJson = JSONObject().put("chat_id", chatId.trim()).put("text", text).toString()
            conn.outputStream.use { it.write(bodyJson.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val respText = (if (code in 200..299) conn.inputStream else conn.errorStream)?.bufferedReader()?.readText().orEmpty()
            conn.disconnect()
            if (code in 200..299) true to "Telegram summary message sent." else false to "Telegram sendMessage HTTP $code: ${respText.take(140)}"
        }.getOrElse { ex -> false to "Telegram message error: ${ex.message}" }
    }

    fun sendTelegramPhoto(
        botToken: String,
        chatId: String,
        jpegBytes: ByteArray,
        fileName: String,
        caption: String
    ): Pair<Boolean, String> {
        return runCatching {
            val boundary = "----SentinelBoundary${UUID.randomUUID().toString().replace("-", "")}"
            val url = "https://api.telegram.org/bot${URLEncoder.encode(botToken.trim(), "UTF-8")}/sendPhoto"
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 20_000
                readTimeout = 30_000
                setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
            }

            val baos = ByteArrayOutputStream()
            val out = DataOutputStream(baos)

            fun writeField(name: String, value: String) {
                out.writeBytes("--$boundary\r\n")
                out.writeBytes("Content-Disposition: form-data; name=\"$name\"\r\n\r\n")
                out.write(value.toByteArray(Charsets.UTF_8))
                out.writeBytes("\r\n")
            }

            writeField("chat_id", chatId.trim())
            writeField("caption", caption)
            out.writeBytes("--$boundary\r\n")
            out.writeBytes("Content-Disposition: form-data; name=\"photo\"; filename=\"$fileName\"\r\n")
            out.writeBytes("Content-Type: image/jpeg\r\n\r\n")
            out.write(jpegBytes)
            out.writeBytes("\r\n--$boundary--\r\n")
            out.flush()

            val payload = baos.toByteArray()
            conn.setFixedLengthStreamingMode(payload.size)
            conn.outputStream.use { it.write(payload) }

            val code = conn.responseCode
            val respText = (if (code in 200..299) conn.inputStream else conn.errorStream)?.bufferedReader()?.readText().orEmpty()
            conn.disconnect()
            if (code in 200..299) true to "Uploaded $fileName (${jpegBytes.size} bytes)." else false to "Telegram sendPhoto HTTP $code: ${respText.take(140)}"
        }.getOrElse { ex -> false to "Telegram photo error: ${ex.message}" }
    }
}
