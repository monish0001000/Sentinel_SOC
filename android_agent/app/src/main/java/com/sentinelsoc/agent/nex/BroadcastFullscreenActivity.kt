package com.sentinelsoc.agent.nex

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.BitmapFactory
import android.graphics.Color
import android.media.AudioAttributes
import android.media.MediaPlayer
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.VideoView
import androidx.core.content.ContextCompat
import java.io.File

class BroadcastFullscreenActivity : Activity() {

    companion object {
        const val ACTION_DISMISS_BROADCAST = "com.sentinelsoc.agent.DISMISS_BROADCAST"
        const val EXTRA_BROADCAST_ID = "broadcast_id"
        const val EXTRA_MEDIA_TYPE = "media_type"
        const val EXTRA_TITLE = "title"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_MEDIA_PATH = "media_path"
        const val EXTRA_MEDIA_URL = "media_url"
    }

    private var mediaPlayer: MediaPlayer? = null
    private var videoView: VideoView? = null

    private val dismissReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            stopAndFinish()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        val type = (intent.getStringExtra(EXTRA_MEDIA_TYPE) ?: "text").lowercase()
        val title = intent.getStringExtra(EXTRA_TITLE) ?: "SENTINEL SYSTEM ALERT"
        val message = intent.getStringExtra(EXTRA_MESSAGE) ?: ""
        val mediaPath = intent.getStringExtra(EXTRA_MEDIA_PATH)
        val mediaUrl = intent.getStringExtra(EXTRA_MEDIA_URL)

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
        }

        when (type) {
            "image" -> {
                val img = ImageView(this).apply {
                    layoutParams = FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.MATCH_PARENT
                    )
                    scaleType = ImageView.ScaleType.FIT_CENTER
                    setBackgroundColor(Color.BLACK)
                }
                if (!mediaPath.isNullOrBlank() && File(mediaPath).exists()) {
                    BitmapFactory.decodeFile(mediaPath)?.let { img.setImageBitmap(it) }
                }
                root.addView(img)
                if (title.isNotBlank() || message.isNotBlank()) {
                    root.addView(buildTopBanner(title, message))
                }
            }

            "video" -> {
                val vv = VideoView(this).apply {
                    layoutParams = FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        Gravity.CENTER
                    )
                }
                videoView = vv
                root.addView(vv)
                val uri = when {
                    !mediaPath.isNullOrBlank() && File(mediaPath).exists() -> Uri.fromFile(File(mediaPath))
                    !mediaUrl.isNullOrBlank() -> Uri.parse(mediaUrl)
                    else -> null
                }
                if (uri != null) {
                    vv.setVideoURI(uri)
                    vv.setOnPreparedListener { mp ->
                        mp.isLooping = true
                        vv.start()
                    }
                }
                if (title.isNotBlank()) {
                    root.addView(buildTopBanner(title, message))
                }
            }

            "audio" -> {
                root.setBackgroundColor(Color.parseColor("#7F1D1D"))
                val col = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    gravity = Gravity.CENTER
                    setPadding(48, 48, 48, 48)
                }
                col.addView(TextView(this).apply {
                    text = "SYSTEM AUDIO ALERT"
                    textSize = 22f
                    setTextColor(Color.WHITE)
                    gravity = Gravity.CENTER
                })
                col.addView(TextView(this).apply {
                    text = "\n$title\n\n$message"
                    textSize = 16f
                    setTextColor(Color.parseColor("#FECACA"))
                    gravity = Gravity.CENTER
                })
                root.addView(col)
                startAudio(mediaPath, mediaUrl)
            }

            else -> {
                root.setBackgroundColor(Color.parseColor("#0F172A"))
                val col = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    gravity = Gravity.CENTER
                    setPadding(56, 56, 56, 56)
                }
                col.addView(TextView(this).apply {
                    text = title
                    textSize = 22f
                    setTextColor(Color.parseColor("#F87171"))
                    gravity = Gravity.CENTER
                })
                col.addView(TextView(this).apply {
                    text = "\n$message"
                    textSize = 17f
                    setTextColor(Color.WHITE)
                    gravity = Gravity.CENTER
                })
                root.addView(col)
            }
        }

        setContentView(root)
        enterImmersiveMode()

        ContextCompat.registerReceiver(
            this,
            dismissReceiver,
            IntentFilter(ACTION_DISMISS_BROADCAST),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    private fun buildTopBanner(title: String, message: String): TextView {
        return TextView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP
            )
            setBackgroundColor(Color.argb(215, 185, 28, 28))
            setTextColor(Color.WHITE)
            textSize = 14f
            setPadding(32, 24, 32, 24)
            gravity = Gravity.CENTER
            text = if (message.isBlank()) title else "$title — $message"
        }
    }

    private fun startAudio(path: String?, url: String?) {
        runCatching {
            val mp = MediaPlayer()
            mp.setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ALARM)
                    .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                    .build()
            )
            when {
                !path.isNullOrBlank() && File(path).exists() -> mp.setDataSource(path)
                !url.isNullOrBlank() -> mp.setDataSource(url)
                else -> return
            }
            mp.isLooping = true
            mp.prepareAsync()
            mp.setOnPreparedListener { it.start() }
            mediaPlayer = mp
        }
    }

    private fun enterImmersiveMode() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.insetsController?.let {
                it.hide(WindowInsets.Type.statusBars() or WindowInsets.Type.navigationBars())
                it.systemBarsBehavior = WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            }
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = (
                View.SYSTEM_UI_FLAG_FULLSCREEN
                    or View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                    or View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                )
        }
    }

    private fun stopAndFinish() {
        runCatching { mediaPlayer?.stop() }
        runCatching { mediaPlayer?.release() }
        mediaPlayer = null
        runCatching { videoView?.stopPlayback() }
        videoView = null
        finish()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(dismissReceiver) }
        runCatching { mediaPlayer?.stop() }
        runCatching { mediaPlayer?.release() }
        mediaPlayer = null
        runCatching { videoView?.stopPlayback() }
        super.onDestroy()
    }
}
