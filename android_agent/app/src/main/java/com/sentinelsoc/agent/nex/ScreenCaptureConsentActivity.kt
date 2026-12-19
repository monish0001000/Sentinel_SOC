package com.sentinelsoc.agent.nex

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.projection.MediaProjectionManager
import android.os.Bundle
import com.sentinelsoc.agent.service.SentinelAgentService

class ScreenCaptureConsentActivity : Activity() {

    companion object {
        private const val REQ_MEDIA_PROJECTION = 4091
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
        if (mpm == null) {
            dispatchResult(RESULT_CANCELED, null)
            finish()
            return
        }
        @Suppress("DEPRECATION")
        startActivityForResult(mpm.createScreenCaptureIntent(), REQ_MEDIA_PROJECTION)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_MEDIA_PROJECTION) {
            dispatchResult(resultCode, data)
            finish()
        }
    }

    private fun dispatchResult(resultCode: Int, data: Intent?) {
        val svcIntent = Intent(this, SentinelAgentService::class.java).apply {
            action = SentinelAgentService.ACTION_MEDIA_PROJECTION_RESULT
            putExtra(SentinelAgentService.EXTRA_MP_RESULT_CODE, resultCode)
            if (data != null) {
                putExtra(SentinelAgentService.EXTRA_MP_DATA_INTENT, data)
            }
        }
        startForegroundService(svcIntent)
    }
}
