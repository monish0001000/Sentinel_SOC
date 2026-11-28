package com.sentinelsoc.agent.service

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent

class SentinelDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(context: Context, intent: Intent) {
        AgentRuntimeState.log("Remote screen lock (Device Admin) enabled.")
    }

    override fun onDisabled(context: Context, intent: Intent) {
        AgentRuntimeState.log("Remote screen lock (Device Admin) disabled.")
    }
}
