package com.sentinelsoc.agent.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class AgentUiSnapshot(
    val running: Boolean = false,
    val enrolled: Boolean = false,
    val endpointId: String = "",
    val statusText: String = "Ready to enroll",
    val pendingQueueCount: Int = 0,
    val cpuLabel: String = "—",
    val ramLabel: String = "—",
    val storageLabel: String = "—",
    val batteryLabel: String = "—",
    val cameraMicLabel: String = "Idle / Off",
    val locationLabel: String = "Checking...",
    val socketsLabel: String = "0",
    val nexMode: String = "normal",
    val updateAvailableVersion: String = "",
    val updateDownloadUrl: String = "",
    val updateSha256: String = "",
    val logs: List<String> = emptyList()
)

object AgentRuntimeState {
    private val _state = MutableStateFlow(AgentUiSnapshot())
    val state: StateFlow<AgentUiSnapshot> = _state.asStateFlow()
    private val sdf = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Synchronized
    fun update(
        running: Boolean = _state.value.running,
        enrolled: Boolean = _state.value.enrolled,
        endpointId: String = _state.value.endpointId,
        statusText: String = _state.value.statusText,
        pendingQueueCount: Int = _state.value.pendingQueueCount,
        cpuLabel: String = _state.value.cpuLabel,
        ramLabel: String = _state.value.ramLabel,
        storageLabel: String = _state.value.storageLabel,
        batteryLabel: String = _state.value.batteryLabel,
        cameraMicLabel: String = _state.value.cameraMicLabel,
        locationLabel: String = _state.value.locationLabel,
        socketsLabel: String = _state.value.socketsLabel,
        nexMode: String = _state.value.nexMode,
        updateAvailableVersion: String = _state.value.updateAvailableVersion,
        updateDownloadUrl: String = _state.value.updateDownloadUrl,
        updateSha256: String = _state.value.updateSha256
    ) {
        _state.value = _state.value.copy(
            running = running,
            enrolled = enrolled,
            endpointId = endpointId,
            statusText = statusText,
            pendingQueueCount = pendingQueueCount,
            cpuLabel = cpuLabel,
            ramLabel = ramLabel,
            storageLabel = storageLabel,
            batteryLabel = batteryLabel,
            cameraMicLabel = cameraMicLabel,
            locationLabel = locationLabel,
            socketsLabel = socketsLabel,
            nexMode = nexMode,
            updateAvailableVersion = updateAvailableVersion,
            updateDownloadUrl = updateDownloadUrl,
            updateSha256 = updateSha256
        )
    }

    @Synchronized
    fun log(msg: String) {
        val stamp = sdf.format(Date())
        val updated = (_state.value.logs + "[$stamp] $msg").takeLast(80)
        _state.value = _state.value.copy(logs = updated)
    }
}
