package org.mimify.client

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val settings = AppPrefs.load(context)
        if (!settings.autoConnect) return
        MimifyVpnService.start(context, settings.strategy.takeIf { it.isNotBlank() })
    }
}
