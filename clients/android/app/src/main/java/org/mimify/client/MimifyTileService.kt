package org.mimify.client

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.net.VpnService

class MimifyTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        if (MimifyVpnService.running.value) {
            MimifyVpnService.stop(this)
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(prepare)
            } else {
                val settings = AppPrefs.load(this)
                MimifyVpnService.start(this, settings.strategy.takeIf { it.isNotBlank() })
            }
        }
        updateTile()
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val active = MimifyVpnService.running.value
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "mimify"
        tile.contentDescription = if (active) "mimify включён" else "mimify выключен"
        tile.updateTile()
    }
}
