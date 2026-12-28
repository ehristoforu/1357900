package org.mimify.client

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class MimifySettings(
    val excludeLan: Boolean = true,
    val dropQuic: Boolean = true,
    val udpFake: Boolean = true,
    val doh: Boolean = false,
    val autoConnect: Boolean = false,
    val excludedPackages: Set<String> = emptySet(),
    val strategy: String = "",
    val networkProfile: String = "",
    val networkInterface: String = "",
    val ssid: String = "",
)

object AppPrefs {
    private const val NAME = "mimify_prefs"
    private const val KEY_EXCLUDE_LAN = "exclude_lan"
    private const val KEY_DROP_QUIC = "drop_quic"
    private const val KEY_UDP_FAKE = "udp_fake"
    private const val KEY_DOH = "doh"
    private const val KEY_AUTO_CONNECT = "auto_connect"
    private const val KEY_EXCLUDED = "excluded_packages"
    private const val KEY_STRATEGY = "strategy"
    private const val KEY_PROFILE = "network_profile"
    private const val KEY_INTERFACE = "network_interface"
    private const val KEY_SSID = "ssid"

    fun load(context: Context): MimifySettings {
        val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)
        val excluded = prefs.getStringSet(KEY_EXCLUDED, emptySet()).orEmpty()
        return MimifySettings(
            excludeLan = prefs.getBoolean(KEY_EXCLUDE_LAN, true),
            dropQuic = prefs.getBoolean(KEY_DROP_QUIC, true),
            udpFake = prefs.getBoolean(KEY_UDP_FAKE, true),
            doh = prefs.getBoolean(KEY_DOH, false),
            autoConnect = prefs.getBoolean(KEY_AUTO_CONNECT, false),
            excludedPackages = excluded,
            strategy = prefs.getString(KEY_STRATEGY, "").orEmpty(),
            networkProfile = prefs.getString(KEY_PROFILE, "").orEmpty(),
            networkInterface = prefs.getString(KEY_INTERFACE, "").orEmpty(),
            ssid = prefs.getString(KEY_SSID, "").orEmpty(),
        )
    }

    fun save(context: Context, settings: MimifySettings) {
        context.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
            .putBoolean(KEY_EXCLUDE_LAN, settings.excludeLan)
            .putBoolean(KEY_DROP_QUIC, settings.dropQuic)
            .putBoolean(KEY_UDP_FAKE, settings.udpFake)
            .putBoolean(KEY_DOH, settings.doh)
            .putBoolean(KEY_AUTO_CONNECT, settings.autoConnect)
            .putStringSet(KEY_EXCLUDED, settings.excludedPackages)
            .putString(KEY_STRATEGY, settings.strategy)
            .putString(KEY_PROFILE, settings.networkProfile)
            .putString(KEY_INTERFACE, settings.networkInterface)
            .putString(KEY_SSID, settings.ssid)
            .apply()
    }

    fun toJson(settings: MimifySettings): String {
        val json = JSONObject()
            .put("exclude_lan", settings.excludeLan)
            .put("drop_quic", settings.dropQuic)
            .put("udp_fake", settings.udpFake)
            .put("doh", settings.doh)
            .put("auto_connect", settings.autoConnect)
            .put("strategy", settings.strategy)
            .put("network_profile", settings.networkProfile)
            .put("network_interface", settings.networkInterface)
            .put("ssid", settings.ssid)
        val packages = JSONArray()
        settings.excludedPackages.sorted().forEach { packages.put(it) }
        json.put("excluded_packages", packages)
        return json.toString(2)
    }

    fun fromJson(text: String): MimifySettings? = runCatching {
        val json = JSONObject(text)
        val packages = mutableSetOf<String>()
        val array = json.optJSONArray("excluded_packages") ?: JSONArray()
        for (index in 0 until array.length()) {
            val value = array.optString(index).trim()
            if (value.isNotBlank()) packages.add(value)
        }
        MimifySettings(
            excludeLan = json.optBoolean("exclude_lan", true),
            dropQuic = json.optBoolean("drop_quic", true),
            udpFake = json.optBoolean("udp_fake", true),
            doh = json.optBoolean("doh", false),
            autoConnect = json.optBoolean("auto_connect", false),
            excludedPackages = packages,
            strategy = json.optString("strategy", ""),
            networkProfile = json.optString("network_profile", ""),
            networkInterface = json.optString("network_interface", ""),
            ssid = json.optString("ssid", ""),
        )
    }.getOrNull()

    fun parsePackages(text: String): Set<String> =
        text.split(',', '\n', ' ', ';')
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .toSet()
}
