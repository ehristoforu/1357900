package org.mimify.client

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import org.json.JSONObject

enum class NetworkProfile(val key: String, val label: String, val strategyId: String) {
    MOBILE_A("mobile-a", "Мобильный профиль A", "profile-mobile-a"),
    MOBILE_B("mobile-b", "Мобильный профиль B", "profile-mobile-b"),
    MOBILE_C("mobile-c", "Мобильный профиль C", "profile-mobile-c"),
    MOBILE_D("mobile-d", "Мобильный профиль D", "profile-mobile-d"),
    MOBILE_E("mobile-e", "Мобильный профиль E", "profile-mobile-e"),
    HOME_A("home-a", "Домашний профиль A", "profile-home-a"),
    HOME_B("home-b", "Домашний профиль B", "profile-home-b"),
    MOBILE_ALT("mobile-alt", "Мобильный профиль (альтернативный)", "profile-mobile-alt"),
    GENERIC("generic", "Универсальный профиль", "profile-generic");

    companion object {
        fun fromKey(key: String?): NetworkProfile =
            entries.firstOrNull { it.key == key } ?: GENERIC
    }
}

object NetworkProfileContext {
    fun profileJson(
        context: Context,
        profile: NetworkProfile,
        interfaceOverride: String? = null,
        ssidOverride: String? = null,
    ): String {
        val connectivity = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val active = connectivity?.activeNetwork
        val caps = active?.let { connectivity.getNetworkCapabilities(it) }
        val transport = when {
            caps == null -> "unknown"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val effectiveInterface = interfaceOverride?.takeIf { it.isNotBlank() } ?: transport
        val json = JSONObject()
            .put("interface", effectiveInterface)
            .put("network_profile", profile.key)
            .put("device", "${Build.MANUFACTURER} ${Build.MODEL}")
        if (!ssidOverride.isNullOrBlank()) json.put("ssid", ssidOverride)
        return json.toString()
    }
}
