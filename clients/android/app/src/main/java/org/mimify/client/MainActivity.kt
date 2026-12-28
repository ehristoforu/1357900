package org.mimify.client

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.mimify.client.core.MimifyNative
import java.io.File

data class StrategyItem(val id: String, val description: String, val mode: String)
data class ProfileItem(val profile: String, val strategyId: String, val score: Int)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    MimifyScreen()
                }
            }
        }
    }
}

@Composable
private fun MimifyScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val initialSettings = remember { AppPrefs.load(context) }
    var settings by remember { mutableStateOf(initialSettings) }
    var networkProfile by remember {
        mutableStateOf(NetworkProfile.fromKey(initialSettings.networkProfile))
    }
    var profileMenu by remember { mutableStateOf(false) }
    var strategies by remember { mutableStateOf<List<StrategyItem>>(emptyList()) }
    var selectedStrategy by remember { mutableStateOf(initialSettings.strategy) }
    var strategyMenu by remember { mutableStateOf(false) }
    var excludedText by remember { mutableStateOf(initialSettings.excludedPackages.sorted().joinToString(",")) }
    var screen by remember { mutableStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf(listOf<String>()) }
    var diagnosis by remember { mutableStateOf("") }
    var message by remember { mutableStateOf("") }
    var profiles by remember { mutableStateOf<List<ProfileItem>>(emptyList()) }
    var studioId by remember { mutableStateOf("") }
    var studioText by remember { mutableStateOf("") }
    var studioStatus by remember { mutableStateOf("") }

    val running by MimifyVpnService.running.collectAsState()
    val status by MimifyVpnService.status.collectAsState()
    val activeStrategy by MimifyVpnService.activeStrategy.collectAsState()

    fun updateSettings(next: MimifySettings) {
        settings = next
        AppPrefs.save(context, next)
    }

    fun refreshStrategies() {
        scope.launch {
            strategies = withContext(Dispatchers.IO) { loadStrategies(context) }
        }
    }

    fun refreshProfiles() {
        scope.launch {
            profiles = withContext(Dispatchers.IO) { loadProfiles(context) }
        }
    }

    fun loadStudio(id: String) {
        if (id.isBlank()) return
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    MimifyNative.nativeStrategyToml(baseConfig(context).put("id", id).toString())
                }.getOrNull()
            }
            val parsed = runCatching { JSONObject(result.orEmpty()) }.getOrNull()
            if (parsed?.optBoolean("ok", false) == true) {
                studioId = parsed.optString("id", id)
                studioText = parsed.optString("text", "")
                studioStatus = "Загружена стратегия $studioId"
            } else {
                studioId = id
                studioText = ""
                studioStatus = parsed?.optString("error").orEmpty().ifBlank { "Стратегия не найдена" }
            }
        }
    }

    val prepareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            connect(context, selectedStrategy)
        } else {
            message = "VPN-разрешение не выдано"
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            permissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val loaded = withContext(Dispatchers.IO) { loadStrategies(context) }
        strategies = loaded
        if (selectedStrategy.isBlank()) {
            selectedStrategy = loaded.firstOrNull { it.id == networkProfile.strategyId }?.id.orEmpty()
        }
    }

    LaunchedEffect(screen) {
        when (screen) {
            3 -> refreshProfiles()
            4 -> if (studioText.isBlank()) {
                val id = selectedStrategy.ifBlank { strategies.firstOrNull()?.id.orEmpty() }
                loadStudio(id)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("mimify", style = MaterialTheme.typography.headlineMedium)
        Text("Локальный инструментарий сетевых исследований", style = MaterialTheme.typography.bodyMedium)

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(if (running) "Статус: подключено" else "Статус: отключено", style = MaterialTheme.typography.titleMedium)
                Text(status)
                if (running) Text("Стратегия: ${activeStrategy.ifBlank { "auto" }}")
            }
        }

        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val tabs = listOf("Подкл.", "Авто", "Диагноз", "Профили", "Studio", "Настр.")
            tabs.forEachIndexed { index, label ->
                OutlinedButton(onClick = { screen = index }) {
                    Text(if (screen == index) "[$label]" else label)
                }
            }
        }

        when (screen) {
            0 -> {
                Text("Профиль сети", style = MaterialTheme.typography.titleMedium)
                Box {
                    OutlinedButton(onClick = { profileMenu = true }) {
                        Text("${networkProfile.label} (${networkProfile.key})")
                    }
                    DropdownMenu(expanded = profileMenu, onDismissRequest = { profileMenu = false }) {
                        NetworkProfile.entries.forEach { item ->
                            DropdownMenuItem(
                                text = { Text(item.label) },
                                onClick = {
                                    networkProfile = item
                                    profileMenu = false
                                    selectedStrategy = item.strategyId
                                    updateSettings(settings.copy(networkProfile = item.key, strategy = item.strategyId))
                                },
                            )
                        }
                    }
                }

                Text("Стратегия", style = MaterialTheme.typography.titleMedium)
                Box {
                    OutlinedButton(onClick = { strategyMenu = true }) {
                        Text(selectedStrategy.ifBlank { "auto (по правилам ядра)" })
                    }
                    DropdownMenu(expanded = strategyMenu, onDismissRequest = { strategyMenu = false }) {
                        DropdownMenuItem(
                            text = { Text("auto (по правилам ядра)") },
                            onClick = {
                                selectedStrategy = ""
                                strategyMenu = false
                                updateSettings(settings.copy(strategy = ""))
                            },
                        )
                        strategies.forEach { item ->
                            DropdownMenuItem(
                                text = { Text("${item.id} [${item.mode}] — ${item.description}") },
                                onClick = {
                                    selectedStrategy = item.id
                                    strategyMenu = false
                                    updateSettings(settings.copy(strategy = item.id))
                                },
                            )
                        }
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            if (running) {
                                MimifyVpnService.stop(context)
                            } else {
                                val prepare = VpnService.prepare(context)
                                if (prepare != null) {
                                    prepareLauncher.launch(prepare)
                                } else {
                                    connect(context, selectedStrategy)
                                }
                            }
                        },
                    ) {
                        Text(if (running) "Отключить" else "Подключить")
                    }
                    OutlinedButton(onClick = { screen = 1 }) { Text("Автоподбор") }
                    OutlinedButton(onClick = { screen = 2 }) { Text("Диагностика") }
                }
            }
            1 -> {
                Button(
                    enabled = !busy,
                    onClick = {
                        busy = true
                        message = ""
                        report = emptyList()
                        scope.launch {
                            val result = withContext(Dispatchers.IO) {
                                runCatching {
                                    MimifyNative.nativeTune(
                                        NetworkProfileContext.profileJson(
                                            context,
                                            networkProfile,
                                            settings.networkInterface,
                                            settings.ssid,
                                        ),
                                        baseConfig(context)
                                            .put("timeout_ms", 3000)
                                            .put("max_targets", 5)
                                            .toString(),
                                    )
                                }.getOrElse { "{\"ok\":false,\"error\":\"${it.message}\"}" }
                            }
                            val parsed = runCatching { JSONObject(result) }.getOrNull()
                            if (parsed?.optBoolean("ok", false) == true) {
                                val entries = parsed.optJSONObject("report")?.optJSONArray("entries")
                                    ?: JSONArray()
                                val lines = mutableListOf<String>()
                                for (index in 0 until minOf(entries.length(), 12)) {
                                    val entry = entries.optJSONObject(index) ?: continue
                                    lines.add(
                                        "${entry.optString("strategy_id")}  " +
                                            "${entry.optInt("success_count")}/${entry.optInt("total_count")}  " +
                                            "${entry.optLong("avg_latency_ms")}ms",
                                    )
                                }
                                val best = parsed.optJSONObject("report")
                                    ?.takeIf { !it.isNull("best") }
                                    ?.optString("best")
                                    .orEmpty()
                                report = lines
                                if (best.isNotBlank()) {
                                    selectedStrategy = best
                                    updateSettings(settings.copy(strategy = best))
                                    message = "Лучшая стратегия: $best"
                                    refreshProfiles()
                                } else {
                                    message = "Рабочая стратегия не найдена"
                                }
                            } else {
                                message = parsed?.optString("error").orEmpty().ifBlank { "Ошибка автоподбора" }
                            }
                            busy = false
                        }
                    },
                ) {
                    Text(if (busy) "Подбор..." else "Запустить автоподбор")
                }
                if (message.isNotBlank()) Text(message)
                if (report.isNotEmpty()) {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text("Результаты автоподбора", style = MaterialTheme.typography.titleSmall)
                            report.forEach { line -> Text(line, style = MaterialTheme.typography.bodySmall) }
                        }
                    }
                }
            }
            2 -> {
                OutlinedButton(
                    enabled = !busy,
                    onClick = {
                        busy = true
                        scope.launch {
                            val result = withContext(Dispatchers.IO) {
                                runCatching {
                                    MimifyNative.nativeDiagnose(
                                        baseConfig(context).put("timeout_ms", 3000).toString(),
                                    )
                                }.getOrElse { "{\"ok\":false,\"error\":\"${it.message}\"}" }
                            }
                            val parsed = runCatching { JSONObject(result) }.getOrNull()
                            val diag = parsed?.optJSONObject("diagnosis")
                            diagnosis = if (diag != null) {
                                buildString {
                                    appendLine("${diag.optString("condition")}: ${diag.optString("detail")}")
                                    appendLine("primary=${diag.optBoolean("primary_reachable")} secondary=${diag.optBoolean("secondary_reachable")} 16kb=${diag.optBoolean("sixteen_kb_shaper")}")
                                    appendLine("dns=${diag.optBoolean("dns_ok")} http_unavailable=${diag.optBoolean("http_unavailable")} quic_unavailable=${diag.optBoolean("quic_unavailable")} sni_unresponsive=${diag.optBoolean("sni_unresponsive")}")
                                    val canaries = diag.optJSONArray("canaries")
                                    if (canaries != null) {
                                        for (index in 0 until canaries.length()) {
                                            val item = canaries.optJSONObject(index) ?: continue
                                            appendLine("${item.optString("name")} ${item.optString("target")}:${item.optInt("port")} reachable=${item.optBoolean("reachable")} ${item.optLong("latency_ms")}ms")
                                        }
                                    }
                                }
                            } else {
                                parsed?.optString("error").orEmpty().ifBlank { "Диагностика не выполнена" }
                            }
                            busy = false
                        }
                    },
                ) {
                    Text(if (busy) "Проверка..." else "Диагностика сети")
                }
                if (diagnosis.isNotBlank()) {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text("Диагностика сети", style = MaterialTheme.typography.titleSmall)
                            Spacer(Modifier.height(4.dp))
                            Text(diagnosis, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            3 -> {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { refreshProfiles() }) { Text("Обновить") }
                    OutlinedButton(onClick = { screen = 1 }) { Text("Новый подбор") }
                }
                if (profiles.isEmpty()) {
                    Text("Сохранённых профилей пока нет. Запустите автоподбор.")
                }
                profiles.forEach { item ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(item.profile, style = MaterialTheme.typography.titleSmall)
                            Text("стратегия: ${item.strategyId}  score=${item.score}")
                            OutlinedButton(onClick = {
                                selectedStrategy = item.strategyId
                                updateSettings(settings.copy(strategy = item.strategyId))
                                message = "Выбрана стратегия ${item.strategyId}"
                            }) { Text("Применить") }
                        }
                    }
                }
            }
            4 -> {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { loadStudio(selectedStrategy) }) { Text("Загрузить выбранную") }
                    OutlinedButton(onClick = { loadStudio(strategies.firstOrNull()?.id.orEmpty()) }) { Text("Первая") }
                }
                Text("Стратегия: ${studioId.ifBlank { "—" }}", style = MaterialTheme.typography.titleSmall)
                OutlinedTextField(
                    value = studioText,
                    onValueChange = { studioText = it },
                    label = { Text("TOML стратегии") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 8,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        enabled = studioText.isNotBlank(),
                        onClick = {
                            scope.launch {
                                val result = withContext(Dispatchers.IO) {
                                    runCatching {
                                        MimifyNative.nativeValidateStrategy(
                                            JSONObject().put("text", studioText).toString(),
                                        )
                                    }.getOrNull()
                                }
                                val parsed = runCatching { JSONObject(result.orEmpty()) }.getOrNull()
                                studioStatus = if (parsed?.optBoolean("ok", false) == true) {
                                    "Валидно: ${parsed.optString("id")} (${parsed.optInt("rules")} правил, ${parsed.optInt("chains")} цепочек)"
                                } else {
                                    parsed?.optString("error").orEmpty().ifBlank { "Ошибка валидации" }
                                }
                            }
                        },
                    ) { Text("Проверить") }
                    Button(
                        enabled = studioText.isNotBlank(),
                        onClick = {
                            val id = studioId.ifBlank {
                                strategies.firstOrNull()?.id ?: "custom-edited"
                            }
                            val dir = File(File(context.filesDir, "mimify"), "strategies")
                            dir.mkdirs()
                            val file = File(dir, "$id.toml")
                            file.writeText(studioText)
                            studioId = id
                            studioStatus = "Сохранено в ${file.name}"
                            selectedStrategy = id
                            updateSettings(settings.copy(strategy = id))
                            refreshStrategies()
                        },
                    ) { Text("Сохранить в конфиг") }
                }
                if (studioStatus.isNotBlank()) Text(studioStatus)
            }
            5 -> {
                SettingsCard(
                    settings = settings,
                    excludedText = excludedText,
                    onExcludedText = { excludedText = it },
                    onSettings = { updateSettings(it) },
                    onApplyPackages = { updateSettings(settings.copy(excludedPackages = AppPrefs.parsePackages(excludedText))) },
                    onExport = {
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        clipboard.setPrimaryClip(ClipData.newPlainText("mimify-config", AppPrefs.toJson(settings)))
                        message = "Настройки скопированы в буфер"
                    },
                    onImport = {
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val text = clipboard.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                        val parsed = AppPrefs.fromJson(text)
                        if (parsed == null) {
                            message = "В буфере нет корректного JSON настроек"
                        } else {
                            updateSettings(parsed)
                            excludedText = parsed.excludedPackages.sorted().joinToString(",")
                            selectedStrategy = parsed.strategy
                            networkProfile = NetworkProfile.fromKey(parsed.networkProfile)
                            message = "Настройки импортированы"
                        }
                    },
                    onImportStrategy = {
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val text = clipboard.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                        if (!text.contains("[meta]") || (!text.contains("[[rule]]") && !text.contains("[[chain]]"))) {
                            message = "В буфере нет TOML-стратегии"
                        } else {
                            val dir = File(File(context.filesDir, "mimify"), "strategies")
                            dir.mkdirs()
                            val file = File(dir, "imported-${System.currentTimeMillis()}.toml")
                            file.writeText(text)
                            message = "Стратегия импортирована: ${file.name}"
                            refreshStrategies()
                        }
                    },
                )
                if (message.isNotBlank()) Text(message)
            }
        }
    }
}

@Composable
private fun SettingsCard(
    settings: MimifySettings,
    excludedText: String,
    onExcludedText: (String) -> Unit,
    onSettings: (MimifySettings) -> Unit,
    onApplyPackages: () -> Unit,
    onExport: () -> Unit,
    onImport: () -> Unit,
    onImportStrategy: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Настройки", style = MaterialTheme.typography.titleMedium)
            ToggleRow("Исключать локальные сети", settings.excludeLan) {
                onSettings(settings.copy(excludeLan = it))
            }
            ToggleRow("Отбрасывать QUIC (форсировать TCP)", settings.dropQuic) {
                onSettings(settings.copy(dropQuic = it))
            }
            ToggleRow("UDP-профиль STUN", settings.udpFake) {
                onSettings(settings.copy(udpFake = it))
            }
            ToggleRow("Smart-DNS через DoH (1.1.1.1)", settings.doh) {
                onSettings(settings.copy(doh = it))
            }
            ToggleRow("Автоподключение после загрузки", settings.autoConnect) {
                onSettings(settings.copy(autoConnect = it))
            }
            OutlinedTextField(
                value = settings.networkInterface,
                onValueChange = { onSettings(settings.copy(networkInterface = it)) },
                label = { Text("Интерфейс профиля (вручную, опционально)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = settings.ssid,
                onValueChange = { onSettings(settings.copy(ssid = it)) },
                label = { Text("SSID профиля (вручную, опционально)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = excludedText,
                onValueChange = onExcludedText,
                label = { Text("Пакеты вне VPN (через запятую)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = false,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onApplyPackages) { Text("Применить список") }
                OutlinedButton(onClick = onExport) { Text("Экспорт") }
                OutlinedButton(onClick = onImport) { Text("Импорт") }
            }
            OutlinedButton(onClick = onImportStrategy) { Text("Импорт стратегии TOML из буфера") }
        }
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

private fun connect(context: Context, strategy: String) {
    MimifyVpnService.start(context, strategy.takeIf { it.isNotBlank() })
}

private fun baseConfig(context: Context): JSONObject {
    val dir = File(context.filesDir, "mimify")
    dir.mkdirs()
    return JSONObject().put("config_dir", dir.absolutePath)
}

private fun loadStrategies(context: Context): List<StrategyItem> {
    val raw = runCatching { MimifyNative.nativeListStrategies(baseConfig(context).toString()) }.getOrNull()
        ?: return emptyList()
    val parsed = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyList()
    if (!parsed.optBoolean("ok", false)) return emptyList()
    val array = parsed.optJSONArray("strategies") ?: return emptyList()
    val result = mutableListOf<StrategyItem>()
    for (index in 0 until array.length()) {
        val item = array.optJSONObject(index) ?: continue
        val id = item.optString("id")
        if (id.isBlank()) continue
        result.add(
            StrategyItem(
                id = id,
                description = item.optString("description"),
                mode = item.optString("mode"),
            ),
        )
    }
    return result
}

private fun loadProfiles(context: Context): List<ProfileItem> {
    val raw = runCatching { MimifyNative.nativeListProfiles(baseConfig(context).toString()) }.getOrNull()
        ?: return emptyList()
    val parsed = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyList()
    if (!parsed.optBoolean("ok", false)) return emptyList()
    val array = parsed.optJSONArray("profiles") ?: return emptyList()
    val result = mutableListOf<ProfileItem>()
    for (index in 0 until array.length()) {
        val item = array.optJSONObject(index) ?: continue
        result.add(
            ProfileItem(
                profile = item.optString("profile"),
                strategyId = item.optString("strategy_id"),
                score = item.optInt("score"),
            ),
        )
    }
    return result
}
