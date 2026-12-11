package com.apkanalyzer.ui.home

import android.net.Uri
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.apkanalyzer.ApkAnalyzerApp
import com.apkanalyzer.R
import com.apkanalyzer.data.local.database.entity.AnalysisSummary
import com.apkanalyzer.di.AppContainer
import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.ui.components.AppCard
import com.apkanalyzer.ui.components.IconBubble
import com.apkanalyzer.ui.components.IconLine
import com.apkanalyzer.ui.components.ScoreBadge
import com.apkanalyzer.ui.components.SectionTitle
import com.apkanalyzer.ui.components.FintechAction
import com.apkanalyzer.ui.components.FintechEyebrow
import com.apkanalyzer.ui.components.FintechInk
import com.apkanalyzer.ui.theme.ApkAnalyzerTheme
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** MIME-типы, под которыми файловые менеджеры отдают APK и контейнеры. Содержимое всё равно проверяется после выбора. */
private val APK_MIME_TYPES = arrayOf(
    "application/vnd.android.package-archive",
    "application/octet-stream",
    "application/zip",
)

/** Последние проверки для главного экрана. */
class HomeViewModel(c: AppContainer) : ViewModel() {
    val recent: StateFlow<List<AnalysisSummary>> = c.history.observe(limit = RECENT_COUNT)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    companion object {
        const val RECENT_COUNT = 3
        fun factory(c: AppContainer): ViewModelProvider.Factory = viewModelFactory { initializer { HomeViewModel(c) } }
    }
}

@Composable
fun HomeScreen(
    onApkPicked: (Uri, Boolean, Boolean) -> Unit,
    onOpenInstalled: (Boolean, Boolean) -> Unit,
    onOpenHistory: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenReport: (Long) -> Unit,
) {
    val app = LocalContext.current.applicationContext as ApkAnalyzerApp
    val vm: HomeViewModel = viewModel(factory = HomeViewModel.factory(app.container))
    val recent by vm.recent.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var useVirusTotal by rememberSaveable { mutableStateOf(false) }
    var useAi by rememberSaveable { mutableStateOf(false) }
    var showApkBrowser by rememberSaveable { mutableStateOf(false) }
    var selectedTree by rememberSaveable {
        mutableStateOf(context.contentResolver.persistedUriPermissions
            .lastOrNull { it.isReadPermission }?.uri?.toString())
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            showApkBrowser = false
            onApkPicked(uri, useVirusTotal, useAi)
        }
    }
    val folderPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            runCatching { context.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) }
            selectedTree = uri.toString()
            showApkBrowser = true
        }
    }
    HomeContent(
        recent = recent,
        onPickClick = { showApkBrowser = true },
        onInstalledClick = { onOpenInstalled(useVirusTotal, useAi) },
        useVirusTotal = useVirusTotal,
        onVirusTotalChange = { useVirusTotal = it },
        useAi = useAi,
        onAiChange = { useAi = it },
        onHistoryClick = onOpenHistory,
        onSettingsClick = onOpenSettings,
        onRecentClick = onOpenReport,
    )
    if (showApkBrowser) {
        ApkBrowserDialog(
            treeUri = selectedTree?.let(Uri::parse),
            onChooseFolder = { folderPicker.launch(null) },
            onChooseSingleFile = { picker.launch(APK_MIME_TYPES) },
            onFilePicked = { uri ->
                showApkBrowser = false
                onApkPicked(uri, useVirusTotal, useAi)
            },
            onDismiss = { showApkBrowser = false },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeContent(
    recent: List<AnalysisSummary>,
    onPickClick: () -> Unit,
    onInstalledClick: () -> Unit,
    onHistoryClick: () -> Unit,
    onSettingsClick: () -> Unit,
    onRecentClick: (Long) -> Unit,
    useVirusTotal: Boolean,
    onVirusTotalChange: (Boolean) -> Unit,
    useAi: Boolean,
    onAiChange: (Boolean) -> Unit,
) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        bottomBar = {
            Column {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(Modifier.fillMaxWidth().height(58.dp).background(MaterialTheme.colorScheme.surfaceContainerLow),
                    verticalAlignment = Alignment.CenterVertically) {
                    BottomDestination("ГЛАВНАЯ", onClick = {}, selected = true, modifier = Modifier.weight(1f))
                    BottomDestination("ИСТОРИЯ", onClick = onHistoryClick, modifier = Modifier.weight(1f))
                    BottomDestination("НАСТРОЙКИ", onClick = onSettingsClick, modifier = Modifier.weight(1f))
                }
            }
        },
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                        Box(Modifier.size(28.dp).background(FintechInk.Navy, CutCornerShape(topEnd = 8.dp)), contentAlignment = Alignment.Center) {
                            Text("◈", color = Color.White, style = MaterialTheme.typography.titleSmall)
                        }
                        Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleMedium)
                    }
                },
                actions = {
                    IconButton(onClick = onSettingsClick) {
                        Icon(painterResource(R.drawable.ic_settings), contentDescription = stringResource(R.string.home_settings))
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 21.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            HomeHero(onPickClick)
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                SectionTitle("Другие способы", Modifier.weight(1f))
                TextButton(onClick = onHistoryClick) { Text(stringResource(R.string.home_all_history)) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                QuickAction(R.drawable.ic_apps, "Установленные",
                    "Проверить приложение", onInstalledClick, Modifier.weight(1f))
                QuickAction(R.drawable.ic_history, stringResource(R.string.home_recent),
                    "Предыдущие отчёты", onHistoryClick, Modifier.weight(1f))
            }
            Column(Modifier.padding(horizontal = 2.dp)) {
                SectionTitle(stringResource(R.string.home_sources_title))
                Text(stringResource(R.string.home_sources_hint), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                SourceChoice(stringResource(R.string.home_source_vt), stringResource(R.string.home_source_vt_detail),
                    useVirusTotal, onVirusTotalChange)
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SourceChoice(stringResource(R.string.home_source_ai), stringResource(R.string.home_source_ai_detail),
                    useAi, onAiChange)
            }

            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                SectionTitle(stringResource(if (recent.isEmpty()) R.string.home_how_title else R.string.home_recent), Modifier.weight(1f))
                if (recent.isNotEmpty()) TextButton(onClick = onHistoryClick) { Text(stringResource(R.string.home_all_history)) }
            }
            if (recent.isEmpty()) {
                HowItWorks()
            } else {
                Column {
                    recent.forEachIndexed { i, e ->
                        if (i > 0) HorizontalDivider(Modifier.padding(start = 56.dp), color = MaterialTheme.colorScheme.outlineVariant)
                        RecentRow(e, onClick = { onRecentClick(e.id) })
                    }
                }
            }

            Spacer(Modifier.height(4.dp))
            IconLine(R.drawable.ic_lock, stringResource(R.string.home_privacy))
        }
    }
}

@Composable
private fun HomeHero(onPickClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(top = 12.dp), verticalArrangement = Arrangement.spacedBy(13.dp)) {
        FintechEyebrow("Проверка приложений")
        Text("Проверяйте\nдо установки.", style = MaterialTheme.typography.headlineLarge,
            color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.semantics { heading() })
        Surface(shape = CutCornerShape(topEnd = 18.dp), color = FintechInk.Navy, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(22.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                FintechEyebrow("01 / Локальный анализ", color = Color(0xFFA7BBEC))
                Spacer(Modifier.height(8.dp))
                Text("Разберите APK\nдо запуска", style = MaterialTheme.typography.headlineMedium, color = Color.White)
                Text("Разрешения, подпись, код и сетевые признаки — на вашем устройстве.",
                    style = MaterialTheme.typography.bodySmall, color = Color(0xFFC3CEE4))
                FintechAction(stringResource(R.string.home_pick_apk), onPickClick)
            }
        }
    }
}

@Composable
private fun QuickAction(@DrawableRes icon: Int, title: String, detail: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    Surface(onClick = onClick, modifier = modifier.height(116.dp), shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
        Column(Modifier.padding(15.dp), verticalArrangement = Arrangement.SpaceBetween) {
            IconBubble(icon, tint = MaterialTheme.colorScheme.primary, container = MaterialTheme.colorScheme.primaryContainer, size = 30.dp)
            Column {
                Text(title, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
private fun BottomDestination(label: String, onClick: () -> Unit, modifier: Modifier = Modifier, selected: Boolean = false) {
    Box(modifier.fillMaxSize().clickable(role = Role.Button, onClick = onClick), contentAlignment = Alignment.Center) {
        Text(label, style = MaterialTheme.typography.labelSmall,
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SourceChoice(title: String, detail: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().toggleable(value = checked, role = Role.Checkbox, onValueChange = onChange)
        .padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Checkbox(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun ActionCard(
    @DrawableRes icon: Int,
    title: String,
    body: String,
    container: Color,
    content: Color,
    bubble: Color,
    emphasized: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = if (emphasized) MaterialTheme.shapes.medium else RectangleShape,
        color = container,
        contentColor = content,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column {
            if (!emphasized) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(
                Modifier.padding(horizontal = if (emphasized) 20.dp else 2.dp, vertical = if (emphasized) 22.dp else 16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                IconBubble(icon, tint = content, container = bubble, size = if (emphasized) 46.dp else 38.dp)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(title, style = if (emphasized) MaterialTheme.typography.titleLarge else MaterialTheme.typography.titleMedium, color = content)
                    Text(body, style = MaterialTheme.typography.bodySmall, color = content.copy(alpha = 0.78f), maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
                Icon(painterResource(R.drawable.ic_chevron_right), contentDescription = null, tint = content.copy(alpha = 0.7f))
            }
            if (!emphasized) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        }
    }
}

@Composable
private fun RecentRow(e: AnalysisSummary, onClick: () -> Unit) {
    val level = RiskLevel.fromOrdinal(e.riskLevelOrdinal)
    val date = remember(e.analyzedAtMs) { SimpleDateFormat("d MMM, HH:mm", Locale.forLanguageTag("ru")).format(Date(e.analyzedAtMs)) }
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        ScoreBadge(level, e.riskScore, size = 40.dp)
        Column(Modifier.weight(1f)) {
            Text(e.appLabel ?: e.packageName.ifBlank { e.fileName }, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text("${level.labelRu} · $date", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
        Icon(painterResource(R.drawable.ic_chevron_right), contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Три шага — это действительно последовательность, поэтому с номерами. */
@Composable
private fun HowItWorks() {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        listOf(R.string.home_step1, R.string.home_step2, R.string.home_step3).forEachIndexed { i, res ->
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                Text("${i + 1}".padStart(2, '0'), style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 3.dp))
                Text(stringResource(res), style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f))
            }
            if (i < 2) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun HomePreview() {
    ApkAnalyzerTheme(darkTheme = false) {
        HomeContent(recent = emptyList(), onPickClick = {}, onInstalledClick = {}, onHistoryClick = {}, onSettingsClick = {}, onRecentClick = {},
            useVirusTotal = false, onVirusTotalChange = {}, useAi = false, onAiChange = {})
    }
}
