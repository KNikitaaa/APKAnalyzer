package com.apkanalyzer.ui.history

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.HorizontalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.apkanalyzer.ApkAnalyzerApp
import com.apkanalyzer.R
import com.apkanalyzer.ui.components.ScoreBadge
import com.apkanalyzer.data.local.database.entity.AnalysisSummary
import com.apkanalyzer.domain.model.RiskLevel
import com.apkanalyzer.ui.analysis.MessageContent
import com.apkanalyzer.ui.analysis.color
import com.apkanalyzer.ui.report.ReportContent
import com.apkanalyzer.ui.theme.RiskColors
import com.apkanalyzer.ui.components.FintechEyebrow
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryRoute(onBack: () -> Unit, onOpen: (Long) -> Unit) {
    val app = LocalContext.current.applicationContext as ApkAnalyzerApp
    val vm: HistoryViewModel = viewModel(factory = HistoryViewModel.factory(app.container))
    val items by vm.items.collectAsStateWithLifecycle()
    var confirmClear by rememberSaveable { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.history_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = stringResource(R.string.analysis_back))
                    }
                },
                actions = {
                    if (!items.isNullOrEmpty()) {
                        TextButton(onClick = { confirmClear = true }) { Text(stringResource(R.string.history_clear)) }
                    }
                },
            )
        },
    ) { padding ->
        HistoryListContent(items, onOpen, vm::delete, Modifier.padding(padding))
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            shape = MaterialTheme.shapes.extraLarge,
            title = { Text(stringResource(R.string.history_clear_title)) },
            text = { Text(stringResource(R.string.history_clear_text)) },
            confirmButton = {
                TextButton(onClick = { confirmClear = false; vm.clear() }) { Text(stringResource(R.string.history_clear), color = RiskColors.High) }
            },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text(stringResource(R.string.report_cancel)) } },
        )
    }
}

@Composable
internal fun HistoryListContent(
    entries: List<AnalysisSummary>?,
    onOpen: (Long) -> Unit,
    onDelete: (Long) -> Unit,
    modifier: Modifier = Modifier,
) {
    var text by rememberSaveable { mutableStateOf("") }
    var riskOrdinal by rememberSaveable { mutableStateOf<Int?>(null) }
    Box(modifier.fillMaxSize()) {
        when {
            entries == null -> CircularProgressIndicator(Modifier.align(Alignment.Center))
            entries.isEmpty() -> Text(stringResource(R.string.history_empty), style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.align(Alignment.Center).padding(32.dp))
            else -> {
                val visible = remember(entries, text, riskOrdinal) { HistoryQuery(text, riskOrdinal).select(entries) }
                Column(Modifier.fillMaxSize()) {
                    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        FintechEyebrow("Предыдущие проверки", Modifier.padding(top = 12.dp))
                        Text(stringResource(R.string.history_title), style = MaterialTheme.typography.headlineLarge)
                        OutlinedTextField(value = text, onValueChange = { text = it }, singleLine = true,
                            placeholder = { Text(stringResource(R.string.history_search)) },
                            leadingIcon = { Icon(painterResource(R.drawable.ic_search), contentDescription = null) },
                            shape = MaterialTheme.shapes.medium, modifier = Modifier.fillMaxWidth())
                        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(selected = riskOrdinal == null, onClick = { riskOrdinal = null }, shape = MaterialTheme.shapes.small,
                                label = { Text(stringResource(R.string.history_all_risks)) })
                            RiskLevel.all().forEach { risk ->
                                FilterChip(selected = riskOrdinal == risk.ordinal, onClick = { riskOrdinal = risk.ordinal }, shape = MaterialTheme.shapes.small, modifier = Modifier.testTag("history-risk-${risk.ordinal}"),
                                    label = { Text(risk.labelRu) })
                            }
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text(stringResource(R.string.history_result_count, visible.size, entries.size),
                                style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            if (text.isNotBlank() || riskOrdinal != null) TextButton(onClick = { text = ""; riskOrdinal = null }) {
                                Text(stringResource(R.string.history_reset_filters))
                            }
                        }
                    }
                    if (visible.isEmpty()) Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                        Text(stringResource(R.string.history_no_matches), modifier = Modifier.padding(32.dp),
                            style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    } else LazyColumn(contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        items(visible, key = { it.id }) { item ->
                            HistoryRow(item, onOpen = { onOpen(item.id) }, onDelete = { onDelete(item.id) })
                            HorizontalDivider(Modifier.padding(start = 76.dp), color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HistoryRow(e: AnalysisSummary, onOpen: () -> Unit, onDelete: () -> Unit) {
    val level = RiskLevel.fromOrdinal(e.riskLevelOrdinal)
    val date = remember(e.analyzedAtMs) { SimpleDateFormat("d MMM yyyy, HH:mm", Locale.forLanguageTag("ru")).format(Date(e.analyzedAtMs)) }
    Surface(
        onClick = onOpen,
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surface,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(start = 16.dp, top = 12.dp, bottom = 12.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            ScoreBadge(level, e.riskScore)
            Column(Modifier.weight(1f).semantics(mergeDescendants = true) {}, verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    e.appLabel ?: e.packageName.ifBlank { e.fileName },
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(level.labelRu, style = MaterialTheme.typography.bodyMedium, color = level.color())
                Text(
                    date,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                val detail = if (e.appLabel != null && e.packageName.isNotBlank()) e.packageName else e.fileName
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            IconButton(onClick = onDelete) {
                Icon(painterResource(R.drawable.ic_delete), contentDescription = stringResource(R.string.history_delete_item), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SavedReportRoute(onBack: () -> Unit, onOpenSettings: () -> Unit) {
    val app = LocalContext.current.applicationContext as ApkAnalyzerApp
    val vm: SavedReportViewModel = viewModel(factory = SavedReportViewModel.factory(app.container))
    val state by vm.state.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.history_report_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = stringResource(R.string.analysis_back))
                    }
                },
                actions = {
                    if (state is SavedReportState.Loaded) {
                        IconButton(onClick = { vm.delete(onBack) }) {
                            Icon(painterResource(R.drawable.ic_delete), contentDescription = stringResource(R.string.history_delete_item))
                        }
                    }
                },
            )
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
            when (val s = state) {
                SavedReportState.Loading -> CircularProgressIndicator(Modifier.align(Alignment.Center))
                SavedReportState.Missing -> MessageContent(
                    title = stringResource(R.string.history_missing),
                    message = null,
                    primary = stringResource(R.string.analysis_back) to onBack,
                )
                is SavedReportState.Loaded -> ReportContent(
                    doc = s.doc,
                    sourceUri = null,
                    onMessage = { msg -> scope.launch { snackbar.showSnackbar(msg) } },
                    historyId = vm.reportId,
                    onDocChanged = vm::replaceDoc,
                    onOpenSettings = onOpenSettings,
                )
            }
        }
    }
}
