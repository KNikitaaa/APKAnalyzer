package com.apkanalyzer.ui.report

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.apkanalyzer.R
import com.apkanalyzer.ui.components.IconBubble
import com.apkanalyzer.ui.components.SectionTitle
import com.apkanalyzer.ui.components.AppCard
import com.apkanalyzer.ui.components.FintechAction
import com.apkanalyzer.ui.components.FintechOutlineAction
import com.apkanalyzer.ui.components.FintechEyebrow
import com.apkanalyzer.data.reputation.ReputationService
import com.apkanalyzer.di.AppContainer
import com.apkanalyzer.report.ReportDocument
import com.apkanalyzer.reputation.HashReputation
import com.apkanalyzer.reputation.ReputationException
import com.apkanalyzer.reputation.ReputationVerdict
import com.apkanalyzer.report.ReputationRiskFusion
import com.apkanalyzer.ui.theme.RiskColors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed interface ReputationUiState {
    data object Idle : ReputationUiState
    data object NeedsKey : ReputationUiState
    /** Подтверждение: ровно этот хеш уйдёт в сервис. */
    data class Confirm(val sha256: String) : ReputationUiState
    data object Running : ReputationUiState
    data class Failed(val message: String) : ReputationUiState
}

class ReputationViewModel(
    private val hasKey: () -> Boolean,
    private val lookup: suspend (String) -> HashReputation,
    private val save: suspend (Long?, ReportDocument, HashReputation) -> ReportDocument,
) : ViewModel() {
    constructor(c: AppContainer) : this(c.reputation::hasKey, c.reputation::lookup,
        { id, doc, rep -> c.history.transform(id, doc) { ReputationRiskFusion.apply(it, rep) } })
    private val _state = MutableStateFlow<ReputationUiState>(ReputationUiState.Idle)
    val state: StateFlow<ReputationUiState> = _state.asStateFlow()

    private val _updated = MutableStateFlow<ReportDocument?>(null)
    val updated: StateFlow<ReportDocument?> = _updated.asStateFlow()

    fun request(doc: ReportDocument) {
        if (_state.value == ReputationUiState.Running) return
        _state.value = if (!hasKey()) ReputationUiState.NeedsKey else ReputationUiState.Confirm(doc.file.sha256)
    }

    fun confirm(doc: ReportDocument, historyId: Long?) {
        val consent = _state.value as? ReputationUiState.Confirm ?: return
        if (consent.sha256 != doc.file.sha256) return
        _state.value = ReputationUiState.Running
        viewModelScope.launch {
            try {
                val rep = lookup(doc.file.sha256)
                val newDoc = save(historyId, doc, rep)
                _updated.value = newDoc
                _state.value = ReputationUiState.Idle
            } catch (e: CancellationException) {
                _state.value = ReputationUiState.Idle
                throw e
            } catch (e: ReputationException) {
                _state.value = ReputationUiState.Failed(e.message ?: "Ошибка сервиса")
            } catch (e: Exception) {
                _state.value = ReputationUiState.Failed(e.message ?: e.javaClass.simpleName)
            }
        }
    }

    fun dismiss() {
        _state.value = ReputationUiState.Idle
    }

    companion object {
        fun factory(c: AppContainer): ViewModelProvider.Factory = viewModelFactory { initializer { ReputationViewModel(c) } }
    }
}

@Composable
fun ReputationCard(
    doc: ReportDocument,
    state: ReputationUiState,
    onRequest: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    val context = LocalContext.current
    AppCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            FintechEyebrow("Дополнительный источник / VirusTotal")
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                IconBubble(R.drawable.ic_globe, tint = MaterialTheme.colorScheme.onSecondaryContainer, container = MaterialTheme.colorScheme.secondaryContainer, size = 36.dp)
                SectionTitle(stringResource(R.string.reputation_title))
            }
            androidx.compose.material3.HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            doc.reputation?.let { rep -> ReputationResult(doc, rep) } ?: Text(
                stringResource(R.string.reputation_intro),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            when (state) {
                ReputationUiState.Running -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                    Text(stringResource(R.string.reputation_running))
                }
                ReputationUiState.NeedsKey -> {
                    Text(stringResource(R.string.reputation_needs_key), style = MaterialTheme.typography.bodyMedium)
                    FintechOutlineAction(stringResource(R.string.reputation_open_settings), onOpenSettings)
                }
                is ReputationUiState.Failed -> Text(state.message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                else -> {}
            }
            if (state != ReputationUiState.Running && state != ReputationUiState.NeedsKey) {
                FintechAction(stringResource(if (doc.reputation == null) R.string.reputation_check else R.string.reputation_recheck), onRequest)
            }
            doc.reputation?.link?.takeIf { ReputationService.isSafeLink(it) }?.let { link ->
                TextButton(onClick = {
                    runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                }) { Text(stringResource(R.string.reputation_open_link)) }
            }
        }
    }
}

@Composable
private fun ReputationResult(doc: ReportDocument, rep: HashReputation) {
    val color = when (rep.verdict) {
        ReputationVerdict.MALICIOUS -> RiskColors.High
        ReputationVerdict.SUSPICIOUS -> RiskColors.Attention
        ReputationVerdict.CLEAN -> RiskColors.Low
        ReputationVerdict.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Text(rep.verdict.labelRu, style = MaterialTheme.typography.titleSmall, color = color)
    if (rep.verdict != ReputationVerdict.UNKNOWN) {
        Text(
            stringResource(R.string.reputation_counts, rep.malicious, rep.suspicious, rep.engines),
            style = MaterialTheme.typography.bodyMedium,
        )
    } else {
        Text(stringResource(R.string.reputation_unknown_hint), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    rep.threatLabel?.let { Text(stringResource(R.string.reputation_threat, it), style = MaterialTheme.typography.bodyMedium) }
    val fmt = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.forLanguageTag("ru"))
    Text(
        stringResource(R.string.reputation_meta, rep.provider, fmt.format(Date(rep.checkedAtMs))) +
            (rep.lastAnalysisMs?.let { " · " + stringResource(R.string.reputation_last_scan, fmt.format(Date(it))) } ?: ""),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    val local = doc.localRisk ?: doc.risk
    Text(stringResource(R.string.reputation_separate, local.labelRu, local.score), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
fun ReputationConsentDialog(sha256: String, onSend: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = MaterialTheme.shapes.extraLarge,
        title = { Text(stringResource(R.string.reputation_consent_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.reputation_consent_body, ReputationService.HOST))
                Text(sha256, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = { TextButton(onClick = onSend) { Text(stringResource(R.string.reputation_consent_send)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.report_cancel)) } },
    )
}
