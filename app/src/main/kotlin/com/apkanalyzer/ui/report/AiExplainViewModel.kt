package com.apkanalyzer.ui.report

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.apkanalyzer.ai.AiFacts
import com.apkanalyzer.ai.AiProfileConfig
import com.apkanalyzer.ai.AiFactsBuilder
import com.apkanalyzer.di.AppContainer
import com.apkanalyzer.report.ReportDocument
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

sealed interface AiUiState {
    data object Idle : AiUiState
    /** Нет профиля или ключа — нужно открыть настройки. */
    data object NeedsSetup : AiUiState
    /** Предпросмотр: ровно эти данные уйдут на [host]. */
    data class Preview(
        val profile: AiProfileConfig,
        val facts: AiFacts,
        val firstTime: Boolean,
        /** Только локальная привязка согласия, в facts и сетевой запрос не попадает. */
        val reportSha256: String,
        val reportGeneratedAtMs: Long,
    ) : AiUiState
    data class Running(val providerName: String) : AiUiState
    data class Failed(val message: String) : AiUiState
}

/**
 * Получение AI-объяснения для отчёта. Ничего не отправляется без явного согласия: при первом запросе
 * (и всегда, если включён предпросмотр) пользователь видит точный JSON и адрес назначения.
 */
class AiExplainViewModel(private val workflow: AiWorkflow) : ViewModel() {
    constructor(c: AppContainer) : this(AppAiWorkflow(c))

    private val _state = MutableStateFlow<AiUiState>(AiUiState.Idle)
    val state: StateFlow<AiUiState> = _state.asStateFlow()

    /** Обновлённый документ с AI-объяснением (экран заменяет им текущий). */
    private val _updated = MutableStateFlow<ReportDocument?>(null)
    val updated: StateFlow<ReportDocument?> = _updated.asStateFlow()

    private var job: Job? = null
    private var historyId: Long? = null

    fun request(doc: ReportDocument, historyId: Long?) {
        if (job?.isActive == true) return
        this.historyId = historyId
        job = viewModelScope.launch {
            try {
                val s = workflow.settings()
                currentCoroutineContext().ensureActive()
                val profile = s.activeProfile
                if (profile == null || profile.modelId.isNullOrBlank() || !workflow.hasKey(profile)) {
                    _state.value = AiUiState.NeedsSetup
                    return@launch
                }
                val facts = AiFactsBuilder.build(doc, s.privacy)
                if (!s.aiConsentGiven || s.alwaysPreview) {
                    _state.value = AiUiState.Preview(profile, facts, firstTime = !s.aiConsentGiven,
                        reportSha256 = doc.file.sha256, reportGeneratedAtMs = doc.generatedAtMs)
                } else {
                    send(doc, profile, facts)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                _state.value = AiUiState.Failed(e.message ?: e.javaClass.simpleName)
            }
        }
    }

    fun confirm(doc: ReportDocument, preview: AiUiState.Preview, dontPreviewAgain: Boolean) {
        if (job?.isActive == true) return
        if (_state.value != preview || preview.reportSha256 != doc.file.sha256 ||
            preview.reportGeneratedAtMs != doc.generatedAtMs) return
        job = viewModelScope.launch {
            try {
                workflow.consent(dontPreviewAgain)
                currentCoroutineContext().ensureActive()
                send(doc, preview.profile, preview.facts)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                _state.value = AiUiState.Failed(e.message ?: e.javaClass.simpleName)
            }
        }
    }

    fun dismiss() {
        _state.value = AiUiState.Idle
    }

    fun cancel() {
        job?.cancel()
        _state.value = AiUiState.Idle
    }

    private suspend fun send(doc: ReportDocument, profile: AiProfileConfig, facts: AiFacts) {
        _state.value = AiUiState.Running(profile.providerType.displayName)
        try {
            val ai = workflow.explain(profile, facts)
            currentCoroutineContext().ensureActive()
            if (ai.isEmpty) {
                _state.value = AiUiState.Failed(ai.errors.values.firstOrNull() ?: "Модель не вернула пригодного ответа")
                return
            }
            val newDoc = workflow.save(historyId, doc, ai)
            currentCoroutineContext().ensureActive()
            _updated.value = newDoc
            _state.value = if (ai.errors.isEmpty()) AiUiState.Idle else AiUiState.Failed("Часть запросов не удалась: " + ai.errors.values.first())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            _state.value = AiUiState.Failed(e.message ?: e.javaClass.simpleName)
        }
    }

    companion object {
        fun factory(c: AppContainer): ViewModelProvider.Factory = viewModelFactory { initializer { AiExplainViewModel(c) } }
    }
}
