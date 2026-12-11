package com.apkanalyzer.ui.home

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import com.apkanalyzer.R
import com.apkanalyzer.ui.components.ApkGlyph
import com.apkanalyzer.ui.components.FintechAction
import com.apkanalyzer.ui.components.FintechEyebrow
import com.apkanalyzer.ui.components.FintechOutlineAction
import com.apkanalyzer.ui.components.FolderGlyph
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

private data class SafFolder(val id: String, val name: String)

private data class SafEntry(val id: String, val name: String, val mime: String, val sizeBytes: Long?) {
    val isFolder: Boolean get() = mime == DocumentsContract.Document.MIME_TYPE_DIR
}

private sealed interface FolderContents {
    data object Loading : FolderContents
    data class Ready(val entries: List<SafEntry>) : FolderContents
    data class Error(val message: String) : FolderContents
}

/** A visual SAF browser. Access stays scoped to a user-selected document tree. */
@Composable
fun ApkBrowserDialog(
    treeUri: Uri?,
    onChooseFolder: () -> Unit,
    onChooseSingleFile: () -> Unit,
    onFilePicked: (Uri) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val rootId = remember(treeUri) { treeUri?.let { runCatching { DocumentsContract.getTreeDocumentId(it) }.getOrNull() } }
    val rootName = rootId?.substringAfterLast('/')?.substringAfterLast(':')?.ifBlank { "Выбранная папка" } ?: "Выбранная папка"
    val folders = remember(treeUri) { mutableStateListOf<SafFolder>().apply { rootId?.let { add(SafFolder(it, rootName)) } } }
    val currentId = folders.lastOrNull()?.id
    val contents by produceState<FolderContents>(FolderContents.Loading, treeUri, currentId) {
        value = if (treeUri == null || currentId == null) FolderContents.Ready(emptyList())
        else withContext(Dispatchers.IO) {
            runCatching { FolderContents.Ready(readFolder(context.contentResolver, treeUri, currentId)) }
                .getOrElse { FolderContents.Error(it.message ?: "Не удалось прочитать папку") }
        }
    }
    var search by rememberSaveable(treeUri) { mutableStateOf("") }
    var bySize by rememberSaveable(treeUri) { mutableStateOf(false) }
    val back = {
        if (folders.size > 1) {
            folders.removeAt(folders.lastIndex)
            search = ""
        } else onDismiss()
    }
    BackHandler(onBack = back)
    Dialog(onDismissRequest = back, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        val view = LocalView.current
        val windowColor = MaterialTheme.colorScheme.background
        SideEffect {
            (view.parent as? DialogWindowProvider)?.window?.let { window ->
                WindowCompat.getInsetsController(window, view).apply {
                    isAppearanceLightStatusBars = windowColor.luminance() > 0.5f
                    isAppearanceLightNavigationBars = windowColor.luminance() > 0.5f
                }
            }
        }
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Scaffold(modifier = Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding(), topBar = {
                Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 21.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Surface(onClick = back, shape = CutCornerShape(topEnd = 8.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
                        Box(Modifier.size(42.dp), contentAlignment = Alignment.Center) {
                            Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = "Назад",
                                modifier = Modifier.size(20.dp))
                        }
                    }
                    Text("◈", color = MaterialTheme.colorScheme.primary,
                        style = MaterialTheme.typography.titleMedium)
                    Text("Выбор APK", style = MaterialTheme.typography.titleMedium)
                }
            }) { padding ->
                Column(Modifier.fillMaxSize().padding(padding)) {
                    Column(Modifier.padding(horizontal = 21.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        FintechEyebrow("Файлы / безопасный доступ", Modifier.padding(top = 8.dp))
                        Text(if (treeUri == null) "Выберите\nфайл или папку" else "Файлы для\nпроверки",
                            style = MaterialTheme.typography.headlineLarge)
                        Text(if (treeUri == null) "Доступ к файлам предоставляется через Android"
                            else folders.joinToString(" / ") { it.name },
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                        if (treeUri == null) {
                            FolderGlyph("A", size = 56.dp)
                            Text("Откройте папку, чтобы просматривать APK в интерфейсе приложения. Можно также выбрать отдельный файл в системном проводнике.",
                                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            FintechAction("Открыть папку", onChooseFolder)
                            FintechOutlineAction("Выбрать один APK", onChooseSingleFile)
                        } else {
                            Row(Modifier.fillMaxWidth().heightIn(min = 50.dp)
                                .border(1.dp, MaterialTheme.colorScheme.outlineVariant,
                                    CutCornerShape(topEnd = 8.dp))
                                .padding(horizontal = 15.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                Icon(painterResource(R.drawable.ic_search), contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(19.dp))
                                BasicTextField(search, { search = it }, singleLine = true,
                                    textStyle = MaterialTheme.typography.bodyMedium.copy(
                                        color = MaterialTheme.colorScheme.onSurface),
                                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                                    modifier = Modifier.weight(1f),
                                    decorationBox = { inner ->
                                        Box {
                                            if (search.isEmpty()) Text("Поиск по названию APK",
                                                style = MaterialTheme.typography.bodyMedium,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            inner()
                                        }
                                    })
                            }
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(18.dp)) {
                                BrowserSortTab("По имени", !bySize, { bySize = false }, Modifier.weight(1f))
                                BrowserSortTab("По размеру", bySize, { bySize = true }, Modifier.weight(1f))
                            }
                        }
                    }
                    if (treeUri != null) {
                        when (val state = contents) {
                            FolderContents.Loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator()
                            }
                            is FolderContents.Error -> Column(Modifier.padding(21.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                Text(state.message, color = MaterialTheme.colorScheme.error)
                                FintechOutlineAction("Выбрать один APK", onChooseSingleFile)
                                FintechOutlineAction("Другая папка", onChooseFolder)
                            }
                            is FolderContents.Ready -> {
                                val filtered = state.entries.filter { it.name.contains(search, ignoreCase = true) }
                                val ordered = if (bySize) filtered.sortedWith(compareBy<SafEntry> { !it.isFolder }
                                    .thenByDescending { it.sizeBytes ?: 0L }.thenBy { it.name.lowercase(Locale.ROOT) })
                                else filtered.sortedWith(compareBy<SafEntry> { !it.isFolder }.thenBy { it.name.lowercase(Locale.ROOT) })
                                if (ordered.isEmpty()) Column(Modifier.fillMaxSize().padding(21.dp),
                                    verticalArrangement = Arrangement.spacedBy(14.dp)) {
                                    Text(if (search.isBlank()) "В этой папке нет APK" else "Совпадений нет",
                                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    FintechOutlineAction("Выбрать один APK", onChooseSingleFile)
                                    FintechOutlineAction("Другая папка", onChooseFolder)
                                } else LazyColumn(contentPadding = PaddingValues(horizontal = 21.dp, vertical = 7.dp)) {
                                    item {
                                        Row(Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 5.dp),
                                            horizontalArrangement = Arrangement.SpaceBetween) {
                                            Text(if (folders.size == 1) "Наборы проверки" else "Файлы для анализа",
                                                style = MaterialTheme.typography.titleMedium)
                                            Text("${ordered.size}", color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                style = MaterialTheme.typography.labelMedium)
                                        }
                                    }
                                    items(ordered, key = { it.id }) { entry ->
                                        Row(
                                            Modifier.fillMaxWidth().clickable {
                                                if (entry.isFolder) {
                                                    folders.add(SafFolder(entry.id, entry.name))
                                                    search = ""
                                                } else onFilePicked(DocumentsContract.buildDocumentUriUsingTree(treeUri, entry.id))
                                            }.padding(vertical = 13.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                                        ) {
                                            if (entry.isFolder) FolderGlyph(entry.name, size = 42.dp) else ApkGlyph(size = 42.dp)
                                            Column(Modifier.weight(1f)) {
                                                Text(entry.name, style = MaterialTheme.typography.titleSmall,
                                                    maxLines = 2, overflow = TextOverflow.Ellipsis)
                                                Text(if (entry.isFolder) "Папка" else "APK · ${entry.sizeBytes?.let(::humanSize) ?: "Размер неизвестен"}",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            }
                                            Text("↗", color = MaterialTheme.colorScheme.primary)
                                        }
                                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                    }
                                    item {
                                        Column(Modifier.padding(vertical = 18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                            FintechOutlineAction("Выбрать один APK", onChooseSingleFile)
                                            FintechOutlineAction("Другая папка", onChooseFolder)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BrowserSortTab(label: String, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val ink = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
    Column(modifier.clickable(onClick = onClick).heightIn(min = 45.dp),
        verticalArrangement = Arrangement.Bottom) {
        Text(label, color = ink, style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 10.dp))
        HorizontalDivider(thickness = if (selected) 2.dp else 1.dp,
            color = if (selected) ink else MaterialTheme.colorScheme.outlineVariant)
    }
}

private fun readFolder(resolver: ContentResolver, tree: Uri, folderId: String): List<SafEntry> {
    val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, folderId)
    val columns = arrayOf(
        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
        DocumentsContract.Document.COLUMN_SIZE,
    )
    return resolver.query(children, columns, null, null, null)?.use { cursor ->
        val id = cursor.getColumnIndexOrThrow(columns[0])
        val name = cursor.getColumnIndexOrThrow(columns[1])
        val mime = cursor.getColumnIndexOrThrow(columns[2])
        val size = cursor.getColumnIndexOrThrow(columns[3])
        buildList {
            while (cursor.moveToNext()) {
                val entry = SafEntry(cursor.getString(id), cursor.getString(name) ?: "Без названия",
                    cursor.getString(mime) ?: "", if (cursor.isNull(size)) null else cursor.getLong(size).takeIf { it > 0L })
                if (entry.isFolder || entry.name.endsWith(".apk", ignoreCase = true)) add(entry)
            }
        }
    } ?: emptyList()
}

private fun humanSize(bytes: Long): String = when {
    bytes >= 1024L * 1024 -> "%.1f МБ".format(Locale.forLanguageTag("ru"), bytes / 1048576.0)
    bytes >= 1024L -> "%.1f КБ".format(Locale.forLanguageTag("ru"), bytes / 1024.0)
    else -> "$bytes Б"
}
