# Образцы для проверки

Для сборки и запуска приложения образцы не требуются. Небольшой набор из 49 APK хранится
обычными файлами Git и доступен сразу после клонирования, без Git LFS и загрузки больших приложений.
Это 33 инертных сценария подозрительного поведения, 12 обычных контрпримеров и 4 повреждённых файла.
Файлы предназначены для статического разбора, не для установки.

| Набор | Файлов APK | Хранение |
|---|---:|---|
| `eval/malicious/` | 33 | Обычный Git |
| `eval/benign-synthetic/` | 12 | Обычный Git |
| `eval/malformed/` | 4 | Обычный Git |
| `eval/benign/` | 22 | Git LFS, дополнительный набор |
| `holdout/benign/` | 19 | Git LFS, дополнительный набор |
| `research/real-malware-8.zip` | 8 внутри архива | Git LFS, отдельный исследовательский набор |

Всего с дополнительными наборами — 98 APK. APK YouTube и 7 старых демонстрационных файлов удалены.
Установленный YouTube можно проверить непосредственно из списка приложений анализатора.

## Обычная проверка

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Test-SampleCorpus.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Copy-SamplesToEmulator.ps1
```

Проверяются и копируются только 49 небольших APK. Размеры и SHA-256 — в [manifest.json](manifest.json).
Дополнительные файлы по умолчанию исключены в `.lfsconfig` и не должны блокировать эту проверку.

## Дополнительные наборы

Установите Git LFS. Для 41 реального приложения:

```powershell
git lfs install
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Copy-SamplesToEmulator.ps1 -IncludeBenign
```

Для 8 настоящих исторических malware APK нужен также 7-Zip:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/Copy-SamplesToEmulator.ps1 -IncludeResearch
```

Флаги можно объединить. Скрипт явно загружает выбранный набор, проверяет SHA-256 и обновляет индекс Android.
Простой `git lfs pull` не скачивает исключённые наборы. Для ручной загрузки используйте
`git lfs pull --include="samples/eval/benign/**,samples/holdout/benign/**,samples/research/**" --exclude=""`.

Проверка выбранных данных: `Test-SampleCorpus.ps1 -Set Benign`, `-Set Research` или `-Set All`.
Архив AES ZIP имеет пароль `infected`; оригинальные хеши и происхождение — в
[research/provenance.json](research/provenance.json). Реальные malware не обезврежены;
они предназначены только для статического анализа в исследовательском эмуляторе и не должны устанавливаться.

41 приложение — калибровочный набор. Первоначальный независимый результат 19 приложений сохранён
в [исходном отчёте](../docs/quality/holdout-first-2026-11-28.md). После настройки правил повторный результат
не считается новым независимым замером. Права и лицензии на реальные приложения принадлежат их авторам.

Полная инструкция: [запуск на Windows с нуля](../docs/START_FROM_ZERO_WINDOWS.md).
