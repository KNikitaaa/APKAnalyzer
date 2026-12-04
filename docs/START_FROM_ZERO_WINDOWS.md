# Запуск на пустом ноутбуке Windows — 4 декабря 2026

Инструкция для Windows 11 x64. На другом компьютере не нужны старые настройки, ключ подписи,
Python, Docker, Node.js или отдельно установленный Gradle/Kotlin, чтобы собрать и запустить приложение.
Интернет нужен для первой загрузки инструментов и зависимостей. AI и VirusTotal необязательны.

## 1. Подготовить ноутбук

Для Android Studio вместе с эмулятором рассчитывайте минимум на 16 ГБ RAM; удобнее 32 ГБ,
SSD и 30–40 ГБ свободного места для SDK, сборки, образа Android и образцов.
Текущие требования: [официальная инструкция Android](https://developer.android.com/studio/install).

Для эмулятора включите Intel VT-x / AMD-V (SVM) в BIOS/UEFI. В Windows найдите
«Включение или отключение компонентов Windows», включите **Windows Hypervisor Platform**
(«Платформа низкоуровневой оболочки Windows») и перезагрузите ноутбук.
[Официальная настройка ускорения](https://developer.android.com/studio/run/emulator-acceleration).
Вместо эмулятора можно использовать собственный Android-телефон с USB debugging для обычных APK;
исследовательский набор настоящего malware на личный телефон не переносите.

## 2. Установить три инструмента

1. [Git for Windows](https://git-scm.com/download/win): обычная установка, Git доступен из терминала.
2. [Git LFS](https://git-lfs.com/): нужен для APK и исследовательского архива, около 1,7 ГБ.
   Если уже установлен вместе с Git, повторная установка не нужна.
3. [Android Studio](https://developer.android.com/studio): актуальная стабильная версия с поддержкой
   **Android Gradle Plugin 9.4**, например Quail 4 / Rabbit 1 или новее с такой совместимостью.
   Проверка версии: [таблица совместимости](https://developer.android.com/build/releases/about-agp).

После установки откройте **новый PowerShell**, проверьте:

```powershell
git --version
git lfs version
git lfs install
```

Для просмотра и распаковки архива настоящих malware дополнительно нужен [7-Zip](https://www.7-zip.org/)
с обычным путём установки `C:\Program Files\7-Zip`. Для запуска анализатора он не нужен.

## 3. Скачать проект вместе с образцами

Используйте путь без кириллицы, например `C:\Projects\APKAnalyzer`.
Android Gradle Plugin на Windows отклоняет проект в папке вроде `C:\Users\Никита\source\APKAnalyzer`.
Переименовывать учётную запись Windows не нужно.

```powershell
New-Item -ItemType Directory -Force -Path 'C:\Projects' | Out-Null
Set-Location 'C:\Projects'
git clone https://github.com/KNikitaaa/APKAnalyzer.git
Set-Location APKAnalyzer
git lfs pull
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-SampleCorpus.ps1
```

Последняя команда проверяет размер и SHA-256 каждого опубликованного файла образцов.
Ожидаемый результат: `Verified 99 corpus files by size and SHA-256.` Это 98 APK и один архив с ещё 8 APK.
Не используйте **Download ZIP** вместо `git clone`: ZIP может содержать только указатели LFS.
Если APK весит примерно 130 байт и содержит `version https://git-lfs.github.com/spec/v1`,
это указатель: установите Git LFS и выполните `git lfs pull`.
GitHub LFS имеет квоту хранения/трафика владельца; при ошибке квоты не отключайте LFS.
[Ограничения и квоты](https://docs.github.com/en/billing/concepts/product-billing/git-lfs).

## 4. Первый запуск Android Studio

1. Запустите Studio, выберите стандартную установку SDK, примите лицензии и дождитесь скачивания.
2. Нажмите **Open** и выберите `C:\Projects\APKAnalyzer` — корень с `settings.gradle.kts`.
3. Дождитесь **Gradle Sync**. Доступ к сети должен быть разрешён, Gradle Offline Mode выключен.
4. В **Tools → SDK Manager** установите:
   - SDK Platform **Android API 37** (идентификатор пакета `platforms;android-37.0`);
   - Android SDK **Build-Tools 36.0.0** (Show Package Details);
   - Android SDK **Platform-Tools**, **Command-line Tools (latest)** и **Android Emulator**;
   - для эмулятора — образ **Android 16 / API 36 или 36.1, Google APIs, x86_64**.
   Платформа компиляции API 37 и версия Android в эмуляторе могут отличаться.
5. **Settings → Build, Execution, Deployment → Build Tools → Gradle → Gradle JDK**:
   выберите **Embedded JDK / jbr** из Studio (JDK 21 подходит; проекту нужен JDK 17+).
   Gradle **9.6.0** берётся из wrapper проекта; отдельно скачивать его не надо.
6. Нажмите **File → Sync Project with Gradle Files**. Предлагаемое обновление AGP не требуется.

Studio создаст локальный `local.properties` с путём SDK. Его не нужно скачивать с другого компьютера.
Если сборка из терминала пишет `SDK location not found`, сначала откройте проект и SDK Manager в Studio.

## 5. Создать и увидеть эмулятор

1. **Tools → Device Manager → + / Create Virtual Device** → **Pixel 7**.
2. Выберите установленный Android 16 Google APIs x86_64 → Finish.
3. Нажмите ▶ возле Pixel 7 и дождитесь домашнего экрана Android.
4. Экран находится в **View → Tool Windows → Running Devices** либо в отдельном окне **Android Emulator**.
   Для отдельного окна отключите **Settings → Tools → Emulator → Launch in the Running Devices tool window**.
5. В верхней панели Studio выберите конфигурацию **app** и устройство **Pixel 7**, нажмите зелёную **Run ▶**.

Приложение соберётся, установится и откроется. Для запуска не нужны ключи DeepSeek/VT.
Не используйте `-no-window`, если хотите видеть телефон.

## 6. Проверить сборку и тесты

Откройте Terminal в Studio. Если `JAVA_HOME` не настроен, укажите встроенный JDK только для этого терминала:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Android\Android Studio\jbr'
& "$env:JAVA_HOME\bin\java.exe" -version
.\gradlew.bat :core:test :app:testDebugUnitTest :app:assembleDebug :app:assembleRelease :app:lintDebug
```

Если Studio установлена в другую папку, замените путь. Первый запуск делайте без `--offline`:
зависимости ещё должны скачаться. Debug APK: `app\build\outputs\apk\debug\app-debug.apk`.
Release-сборка не подписана производственным ключом; для локальной проверки используйте debug / Run.
При успешном завершении Gradle выводит `BUILD SUCCESSFUL`.

При загруженном эмуляторе отдельно, после сборки:

```powershell
.\gradlew.bat :app:connectedDebugAndroidTest -Pandroid.injected.androidTest.leaveApksInstalledAfterRun=true
```

Не нажимайте Run и не устанавливайте другие сборки во время device-тестов.
Зафиксированный gate 0.9.2: 222 core + 2 app JVM + 23 Android-теста без ошибок.

## 7. Скопировать образцы и проверить приложение

При запущенном Pixel 7 из корня проекта:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Copy-SamplesToEmulator.ps1
```

Скрипт копирует 98 отдельных APK и обновляет индекс Android, ничего не устанавливая.
В APKAnalyzer: **Выбрать APK → Загрузки / Downloads → APKAnalyzer-samples**.
Если диалог показывает старую папку или пустой список, закройте его и откройте снова.
Папки: 01/02 — 41 реальное curated benign приложение; 03 — 33 инертных attack-like варианта;
04 — 12 benign контрпримеров; 05 — 4 повреждённых файла; 06 — официальный YouTube;
08 — 7 прежних синтетических файлов. Синтетику тоже выбирайте для анализа, не для установки.

Для другого SDK/эмулятора передайте `-SdkPath 'D:\Android\Sdk' -Device emulator-5556`.
ID показывает `& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" devices`.

### Настоящие вредоносные образцы — отдельный шаг

Все 8 APK опубликованы внутри **`samples/research/real-malware-8.zip`**, AES ZIP, пароль **`infected`**.
Исходные хеши и происхождение — `samples/research/provenance.json`.
Архив не распаковывается при клонировании. Для осознанной проверки статического анализатора
на отдельном исследовательском эмуляторе, после установки 7-Zip:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Copy-SamplesToEmulator.ps1 -IncludeResearch
```

Добавится папка **07-REAL-MALWARE-DO-NOT-INSTALL**, итого 106 APK.
Скрипт проверяет SHA-256, копирует файлы, затем убирает временную распаковку. Он не устанавливает APK.
Не перетаскивайте образцы на окно эмулятора: drag-and-drop APK может запустить установку.
Не отключайте антивирус для распаковки: если он блокирует образец, оставьте его в архиве и используйте
изолированный Docker-анализ из `scripts/Invoke-IsolatedMalwareEvaluation.ps1`.
Калибровочный malware-набор: 7/8 HIGH, один известный SMS-пропуск. LOW не гарантирует безопасность.

## 8. Необязательные VT и AI

Локальный анализ работает без них. Для VT создайте свой API-ключ в аккаунте VirusTotal и внесите в настройки.
Для AI добавьте профиль провайдера и свой ключ, нажмите **Проверить подключение**, сохраните.
Перед выбором APK включите только нужные источники; отправка требует отдельного согласия.
На другом ноутбуке ключи нужно ввести заново: они не публикуются и не переносятся через Git.

Если HTTPS сообщает `Chain validation failed`, проверьте актуальные дату и время в Windows и Android,
затем повторите проверку подключения. Проблема сертификата не означает неверный API-ключ.
Не отключайте проверку TLS-сертификатов.

## Частые проблемы

- **Your project path contains non-ASCII characters:** закройте проект в Studio, перенесите его папку
  через Проводник в `C:\Projects\APKAnalyzer`, заново откройте её через Open и повторите Gradle Sync.
- **Не видно телефона:** откройте Running Devices / отдельное окно; в Device Manager нажмите ▶.
- **No connected devices:** дождитесь загрузки Android, проверьте `adb devices`.
- **Эмулятор не запускается:** проверьте VT-x/SVM и Windows Hypervisor Platform, перезагрузите Windows;
  при проблеме графики попробуйте Software graphics в настройках AVD.
- **Старый балл после обновления:** нажмите Run, затем выполните новый анализ. Сохранённая история не пересчитывается сама.
- **Could not resolve / download:** отключите Gradle Offline Mode, проверьте доступ к Google Maven, Maven Central и services.gradle.org.
- **Пустые папки:** выполните `git lfs pull`, Test-SampleCorpus, затем Copy-SamplesToEmulator и заново откройте диалог выбора.
