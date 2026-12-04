# APKAnalyzer: установка на Windows с нуля

Для запуска нужны Git, Android Studio и Android SDK. APK YouTube, большие наборы образцов,
Git LFS и ключи AI/VirusTotal не требуются для сборки и запуска приложения.
Инструкция рассчитана на Windows 11 x64. Версия приложения — 0.9.2.

## 1. Подготовить ноутбук

Для Android Studio вместе с эмулятором нужно от 16 ГБ оперативной памяти; удобнее 32 ГБ,
SSD и 30–40 ГБ свободного места. Нужен интернет для первой загрузки инструментов и зависимостей.
[Требования Android Studio](https://developer.android.com/studio/install).

В Диспетчере задач откройте «Производительность → ЦП» и проверьте строку «Виртуализация».
Если выключена, включите Intel VT-x / AMD-V (SVM) в BIOS/UEFI.
В компонентах Windows включите **Windows Hypervisor Platform** и перезагрузите ноутбук.
[Настройка ускорения эмулятора](https://developer.android.com/studio/run/emulator-acceleration).

## 2. Установить Git и Android Studio

1. Установите [Git for Windows](https://git-scm.com/download/win) со стандартными настройками.
2. Установите [Android Studio](https://developer.android.com/studio) с поддержкой AGP 9.4;
   совместимость версий приведена в [таблице Android](https://developer.android.com/build/releases/about-agp).
3. При первом запуске Studio выберите Standard, примите лицензии и дождитесь установки SDK.

Java входит в Android Studio. Отдельно устанавливать Gradle, Kotlin, Python, Docker и Node.js не нужно.
Git LFS и 7-Zip понадобятся только для дополнительных больших наборов из раздела 7.

## 3. Скачать или обновить проект

Откройте новое окно PowerShell. Для нового проекта:

```powershell
New-Item -ItemType Directory -Force -Path 'C:\Projects' | Out-Null
Set-Location 'C:\Projects'
git clone https://github.com/KNikitaaa/APKAnalyzer.git
Set-Location APKAnalyzer
```

Путь `C:\Projects\APKAnalyzer` удобен для установки. Проект также настроен для путей с кириллицей:
старая проверка AGP отключена параметром проекта, сборка проверяется отдельно на Windows.
Переименовывать пользователя Windows не нужно.

Если проект уже скачан, откройте PowerShell в его папке и выполните только:

```powershell
git pull --ff-only
```

49 небольших тестовых APK приходят вместе с исходниками. Большие приложения и исследовательский архив
по умолчанию не скачиваются. Файлы-указатели в необязательных папках не мешают сборке.

## 4. Открыть проект и установить SDK

1. В Android Studio нажмите **Open**, выберите папку проекта с `settings.gradle.kts`.
2. В **Tools → SDK Manager → SDK Platforms** установите **Android API 37**.
3. В **SDK Tools** установите **Build-Tools 36.0.0**, **Platform-Tools**,
   **Command-line Tools (latest)** и **Android Emulator**. Для версии Build-Tools включите Show Package Details.
4. В **Settings → Build, Execution, Deployment → Build Tools → Gradle → Gradle JDK** выберите
   **Embedded JDK / jbr** из Studio. Нужен JDK 17 или новее; JDK 21 подходит.
5. Нажмите **File → Sync Project with Gradle Files** и дождитесь завершения.

Первую синхронизацию выполняйте с интернетом, без Gradle Offline Mode.
Обновлять предложенные IDE версии AGP/Gradle не требуется: проект использует AGP 9.4.0 и Gradle 9.6.0.
Studio создаст локальный путь SDK в `local.properties`; чужой файл с этим именем копировать не нужно.

## 5. Создать эмулятор и запустить приложение

1. Откройте **Tools → Device Manager → Create Virtual Device**, выберите **Pixel 7**.
2. Скачайте образ **Android 16, Google APIs, x86_64** (API 36 или 36.1) и завершите создание.
3. Нажмите ▶ возле Pixel 7 и дождитесь домашнего экрана Android.
4. Экран телефона находится в **View → Tool Windows → Running Devices** либо в отдельном окне Android Emulator.
5. В терминале из корня проекта выполните команду ниже. Помощник соберёт приложение, установит и откроет его:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-Windows.ps1 -Run
```

Также доступен обычный запуск в Studio: конфигурация **app**, устройство **Pixel 7**, кнопка **Run ▶**.

Приложение соберётся, установится и откроется. Для этого не нужны внешние образцы и API-ключи.
Можно сразу выбрать собственный APK или открыть «Установленные приложения». Для системного YouTube
включите показ системных приложений; отдельный файл YouTube в репозитории больше не хранится.

## 6. Проверить на небольшом наборе образцов

При загруженном эмуляторе откройте Terminal в Studio или PowerShell в корне проекта:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-SampleCorpus.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Copy-SamplesToEmulator.ps1
```

Ожидаемый результат первой команды: `Verified 49 corpus files by size and SHA-256 (set: Synthetic).`
Вторая команда скопирует только эти 49 небольших файлов и обновит индекс Android:
33 инертных подозрительных сценария, 12 обычных контрпримеров и 4 повреждённых файла.
Скрипт не требует отсутствующий YouTube, большие легитимные приложения или архив malware.

В APKAnalyzer выберите **«Выбрать APK → Downloads → APKAnalyzer-samples»**.
Если открыта старая папка или пустой список, закройте диалог и откройте снова.
Тестовые APK предназначены для анализа, устанавливать их не нужно.
При нестандартном SDK передайте скрипту `-SdkPath 'D:\Android\Sdk'`; для другого эмулятора — `-Device emulator-5556`.

## 7. Дополнительные большие наборы

Этот раздел можно пропустить. Основное приложение и 49 небольших образцов уже работают.
В Git LFS остаются 41 реальное приложение для калибровки и архив с 8 настоящими историческими malware APK.
Все наборы вместе содержат 98 APK; загрузка дополнительных файлов — примерно 1,6 ГБ.

Для 41 реального приложения установите [Git LFS](https://git-lfs.com/), затем выполните:

```powershell
git lfs install
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Copy-SamplesToEmulator.ps1 -IncludeBenign
```

Скрипт явно запросит нужные LFS-файлы, проверит хеши и перенесёт их в папки 01 и 02.
Простой `git lfs pull` по умолчанию исключает большие наборы согласно `.lfsconfig`.
Для отдельной проверки всего скачанного набора используется `Test-SampleCorpus.ps1 -Set All`.

Архив настоящих вредоносных APK — `samples/research/real-malware-8.zip`, пароль **infected**.
Для его переноса дополнительно установите [7-Zip](https://www.7-zip.org/) и используйте отдельный исследовательский эмулятор:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Copy-SamplesToEmulator.ps1 -IncludeResearch
```

Для обоих дополнительных наборов флаги можно объединить: `-IncludeBenign -IncludeResearch`.
Настоящие malware попадут в папку **07-REAL-MALWARE-DO-NOT-INSTALL**, без установки и запуска.
Выбирайте их только внутри анализатора. Не перетаскивайте APK на окно эмулятора и не устанавливайте
исследовательские образцы на личный телефон. Не отключайте антивирус для распаковки архива.

## 8. Сборка из терминала и устранение ошибок

Если нужно проверить проект без ручной настройки JAVA_HOME, из корня выполните:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-Windows.ps1
```

Скрипт находит встроенный JDK Studio и SDK, записывает локальный путь SDK и собирает debug APK.
При кириллице используется техническая копия исходников в `C:\ProgramData\APKAnalyzer`;
исходный проект не перемещается, APK и отчёты возвращаются в его папку.
Если платформа API 37 или Build-Tools 36.0.0 отсутствуют, он использует установленный sdkmanager;
при запросе лицензии прочитайте и подтвердите её. Для своего пути доступны параметры `-SdkPath` и `-JavaHome`.

Полная проверка JVM-тестов, debug/release и lint:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-Windows.ps1 -Verify
```

Успешная сборка заканчивается `BUILD SUCCESSFUL`. Debug APK находится в
`app\build\outputs\apk\debug\app-debug.apk`. Release требует собственного ключа подписи для распространения.

- **Your project path contains non-ASCII characters:** выполните `git pull --ff-only` и повторите Gradle Sync.
  В актуальном `gradle.properties` задан `android.overridePathCheck=true`. На старой версии можно временно
  перенести проект в `C:\Projects\APKAnalyzer`.
- **Missing: ...emulator-youtube.apk:** используется старый проверочный скрипт. Выполните `git pull --ff-only`;
  текущий набор не содержит и не требует этот файл.
- **SDK location not found / JDK not found:** завершите установку Studio и SDK Manager; запустите Build-Windows
  или выберите Embedded JDK в настройках Gradle.
- **No connected devices:** запустите эмулятор, дождитесь загрузки и проверьте устройство в Device Manager.
- **Пустые папки:** повторите Copy-SamplesToEmulator и заново откройте диалог выбора файлов.
- **Could not resolve / download:** выключите Gradle Offline Mode и проверьте доступ к Google Maven,
  Maven Central и services.gradle.org. Первая сборка без интернета не выполняется.
- **Chain validation failed у AI/VT:** проверьте актуальные дату и время в Windows и Android.
  Это ошибка проверки HTTPS, а не подтверждение неверного API-ключа.

AI и VirusTotal настраиваются отдельно после обычного запуска. Используйте свои ключи, проверяйте
подключение и включайте нужные источники перед анализом. Локальный анализ работает без них.
