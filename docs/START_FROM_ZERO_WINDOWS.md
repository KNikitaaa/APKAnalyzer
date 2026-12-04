# APKAnalyzer: установка и запуск на чистом Windows

Инструкция для Windows 11 x64 и APKAnalyzer 0.9.2. После установки инструментов одна команда
соберёт приложение, установит его в эмулятор и откроет. Автотесты запускать не требуется.
Образцы APK, Git LFS и ключи AI/VirusTotal для установки и первого запуска не нужны.

## 1. Подготовить компьютер

Для Android Studio вместе с эмулятором нужно от 16 ГБ оперативной памяти; удобнее 32 ГБ,
SSD и 30–40 ГБ свободного места. Для первой установки и сборки нужен интернет.
[Системные требования Android Studio](https://developer.android.com/studio/install).

В Диспетчере задач откройте «Производительность → ЦП». В строке «Виртуализация» должно быть «Включено».
Если выключена, включите Intel VT-x / AMD-V (SVM) в BIOS/UEFI.
Затем найдите в Windows «Включение или отключение компонентов Windows», включите
**Windows Hypervisor Platform** и перезагрузите компьютер.
[Настройка ускорения эмулятора](https://developer.android.com/studio/run/emulator-acceleration).

## 2. Установить программы

1. Установите [Git for Windows](https://git-scm.com/download/win) со стандартными параметрами.
2. Установите [Android Studio](https://developer.android.com/studio) с поддержкой AGP 9.4.
   Совместимые версии указаны в [таблице Android](https://developer.android.com/build/releases/about-agp).
3. При первом запуске Android Studio выберите **Standard**, примите лицензии SDK и дождитесь загрузки компонентов.

Java уже входит в Android Studio. Отдельно устанавливать Gradle, Kotlin, Python, Docker или Node.js не нужно.
Git LFS и 7-Zip нужны только для дополнительных исследовательских наборов, которые можно не скачивать.

## 3. Скачать проект

После установки Git откройте новое окно **PowerShell**. Выполните по очереди:

```powershell
New-Item -ItemType Directory -Force -Path 'C:\Projects' | Out-Null
Set-Location 'C:\Projects'
git clone https://github.com/KNikitaaa/APKAnalyzer.git
Set-Location APKAnalyzer
```

Проект окажется в `C:\Projects\APKAnalyzer`. Большие наборы образцов по умолчанию не скачиваются.
Если проект уже есть на компьютере, откройте PowerShell в его папке и вместо повторного клонирования выполните:

```powershell
git pull --ff-only
```

Переименовывать пользователя Windows не нужно. Если в пути проекта есть кириллица, помощник запуска
использует техническую копию в пути без кириллицы и возвращает готовый APK в исходную папку.

## 4. Подготовить Android Studio и SDK

1. В Android Studio нажмите **Open** и выберите папку проекта с файлом `settings.gradle.kts`.
2. Откройте **Tools → SDK Manager → SDK Platforms** и установите **Android API 37**.
3. На вкладке **SDK Tools** установите **Android SDK Build-Tools 36.0.0**, **Android SDK Platform-Tools**,
   **Android SDK Command-line Tools (latest)** и **Android Emulator**. Для выбора версии Build-Tools включите **Show Package Details**.
4. Нажмите **Apply**, подтвердите лицензии и дождитесь завершения загрузки.
5. В **Settings → Build, Execution, Deployment → Build Tools → Gradle → Gradle JDK** выберите
   **Embedded JDK / jbr** из Studio. Нужен JDK 17 или новее; JDK 21 подходит.
6. Нажмите **File → Sync Project with Gradle Files** и дождитесь завершения.

При первой синхронизации должен быть включён интернет и выключен Gradle Offline Mode.
Предлагаемое обновление AGP или Gradle для запуска не требуется: в проекте закреплены AGP 9.4.0 и Gradle 9.6.0.
Studio создаёт `local.properties` с локальным путём SDK; файл с другого компьютера копировать не нужно.

## 5. Создать телефон и запустить приложение

1. Откройте **Tools → Device Manager → Create Virtual Device** и выберите **Pixel 7**.
2. Выберите и скачайте образ **Android 16, Google APIs, x86_64** (API 36 или 36.1), затем нажмите **Finish**.
3. Нажмите ▶ возле Pixel 7 и дождитесь домашнего экрана Android.
4. Экран телефона доступен через **View → Tool Windows → Running Devices** либо в отдельном окне **Android Emulator**.
5. Откройте Terminal в Studio или PowerShell в папке проекта. Если терминал открыт в другой папке, выполните:

```powershell
Set-Location 'C:\Projects\APKAnalyzer'
```

**API 37 в SDK Manager нужен для сборки. Образ телефона выбирается отдельно:** для первого запуска
используйте Android 16 / API 36, указанный выше. Версии SDK сборки и Android на телефоне не обязаны совпадать.
Профиль Medium Phone API 37.0 тоже может работать, но для следования этой инструкции создайте Pixel 7 с API 36.

Продолжайте только после появления домашнего экрана Android. Если Studio показывает
**Emulator failed to connect within 5 minutes**, сначала выполните раздел 7.1.
Команда сборки приложения не устраняет зависание самого эмулятора.

Теперь выполните одной командой:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-Windows.ps1 -Run
```

Помощник найдёт JDK и SDK, соберёт debug APK, установит его в эмулятор и откроет.
При первом запуске дождитесь скачивания зависимостей. Не закрывайте терминал, пока команда выполняется.
При успехе в выводе будут `BUILD SUCCESSFUL`, `Success` и `Status: ok`, а на экране телефона откроется APKAnalyzer.

На этом установка завершена. Запускать тесты, скачивать YouTube или проверять весь набор образцов не требуется.
Для следующих запусков можно использовать ту же команду либо кнопку **Run ▶** в Studio с выбранными **app** и **Pixel 7**.
Готовый APK находится в `app\build\outputs\apk\debug\app-debug.apk`.

## 6. Начать анализ

В приложении выберите собственный APK через **«Выбрать APK»** или откройте **«Установленные приложения»**.
Для предустановленных приложений включите показ системных пакетов.
Локальный анализ работает без API-ключей; подключать VirusTotal и AI необязательно.

Если нужны демонстрационные файлы, при работающем эмуляторе выполните из папки проекта:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Copy-SamplesToEmulator.ps1
```

Скрипт скопирует 49 небольших файлов, которые уже находятся в репозитории. В приложении откройте
**«Выбрать APK → Downloads → APKAnalyzer-samples»**. Образцы предназначены для анализа, устанавливать их не нужно.
Если диалог показывает старую папку или пустой список, закройте его и откройте снова.

Большие реальные приложения и исследовательский архив скачиваются отдельно по
[инструкции для дополнительных наборов](https://github.com/KNikitaaa/APKAnalyzer/blob/main/samples/README.md).
Они не входят в условия установки приложения.

Для AI или VirusTotal внесите собственный ключ в настройки соответствующего источника.
У AI-профиля нажмите **«Проверить подключение»**, затем **«Сохранить»**.
Перед анализом включите только нужные источники и подтвердите отправку данных в приложении.
При ошибке HTTPS проверьте дату и время в Windows и Android.

## 7. Если возникла ошибка

- **Git не распознаётся:** после установки Git закройте терминал и откройте новый PowerShell.
- **Your project path contains non-ASCII characters:** обновите проект командой `git pull --ff-only`,
  затем используйте `Build-Windows.ps1 -Run`. Актуальный помощник обрабатывает пути с кириллицей.
- **JDK not found / SDK location not found:** завершите установку Studio и компонентов SDK из раздела 4.
  При нестандартной установке добавьте к команде запуска `-JavaHome 'D:\Android Studio\jbr'`
  или `-SdkPath 'D:\Android\Sdk'`, указав свои реальные пути. Путь SDK виден вверху окна SDK Manager.
- **No connected devices / Start the emulator first:** запустите Pixel 7 в Device Manager и дождитесь домашнего экрана.
  Если ID эмулятора отличается, добавьте к команде `-Device emulator-5556`, заменив ID на свой.
- **Could not resolve / download:** выключите Gradle Offline Mode и проверьте доступ к Google Maven,
  Maven Central и services.gradle.org. Первая сборка без интернета не выполняется.

Автотесты и проверки качества выполняются при разработке и в GitHub Actions. Повторять их для установки не нужно.

### 7.1. Эмулятор не подключился за пять минут

Это означает, что Studio не дождалась доступного виртуального устройства. Сообщение не объясняет,
зависла ли загрузка Android, графика или соединение со Studio. Сначала нужно запустить сам телефон.

1. Закройте сообщение кнопкой **OK**. Откройте **Tools → Device Manager**
   (либо **View → Tool Windows → Device Manager**) и остановите проблемное устройство кнопкой **Stop**.
2. Откройте меню **⋮** у устройства и выберите **Cold Boot / Cold Boot Now**.
   Это запуск без сохранённого снимка состояния; данные виртуального телефона сохраняются.
3. Если экран снова чёрный, остановите устройство, откройте **Edit** (карандаш),
   затем **Additional Settings / Show Advanced Settings → Emulated Performance → Graphics**.
   Выберите **Software**, сохраните настройки и повторите **Cold Boot**.
4. Если был выбран Medium Phone API 37.0, создайте отдельный **Pixel 7 → Android 16 → Google APIs → x86_64 → API 36**.
   Старое устройство удалять не требуется. Запустите новое устройство отдельно от приложения.
5. Проверьте виртуализацию и **Windows Hypervisor Platform** по разделу 1; после включения компонента
   перезагрузите Windows. Закройте лишние программы и проверьте свободное место на диске с AVD:
   эмулятору требуется не менее 5 ГБ свободного места для запуска.
6. В **SDK Manager → SDK Tools** обновите **Android Emulator** и **Android SDK Platform-Tools**,
   затем перезапустите Studio и повторите запуск устройства.

Когда появится домашний экран Android, вернитесь к команде `Build-Windows.ps1 -Run` из раздела 5.
Переустанавливать проект и скачивать образцы для исправления этой ошибки не требуется.

Если ошибка повторяется, нужны сообщения самого эмулятора. В **SDK Manager** скопируйте путь **Android SDK Location**.
В PowerShell подставьте этот путь вместо примера и выполните:

```powershell
$sdkFolder = 'C:\Users\User\AppData\Local\Android\Sdk'
& "$sdkFolder\emulator\emulator.exe" -accel-check
& "$sdkFolder\emulator\emulator.exe" -list-avds
& "$sdkFolder\platform-tools\adb.exe" devices -l
```

Сохраните вывод и скриншот Device Manager для диагностики. Не используйте **Wipe Data** для первого исправления:
эта команда стирает установленные приложения и файлы внутри выбранного виртуального телефона.

Справка Android: [управление устройствами и Cold Boot](https://developer.android.com/studio/run/managing-avds),
[настройка графики и ускорения](https://developer.android.com/studio/run/emulator-acceleration),
[проблемы запуска эмулятора](https://developer.android.com/studio/run/emulator-troubleshooting).
