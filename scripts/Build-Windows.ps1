param(
    [string]$SdkPath,
    [string]$JavaHome,
    [switch]$Verify,
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path "$PSScriptRoot/..").Path
$studioJdk = Join-Path $env:ProgramFiles 'Android/Android Studio/jbr'
$javaCandidates = @($JavaHome, $studioJdk, "$env:LOCALAPPDATA/Programs/Android Studio/jbr", $env:JAVA_HOME)
$selectedJava = $null
foreach ($candidate in $javaCandidates) {
    if (-not $candidate -or -not (Test-Path -LiteralPath "$candidate/bin/java.exe")) { continue }
    if (-not (Test-Path -LiteralPath "$candidate/release")) { continue }
    $release = Get-Content -Raw -LiteralPath "$candidate/release"
    if ($release -match 'JAVA_VERSION="(\d+)' -and [int]$Matches[1] -ge 17) {
        $selectedJava = (Resolve-Path -LiteralPath $candidate).Path
        break
    }
}
if (-not $selectedJava) { throw 'JDK 17+ not found. Install Android Studio or pass -JavaHome with its jbr directory.' }
$sdkCandidates = @($SdkPath)
$propertiesPath = Join-Path $projectRoot 'local.properties'
if (-not $SdkPath -and (Test-Path -LiteralPath $propertiesPath)) {
    $properties = Get-Content -Raw -LiteralPath $propertiesPath
    if ($properties -match '(?m)^sdk\.dir\s*=\s*(.+)$') {
        $savedSdk = $Matches[1].Trim().Replace('\:', ':').Replace('\\', '\')
        $savedSdk = [regex]::Replace($savedSdk, '\\u([a-fA-F0-9]{4})', {
            param($match) [string][char][Convert]::ToInt32($match.Groups[1].Value, 16)
        })
        $sdkCandidates += $savedSdk
    }
}
$sdkCandidates += @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, "$env:LOCALAPPDATA/Android/Sdk")
$selectedSdk = $null
foreach ($candidate in $sdkCandidates) {
    if ($candidate -and (Test-Path -LiteralPath "$candidate/platform-tools/adb.exe")) {
        $selectedSdk = (Resolve-Path -LiteralPath $candidate).Path
        break
    }
}
if (-not $selectedSdk) { throw 'Android SDK not found. Install SDK Platform-Tools in Android Studio, or pass -SdkPath.' }
$env:JAVA_HOME = $selectedJava
$env:ANDROID_HOME = $selectedSdk
$env:ANDROID_SDK_ROOT = $selectedSdk

# Java properties files need escaped Unicode and normalized path separators.
$escapedSdk = New-Object System.Text.StringBuilder
foreach ($character in $selectedSdk.Replace('\', '/').ToCharArray()) {
    if ([int]$character -gt 127) { [void]$escapedSdk.Append(('\u{0:x4}' -f [int]$character)) }
    else { [void]$escapedSdk.Append($character) }
}
$otherProperties = @()
if (Test-Path -LiteralPath $propertiesPath) {
    $otherProperties = @(Get-Content -LiteralPath $propertiesPath | Where-Object { $_ -notmatch '^sdk\.dir\s*=' })
}
[System.IO.File]::WriteAllLines($propertiesPath, @($otherProperties) + "sdk.dir=$escapedSdk", (New-Object System.Text.UTF8Encoding($false)))
Write-Output "JDK: $selectedJava"
Write-Output "SDK: $selectedSdk"

$hasPlatform = (Test-Path -LiteralPath "$selectedSdk/platforms/android-37.0/android.jar") -or
    (Test-Path -LiteralPath "$selectedSdk/platforms/android-37/android.jar")
if (-not $hasPlatform -or -not (Test-Path -LiteralPath "$selectedSdk/build-tools/36.0.0/aapt2.exe")) {
    if ($CheckOnly) { throw 'Install SDK Platform API 37 and Build-Tools 36.0.0 in SDK Manager.' }
    $manager = "$selectedSdk/cmdline-tools/latest/bin/sdkmanager.bat"
    if (-not (Test-Path -LiteralPath $manager)) {
        throw 'Install Command-line Tools (latest), SDK Platform API 37 and Build-Tools 36.0.0 in Android Studio SDK Manager.'
    }
    & $manager "--sdk_root=$selectedSdk" 'platforms;android-37.0' 'build-tools;36.0.0' 'platform-tools'
    if ($LASTEXITCODE -ne 0) { throw 'SDK installation failed. Review the license/network error above and retry.' }
}
if ($CheckOnly) { Write-Output 'JDK and Android SDK are ready.'; return }
$tasks = @(':app:assembleDebug')
if ($Verify) { $tasks = @(':core:test', ':app:testDebugUnitTest', ':app:assembleDebug', ':app:assembleRelease', ':app:lintDebug') }
Push-Location -LiteralPath $projectRoot
try {
    # Keep launcher arguments ASCII. A full jar path can become '????' on Windows
    # with a different system code page, even though Java can read the working directory.
    & "$selectedJava/bin/java.exe" '-Xmx64m' '-Xms64m' '-Dorg.gradle.appname=gradlew' '-jar' 'gradle/wrapper/gradle-wrapper.jar' @tasks
    if ($LASTEXITCODE -ne 0) { throw 'Gradle failed. Read the first failure above. Sample APKs and API keys are not required for this build.' }
} finally { Pop-Location }
Write-Output "Debug APK: $projectRoot/app/build/outputs/apk/debug/app-debug.apk"
