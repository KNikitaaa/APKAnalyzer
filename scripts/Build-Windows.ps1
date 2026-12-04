param(
    [string]$SdkPath,
    [string]$JavaHome,
    [string]$Device = 'emulator-5554',
    [switch]$Run,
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
if ($Run) {
    try { $deviceState = & "$selectedSdk/platform-tools/adb.exe" -s $Device get-state 2>$null } catch { $deviceState = $null }
    if ($deviceState -ne 'device') { throw 'Start the emulator in Android Studio Device Manager first, then retry -Run.' }
}
$buildRoot = $projectRoot
$nonAscii = '[^\u0000-\u007F]'
$gradleHome = $env:GRADLE_USER_HOME
if (-not $gradleHome) { $gradleHome = "$env:USERPROFILE/.gradle" }
if ($projectRoot -match $nonAscii -or $gradleHome -match $nonAscii) {
    # Java/Gradle workers can corrupt paths outside the Windows system code page.
    # Keep the user's checkout in place; build source copies in an ASCII-only location.
    $safeBase = Join-Path $env:ProgramData 'APKAnalyzer'
    if ($safeBase -match $nonAscii) { throw 'ProgramData must have an ASCII path for the safe Windows build directory.' }
    New-Item -ItemType Directory -Force -Path $safeBase | Out-Null
    $hashAlgorithm = [System.Security.Cryptography.SHA256]::Create()
    try { $hashBytes = $hashAlgorithm.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($projectRoot.ToLowerInvariant())) }
    finally { $hashAlgorithm.Dispose() }
    $rootHash = ([BitConverter]::ToString($hashBytes)).Replace('-', '').Substring(0, 20)
    $buildRoot = Join-Path $safeBase $rootHash
    $ownerMarker = Join-Path $buildRoot '.apkanalyzer-source'
    if (Test-Path -LiteralPath $buildRoot) {
        if (-not (Test-Path -LiteralPath $ownerMarker) -or
            [System.IO.File]::ReadAllText($ownerMarker) -ne $projectRoot) {
            throw 'Safe build directory belongs to another source tree. No files were changed.'
        }
    } else {
        New-Item -ItemType Directory -Path $buildRoot | Out-Null
        [System.IO.File]::WriteAllText($ownerMarker, $projectRoot)
    }
    foreach ($folder in @('app', 'core', 'gradle')) {
        $target = [System.IO.Path]::GetFullPath((Join-Path $buildRoot $folder))
        if (-not $target.StartsWith($buildRoot + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Unsafe mirror path.'
        }
        & robocopy "$projectRoot/$folder" $target /MIR /XD build .gradle .idea .kotlin /XJ /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw 'Could not copy sources to the safe Windows build directory.' }
    }
    foreach ($name in @('settings.gradle.kts', 'build.gradle.kts', 'gradle.properties', 'gradlew', 'gradlew.bat', 'local.properties')) {
        Copy-Item -LiteralPath "$projectRoot/$name" -Destination "$buildRoot/$name" -Force
    }
    if ($gradleHome -match $nonAscii) {
        $env:GRADLE_USER_HOME = Join-Path $buildRoot 'gradle-user-home'
    }
    Write-Output "Safe Windows build directory: $buildRoot"
}
$tasks = @(':app:assembleDebug')
if ($Verify) { $tasks = @(':core:test', ':app:testDebugUnitTest', ':app:assembleDebug', ':app:assembleRelease', ':app:lintDebug') }
Push-Location -LiteralPath $buildRoot
try {
    # Keep launcher arguments ASCII. A full jar path can become '????' on Windows
    # with a different system code page, even though Java can read the working directory.
    & "$selectedJava/bin/java.exe" '-Xmx64m' '-Xms64m' '-Dorg.gradle.appname=gradlew' '-jar' 'gradle/wrapper/gradle-wrapper.jar' @tasks
    if ($LASTEXITCODE -ne 0) { throw 'Gradle failed. Read the first failure above. Sample APKs and API keys are not required for this build.' }
} finally { Pop-Location }
if ($buildRoot -ne $projectRoot) {
    foreach ($folder in @('app/build/outputs', 'app/build/reports', 'app/build/test-results', 'core/build/reports', 'core/build/test-results')) {
        if (-not (Test-Path -LiteralPath "$buildRoot/$folder")) { continue }
        & robocopy "$buildRoot/$folder" "$projectRoot/$folder" /E /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw 'Build succeeded, but outputs could not be copied back to the project.' }
    }
}
Write-Output "Debug APK: $projectRoot/app/build/outputs/apk/debug/app-debug.apk"
if ($Run) {
    $adb = "$selectedSdk/platform-tools/adb.exe"
    & $adb -s $Device install -r "$buildRoot/app/build/outputs/apk/debug/app-debug.apk"
    if ($LASTEXITCODE -ne 0) { throw 'Application installation failed.' }
    & $adb -s $Device shell am start -W -n 'com.apkanalyzer/.MainActivity'
    if ($LASTEXITCODE -ne 0) { throw 'Application launch failed.' }
}
# Robocopy uses 1..7 for successful copies; callers such as CI expect zero on success.
$global:LASTEXITCODE = 0
