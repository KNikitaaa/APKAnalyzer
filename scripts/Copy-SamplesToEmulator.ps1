param(
    [string]$Device = 'emulator-5554',
    [string]$SdkPath = "$env:LOCALAPPDATA/Android/Sdk",
    [switch]$IncludeResearch
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path "$PSScriptRoot/..").Path
$adb = Join-Path $SdkPath 'platform-tools/adb.exe'
if (-not (Test-Path -LiteralPath $adb)) { throw 'adb not found. Pass -SdkPath with your Android SDK directory.' }
function Invoke-AdbChecked {
    & $adb -s $Device @args
    if ($LASTEXITCODE -ne 0) { throw 'adb failed. Check the running emulator and its ID with adb devices.' }
}
if ((& $adb -s $Device get-state 2>$null) -ne 'device') { throw 'Start the emulator first; wait until Android finishes booting.' }
& "$PSScriptRoot/Test-SampleCorpus.ps1"
$destination = '/sdcard/Download/APKAnalyzer-samples'
$folders = [ordered]@{
    'eval/benign' = '01-real-benign'
    'holdout/benign' = '02-real-benign-extra'
    'eval/malicious' = '03-synthetic-suspicious'
    'eval/benign-synthetic' = '04-synthetic-benign'
    'eval/malformed' = '05-malformed'
    'emulator/benign' = '06-youtube'
    'synthetic' = '08-legacy-synthetic'
}
foreach ($entry in $folders.GetEnumerator()) {
    $target = "$destination/$($entry.Value)"
    Invoke-AdbChecked shell mkdir -p $target
    Invoke-AdbChecked push "$projectRoot/samples/$($entry.Key)/." "$target/"
}
if ($IncludeResearch) {
    if ($Device -notmatch '^emulator-[0-9]+$') { throw 'Research corpus transfer is restricted to emulators.' }
    $sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe'
    if (-not (Test-Path -LiteralPath $sevenZip)) { throw 'Install 7-Zip to unpack the AES-encrypted research archive.' }
    $staging = Join-Path $projectRoot ('build/research-transfer-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $staging -Force | Out-Null
    try {
        & $sevenZip e "$projectRoot/samples/research/real-malware-8.zip" "-o$staging" -pinfected -y
        if ($LASTEXITCODE -ne 0) { throw 'Research archive extraction failed.' }
        $provenance = Get-Content -Raw "$projectRoot/samples/research/provenance.json" | ConvertFrom-Json
        $actual = @(Get-ChildItem -LiteralPath $staging -File)
        if ($actual.Count -ne $provenance.Count) { throw 'Unexpected research sample count.' }
        foreach ($sample in $provenance) {
            $samplePath = Join-Path $staging $sample.file
            if ((Get-FileHash -LiteralPath $samplePath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sample.sha256) {
                throw 'Research sample hash mismatch.'
            }
        }
        $target = "$destination/07-REAL-MALWARE-DO-NOT-INSTALL"
        Invoke-AdbChecked shell mkdir -p $target
        Invoke-AdbChecked push "$staging/." "$target/"
    } finally {
        # Delete only files in this unique, locally created staging directory.
        Get-ChildItem -LiteralPath $staging -File | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
        Remove-Item -LiteralPath $staging
    }
}
Invoke-AdbChecked shell content call --uri content://media --method scan_volume --arg external_primary
Write-Output "Open Choose APK > Downloads > APKAnalyzer-samples. Close and reopen an old file picker."
