param(
    [ValidateSet('Synthetic', 'Benign', 'Research', 'All')]
    [string]$Set = 'Synthetic'
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path "$PSScriptRoot/..").Path
$manifest = Get-Content -Raw -Encoding UTF8 -LiteralPath "$projectRoot/samples/manifest.json" | ConvertFrom-Json
$entries = @($manifest.files | Where-Object {
    $Set -eq 'All' -or
    ($Set -eq 'Synthetic' -and $_.path -match '^samples/eval/(malicious|benign-synthetic|malformed)/') -or
    ($Set -eq 'Benign' -and $_.path -match '^samples/(eval/benign|holdout/benign)/') -or
    ($Set -eq 'Research' -and $_.path -eq 'samples/research/real-malware-8.zip')
})
if ($entries.Count -eq 0) { throw "No files selected for corpus set: $Set" }
$failures = @()
foreach ($entry in $entries) {
    $path = Join-Path $projectRoot $entry.path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $failures += "Missing: $($entry.path)"; continue }
    if ((Get-Item -LiteralPath $path).Length -ne $entry.sizeBytes) { $failures += "Wrong size or LFS pointer: $($entry.path)"; continue }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry.sha256) {
        $failures += "SHA-256 mismatch: $($entry.path)"
    }
}
if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Output $_ }
    throw "Corpus set '$Set' has $($failures.Count) invalid files. Optional LFS sets need an explicit git lfs pull --include=<paths> --exclude=''. Application builds do not require these files."
}
Write-Output "Verified $($entries.Count) corpus files by size and SHA-256 (set: $Set)."
