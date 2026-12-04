param()
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path "$PSScriptRoot/..").Path
$manifest = Get-Content -Raw -LiteralPath "$projectRoot/samples/manifest.json" | ConvertFrom-Json
foreach ($entry in $manifest.files) {
    $path = Join-Path $projectRoot $entry.path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing: $($entry.path). Run git lfs pull." }
    if ((Get-Item -LiteralPath $path).Length -ne $entry.sizeBytes) { throw "Wrong size: $($entry.path). Run git lfs pull." }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry.sha256) {
        throw "SHA-256 mismatch: $($entry.path)"
    }
}
Write-Output "Verified $($manifest.files.Count) corpus files by size and SHA-256."
