param([string]$Manifest = "$PSScriptRoot/../docs/quality/corpus-2026-11-27.json", [string]$Destination = "$PSScriptRoot/../samples/eval/benign")
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
foreach ($sample in (Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json)) {
    if ($sample.file -ne [IO.Path]::GetFileName($sample.file) -or $sample.file -notmatch '^[a-zA-Z0-9_.-]+\.apk$') { throw 'Invalid sample filename' }
    if ($sample.sha256 -notmatch '^[0-9a-f]{64}$') { throw 'Invalid expected SHA-256' }
    $sourceUri = [Uri]$sample.url
    if ($sourceUri.Scheme -ne 'https' -or $sourceUri.Host -ne 'github.com') { throw 'Only pinned GitHub HTTPS releases are supported' }
    $target = Join-Path $Destination $sample.file
    if ((Test-Path -LiteralPath $target) -and (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLower() -eq $sample.sha256) { continue }
    $partial = "$target.download"
    Invoke-WebRequest -Uri $sample.url -OutFile $partial
    if ((Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash.ToLower() -ne $sample.sha256) { throw "SHA-256 mismatch: $($sample.file)" }
    Move-Item -LiteralPath $partial -Destination $target -Force
    Write-Output "Verified $($sample.file)"
}
