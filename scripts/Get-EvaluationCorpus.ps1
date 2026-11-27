param(
    [string]$Manifest = "$PSScriptRoot/../docs/quality/corpus-2026-11-27.json",
    [string]$Destination = "$PSScriptRoot/../samples/eval/benign",
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
& $Python "$PSScriptRoot/DownloadEvaluationCorpus.py" $Manifest $Destination
if ($LASTEXITCODE -ne 0) { throw 'Corpus download failed; only verified files may be used' }
