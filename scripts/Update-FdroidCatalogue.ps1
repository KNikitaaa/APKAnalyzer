param([string]$Java = 'java', [string]$Python = 'python')
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    New-Item -ItemType Directory -Force build/trust | Out-Null
    Invoke-WebRequest 'https://f-droid.org/repo/entry.jar' -OutFile build/trust/entry.jar
    Invoke-WebRequest 'https://f-droid.org/repo/index-v2.json' -OutFile build/trust/index-v2.json
    & $Python scripts/GenerateFdroidSigners.py $Java
    if ($LASTEXITCODE -ne 0) { throw 'F-Droid authentication failed; catalogue was not updated' }
} finally { Pop-Location }
