$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
ollama pull qwen3:8b
if ($LASTEXITCODE -ne 0) { throw 'LLM download failed' }
ollama pull nomic-embed-text
if ($LASTEXITCODE -ne 0) { throw 'Embedding download failed' }
$adminLine = Get-Content .env | Where-Object { $_ -like 'SPLUNK_ADMIN_PASSWORD=*' }
$env:SPLUNK_ADMIN_PASSWORD = $adminLine.Substring('SPLUNK_ADMIN_PASSWORD='.Length)
try {
    docker compose exec -T -e SPLUNK_ADMIN_PASSWORD agent python -m scripts.bootstrap
    if ($LASTEXITCODE -ne 0) { throw 'Bootstrap failed' }
} finally {
    Remove-Item Env:SPLUNK_ADMIN_PASSWORD
}
& "$PSScriptRoot/import-workflow.ps1"
