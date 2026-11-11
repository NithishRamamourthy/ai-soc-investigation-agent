$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (!(Test-Path '.env')) {
    function New-LocalSecret {
        return [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
    }
    $settings = @(
        "SPLUNK_ADMIN_PASSWORD=Lab9!$(New-LocalSecret)"
        "SPLUNK_READER_PASSWORD=Lab9!$(New-LocalSecret)"
        "AGENT_API_KEY=$(New-LocalSecret)"
        "N8N_ENCRYPTION_KEY=$(New-LocalSecret)"
        'LLM_MODEL=qwen3:8b'
        'EMBED_MODEL=nomic-embed-text'
        'OLLAMA_URL=http://host.docker.internal:11434'
    )
    [IO.File]::WriteAllLines((Join-Path $PWD '.env'), $settings)
}
foreach ($dir in @('data/splunk-etc','data/splunk-var','data/chroma','data/agent','data/n8n')) {
    New-Item -ItemType Directory -Force $dir | Out-Null
}
Write-Host 'Local configuration ready. Secrets are in .env (excluded from Git).'
docker compose up -d --build
if ($LASTEXITCODE -ne 0) { throw 'Docker startup failed' }
