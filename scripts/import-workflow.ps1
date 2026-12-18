$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$line = Get-Content .env | Where-Object { $_ -like 'AGENT_API_KEY=*' }
$key = $line.Substring('AGENT_API_KEY='.Length)
# The ids stay as first imported, so a re-import renames the existing credential and workflow in place.
$credential = @(@{id='siemLabAgentKey'; name='AI SOC Agent API key'; type='httpHeaderAuth'; data=@{name='X-API-Key'; value=$key}})
$file = Join-Path $PWD 'data/n8n/agent-import-credential.json'
try {
    ConvertTo-Json -InputObject $credential -Depth 5 | Set-Content -Encoding utf8 $file
    docker compose exec -T n8n n8n import:credentials --input=/home/node/.n8n/agent-import-credential.json
    if ($LASTEXITCODE -ne 0) { throw 'Credential import failed' }
    docker compose exec -T n8n n8n import:workflow --input=/workflows/alert-intake.json
    if ($LASTEXITCODE -ne 0) { throw 'Workflow import failed' }
} finally {
    Remove-Item $file -ErrorAction SilentlyContinue
}
