$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$line = Get-Content .env | Where-Object { $_ -like 'AGENT_API_KEY=*' }
$key = $line.Substring('AGENT_API_KEY='.Length)
$credential = @(@{id='siemLabAgentKey'; name='SIEM Lab Agent'; type='httpHeaderAuth'; data=@{name='X-API-Key'; value=$key}})
$file = Join-Path $PWD 'data/n8n/siem-import-credential.json'
try {
    ConvertTo-Json -InputObject $credential -Depth 5 | Set-Content -Encoding utf8 $file
    docker compose exec -T n8n n8n import:credentials --input=/home/node/.n8n/siem-import-credential.json
    if ($LASTEXITCODE -ne 0) { throw 'Credential import failed' }
    docker compose exec -T n8n n8n import:workflow --input=/workflows/alert-intake.json
    if ($LASTEXITCODE -ne 0) { throw 'Workflow import failed' }
} finally {
    Remove-Item $file -ErrorAction SilentlyContinue
}
