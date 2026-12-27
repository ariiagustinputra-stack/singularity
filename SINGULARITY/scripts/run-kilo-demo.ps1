<#
.SYNOPSIS
  Manual Windows 11 helper script to exercise the real SINGULARITY <-> Kilo workflow.
  Does NOT fake Kilo. Run the printed resolve request directly from Kilo Code.
#>
param(
  [string]$Root = "D:\SINGULARITY",
  [int]$Port = 47891,
  [string]$ToolPath = "",
  [string]$ClaimedVersion = ""
)

$ErrorActionPreference = "Stop"

if (-not $ToolPath -or -not $ClaimedVersion) {
  Write-Host "Usage: .\scripts\run-kilo-demo.ps1 -ToolPath 'C:\path\to\python.exe' -ClaimedVersion '3.12.10'"
  exit 1
}

Write-Host "1. Initialize database (if not already initialized):"
Write-Host "   .\singularity.exe --root `"$Root`" init"
Write-Host ""
Write-Host "2. Register Kilo agent and grant resolve permission (daemon must be stopped):"
Write-Host "   `$env:SINGULARITY_TOKEN = '<OWNER_TOKEN>'"
Write-Host "   .\singularity.exe --root `"$Root`" agent register --name kilo"
Write-Host "   .\singularity.exe --root `"$Root`" permission grant --agent kilo --capability resource.resolve --scope runtime:python --effect ALLOW"
Write-Host ""
Write-Host "3. Start daemon in terminal A:"
Write-Host "   .\singularity.exe --root `"$Root`" --port $Port serve"
Write-Host ""
Write-Host "4. In terminal B (as OWNER), register and authorize Python:"
Write-Host "   `$env:SINGULARITY_TOKEN = '<OWNER_TOKEN>'"
Write-Host "   .\singularity.exe --root `"$Root`" --port $Port resource register --type runtime --name python --claimed-version `"$ClaimedVersion`" --path `"$ToolPath`" --management-type EXTERNAL"
Write-Host "   .\singularity.exe --root `"$Root`" --port $Port resource authorize --installation-id '<INSTALLATION_ID>'"
Write-Host ""
Write-Host "5. From Kilo Code (using KILO_TOKEN), send HTTP POST to http://127.0.0.1:$Port/api/v1/resolve or run:"
Write-Host "   `$env:SINGULARITY_TOKEN = '<KILO_TOKEN>'"
Write-Host "   .\singularity.exe --root `"$Root`" --port $Port resolve --idempotency-key kilo-task-001-python --type runtime --name python --version '>=3.12,<3.13' --architecture x86_64 --capability execute --preference managed_first --reason 'Real Kilo integration check'"
Write-Host ""
Write-Host "6. Execute the returned path, inspect audit log, then revoke and replay to confirm KILO-009 and KILO-010."
