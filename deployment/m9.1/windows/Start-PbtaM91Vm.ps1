[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidateSet(0,1,2)][int]$PartyId)
$ErrorActionPreference = 'Stop'
$vbox = (Get-Command VBoxManage.exe -ErrorAction SilentlyContinue).Source
if (-not $vbox) { $candidate = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'; if (Test-Path $candidate) { $vbox = $candidate } }
if (-not $vbox) { throw 'VBoxManage.exe not found.' }
$name = "PBTA-M91-P$PartyId"
$info = (& $vbox showvminfo $name --machinereadable 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) { throw "VM '$name' not found. Create it first with New-PbtaM91Lab.ps1." }
if ($info -match 'VMState="running"') { Write-Host "$name is already running."; exit 0 }
& $vbox startvm $name --type gui
if ($LASTEXITCODE -ne 0) { throw "Failed to start $name." }
