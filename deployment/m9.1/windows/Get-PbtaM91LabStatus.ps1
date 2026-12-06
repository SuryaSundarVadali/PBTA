[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$vbox = (Get-Command VBoxManage.exe -ErrorAction SilentlyContinue).Source
if (-not $vbox) { $candidate = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'; if (Test-Path $candidate) { $vbox = $candidate } }
if (-not $vbox) { throw 'VBoxManage.exe not found.' }
foreach ($party in 0..2) {
    $name = "PBTA-M91-P$party"
    $output = (& $vbox showvminfo $name --machinereadable 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { Write-Host "$name : NOT CREATED" -ForegroundColor Yellow; continue }
    $state = [regex]::Match($output, '(?m)^VMState="([^"]+)"').Groups[1].Value
    Write-Host ("{0}: {1}; planned private IP 192.168.77.{2}" -f $name, $state, (10+$party))
}
