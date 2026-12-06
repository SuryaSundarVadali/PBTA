[CmdletBinding(SupportsShouldProcess=$true)]
param()
$ErrorActionPreference = 'Stop'
$vbox = (Get-Command VBoxManage.exe -ErrorAction SilentlyContinue).Source
if (-not $vbox) { $candidate = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'; if (Test-Path $candidate) { $vbox = $candidate } }
if (-not $vbox) { throw 'VBoxManage.exe not found.' }
foreach ($party in 0..2) {
    $name = "PBTA-M91-P$party"
    $info = (& $vbox showvminfo $name --machinereadable 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0 -or $info -notmatch 'VMState="running"') { continue }
    if ($PSCmdlet.ShouldProcess($name, 'Request ACPI shutdown; do not discard VM state')) {
        & $vbox controlvm $name acpipowerbutton
        if ($LASTEXITCODE -ne 0) { Write-Warning "ACPI shutdown request failed for $name; inspect the guest console. No poweroff/reset was issued." }
    }
}
Write-Host 'Shutdown requests sent. VM disks, snapshots, and TPM state were not deleted.'
