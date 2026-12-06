[CmdletBinding()]
param(
    [string]$VmRoot = (Join-Path $HOME 'VirtualBox VMs\PBTA-M91'),
    [switch]$SkipCapacityWarnings
)

$ErrorActionPreference = 'Stop'

function Write-Check([string]$Name, [string]$Value, [ValidateSet('PASS','WARN','FAIL')][string]$Status) {
    $colour = switch ($Status) { 'PASS' { 'Green' } 'WARN' { 'Yellow' } default { 'Red' } }
    Write-Host ("[{0}] {1}: {2}" -f $Status, $Name, $Value) -ForegroundColor $colour
}

Write-Host '========== PBTA M9.1 WINDOWS HOST PREFLIGHT ==========' -ForegroundColor Cyan
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Measure-Object -Property NumberOfLogicalProcessors -Sum
$display = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$edition = $display.EditionID
$displayVersion = $display.DisplayVersion
$build = $display.CurrentBuildNumber

Write-Check 'Windows' "$($os.Caption); edition=$edition; DisplayVersion=$displayVersion; build=$build" PASS
Write-Check 'HypervisorPresent' ([string]$cs.HypervisorPresent) $(if ($cs.HypervisorPresent) { 'PASS' } else { 'WARN' })
Write-Check 'Logical processors' ([string]$cpu.Sum) $(if ($cpu.Sum -ge 4) { 'PASS' } else { 'WARN' })
$ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
Write-Check 'Physical RAM' "$ramGb GB" $(if ($ramGb -ge 12) { 'PASS' } else { 'WARN' })

try {
    $tpm = Get-Tpm
    Write-Check 'Windows TPM' "Present=$($tpm.TpmPresent); Ready=$($tpm.TpmReady)" $(if ($tpm.TpmPresent -and $tpm.TpmReady) { 'PASS' } else { 'WARN' })
} catch {
    Write-Check 'Windows TPM' $_.Exception.Message WARN
}

$wslExe = Join-Path $env:WINDIR 'System32\wsl.exe'
if (Test-Path $wslExe) {
    $wslStatus = & $wslExe --status 2>&1 | Out-String
    $wslList = & $wslExe --list --verbose 2>&1 | Out-String
    Write-Check 'wsl.exe' 'Windows System32 wsl.exe found' PASS
    Write-Host $wslStatus.Trim()
    Write-Host $wslList.Trim()
} else {
    Write-Check 'WSL' 'wsl.exe not found' WARN
}

$vbox = (Get-Command VBoxManage.exe -ErrorAction SilentlyContinue).Source
if (-not $vbox) {
    $candidate = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    if (Test-Path $candidate) { $vbox = $candidate }
}
if ($vbox) {
    $version = (& $vbox --version 2>&1 | Out-String).Trim()
    Write-Check 'VirtualBox' $version PASS
} else {
    Write-Check 'VirtualBox' 'VBoxManage.exe not found. Install VirtualBox 7.1+ before creating VMs.' WARN
}

$driveName = ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($VmRoot))).TrimEnd(':','\')
$drive = Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue
if ($drive) {
    $freeGb = [math]::Round($drive.Free / 1GB, 1)
    Write-Check "Free space on $driveName`:" "$freeGb GB (80 GB recommended)" $(if ($drive.Free -ge 80GB) { 'PASS' } else { 'WARN' })
} else {
    Write-Check 'VM storage' "Could not determine free space for $VmRoot" WARN
}

if ($edition -match 'Core|Home') {
    Write-Check 'Windows edition' "$edition; full Hyper-V role is not assumed. VirtualBox path will be used." PASS
}

if (-not $SkipCapacityWarnings -and ($ramGb -lt 12 -or $cpu.Sum -lt 4)) {
    Write-Warning 'Host is below recommended capacity. Use one VM at a time or reduce VM resources before running MP-SPDZ workloads.'
}
Write-Host 'Preflight is read-only. No Windows features, TPM settings, VM disks, or PBTA state were changed.' -ForegroundColor Cyan
