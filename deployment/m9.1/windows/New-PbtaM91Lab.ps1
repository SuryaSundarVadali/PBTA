[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory=$true)][ValidateScript({ Test-Path $_ -PathType Leaf })][string]$UbuntuIsoPath,
    [string]$VmRoot = (Join-Path $HOME 'VirtualBox VMs\PBTA-M91'),
    [int]$MemoryMB = 2048,
    [int]$Vcpus = 1,
    [int]$DiskGB = 25,
    [string]$HostOnlyIp = '192.168.77.1',
    [string]$HostOnlyMask = '255.255.255.0'
)

$ErrorActionPreference = 'Continue'
if ($MemoryMB -lt 1536 -or $MemoryMB -gt 4096) { throw 'MemoryMB must be between 1536 and 4096 for this 16-GB-class development profile.' }
if ($Vcpus -lt 1 -or $Vcpus -gt 2) { throw 'Vcpus must be 1 or 2 for the default three-VM profile.' }
if ($DiskGB -lt 20 -or $DiskGB -gt 60) { throw 'DiskGB must be between 20 and 60.' }

$vbox = (Get-Command VBoxManage.exe -ErrorAction SilentlyContinue).Source
if (-not $vbox) {
    $candidate = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    if (Test-Path $candidate) { $vbox = $candidate }
}
if (-not $vbox) { throw 'VBoxManage.exe not found. Install Oracle VirtualBox 7.1+ first.' }
$versionText = (& $vbox --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw "VBoxManage failed: $versionText" }
$versionMatch = [regex]::Match($versionText, '^(\d+\.\d+)')
if (-not $versionMatch.Success -or [version]($versionMatch.Groups[1].Value + '.0') -lt [version]'7.1.0') {
    throw "VirtualBox 7.1 or later is required. Detected: $versionText"
}

$rootFull = [IO.Path]::GetFullPath($VmRoot)
$rootDrive = ([IO.Path]::GetPathRoot($rootFull)).TrimEnd(':','\')
$psDrive = Get-PSDrive -Name $rootDrive -ErrorAction Stop
if ($psDrive.Free -lt 80GB) { throw "At least 80 GB free is recommended on $rootDrive`:; available $([math]::Round($psDrive.Free/1GB,1)) GB. No VMs were created." }

$names = @('PBTA-M91-P0','PBTA-M91-P1','PBTA-M91-P2')
$existing = (& $vbox list vms 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) { throw "Unable to list VirtualBox VMs: $existing" }
foreach ($name in $names) {
    if ($existing -match [regex]::Escape('"' + $name + '"')) {
        throw "VM '$name' already exists. Refusing to modify or overwrite it. Inspect it manually and choose a new VmRoot/name set if appropriate."
    }
}

# Reuse an existing PBTA host-only adapter only when it already owns the configured address.
$hostOnlyList = (& $vbox list hostonlyifs 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) { throw "Unable to list host-only interfaces: $hostOnlyList" }
$hostOnlyIf = $null
$blocks = [regex]::Matches($hostOnlyList, '(?ms)^Name:\s*(?<name>[^\r\n]+).*?^IPAddress:\s*(?<ip>[^\r\n]+)')
foreach ($block in $blocks) {
    if ($block.Groups['ip'].Value.Trim() -eq $HostOnlyIp) {
        $hostOnlyIf = $block.Groups['name'].Value.Trim()
        break
    }
}
if (-not $hostOnlyIf) {
    $createOutput = (& $vbox hostonlyif create 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "Could not create a host-only adapter: $createOutput" }
    $match = [regex]::Match($createOutput, "Interface\s+'(?<name>[^']+)'\s+was successfully created", 'IgnoreCase')
    if (-not $match.Success) { throw "Could not parse created host-only interface name: $createOutput" }
    $hostOnlyIf = $match.Groups['name'].Value
}

if ($PSCmdlet.ShouldProcess($hostOnlyIf, "Configure host-only IP $HostOnlyIp/$HostOnlyMask and create three VMs")) {
    & $vbox hostonlyif ipconfig $hostOnlyIf "--ip=$HostOnlyIp" "--netmask=$HostOnlyMask"
    if ($LASTEXITCODE -ne 0) { throw 'Failed to configure the host-only interface.' }
    New-Item -ItemType Directory -Force -ErrorAction Stop -Path $rootFull | Out-Null

    foreach ($index in 0..2) {
        $party = "P$index"
        $name = $names[$index]
        $partyRoot = Join-Path $rootFull $name
        New-Item -ItemType Directory -Force -ErrorAction Stop -Path $partyRoot | Out-Null
        $vdi = Join-Path $partyRoot "$name.vdi"

        & $vbox createvm --name $name --ostype Ubuntu_64 --basefolder $rootFull --register
        if ($LASTEXITCODE -ne 0) { throw "Failed to create $name. Existing VMs were not deleted." }
        & $vbox modifyvm $name --memory $MemoryMB --cpus $Vcpus --vram 16 --graphicscontroller vmsvga --audio-enabled off --usb off --rtc-use-utc on --nic1 nat --cable-connected1 on --nic2 hostonly --host-only-adapter2 $hostOnlyIf --cable-connected2 on --boot1 dvd --boot2 disk --boot3 none
        if ($LASTEXITCODE -ne 0) { throw "Failed to configure $name." }
        & $vbox createhd --filename $vdi --size ($DiskGB * 1024) --format VDI --variant Standard
        if ($LASTEXITCODE -ne 0) { throw "Failed to create disk for $name." }
        & $vbox storagectl $name --name 'SATA' --add sata --controller IntelAhci --portcount 2
        if ($LASTEXITCODE -ne 0) { throw "Failed to create SATA controller for $name." }
        & $vbox storageattach $name --storagectl 'SATA' --port 0 --device 0 --type hdd --medium $vdi
        if ($LASTEXITCODE -ne 0) { throw "Failed to attach disk for $name." }
        & $vbox storagectl $name --name 'IDE' --add ide --controller PIIX4
        if ($LASTEXITCODE -ne 0) { throw "Failed to create IDE controller for $name." }
        & $vbox storageattach $name --storagectl 'IDE' --port 0 --device 0 --type dvddrive --medium ([IO.Path]::GetFullPath($UbuntuIsoPath))
        if ($LASTEXITCODE -ne 0) { throw "Failed to attach Ubuntu ISO to $name." }
        Write-Host "Created $name ($party): RAM=${MemoryMB}MB, vCPU=$Vcpus, disk=${DiskGB}GB, private IP planned=192.168.77.$(10+$index)" -ForegroundColor Green
    }
}

Write-Host "Host-only adapter: $hostOnlyIf ($HostOnlyIp/24)" -ForegroundColor Cyan
Write-Host 'VMs created. Install Ubuntu individually; do not clone an initialized participant VM.' -ForegroundColor Cyan
Write-Host 'Use Start-PbtaM91Vm.ps1 -PartyId 0, then 1, then 2. Do not boot all guests until host capacity is confirmed.'
