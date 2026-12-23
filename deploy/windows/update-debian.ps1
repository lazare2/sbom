<#
.SYNOPSIS
    Installs the Debian updates of this bundle in the SBOM Platform virtual machine.

.DESCRIPTION
    Nothing is downloaded. Run it after upgrade-windows, on the same day or later. It:

      1. shuts the machine down and copies its system disk (a few GB);
      2. starts it again and installs the Debian packages carried by this bundle;
      3. restarts it, so the new kernel is used, and waits until the platform answers;
      4. if anything fails, puts the copy of the system disk back by itself and says so.

    The database, the SBOM files, the backups and the platform itself are on the other disk
    (sbom-data.vhdx), which this script never changes. The platform is off for a few minutes.

    Run in PowerShell as Administrator (or a member of Hyper-V Administrators), from the
    unpacked bundle:
      .\update-debian.cmd
      .\update-debian.cmd -InstallRoot D:\SBOM-Platform
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\SBOM-Platform"
)

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$bundle = Split-Path $here -Parent
. (Join-Path $here "common.ps1")

$InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
Write-Host ""
Write-Host "SBOM Platform - Debian updates" -ForegroundColor Cyan
Write-Host ("=" * 66) -ForegroundColor DarkGray

# --- preflight: nothing is changed here ---------------------------------------------------
$packages = Join-Path $here "debian-updates"
foreach ($f in @((Join-Path $packages "SHA256SUMS"), (Join-Path $bundle "linux\update-debian.sh"))) {
    if (-not (Test-Path $f)) { Stop-WithError "$f is missing. Run this from the unpacked bundle." }
}
$machine = Open-SbomMachine -InstallRoot $InstallRoot
if (-not (Wait-MachineHealthy -Machine $machine -Minutes 10)) {
    Stop-WithError "The platform at http://$($machine.Address):8080 does not answer now. Fix that before updating Debian."
}
$disk = Get-VMHardDiskDrive -VMName $SbomVmName | Where-Object { (Split-Path $_.Path -Leaf) -like "sbom-system*" } | Select-Object -First 1
if (-not $disk) { Stop-WithError "The system disk of $SbomVmName was not found." }
if ($disk.Path -notlike "*.vhdx" -or @(Get-VMSnapshot -VMName $SbomVmName -ErrorAction SilentlyContinue).Count -gt 0) {
    Stop-WithError "The machine has Hyper-V checkpoints. Delete them in Hyper-V Manager (this keeps the present state), then run this again."
}
$systemDisk = $disk.Path
$copy = Join-Path (Split-Path $systemDisk -Parent) "sbom-system-before-update.vhdx"
$size = (Get-Item $systemDisk).Length
$reuse = if (Test-Path $copy) { (Get-Item $copy).Length } else { 0 }
Assert-FreeSpace -Path $systemDisk -NeedBytes ($size + 3GB - $reuse) -What "a copy of the system disk and the updates"

# --- 1. the copy --------------------------------------------------------------------------
Write-Step ("Shutting the machine down and copying its system disk ({0:N1} GB)" -f ($size / 1GB))
if (-not (Stop-SbomMachine)) { Stop-WithError "The machine did not shut down within ten minutes. Nothing was changed." }
$copied = $false
try {
    if (Test-Path $copy) { Remove-Item -Force $copy }
    Copy-Item $systemDisk $copy
    $copied = (Get-FileHash $copy -Algorithm SHA256).Hash -eq (Get-FileHash $systemDisk -Algorithm SHA256).Hash
}
catch { Write-Host $_.Exception.Message -ForegroundColor Red }
Start-VM -Name $SbomVmName
if (-not $copied) {
    Remove-Item -Force $copy -ErrorAction SilentlyContinue
    Stop-WithError "The system disk could not be copied. Nothing was changed; the machine is starting again."
}

# --- 2. the updates -------------------------------------------------------------------------
$iso = Join-Path $InstallRoot "vm\sbom-debian.iso"
$stage = Join-Path $InstallRoot "debian-disc"
$ok = $false
try {
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item $packages (Join-Path $stage "debian") -Recurse
    Copy-Item (Join-Path $bundle "linux\update-debian.sh") $stage
    New-IsoFromFolder -Folder $stage -IsoPath $iso -Label "sbomdebian"
    Remove-FolderSafely $stage

    if (-not (Wait-MachineHealthy -Machine $machine)) { throw "The platform did not come back after the copy." }
    $dvd = Get-VMDvdDrive -VMName $SbomVmName | Select-Object -First 1
    if (-not $dvd) { throw "The machine has no DVD drive. Shut it down, add one in Hyper-V Manager, and run this again." }
    Set-VMDvdDrive -VMName $SbomVmName -ControllerNumber $dvd.ControllerNumber -ControllerLocation $dvd.ControllerLocation -Path $iso
    Write-Step "Installing the Debian updates"
    Start-Sleep -Seconds 3
    $code = Invoke-VmCommand -Address $machine.Address -KeyFile $machine.KeyFile -KnownHosts $machine.KnownHosts -AllowFail -Command (
        "sudo mkdir -p /mnt/sbom-debian && sudo mount -o ro /dev/sr0 /mnt/sbom-debian && " +
        "sudo sh /mnt/sbom-debian/update-debian.sh /mnt/sbom-debian/debian; rc=`$?; sudo umount /mnt/sbom-debian; exit `$rc")
    if ($code -ne 0) { throw "Installing the updates failed (exit $code)." }

    # --- 3. restart ---------------------------------------------------------------------------
    Write-Step "Restarting the machine"
    if (-not (Stop-SbomMachine)) { throw "The machine did not shut down." }
    Start-VM -Name $SbomVmName
    if (-not (Wait-MachineHealthy -Machine $machine)) { throw "The platform does not answer after the restart." }
    $code = Invoke-VmCommand -Address $machine.Address -KeyFile $machine.KeyFile -KnownHosts $machine.KnownHosts -AllowFail -Command (
        "echo `"    Debian `$(cat /etc/debian_version), kernel `$(uname -r)`"; test -z `"`$(sudo dpkg --audit)`"")
    if ($code -ne 0) { throw "The machine answers, but its packages are not in order." }
    $ok = $true
}
catch { Write-Host $_.Exception.Message -ForegroundColor Red }
finally {
    $dvd = Get-VMDvdDrive -VMName $SbomVmName | Select-Object -First 1
    if ($dvd -and $dvd.Path) { Set-VMDvdDrive -VMName $SbomVmName -ControllerNumber $dvd.ControllerNumber -ControllerLocation $dvd.ControllerLocation -Path $null }
    Remove-Item -Force $iso -ErrorAction SilentlyContinue
    if (Test-Path $stage) { Remove-FolderSafely $stage }
}

Write-Host ""
if ($ok) {
    Write-Ok "Debian is up to date and the platform is running."
    Write-Note "The system disk from before is kept as $copy"
    Write-Note "Delete it when everything has worked for a few days; the next update replaces it."
    exit 0
}

# --- 4. back ----------------------------------------------------------------------------------
Write-Step "Putting the system disk from before back"
if (-not (Stop-SbomMachine)) { Stop-VM -Name $SbomVmName -TurnOff -Force }
Move-Item -Force $copy $systemDisk
# Attached again by name, so Hyper-V gives the machine its rights to the file.
Set-VMHardDiskDrive -VMName $SbomVmName -ControllerType $disk.ControllerType -ControllerNumber $disk.ControllerNumber `
    -ControllerLocation $disk.ControllerLocation -Path $systemDisk
Start-VM -Name $SbomVmName
if (Wait-MachineHealthy -Machine $machine) {
    Write-Host "The updates were not installed. The platform runs as before, with all its data." -ForegroundColor Yellow
}
else {
    Write-Host "The system disk from before is back, but the platform does not answer yet. Look at the machine in Hyper-V Manager." -ForegroundColor Red
}
exit 1
