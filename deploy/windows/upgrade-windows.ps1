<#
.SYNOPSIS
    Upgrades the SBOM Platform virtual machine on Windows Server to the version of this bundle.

.DESCRIPTION
    Nothing is downloaded. This script puts the new bundle on a disc, gives it to the machine
    and runs the Linux upgrade inside it, which:

      1. backs up the database, the stored SBOM files and .env (kept with the nightly backups);
      2. loads the new images and starts the new version;
         From a version before 0.15.0 it first copies the database from PostgreSQL 16 to 19 and
         compares every row; the old database stays as it was;
      3. if the new version does not come up, puts the previous version and the backed-up
         data back by itself and says so.

    The data disk is never replaced, and Hyper-V settings are not changed.

    Run in PowerShell as Administrator (or a member of Hyper-V Administrators), from the
    unpacked NEW bundle:
      .\upgrade-windows.cmd
      .\upgrade-windows.cmd -InstallRoot D:\SBOM-Platform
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
Write-Host "SBOM Platform - Windows Server upgrade" -ForegroundColor Cyan
Write-Host ("=" * 66) -ForegroundColor DarkGray

# --- preflight --------------------------------------------------------------------------
foreach ($f in @((Join-Path $bundle "images.tar"), (Join-Path $bundle "images.env"), (Join-Path $bundle "linux\upgrade.sh"))) {
    if (-not (Test-Path $f)) { Stop-WithError "$f is missing. Run this from the unpacked new bundle." }
}
$machine = Open-SbomMachine -InstallRoot $InstallRoot
$address = $machine.Address; $keyFile = $machine.KeyFile; $knownHosts = $machine.KnownHosts
$newVersion = ((Get-Content (Join-Path $bundle "images.env")) -match '^APP_VERSION=' | Select-Object -First 1) -replace '^APP_VERSION=', ''
$inner = "http://$($address):8080"
# After an upgrade that was cut off in the middle of copying the database the platform does not
# answer, on purpose. upgrade.sh puts the previous version back and begins again.
$cutOff = @(Get-VmOutput -Machine $machine -Command ('sudo sh -c ''v=/srv/sbom/docker/volumes/sbom-platform_db; grep -q postgres:19 /opt/sbom-platform/docker-compose.yml && ' +
    'test -f $v-data/_data/PG_VERSION && test ! -f ${v}19-data/_data/moved-from-16 && echo cut-off''')) -contains "cut-off"
if ($cutOff) { Write-Note "An earlier upgrade was cut off. It starts again from the previous version; the old database is whole." }
elseif (-not (Wait-PlatformHealthy -Url $inner -Minutes 10)) {
    Stop-WithError "The platform at $inner does not answer now. Fix that before upgrading (Hyper-V Manager, or ssh in)."
}
# What the upgrade writes at most: its disc, the new images unpacked, a backup, and - from a
# version before 0.15.0 - a second database beside the old one.
$volumes = "/srv/sbom/docker/volumes/sbom-platform_"
$sizes = @(Get-VmOutput -Machine $machine -Command ('for v in db-data db19-data sbom-blobs; do sudo du -sk ' + $volumes + '$v 2>/dev/null | cut -f1 | grep . || echo 0; done') |
    Where-Object { $_ -match '^\d+$' } | ForEach-Object { [double]$_ * 1KB })
if ($sizes.Count -ne 3) { Stop-WithError "The size of the database could not be read. Nothing was changed." }
$moves = $sizes[0] -gt 100KB -and ($cutOff -or $sizes[1] -le 100KB)
Write-Note ("database {0:N1} GB, SBOM files {1:N1} GB{2}" -f (($sizes[0] + $sizes[1]) / 1GB), ($sizes[2] / 1GB), $(if ($moves) { "; the database moves from PostgreSQL 16 to 19" } else { "" }))
$needed = 6GB + (Get-Item (Join-Path $bundle "images.tar")).Length + ($sizes[0] + $sizes[1]) * $(if ($moves) { 2 } else { 1 }) + $sizes[2]
Assert-FreeSpace -Path (Join-Path $InstallRoot "vm") -NeedBytes $needed -What "The upgrade"

# --- the disc ---------------------------------------------------------------------------
Write-Step "Writing the upgrade disc for $newVersion"
$stage = Join-Path $InstallRoot "upgrade-disc"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Get-ChildItem $bundle -File | Where-Object { $_.Extension -notin @(".cmd", ".ps1") } | ForEach-Object { Copy-Item $_.FullName $stage }
foreach ($dir in @("linux", "ca")) {
    if (Test-Path (Join-Path $bundle $dir)) { Copy-Item (Join-Path $bundle $dir) $stage -Recurse }
}
$iso = Join-Path $InstallRoot "vm\sbom-upgrade.iso"
New-IsoFromFolder -Folder $stage -IsoPath $iso -Label "sbomupgrade"
Remove-FolderSafely $stage

$dvd = Get-VMDvdDrive -VMName $SbomVmName | Select-Object -First 1
if (-not $dvd) { Stop-WithError "The machine has no DVD drive. Shut it down, add one in Hyper-V Manager, and run this again." }
Set-VMDvdDrive -VMName $SbomVmName -ControllerNumber $dvd.ControllerNumber -ControllerLocation $dvd.ControllerLocation -Path $iso

# --- upgrade inside the machine -------------------------------------------------------------
Write-Step "Upgrading (backup, new version, automatic rollback on failure)"
$code = 1
try {
    Start-Sleep -Seconds 3
    $code = Invoke-VmCommand -Address $address -KeyFile $keyFile -KnownHosts $knownHosts -AllowFail -Command (
        "sudo mkdir -p /mnt/sbom-upgrade && sudo mount -o ro /dev/sr0 /mnt/sbom-upgrade && " +
        'sudo sh /mnt/sbom-upgrade/linux/upgrade.sh; rc=$?; sudo umount /mnt/sbom-upgrade; exit $rc')
}
finally {
    Set-VMDvdDrive -VMName $SbomVmName -ControllerNumber $dvd.ControllerNumber -ControllerLocation $dvd.ControllerLocation -Path $null
    Remove-Item -Force $iso -ErrorAction SilentlyContinue
}

Write-Host ""
if ($code -eq 0 -and (Wait-PlatformHealthy -Url $inner -Minutes 5)) {
    Write-Ok "Upgraded to $newVersion."
    Write-Note "A backup from just before the upgrade is in the machine: /var/backups/sbom-platform"
    if ($moves) { Write-Note "The old PostgreSQL 16 database is kept until you delete it: README.md, 'The old database'." }
    if (Test-Path (Join-Path $here "debian-updates")) { Write-Note "Debian updates are a separate step, today or later: update-debian.cmd" }
    exit 0
}
Write-Host "The upgrade did not complete; the messages above say whether the previous version was put back." -ForegroundColor Red
exit 1
