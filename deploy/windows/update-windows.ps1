<#
.SYNOPSIS
    Updates the SBOM Platform virtual machine on Windows Server from the image registry.

.DESCRIPTION
    No bundle is needed; the machine downloads only what changed. It runs update.sh inside the
    machine, which:

      1. downloads the release while the platform still runs;
      2. backs up the database, the stored SBOM files and .env;
      3. starts the new version, and puts the previous one back by itself if it does not start.

    The machine needs HTTPS (443) to ghcr.io and pkg-containers.githubusercontent.com. Windows
    itself downloads nothing. A new PostgreSQL major version and the Debian updates still come
    with the bundle (upgrade-windows, update-debian); the release notes say when.

    Run in PowerShell as Administrator (or a member of Hyper-V Administrators):
      .\update-windows.cmd -CheckOnly
      .\update-windows.cmd
      .\update-windows.cmd -Version 0.17.0 -InstallRoot D:\SBOM-Platform
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\SBOM-Platform",
    # Empty: the newest release.
    [string]$Version = "",
    # Only says whether there is a newer version.
    [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

$InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
Write-Host ""
Write-Host "SBOM Platform - update from the registry" -ForegroundColor Cyan
Write-Host ("=" * 66) -ForegroundColor DarkGray

if ($Version -and $Version -notmatch '^\d+\.\d+\.\d+$') { Stop-WithError "Not a version: $Version (for example 0.17.0)" }
$machine = Open-SbomMachine -InstallRoot $InstallRoot
$arguments = $Version
if ($CheckOnly) { $arguments = "--check $Version" }
$command = "sudo sh /opt/sbom-platform/update.sh $arguments"
if (@(Get-VmOutput -Machine $machine -Command "sudo test -f /opt/sbom-platform/update.sh && echo yes") -notcontains "yes") {
    # Version 0.15.0 does not have update.sh yet: the release brings its own.
    $tag = if ($Version) { $Version } else { "latest" }
    $command = "sudo sh -c 'set -e; r=ghcr.io/lazare2/sbom/release:$tag; docker pull -q `$r; d=`$(mktemp -d); c=`$(docker create `$r none); " +
        "docker cp `$c:/ `$d/release; docker rm `$c >/dev/null; SBOM_HOME=/opt/sbom-platform sh `$d/release/linux/update.sh $arguments'"
}
else {
    if (-not (Wait-PlatformHealthy -Url "http://$($machine.Address):8080" -Minutes 10)) {
        Stop-WithError "The platform does not answer now. Fix that before updating (Hyper-V Manager, or ssh in)."
    }
    # The disk of the machine grows as it writes: the images, and a backup of the data.
    $volumes = "/srv/sbom/docker/volumes/sbom-platform_"
    $sizes = @(Get-VmOutput -Machine $machine -Command "for v in db19-data sbom-blobs; do sudo du -sk $volumes`$v 2>/dev/null | cut -f1 | grep . || echo 0; done" |
        Where-Object { $_ -match '^\d+$' } | ForEach-Object { [double]$_ * 1KB })
    if ($sizes.Count -ne 2) { Stop-WithError "The size of the database could not be read. Nothing was changed." }
    Assert-FreeSpace -Path (Join-Path $InstallRoot "vm") -NeedBytes (4GB + $sizes[0] + $sizes[1]) -What "The update"
}

$code = Invoke-VmCommand -Address $machine.Address -KeyFile $machine.KeyFile -KnownHosts $machine.KnownHosts -AllowFail `
    -Command $command
Write-Host ""
if ($code -eq 0) { exit 0 }
Write-Host "The update did not complete; the messages above say whether anything was changed." -ForegroundColor Red
exit 1
