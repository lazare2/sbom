<#
.SYNOPSIS
    Updates the SBOM Platform virtual machine on Windows Server from the image registry.

.DESCRIPTION
    No bundle is needed; the machine downloads only what changed. It runs update.sh inside the
    machine, which:

      1. downloads the release while the platform still runs;
      2. backs up the database, the stored SBOM files and .env;
      3. starts the new version, and puts the previous one back by itself if it does not start.

    The machine needs HTTPS (443) to ghcr.io and pkg-containers.githubusercontent.com, or to the
    registry set with -Registry. Windows itself downloads nothing.

    -Registry makes a registry of your own the source, now and for later updates. The address is
    tried first and kept only when it works. When the machine does not know the registry's CA and
    Windows does, it is shown, and saved in the machine after you say yes. When the registry wants
    a login, it is asked for. A new PostgreSQL major version and the Debian updates still come
    with the bundle (upgrade-windows, update-debian); the release notes say when.

    Run in PowerShell as Administrator (or a member of Hyper-V Administrators):
      .\update-windows.cmd -CheckOnly
      .\update-windows.cmd
      .\update-windows.cmd -Version 0.17.0 -InstallRoot D:\SBOM-Platform
      .\update-windows.cmd -CheckOnly -Registry registry.example.com/ghcr-io/lazare2/sbom
      .\update-windows.cmd -CheckOnly -Registry ghcr-io.registry.example.com/lazare2/sbom
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "C:\SBOM-Platform",
    # <host>/<path> of a registry to update from, from now on. Empty: the one used so far.
    [string]$Registry = "",
    # Empty: the newest release.
    [string]$Version = "",
    # Only says whether there is a newer version.
    [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

# In the paste version these are the lines of that file.
$registryScript = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot "..\linux\registry.sh"))

# The CA certificates through which Windows trusts a registry. Error says why there are none.
function Get-RegistryCa {
    param([Parameter(Mandatory)][string]$RegistryHost)
    $name, $port = $RegistryHost.Split(":")
    if (-not $port) { $port = 443 }
    $seen = @{ Problem = ""; Details = ""; Certs = @() }
    $look = {
        param($source, $cert, $chain, $problem)
        $seen.Problem = [string]$problem
        $seen.Details = (@($chain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join " ")
        $seen.Certs = @($chain.ChainElements | ForEach-Object { [Convert]::ToBase64String($_.Certificate.RawData) })
        return $true    # only to read the certificate; nothing is sent, and Problem decides below
    }
    $answer = @{ Error = ""; Certs = @() }
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        try { [void][Net.Dns]::GetHostAddresses($name) } catch { $answer.Error = "Windows cannot find the name $name."; return $answer }
        $why = "no answer within 15 seconds"; $connected = $false
        try { $connected = $tcp.ConnectAsync($name, [int]$port).Wait(15000) } catch { $why = $_.Exception.GetBaseException().Message }
        if (-not $connected) { $answer.Error = "Windows cannot connect to $name on port ${port}: $why."; return $answer }
        try {
            $tls = New-Object Net.Security.SslStream($tcp.GetStream(), $false, $look)
            $tls.AuthenticateAsClient($name, $null, "Tls12", $false)
        }
        catch { $answer.Error = "The secure connection from Windows to $name failed: $($_.Exception.GetBaseException().Message)"; return $answer }
    }
    finally { $tcp.Close() }
    if ($seen.Problem -ne "None") { $answer.Error = "Windows does not trust the certificate of $name either: $($seen.Problem). $($seen.Details)"; return $answer }
    $answer.Certs = @($seen.Certs)
    # Without the registry's own certificate, which is replaced more often than its CA.
    if ($answer.Certs.Count -gt 1) { $answer.Certs = @($answer.Certs[1..($answer.Certs.Count - 1)]) }
    return $answer
}

# Asks a question. Text left over from pasting this script must not answer it.
function Read-Answer {
    param([Parameter(Mandatory)][string]$Question, [switch]$Hidden)
    try { while ([Console]::KeyAvailable) { [void][Console]::ReadKey($true) } } catch { }
    if ($Hidden) { return (New-Object Net.NetworkCredential("", (Read-Host $Question -AsSecureString))).Password }
    return Read-Host $Question
}

# Makes $Address the registry of this installation. Returns only when it works.
function Set-MachineRegistry {
    param([Parameter(Mandatory)]$Machine, [Parameter(Mandatory)][string]$Address, [string]$Tag)
    $registryHost = $Address.Split("/")[0]
    $values = @{ reg = $Address; tag = $Tag; pem = ""; login = ""; SBOM_LOGIN_USER = ""; SBOM_LOGIN_PASSWORD = "" }
    $lines = $registryScript + @(
        'ca=""; [ -z "$pem" ] || { ca=$(mktemp); printf "%s" "$pem" > "$ca"; }',
        'code=0; registry_set /opt/sbom-platform "$reg" "$tag" "$ca" "$login" || code=$?',
        '[ -z "$ca" ] || rm -f "$ca"')
    while ($true) {
        Write-Step "Trying $Address"
        $code = Invoke-VmScript -Machine $Machine -Lines $lines -Values $values
        if ($code -eq 0) { return }
        if ($code -in 10, 11 -and -not $values.pem) {
            Write-Step "Asking Windows about the certificate of $registryHost"
            $found = Get-RegistryCa -RegistryHost $registryHost
            if ($found.Error) { Stop-WithError "$($found.Error) Ask IT for the CA certificate of this registry. Nothing was changed." }
            Write-Host "Windows trusts this registry through:"
            $lf = [string][char]10
            foreach ($b64 in $found.Certs) {
                $raw = [Convert]::FromBase64String($b64)
                $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, $raw)
                Write-Host "    $($x.Subject)"
                Write-Host "        valid until $($x.NotAfter.ToString('yyyy-MM-dd'))"
                Write-Host "        SHA-256 $([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($raw)).Replace('-', ':'))"
                $values.pem += "-----BEGIN CERTIFICATE-----" + $lf
                for ($i = 0; $i -lt $b64.Length; $i += 64) { $values.pem += $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) + $lf }
                $values.pem += "-----END CERTIFICATE-----" + $lf
            }
            if ((Read-Answer "Let the machine trust these for $registryHost only? Type yes") -ne "yes") { Stop-WithError "Not saved. Nothing was changed." }
        }
        elseif ($code -eq 12 -and -not $values.login) {
            Write-Host "Use an account that may only read. Docker keeps the login in the machine, not encrypted, in a file only root can read."
            $values.SBOM_LOGIN_USER = Read-Answer "User name for $registryHost (empty: stop)"
            if (-not $values.SBOM_LOGIN_USER) { Stop-WithError "No login. Nothing was changed." }
            $values.SBOM_LOGIN_PASSWORD = Read-Answer "Password or token (not shown)" -Hidden
            $values.login = "given"
        }
        else { exit 1 }
    }
}

$InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
Write-Host ""
Write-Host "SBOM Platform - update from the registry" -ForegroundColor Cyan
Write-Host ("=" * 66) -ForegroundColor DarkGray

if ($Version -and $Version -notmatch '^\d+\.\d+\.\d+$') { Stop-WithError "Not a version: $Version (for example 0.17.0)" }
$machine = Open-SbomMachine -InstallRoot $InstallRoot
if ($Registry) { Set-MachineRegistry -Machine $machine -Address $Registry -Tag $(if ($Version) { $Version } else { "latest" }) }
$arguments = $Version
if ($CheckOnly) { $arguments = "--check $Version" }
$command = "sudo sh /opt/sbom-platform/update.sh $arguments"
if (@(Get-VmOutput -Machine $machine -Command "sudo test -f /opt/sbom-platform/update.sh && echo yes") -notcontains "yes") {
    # Version 0.15.0 does not have update.sh yet: the release brings its own.
    $tag = if ($Version) { $Version } else { "latest" }
    $command = 'sudo sh -c ' + [char]39 + 'set -e; r=$(grep ^SBOM_REGISTRY= /opt/sbom-platform/.env | tail -n 1 | cut -d= -f2-); r=${r:-ghcr.io/lazare2/sbom}/release:' + $tag +
        '; docker pull -q $r; d=$(mktemp -d); c=$(docker create $r none); docker cp $c:/ $d/release; docker rm $c >/dev/null; ' +
        'SBOM_HOME=/opt/sbom-platform sh $d/release/linux/update.sh ' + $arguments + [char]39
}
else {
    if (-not (Wait-PlatformHealthy -Url "http://$($machine.Address):8080" -Minutes 10)) {
        Stop-WithError "The platform does not answer now. Fix that before updating (Hyper-V Manager, or ssh in)."
    }
    # The disk of the machine grows as it writes: the images, and a backup of the data.
    $volumes = "/srv/sbom/docker/volumes/sbom-platform_"
    $sizes = @(Get-VmOutput -Machine $machine -Command ('for v in db19-data sbom-blobs; do sudo du -sk ' + $volumes + '$v 2>/dev/null | cut -f1 | grep . || echo 0; done') |
        Where-Object { $_ -match '^\d+$' } | ForEach-Object { [double]$_ * 1KB })
    if ($sizes.Count -ne 2) { Stop-WithError "The size of the database could not be read. Nothing was changed." }
    Assert-FreeSpace -Path (Join-Path $InstallRoot "vm") -NeedBytes (4GB + $sizes[0] + $sizes[1]) -What "The update"
}

$code = Invoke-VmCommand -Address $machine.Address -KeyFile $machine.KeyFile -KnownHosts $machine.KnownHosts -AllowFail -Command $command
Write-Host ""
if ($code -eq 0) { exit 0 }
Write-Host "The update did not complete; the messages above say whether anything was changed." -ForegroundColor Red
exit 1
