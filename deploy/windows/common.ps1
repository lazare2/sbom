# Shared by install-windows.ps1 and upgrade-windows.ps1. Dot-sourced, not run.
# ASCII only: Windows PowerShell 5.1 reads a BOM-less file in the ANSI code page. No backticks in any
# script of this folder: they are also shipped to paste, and copying can lose them. [char]10 is a new line.

function Write-Step { param([string]$Text) Write-Host "==> $Text" -ForegroundColor Cyan }
function Write-Note { param([string]$Text) Write-Host "    $Text" -ForegroundColor DarkGray }
function Write-Ok { param([string]$Text) Write-Host $Text -ForegroundColor Green }
function Stop-WithError { param([string]$Text) Write-Host $Text -ForegroundColor Red; exit 1 }

# Where the installation keeps its state on the Windows host. Readable by Administrators only:
# it holds the SSH key that opens the virtual machine.
$SbomVmName = "SBOM-Platform"
$SbomSwitchName = "SBOM-Platform-NAT"
$SbomNatName = "SBOM-Platform-NAT"

function Get-SbomStateDir {
    param([string]$Root)
    $dir = Join-Path $Root "state"
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    return $dir
}

<#
    Writes an ISO 9660 + Joliet image of a folder, with Windows' own IMAPI2 (no admin rights,
    nothing to install). The virtual machine reads it as a CD: cloud-init finds its settings
    on a disc labelled "cidata", and the platform bundle travels on the same disc.
#>
function New-IsoFromFolder {
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$IsoPath, [string]$Label = "cidata")
    if (-not ("SbomIsoWriter" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;
public static class SbomIsoWriter {
    public static void Save(object stream, string path) {
        IStream s = (IStream)stream;
        byte[] buffer = new byte[1 << 20];
        IntPtr readPtr = System.Runtime.InteropServices.Marshal.AllocHGlobal(4);
        try {
            using (FileStream fs = File.Create(path)) {
                while (true) {
                    s.Read(buffer, buffer.Length, readPtr);
                    int read = System.Runtime.InteropServices.Marshal.ReadInt32(readPtr);
                    if (read <= 0) break;
                    fs.Write(buffer, 0, read);
                }
            }
        } finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(readPtr); }
    }
}
"@
    }
    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $image.FileSystemsToCreate = 3          # ISO 9660 + Joliet: Joliet keeps names like user-data
    $image.VolumeName = $Label
    # The default limit is a CD's 700 MB; the bundle is bigger. 4 GB of 2 KB blocks.
    $image.FreeMediaBlocks = 2097152
    $image.Root.AddTree((Resolve-Path $Folder).Path, $false)
    $result = $image.CreateResultImage()
    if (Test-Path $IsoPath) { Remove-Item -Force $IsoPath }
    $stream = $result.ImageStream
    try { [SbomIsoWriter]::Save($stream, $IsoPath) }
    finally {
        # IMAPI keeps every source file open until its objects are released; the staging folder
        # (which can hold a moved installation's secrets) could not be deleted otherwise.
        foreach ($o in @($stream, $result, $image)) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) }
        $stream = $null; $result = $null; $image = $null
        [GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect()
    }
}

# Deletes a folder, retrying while Windows still holds a file in it.
function Remove-FolderSafely {
    param([Parameter(Mandatory)][string]$Path)
    for ($i = 0; $i -lt 10 -and (Test-Path $Path); $i++) {
        try { Remove-Item -Recurse -Force $Path -ErrorAction Stop } catch { Start-Sleep -Seconds 2 }
    }
    if (Test-Path $Path) { Write-Host "Could not delete $Path; delete it by hand." -ForegroundColor Yellow }
}

# Runs a command in the virtual machine over SSH with the installation's own key.
function Invoke-VmCommand {
    param(
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][string]$KeyFile,
        [Parameter(Mandatory)][string]$Command,
        [string]$KnownHosts,
        [switch]$AllowFail
    )
    # Windows' ssh silently cuts a command off at about 8,000 characters.
    if ($Command.Length -gt 7000) { throw "This command is too long for ssh on Windows: use Invoke-VmScript." }
    $sshArgs = @("-i", $KeyFile, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=$KnownHosts",
        "sbomadmin@$Address", $Command)
    $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & ssh.exe @sshArgs 2>&1 | ForEach-Object { "$_" } | Write-Host; $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $previous }
    if ($code -ne 0 -and -not $AllowFail) { throw "The command in the virtual machine failed (exit $code): $Command" }
    return $code
}

<#
    Runs a shell script as root in the machine and shows its output. The script goes in as input:
    it can have any length, needs no quoting, and is not visible in a command line or a log, so
    values such as a password may be in it. Each entry of $Values becomes a shell variable.

    The script must set the variable "code". It is printed at the end, so an answer that was cut
    off is an error and never a success.
#>
function Invoke-VmScript {
    param([Parameter(Mandatory)]$Machine, [Parameter(Mandatory)][AllowEmptyString()][string[]]$Lines, [hashtable]$Values = @{})
    $utf8 = New-Object Text.UTF8Encoding $false
    $lf = [string][char]10
    $set = @($Values.Keys | ForEach-Object {
            $_ + '=$(echo ' + [Convert]::ToBase64String($utf8.GetBytes([string]$Values[$_])) + ' | base64 -d)' })
    $text = (@('main() {') + $set + $Lines + @('echo "sbom-script-code $code"', '}', 'main 2>&1')) -join $lf
    $sshArgs = @("-i", $Machine.KeyFile, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=$($Machine.KnownHosts)", "sbomadmin@$($Machine.Address)", "base64 -di | sudo sh")
    $result = @{ Code = -1 }
    $OutputEncoding = [Text.Encoding]::ASCII
    $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try {
        [Convert]::ToBase64String($utf8.GetBytes($text + $lf)) | & ssh.exe @sshArgs 2>&1 | ForEach-Object {
            if ("$_" -match '^sbom-script-code (\d+)$') { $result.Code = [int]$Matches[1] } else { Write-Host "$_" }
        }
    }
    finally { $ErrorActionPreference = $previous }
    if ($result.Code -lt 0) { throw "The machine did not answer to the end. Nothing is certain about what it did: run this again." }
    return $result.Code
}

# The output lines of a command in the machine.
function Get-VmOutput {
    param([Parameter(Mandatory)]$Machine, [Parameter(Mandatory)][string]$Command)
    $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try {
        $sshArgs = @("-i", $Machine.KeyFile, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=$($Machine.KnownHosts)", "sbomadmin@$($Machine.Address)", $Command)
        return @(& ssh.exe @sshArgs 2>$null | ForEach-Object { "$_".Trim() })
    }
    finally { $ErrorActionPreference = $previous }
}

<#
    Finds the installed machine, starts it if it is off, and checks that commands can be run in
    it. Returns its Address, KeyFile and KnownHosts. Changes nothing else.
#>
function Open-SbomMachine {
    param([Parameter(Mandatory)][string]$InstallRoot)
    $state = Join-Path $InstallRoot "state"
    $keyFile = Join-Path $state "vm-ssh-key"
    $knownHosts = Join-Path $state "known_hosts"
    $installInfo = Join-Path $state "install.txt"
    if (-not (Test-Path $keyFile) -or -not (Test-Path $installInfo)) {
        Stop-WithError "No installation found in $InstallRoot. Pass -InstallRoot, or install with install-windows.cmd first."
    }
    $info = @{}
    foreach ($line in Get-Content $installInfo) { if ($line -match '^([A-Za-z]+)=(.*)$') { $info[$Matches[1]] = $Matches[2] } }
    $address = $info["VmAddress"]
    $vm = Get-VM -Name $SbomVmName -ErrorAction SilentlyContinue
    if (-not $vm) { Stop-WithError "The virtual machine $SbomVmName was not found." }
    if ($vm.State -ne "Running") {
        Write-Step "Starting $SbomVmName"
        Start-VM -Name $SbomVmName
    }
    # With a DHCP switch the address can change; the machine reports its current one to Hyper-V.
    $deadline = (Get-Date).AddMinutes(3)
    do {
        $reported = (Get-VMNetworkAdapter -VMName $SbomVmName).IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
        if (-not $reported) { Start-Sleep -Seconds 5 }
    } while (-not $reported -and (Get-Date) -lt $deadline)
    if ($reported) { $address = $reported }
    if ((Invoke-VmCommand -Address $address -KeyFile $keyFile -KnownHosts $knownHosts -Command "true" -AllowFail) -ne 0) {
        Stop-WithError "Cannot open a shell in the machine at $address with $keyFile."
    }
    return [pscustomobject]@{ Address = $address; KeyFile = $keyFile; KnownHosts = $knownHosts }
}

# Shuts the machine down properly. False when it is still running after ten minutes.
function Stop-SbomMachine {
    if ((Get-VM -Name $SbomVmName).State -eq "Off") { return $true }
    try { Stop-VM -Name $SbomVmName -Force -ErrorAction Stop } catch { Write-Host $_.Exception.Message -ForegroundColor Yellow }
    $deadline = (Get-Date).AddMinutes(10)
    while ((Get-VM -Name $SbomVmName).State -ne "Off" -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
    return (Get-VM -Name $SbomVmName).State -eq "Off"
}

# Waits until the platform answers after a start. With a DHCP switch the machine may come back
# with another address, so that is read again each time; $Machine.Address is kept up to date.
function Wait-MachineHealthy {
    param([Parameter(Mandatory)]$Machine, [int]$Minutes = 15)
    $deadline = (Get-Date).AddMinutes($Minutes)
    while ((Get-Date) -lt $deadline) {
        $reported = (Get-VMNetworkAdapter -VMName $SbomVmName).IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
        if ($reported) { $Machine.Address = $reported }
        if (Wait-PlatformHealthy -Url "http://$($Machine.Address):8080" -Minutes 0.2) { return $true }
    }
    return $false
}

# The disks of the machine grow as it writes. If the drive under them fills up, Hyper-V stops the
# machine in the middle of its work, so the space is checked before anything begins.
function Assert-FreeSpace {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][double]$NeedBytes, [Parameter(Mandatory)][string]$What)
    $drive = [IO.Path]::GetPathRoot($Path)
    $free = (New-Object IO.DriveInfo $drive).AvailableFreeSpace
    Write-Note ("{0} needs up to {1:N1} GB; {2} has {3:N1} GB free" -f $What, ($NeedBytes / 1GB), $drive, ($free / 1GB))
    if ($free -lt $NeedBytes) { Stop-WithError ("Not enough free space on {0} for {1}. Nothing was changed." -f $drive, $What) }
}

# Waits until the platform answers on its health endpoint.
function Wait-PlatformHealthy {
    param([Parameter(Mandatory)][string]$Url, [double]$Minutes = 20)
    $deadline = (Get-Date).AddMinutes($Minutes)
    while ((Get-Date) -lt $deadline) {
        try {
            # Direct, never through the server's proxy: the machine is on a private network.
            $request = [Net.WebRequest]::Create("$Url/health")
            $request.Proxy = $null
            $request.Timeout = 5000
            $response = $request.GetResponse()
            $ok = [int]$response.StatusCode -eq 200
            $response.Close()
            if ($ok) { return $true }
        }
        catch { }
        Start-Sleep -Seconds 5
    }
    return $false
}

<#
    What an installation's docker-compose.override.yml adds, for moving it into the machine:
    the files on the host it mounts (an HTTPS certificate, a proxy configuration...), the host
    ports it publishes (443...), and the images it names. Only reads; copies nothing.

    Returns Text (the override with each mounted host path replaced by ./migrated/<name>),
    Files (Source = the path on this server, Name = its name under migrated/, Missing),
    Ports and Images. Compose's short and long volume forms are both read.
#>
function Get-OverrideMigration {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Root)
    $lines = @(Get-Content -LiteralPath $Path)
    $files = New-Object System.Collections.ArrayList
    $names = @{}
    $ports = New-Object System.Collections.ArrayList
    $images = New-Object System.Collections.ArrayList
    $hostPath = '(?:[A-Za-z]:[\\/]|\.{1,2}[\\/])[^:"'']*'
    $short = "^(?<lead>\s*-\s*[""']?)(?<src>$hostPath)(?<rest>:/.*)$"
    $long = "^(?<lead>\s*source:\s*[""']?)(?<src>$hostPath)(?<rest>[""']?\s*)$"
    $out = foreach ($line in $lines) {
        if ($line -match '^\s*image:\s*["'']?(?<img>[^"''\s#]+)') { [void]$images.Add($Matches.img) }
        # Only ports published on every address: one bound to 127.0.0.1 was meant for this
        # server alone, and forwarding it would open it to the network.
        if ($line -match '^\s*-\s*["'']?(?:(?<ip>[\d.]+):)?(?<h>\d{1,5}):(?<c>\d{1,5})(?:/tcp)?["'']?\s*(#.*)?$') {
            if (-not $Matches.ip -or $Matches.ip -eq "0.0.0.0") { [void]$ports.Add([int]$Matches.h) }
        }
        elseif ($line -match '^\s*published:\s*["'']?(?<h>\d{1,5})') { [void]$ports.Add([int]$Matches.h) }
        $m = [regex]::Match($line, $short)
        if (-not $m.Success) { $m = [regex]::Match($line, $long) }
        if ($m.Success) {
            $src = $m.Groups["src"].Value
            $full = if ($src -match '^[A-Za-z]:') { $src } else { Join-Path $Root $src }
            $full = [IO.Path]::GetFullPath($full.Replace("/", "\"))
            $leaf = Split-Path $full -Leaf
            $name = $leaf; $n = 2
            while ($names.ContainsKey($name.ToLower()) -and $names[$name.ToLower()] -ne $full.ToLower()) { $name = "$n-$leaf"; $n++ }
            if (-not $names.ContainsKey($name.ToLower())) {
                $names[$name.ToLower()] = $full.ToLower()
                [void]$files.Add([pscustomobject]@{ Source = $full; Name = $name; Missing = -not (Test-Path -LiteralPath $full) })
            }
            $m.Groups["lead"].Value + "./migrated/$name" + $m.Groups["rest"].Value
        }
        else { $line }
    }
    [pscustomobject]@{
        Text   = ($out -join [char]10) + [char]10
        Files  = @($files)
        Ports  = @($ports | Sort-Object -Unique)
        Images = @($images | Sort-Object -Unique)
    }
}
