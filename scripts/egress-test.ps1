<#
.SYNOPSIS
    Proves the platform contacts nothing on the internet except the documented update addresses.

.DESCRIPTION
    Runs the platform built from this checkout in an isolated Compose project whose database
    and API sit on a Docker network with no route out. The only way out is a small forward
    proxy (scripts\egress\proxy.mjs) that allows the addresses listed under "Network access"
    in deploy\README.md and records every attempt, allowed or refused.

    Then it does everything that reaches the internet: switches on all three scanners
    (Grype, Trivy, OSV) and the malicious-package list and the vendors' CVE records, updates every database, sends an
    SBOM with known vulnerabilities and waits for a finding. Last, it switches on "Check versions in
    the public registries". It checks:

      - every update succeeded through the allowed addresses alone;
      - the finding appeared, so the downloaded databases work;
      - no package registry is asked before that switch is on, and afterwards all four are, and answer;
      - nothing tried any other address (the proxy log is the evidence);
      - a direct connection, bypassing the proxy, cannot leave the network at all.

    Never touches the `sbom-platform` project. The run's volumes are left in place and
    listed at the end (the vulnerability databases are a few GB); delete them from Docker
    Desktop when done. Everything the run writes goes under var\egress\<run>.

.EXAMPLE
    .\scripts\egress-test.ps1
    .\scripts\egress-test.ps1 -SkipBuild     # reuse images built by an earlier run
#>
[CmdletBinding()]
param(
    [string]$ApiImage = "sbom-platform/api:egress",
    [string]$WebImage = "sbom-platform/web:egress",
    [switch]$SkipBuild,
    [int]$Port = 18089
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
Set-Location $repoRoot

$runId = Get-Date -Format "yyyyMMdd-HHmmss"
$project = "sbom-egress-$runId"
$work = Join-Path $repoRoot "var\egress\$runId"
$baseUrl = "http://127.0.0.1:$Port"

# The documented allow-list (deploy\README.md, "Network access"). Keep the two in step.
$allowList = @(
    "grype.anchore.io",
    "mirror.gcr.io",
    "osv-vulnerabilities.storage.googleapis.com",
    "github.com",
    "codeload.github.com",
    "api.deps.dev",
    "pypi.org",
    "repo.packagist.org",
    "proxy.golang.org"
)
# Asked only with "Check versions in the public registries" on.
$registries = @("api.deps.dev", "pypi.org", "repo.packagist.org", "proxy.golang.org")

if ($project -notmatch '^sbom-egress-\d{8}-\d{6}$') { throw "Refusing to run: '$project' is not an egress-test project." }

# --- output -------------------------------------------------------------------
$results = New-Object System.Collections.Generic.List[object]
function Write-Step { param([string]$Text) Write-Host "==> $Text" -ForegroundColor Cyan }
function Write-Note { param([string]$Text) Write-Host "    $Text" -ForegroundColor DarkGray }
function Add-Result {
    param([string]$Check, [bool]$Ok, [string]$Detail = "")
    $results.Add([pscustomobject]@{ Check = $Check; Result = $(if ($Ok) { "PASS" } else { "FAIL" }); Detail = $Detail })
    Write-Host ("    [{0}] {1} {2}" -f $(if ($Ok) { "PASS" } else { "FAIL" }), $Check, $Detail) -ForegroundColor $(if ($Ok) { "Green" } else { "Red" })
}

# --- docker (stderr carries ordinary progress; success is read from the exit code) ---------
function Invoke-Docker {
    param([Parameter(Mandatory)][string[]]$DockerArgs, [switch]$AllowFail)
    $previous = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = & docker @DockerArgs 2>&1; $code = $LASTEXITCODE }
    finally { $ErrorActionPreference = $previous }
    $lines = @($out | ForEach-Object { "$_" })
    if ($code -ne 0 -and -not $AllowFail) { throw "docker $($DockerArgs -join ' ') failed (exit $code):`n$($lines -join "`n")" }
    return $lines
}
function Invoke-Compose {
    param([Parameter(Mandatory)][string[]]$ComposeArgs, [switch]$AllowFail)
    return Invoke-Docker -DockerArgs (@("compose", "-p", $project, "--project-directory", $work, "-f", (Join-Path $work "docker-compose.yml"), "-f", (Join-Path $work "egress.override.yml"), "--env-file", (Join-Path $work ".env")) + $ComposeArgs) -AllowFail:$AllowFail
}

# --- http (JSON bodies through a file: PowerShell 5.1 strips quotes from native arguments) ---
$cookieJar = Join-Path $work "cookies.txt"
$tmpBody = Join-Path $work "body.json"
$STATUS = "<<<HTTP_STATUS>>>"
function Invoke-Api {
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Path, $Body, [int]$TimeoutSec = 120)
    $curlArgs = @("-s", "--noproxy", "*", "-m", "$TimeoutSec", "-X", $Method, "$baseUrl$Path", "-b", $cookieJar, "-c", $cookieJar)
    if ($null -ne $Body) {
        [IO.File]::WriteAllText($tmpBody, ($Body | ConvertTo-Json -Depth 10 -Compress), (New-Object Text.UTF8Encoding $false))
        $curlArgs += @("-H", "Content-Type: application/json", "--data-binary", "@$tmpBody")
    }
    $curlArgs += @("-w", "$STATUS%{http_code}")
    $raw = (& curl.exe @curlArgs) -join "`n"
    $idx = $raw.LastIndexOf($STATUS)
    if ($idx -lt 0) { return [pscustomobject]@{ Status = 0; Json = $null; Text = $raw } }
    $text = $raw.Substring(0, $idx)
    $json = $null; try { $json = $text | ConvertFrom-Json } catch { }
    return [pscustomobject]@{ Status = [int]$raw.Substring($idx + $STATUS.Length); Json = $json; Text = $text }
}
function Assert-Status {
    param($Response, [int[]]$Expected, [string]$What)
    if ($Expected -notcontains $Response.Status) { throw "$What returned HTTP $($Response.Status): $($Response.Text)" }
    return $Response
}
function New-Secret { param([int]$Length)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $chars = ""
    while ($chars.Length -lt $Length) { $b = New-Object byte[] 48; $rng.GetBytes($b); $chars += ([Convert]::ToBase64String($b) -replace '[+/=]', '') }
    return $chars.Substring(0, $Length)
}

# ==============================================================================
Write-Host ""
Write-Host "SBOM Platform - egress allow-list test" -ForegroundColor Cyan
Write-Host ("=" * 66) -ForegroundColor DarkGray
Write-Note "project   $project"
Write-Note "allowed   $($allowList -join ', ')"
Write-Note "work dir  $work"

$null = Invoke-Docker -DockerArgs @("info", "--format", "{{.ServerVersion}}")
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) { throw "Port $Port is already in use. Stop what uses it, or pass -Port." }
New-Item -ItemType Directory -Force -Path (Join-Path $work "egress") | Out-Null

if (-not $SkipBuild) {
    Write-Step "Building the images of this checkout"
    $null = Invoke-Docker -DockerArgs @("build", "--platform", "linux/amd64", "-f", "packages/api/Dockerfile", "-t", $ApiImage, ".")
    $null = Invoke-Docker -DockerArgs @("build", "--platform", "linux/amd64", "-f", "packages/web/Dockerfile", "-t", $WebImage, ".")
}

# --- the installation -------------------------------------------------------------
Copy-Item "deploy\docker-compose.yml" $work
New-Item -ItemType Directory -Force -Path (Join-Path $work "ca") | Out-Null
Copy-Item "scripts\egress\proxy.mjs", "scripts\egress\fence-check.mjs" (Join-Path $work "egress")
$adminPassword = New-Secret 20
$ciToken = (New-Secret 48).ToLower()
@"
SBOM_PORT=$Port
PUBLIC_URL=$baseUrl
SESSION_SECRET=$(New-Secret 64)
SECRETS_KEY=$(New-Secret 48)
INGEST_TOKENS=ci:$ciToken
BOOTSTRAP_ADMIN_EMAIL=admin@sbom.local
BOOTSTRAP_ADMIN_PASSWORD=$adminPassword
POSTGRES_PASSWORD=$(New-Secret 32)
SBOM_IMAGE_API=$ApiImage
SBOM_IMAGE_WEB=$WebImage
APP_VERSION=egress-test
HTTP_PROXY=http://egress-proxy:3128
HTTPS_PROXY=http://egress-proxy:3128
NO_PROXY=localhost,127.0.0.1,db,api,web
LOG_LEVEL=info
"@ | Out-File -FilePath (Join-Path $work ".env") -Encoding ascii

# db and api only on `inside`, which has no route out. web also joins `outside` so its port
# can be published; it is nginx and never initiates a connection. The proxy joins both.
@"
services:
  egress-proxy:
    image: $ApiImage
    entrypoint: ["node"]
    command: ["/egress/proxy.mjs"]
    user: "0"
    healthcheck:
      disable: true
    environment:
      ALLOW: "$($allowList -join ',')"
      LOG: /egress/egress.jsonl
    volumes:
      - ./egress:/egress
    networks: [inside, outside]
  db:
    networks: [inside]
  api:
    networks: [inside]
  web:
    networks: [inside, outside]
networks:
  inside:
    internal: true
  outside: {}
"@ | Out-File -FilePath (Join-Path $work "egress.override.yml") -Encoding ascii

Write-Step "Starting the platform behind the allow-list proxy on port $Port"
$null = Invoke-Compose -ComposeArgs @("up", "-d")
$deadline = (Get-Date).AddMinutes(5); $healthy = $false
while ((Get-Date) -lt $deadline -and -not $healthy) {
    $healthy = (& curl.exe -s -o NUL -w "%{http_code}" --noproxy "*" -m 3 "$baseUrl/health" 2>$null) -eq "200"
    if (-not $healthy) { Start-Sleep -Seconds 3 }
}
if (-not $healthy) { throw "The platform did not become healthy. docker compose -p $project logs api" }

$null = Assert-Status (Invoke-Api POST "/api/v1/auth/login" @{ email = "admin@sbom.local"; password = $adminPassword }) 200 "admin sign-in"

# --- 1. the fence holds -------------------------------------------------------------
Write-Step "Checking the fence: no direct route out"
# Run in a throwaway container on the same network as the API, with the same settings.
$fenceArgs = @("run", "--rm", "--no-deps", "-T", "-v", "$((Join-Path $work "egress") -replace "\\", "/"):/egress", "--entrypoint", "node", "api", "/egress/fence-check.mjs")
$direct = Invoke-Compose -ComposeArgs ($fenceArgs + "direct") -AllowFail
# Judged on the script's own answer, not the exit code: a container that fails to start also
# exits non-zero, and that proves nothing about the fence.
$directLine = @($direct | Where-Object { $_ -match "no direct route|connected directly" }) | Select-Object -Last 1
Add-Result "direct connection from the API network is impossible" ([string]$directLine -match "no direct route") "$directLine"
$viaProxy = Invoke-Compose -ComposeArgs ($fenceArgs + "proxy") -AllowFail
$proxyLine = @($viaProxy | Where-Object { $_ -match "proxy answered|proxy unreachable" }) | Select-Object -Last 1
Add-Result "an address outside the list is refused by the proxy" ([string]$proxyLine -match " 403 ") "$proxyLine"

# Sent before scanning is switched on: OSV downloads only the ecosystems the data contains,
# so with no data its update has nothing to fetch and proves nothing.
# Public packages with known, fixed vulnerabilities, so that each of the four registries has one to answer for.
Write-Step "Sending an SBOM with log4j-core 2.14.1 (Log4Shell) and packages of four other kinds"
$sbom = Join-Path $work "sbom.json"
$doc = @{
    bomFormat = "CycloneDX"; specVersion = "1.5"; version = 1; serialNumber = "urn:uuid:$([guid]::NewGuid())"
    metadata = @{ component = @{ type = "application"; name = "egress-test-app"; version = "1.0.0" } }
    components = @(
        @{ type = "library"; name = "log4j-core"; version = "2.14.1"; purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" },
        @{ type = "library"; name = "lodash"; version = "4.17.15"; purl = "pkg:npm/lodash@4.17.15" },
        @{ type = "library"; name = "jinja2"; version = "2.10"; purl = "pkg:pypi/jinja2@2.10" },
        @{ type = "library"; group = "guzzlehttp"; name = "guzzle"; version = "6.5.0"; purl = "pkg:composer/guzzlehttp/guzzle@6.5.0" },
        @{ type = "library"; name = "golang.org/x/text"; version = "v0.3.0"; purl = "pkg:golang/golang.org/x/text@v0.3.0" }
    )
}
[IO.File]::WriteAllText($sbom, ($doc | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding $false))
$raw = (& curl.exe -s --noproxy "*" -m 120 -X POST "$baseUrl/api/v1/scans" -H "Authorization: Bearer $ciToken" `
        -F "sbom=@$sbom" -F "app_name=egress-test-app" -F "commit_sha=egress1" -F "build_number=1" -F "branch=main" -F "environment=Production" -w "$STATUS%{http_code}") -join "`n"
$idx = $raw.LastIndexOf($STATUS)
$sent = $null; if ($idx -ge 0) { try { $sent = $raw.Substring(0, $idx) | ConvertFrom-Json } catch { } }
if ($idx -lt 0 -or $raw.Substring($idx + $STATUS.Length) -ne "201" -or -not $sent.scanId) {
    $why = $raw; if ($sent.error.message) { $why = $sent.error.message }
    throw "The platform refused the test SBOM: $why"
}
$scanId = $sent.scanId

# --- 2. every update, through the allowed addresses only ------------------------------------
Write-Step "Switching on Grype, Trivy, OSV and vulnerability scanning"
$null = Assert-Status (Invoke-Api PUT "/api/v1/admin/vuln/provider" @{ scanners = @{ grype = $true; trivy = $true; osv = $true; xray = $false } }) 200 "switch scanners on"
$null = Assert-Status (Invoke-Api PATCH "/api/v1/admin/vuln/settings" @{ enabled = $true }) 200 "enable scanning"

# Switching scanning on starts an update by itself, so the test waits for whatever runs and
# then reads the outcome, rather than racing it with a second request.
Write-Step "Waiting for the vulnerability database update (several minutes: a few hundred MB)"
$okOutcomes = @("updated", "already-current", "unchanged")
$deadline = (Get-Date).AddMinutes(60)
do {
    Start-Sleep -Seconds 15
    $vulnStatus = (Invoke-Api GET "/api/v1/admin/vuln/status").Json
} while ((Get-Date) -lt $deadline -and ($vulnStatus.updates.inProgress -or $null -eq $vulnStatus.updates.last))
$last = $vulnStatus.updates.last
if ($okOutcomes -notcontains $last.outcome) {
    # The automatic run failed or was skipped: one manual attempt, which the test then judges.
    $u = Invoke-Api POST "/api/v1/admin/vuln/update" -TimeoutSec 3600
    $last = $u.Json
}
Add-Result "vulnerability database update" ($okOutcomes -contains $last.outcome) "$($last.outcome): $($last.message)"
# The scanners' part of the status is the last known answer: only one read after the update ended counts.
$deadline = (Get-Date).AddMinutes(2)
do {
    $vulnStatus = (Invoke-Api GET "/api/v1/admin/vuln/status").Json
    $fresh = $vulnStatus.updates.last.finishedAt -and -not $vulnStatus.scannersRefreshing -and `
        ([datetime]$vulnStatus.scannersCheckedAt -gt [datetime]$vulnStatus.updates.last.finishedAt)
    if (-not $fresh) { Start-Sleep -Seconds 3 }
} while ((Get-Date) -lt $deadline -and -not $fresh)
Add-Result "scanner status read after the update" ([bool]$fresh) "update ended $($vulnStatus.updates.last.finishedAt), read $($vulnStatus.scannersCheckedAt)"
foreach ($sc in @($vulnStatus.scanners | Where-Object { $_.enabled })) {
    Add-Result "$($sc.name) database installed" ([bool]$sc.database.present) "$($sc.problem)"
}
(Invoke-Api GET "/api/v1/admin/vuln/status").Text | Out-File (Join-Path $work "vuln-status.json") -Encoding utf8

Write-Step "Updating the malicious-package list"
$null = Assert-Status (Invoke-Api PATCH "/api/v1/admin/malicious/settings" @{ enabled = $true }) 200 "enable malicious-package checks"
$deadline = (Get-Date).AddMinutes(30)
do {
    Start-Sleep -Seconds 10
    $attempt = @((Invoke-Api GET "/api/v1/admin/malicious/history?limit=1").Json.attempts)[0]
} while ((Get-Date) -lt $deadline -and ($null -eq $attempt -or $null -eq $attempt.finishedAt))
if ($okOutcomes -notcontains $attempt.outcome) { $attempt = (Invoke-Api POST "/api/v1/admin/malicious/update" -TimeoutSec 1800).Json }
Add-Result "malicious-package list update" ($okOutcomes -contains $attempt.outcome) "$($attempt.outcome): $($attempt.message)"

Write-Step "Loading the vendors' CVE records"
$null = Assert-Status (Invoke-Api PUT "/api/v1/admin/vuln/fix-sources" @{ cveRecords = $true }) 200 "use the vendors' CVE records"
$deadline = (Get-Date).AddMinutes(30)
do {
    Start-Sleep -Seconds 10
    $load = (Invoke-Api GET "/api/v1/admin/vuln/fix-sources").Json.cve
} while ((Get-Date) -lt $deadline -and ($null -eq $load.last -or $load.loading))
Add-Result "CVE records load" ($okOutcomes -contains $load.last.outcome) "$($load.last.outcome): $($load.last.published) published records. $($load.last.message)"

# --- 3. the databases work -------------------------------------------------------------
Write-Step "Waiting for the Log4Shell finding"
$null = Invoke-Api POST "/api/v1/admin/vuln/sweep"
$found = $false; $deadline = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $deadline -and -not $found) {
    $found = (Invoke-Api GET "/api/v1/scans/$scanId/vulnerabilities").Text -match "CVE-2021-44228"
    if (-not $found) { Start-Sleep -Seconds 10 }
}
Add-Result "Log4Shell found in the test SBOM" $found

# --- 4. the package registries -----------------------------------------------------------
$log = Join-Path $work "egress\egress.jsonl"
function Read-ProxyLog { if (Test-Path $log) { Get-Content $log | ForEach-Object { $_ | ConvertFrom-Json } } }
# "Check versions in the public registries" was off until here: nobody may have been asked.
$asked = @(Read-ProxyLog | Where-Object { $registries -contains $_.host } | ForEach-Object { $_.host } | Sort-Object -Unique)
Add-Result "no package registry is asked while the switch is off" ($asked.Count -eq 0) ($asked -join ", ")

Write-Step "Switching on 'Check versions in the public registries' and waiting for its first round"
$null = Assert-Status (Invoke-Api PUT "/api/v1/admin/vuln/fix-sources" @{ publicVersions = $true }) 200 "check versions in the public registries"
$deadline = (Get-Date).AddMinutes(10)
do {
    Start-Sleep -Seconds 5
    $public = (Invoke-Api GET "/api/v1/admin/vuln/fix-sources").Json.versions.public
} while ((Get-Date) -lt $deadline -and ($public.asking -or $public.waiting -gt 0 -or $public.read -lt $doc.components.Count))
Add-Result "every test package has its list of versions" ($public.read -eq $doc.components.Count -and $public.packages -eq $public.read) `
    "$($public.read) of $($doc.components.Count) read, $($public.failed) failed, $($public.unknown) unknown. $($public.lastError.message)"

# --- 5. the evidence -------------------------------------------------------------------
Write-Step "Reading the proxy log"
$entries = @(Read-ProxyLog)
$hosts = $entries | Group-Object host | Sort-Object Name
foreach ($h in $hosts) {
    $denied = @($h.Group | Where-Object { -not $_.allowed }).Count
    Write-Note ("{0,-48} {1,4} allowed {2,4} refused" -f $h.Name, ($h.Count - $denied), $denied)
}
$upstreamErrors = @($entries | Where-Object { $_.upstreamError } | ForEach-Object { "$($_.host): $($_.upstreamError)" } | Sort-Object -Unique)
if ($upstreamErrors.Count -gt 0) { Write-Note "Allowed but unreachable (a network problem, not the platform): $($upstreamErrors -join '; ')" }
# A connection that failed has two lines: the attempt and its error.
$missing = @($registries | Where-Object { $r = $_; $mine = @($entries | Where-Object { $_.host -eq $r -and $_.allowed })
    $errors = @($mine | Where-Object { $_.upstreamError }).Count; $mine.Count - 2 * $errors -lt 1 })
Add-Result "all four package registries were reached" ($missing.Count -eq 0) $(if ($missing.Count) { "not: " + ($missing -join ", ") } else { $registries -join ", " })
# The npm registry is the fence check's own deliberate attempt.
$unexpected = @($entries | Where-Object { -not $_.allowed -and $_.host -ne "registry.npmjs.org" } | ForEach-Object { $_.host } | Sort-Object -Unique)
Add-Result "nothing tried an address outside the list" ($unexpected.Count -eq 0) ($unexpected -join ", ")

# --- report ----------------------------------------------------------------------------
$null = Invoke-Compose -ComposeArgs @("logs", "--no-color", "api") -AllowFail | Out-File (Join-Path $work "api.log") -Encoding utf8
Write-Step "Stopping the test installation (its volumes are kept)"
$null = Invoke-Compose -ComposeArgs @("down") -AllowFail

$failed = @($results | Where-Object Result -eq "FAIL").Count
$results | Format-Table -AutoSize | Out-String | Tee-Object -FilePath (Join-Path $work "report.txt") | Write-Host
Write-Note "Volumes of this run (delete them in Docker Desktop when done):"
Invoke-Docker -DockerArgs @("volume", "ls", "--filter", "label=com.docker.compose.project=$project", "--format", "{{.Name}}") | ForEach-Object { Write-Note "  $_" }
if ($failed -gt 0) { Write-Host "$failed check(s) failed. Evidence in $work" -ForegroundColor Red; exit 1 }
Write-Host "All checks passed." -ForegroundColor Green
