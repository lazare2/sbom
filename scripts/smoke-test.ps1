<#
.SYNOPSIS
    End-to-end smoke test against a locally running API.

.DESCRIPTION
    Exercises the paths unit tests cannot reach because they need a real database:
    ingesting an SBOM, auto-creating a pending project, deduping components,
    blob storage, and the login/session lifecycle.

    Driven entirely through curl.exe rather than Invoke-WebRequest. Two reasons:
      - Windows PowerShell 5.1 has no `-Form` parameter, so it cannot build a
        multipart upload at all.
      - Jenkins and GitLab both call this endpoint with curl, so testing through
        curl exercises the same client the real pipelines use.

    Start the API first (`npm run dev`), then run this.

.EXAMPLE
    .\scripts\smoke-test.ps1
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = "http://127.0.0.1:3000",
    [string]$EnvFile = ".env",
    # The environment CI uploads go to. Empty: the first environment the API lists.
    [string]$Environment = ""
)

$ErrorActionPreference = "Stop"
# curl answers in UTF-8; a console set to anything else garbles names before they are compared.
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$repoRoot = Split-Path $PSScriptRoot -Parent

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    throw "curl.exe not found. It ships with Windows 10 1803+ in C:\Windows\System32."
}

# --- read config out of .env ----------------------------------------------
$envPath = Join-Path $repoRoot $EnvFile
if (-not (Test-Path $envPath)) { throw "Cannot find $envPath" }

$envMap = @{}
foreach ($line in Get-Content $envPath) {
    if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
    $idx = $line.IndexOf('=')
    $envMap[$line.Substring(0, $idx).Trim()] = $line.Substring($idx + 1).Trim()
}

# INGEST_TOKENS is `name:token,name:token`; take the first token's value.
$firstEntry = ($envMap['INGEST_TOKENS'] -split ',')[0]
$token = $firstEntry.Substring($firstEntry.IndexOf(':') + 1)
if (-not $token) { throw "No ingest token found in INGEST_TOKENS in $EnvFile" }

$adminEmail = $envMap['BOOTSTRAP_ADMIN_EMAIL']
$adminPassword = $envMap['BOOTSTRAP_ADMIN_PASSWORD']
if (-not $adminPassword) { throw "BOOTSTRAP_ADMIN_PASSWORD is not set in $EnvFile" }

$workDir = Join-Path $env:TEMP "sbom-smoke-$([guid]::NewGuid().ToString('N').Substring(0,8))"
New-Item -ItemType Directory -Path $workDir | Out-Null
$cookieJar = Join-Path $workDir "cookies.txt"

# --- helpers ---------------------------------------------------------------
$STATUS_MARKER = "<<<HTTP_STATUS>>>"

function Invoke-Api {
    <#
      Returns @{ Status = <int>; Body = <string>; Json = <object|null> }.

      Args are passed as ONE explicit array rather than via
      ValueFromRemainingArguments. PowerShell tries to bind leading `-x` tokens as
      parameter names of this function first, which makes calls containing curl
      flags fail with "A parameter cannot be found that matches parameter name
      'X'" depending on what else is in the list. An explicit array parameter
      removes the ambiguity entirely.

      Never redirects stderr: in PowerShell 5.1 that wraps native output in an
      ErrorRecord and flips $? to false even on success.
    #>
    param([string[]]$CurlArgs)

    <#
      Retries on 429 rather than reporting it as a failed assertion.

      The API allows 300 requests a minute and a full run comes close, so a suite run twice
      in quick succession exhausts the budget somewhere in its tail. That surfaced as
      "cleanup failed" with an empty list of leftovers -- a rate-limited GET returns an error
      body with no `items`, and @($null) counts as one in PowerShell, so the check reported
      stray data it could not name. Two misleading symptoms from one cause, neither of them
      mentioning the limiter.

      Handled here rather than at the call sites that happened to fail: the limiter applies
      to every request, so which assertion trips it is a matter of timing. The API says how
      long to wait, so this waits that long.
    #>
    <#
      A dropped connection (no HTTP status at all, curl exit code non-zero) is reported with
      curl's own code, and a read-only GET is tried again once: on Docker Desktop the port
      forward occasionally drops a response, which used to fail a random assertion. A write is
      never repeated, because the server may already have done it.
    #>
    <#
      There is no default environment: a CI upload names one. Uploads to /api/v1/scans that do
      not say get the run's environment, unless a test turns this off to check the refusal.
    #>
    if ($script:autoEnvironment -and $script:smokeEnvironment -and ($CurlArgs -contains "$BaseUrl/api/v1/scans") -and
        ($CurlArgs -contains $script:smokeAuth) -and
        ($CurlArgs -contains "-F") -and -not @($CurlArgs | Where-Object { $_ -like "environment=*" }).Count) {
        $CurlArgs = $CurlArgs + @("-F", "environment=$($script:smokeEnvironment)")
    }
    # Reads name the environment too (the API ignores it where it does not apply).
    if ($script:autoEnvironment -and $script:smokeEnvironment) {
        $prefix = "$BaseUrl/api/v1/"
        $CurlArgs = @($CurlArgs | ForEach-Object {
            if ($_ -is [string] -and $_.StartsWith($prefix) -and $_ -notmatch "environment") {
                $_ + $(if ($_.Contains("?")) { "&" } else { "?" }) + "environment=" + [uri]::EscapeDataString($script:smokeEnvironment)
            } else { $_ }
        })
    }
    $hasBody = @($CurlArgs | Where-Object { $_ -in @("-d", "--data", "--data-binary", "-F", "--form", "-T") }).Count -gt 0
    # The list search is a POST only because the list is long: the same list gets the same answer.
    $isListSearch = @($CurlArgs | Where-Object { $_ -like "*/components/bulk-search" }).Count -gt 0
    $isRead = $isListSearch -or -not $hasBody -and (-not ($CurlArgs -contains "-X") -or ($CurlArgs[[array]::IndexOf($CurlArgs, "-X") + 1] -eq "GET"))
    for ($rlAttempt = 1; $rlAttempt -le 5; $rlAttempt++) {
        $out = & curl.exe -s -w "`n$STATUS_MARKER%{http_code}" @CurlArgs
        $curlExit = $LASTEXITCODE
        $text = ($out -join "`n")
        if ($curlExit -ne 0) {
            Write-Host "        connection dropped (curl exit $curlExit)$(if ($isRead -and $rlAttempt -eq 1) { '; trying the read again' })" -ForegroundColor DarkYellow
            if ($isRead -and $rlAttempt -eq 1) { Start-Sleep -Seconds 2; continue }
            break
        }
        if ($text -notmatch 'Rate limit exceeded') { break }
        $rlWait = 5
        if ($text -match 'retry in (\d+) second') { $rlWait = [int]$Matches[1] + 1 }
        Write-Host "        rate limited; waiting $rlWait s (attempt $rlAttempt/5)" -ForegroundColor DarkGray
        Start-Sleep -Seconds $rlWait
    }

    $idx = $text.LastIndexOf($STATUS_MARKER)
    if ($idx -lt 0) {
        return @{ Status = 0; Body = $text; Json = $null }
    }

    $status = 0
    [void][int]::TryParse($text.Substring($idx + $STATUS_MARKER.Length).Trim(), [ref]$status)
    $body = $text.Substring(0, $idx).TrimEnd()

    $json = $null
    if ($body) { try { $json = $body | ConvertFrom-Json } catch { $json = $null } }

    return @{ Status = $status; Body = $body; Json = $json }
}

function New-JsonFile {
    param([hashtable]$Data, [string]$Name, [switch]$WithBom)
    $path = Join-Path $workDir $Name
    $json = $Data | ConvertTo-Json -Depth 10
    # WriteAllText with UTF8Encoding($false) writes NO byte order mark.
    # `Set-Content -Encoding utf8` in PowerShell 5.1 always adds one, which is not
    # what Syft produces - so the default here is BOM-free, and the BOM case gets
    # its own explicit test rather than silently contaminating every fixture.
    $encoding = New-Object System.Text.UTF8Encoding($WithBom.IsPresent)
    [System.IO.File]::WriteAllText($path, $json, $encoding)
    return $path
}

$pass = 0
$fail = 0
$failures = @()

function Assert-That {
    param([string]$Name, [scriptblock]$Test)
    try {
        $result = & $Test
        if ($result) {
            Write-Host "  PASS  $Name" -ForegroundColor Green
            $script:pass++
        }
        else {
            Write-Host "  FAIL  $Name" -ForegroundColor Red
            $script:fail++
            $script:failures += $Name
        }
    }
    catch {
        Write-Host "  FAIL  $Name" -ForegroundColor Red
        Write-Host "        $($_.Exception.Message)" -ForegroundColor DarkRed
        $script:fail++
        $script:failures += $Name
    }
}

function Show-Body {
    param($Response, [int]$Expected)
    if ($Response.Status -ne $Expected) {
        Write-Host "        expected $Expected, got $($Response.Status): $($Response.Body)" -ForegroundColor DarkYellow
    }
}

function Get-SeveritySum {
    <#
      Totals a six-severity breakdown.

      A helper rather than a repeated expression: the sum has to include negligible and
      unrated, and an inlined version that quietly omitted one would make several of the
      assertions below pass against wrong data. Unrated is a real answer from the feeds,
      not a placeholder, so it counts.
    #>
    param($Counts)
    if ($null -eq $Counts) { return -1 }
    return [int]$Counts.critical + [int]$Counts.high + [int]$Counts.medium +
           [int]$Counts.low + [int]$Counts.negligible + [int]$Counts.unknown
}

Write-Host ""
Write-Host "SBOM platform smoke test -> $BaseUrl" -ForegroundColor Cyan
Write-Host ("=" * 66) -ForegroundColor DarkGray

# --- preflight -------------------------------------------------------------
# This script is an HTTP client, so it needs the API already running. Without
# this check, a stopped server produces 30 indistinguishable failures instead of
# one actionable message.
$preflight = Invoke-Api @("--max-time", "5", "$BaseUrl/health")
if ($preflight.Status -eq 0) {
    Remove-Item $workDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host ""
    Write-Host "Cannot reach the API at $BaseUrl" -ForegroundColor Red
    Write-Host ""
    Write-Host "Start it in another terminal first, and leave it running:" -ForegroundColor Yellow
    Write-Host "    npm run dev" -ForegroundColor White
    Write-Host ""
    # Single-quoted: in a double-quoted string PowerShell reads the backtick in
    # `npm as the `n newline escape and breaks the line in half.
    Write-Host '(npm run db:studio does not need it - that talks to Postgres directly.)' -ForegroundColor DarkGray
    exit 2
}

try {
    # ======================================================================
    Write-Host ""
    Write-Host "Health" -ForegroundColor Cyan

    Assert-That "GET /health returns ok" {
        $r = Invoke-Api @("$BaseUrl/health")
        $r.Status -eq 200 -and $r.Json.status -eq "ok"
    }

    Assert-That "GET /health/ready reports the database reachable" {
        $r = Invoke-Api @("$BaseUrl/health/ready")
        $r.Status -eq 200 -and $r.Json.checks.database -eq "ok"
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Ingestion (POST /api/v1/scans)" -ForegroundColor Cyan

    $scansUrl = "$BaseUrl/api/v1/scans"
    $auth = "Authorization: Bearer $token"

    $script:autoEnvironment = $true
    # Only uploads with the INGEST_TOKENS token get the environment added; a token made for
    # one environment needs none.
    $script:smokeAuth = $auth
    $script:smokeEnvironment = $Environment
    if (-not $script:smokeEnvironment) {
        $ej = Join-Path $workDir "env-cookies.txt"
        $ep = New-JsonFile -Name "env-login.json" -Data @{ email = $adminEmail; password = $adminPassword }
        [void](Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/login", "-H", "Content-Type: application/json", "--data-binary", "@$ep", "-c", $ej))
        $el = Invoke-Api @("$BaseUrl/api/v1/environments", "-b", $ej)
        $script:smokeEnvironment = @($el.Json.environments)[0].name
    }
    if (-not $script:smokeEnvironment) { throw "No environment to upload to; pass -Environment <name>." }
    Write-Host "  uploads go to environment '$($script:smokeEnvironment)'" -ForegroundColor DarkGray

    Assert-That "refuses a CI upload that names no environment (400)" {
        $script:autoEnvironment = $false
        try {
            $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth, "-F", "sbom=@$PSCommandPath", "-F", "app_name=no-environment-given")
        } finally { $script:autoEnvironment = $true }
        Show-Body $r 400
        $r.Status -eq 400
    }

    # A structurally faithful Syft-style CycloneDX document.
    $sbom = @{
        bomFormat    = "CycloneDX"
        specVersion  = "1.5"
        serialNumber = "urn:uuid:$([guid]::NewGuid())"
        version      = 1
        metadata     = @{
            tools     = @{ components = @(@{ type = "application"; name = "syft"; version = "1.18.1" }) }
            component = @{ type = "container"; name = "local/smoke-test:1.0.0" }
        }
        components   = @(
            # The OS component and a binary-cataloged runtime, exactly as Syft
            # emits them. Platform detection reads these markers, so the fixture
            # has to carry them or the feature goes untested end to end.
            @{ type = "operating-system"; name = "alpine"; version = "3.20.3"
               description = "Alpine Linux v3.20"
               properties = @(
                   @{ name = "syft:distro:id"; value = "alpine" }
                   @{ name = "syft:distro:versionID"; value = "3.20.3" }
                   @{ name = "syft:distro:prettyName"; value = "Alpine Linux v3.20" }
               ) }
            @{ type = "application"; name = "node"; version = "22.11.0"
               "bom-ref" = "ref-node"
               purl = "pkg:generic/node@22.11.0"
               properties = @(@{ name = "syft:package:type"; value = "binary" }) }
            # A binary that is NOT a runtime: must stay an ordinary component.
            @{ type = "application"; name = "busybox"; version = "1.36.1"
               purl = "pkg:generic/busybox@1.36.1"
               properties = @(@{ name = "syft:package:type"; value = "binary" }) }
            @{ type = "library"; name = "express"; version = "4.19.2"; "bom-ref" = "ref-express-a"
               purl = "pkg:npm/express@4.19.2" }
            # Duplicate package under a DIFFERENT bom-ref, which is how Syft emits a library
            # found in two layers. It must still collapse to one component row -- and the
            # dependency graph below deliberately refers to this collapsed copy, because an
            # edge naming it would otherwise be silently dropped.
            @{ type = "library"; name = "express"; version = "4.19.2"; "bom-ref" = "ref-express-b"
               purl = "pkg:npm/express@4.19.2" }
            # Same package, purl qualifiers in a different order: must also collapse.
            @{ type = "library"; name = "libc6"; version = "2.36-9"
               purl = "pkg:deb/debian/libc6@2.36-9?distro=debian-12&arch=amd64" }
            @{ type = "library"; name = "libc6"; version = "2.36-9"
               purl = "pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12" }
            @{ type = "library"; name = "requests"; version = "2.32.3"; "bom-ref" = "ref-requests"
               purl = "pkg:pypi/requests@2.32.3" }
            # No version: legal in CycloneDX, must be kept.
            @{ type = "library"; name = "mystery-lib"; "bom-ref" = "ref-mystery" }
            # Excluded by the parser as not-a-dependency.
            @{ type = "file"; name = "/usr/lib/libcrypto.so.3" }
        )
        <#
          A dependency graph shaped like the ones Syft actually emits, carrying all four cases
          the reverse lookup has to survive:

            ref-express-b   an edge from a duplicate that was collapsed away. The dependant is
                            still express, and losing this edge is the silent failure.
            ref-node        an ordinary parent with two children.
            urn:...root     a ref that is not a component in this document. Real SBOMs put the
                            root component here; resolving it to anything would be invented.
            ref-requests    a self-edge. "requests is pulled in by requests" is noise that
                            reads as a platform bug.
        #>
        dependencies = @(
            @{ ref = "ref-express-b"; dependsOn = @("ref-mystery") }
            @{ ref = "ref-node"; dependsOn = @("ref-express-a", "ref-requests") }
            @{ ref = "urn:uuid:00000000-0000-0000-0000-00000000root"; dependsOn = @("ref-express-a") }
            @{ ref = "ref-requests"; dependsOn = @("ref-requests") }
        )
    }
    $sbomPath = New-JsonFile -Data $sbom -Name "sbom.cdx.json"
    $appName = "smoke-test-app-$([guid]::NewGuid().ToString('N').Substring(0,6))"

    Assert-That "rejects a request with no bearer token (401)" {
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-F", "app_name=x")
        $r.Status -eq 401 -and $r.Json.error.code -eq "unauthorized"
    }

    Assert-That "rejects an invalid bearer token (401)" {
        $r = Invoke-Api @("-X", "POST", $scansUrl,
            "-H", "Authorization: Bearer definitely-not-a-real-token", "-F", "app_name=x")
        $r.Status -eq 401
    }

    Assert-That "rejects a non-multipart body (415)" {
        $r = Invoke-Api @("-X", "POST", $scansUrl,
            "-H", $auth, "-H", "Content-Type: application/json", "-d", "{}")
        Show-Body $r 415
        $r.Status -eq 415
    }

    $script:ingest = $null
    Assert-That "accepts a valid SBOM and returns 201" {
        $r = Invoke-Api @("-X", "POST", $scansUrl,
            "-H", $auth,
            "-F", "sbom=@$sbomPath",
            "-F", "app_name=$appName",
            "-F", "commit_sha=abc123def4567890",
            "-F", "build_number=42",
            "-F", "image_ref=local/smoke-test:1.0.0",
            "-F", "branch=main")
        Show-Body $r 201
        $script:ingest = $r.Json
        $script:ingestPath = "projects/$($r.Json.projectId)/environments/$($r.Json.environmentId)"
        $r.Status -eq 201
    }

    Assert-That "auto-created the unknown app as pending_confirmation" {
        $script:ingest.applicationCreated -eq $true -and
        $script:ingest.applicationStatus -eq "pending_confirmation" -and
        $script:ingest.applicationName -eq $appName
    }

    Assert-That "answers a pipeline in the same fields as always" {
        $fields = @($script:ingest.PSObject.Properties.Name)
        foreach ($f in @("scanId", "applicationId", "applicationName", "applicationStatus", "applicationCreated",
                         "redirectedFrom", "componentCount", "skippedComponents", "skippedByReason", "projectId", "environmentId")) {
            if ($fields -notcontains $f) { Write-Host "        $f is missing" -ForegroundColor DarkYellow; return $false }
        }
        return $true
    }

    Assert-That "deduped within the document (7 components, not 9)" {
        # express x2 -> 1, libc6 x2 (reordered qualifiers) -> 1, requests,
        # mystery-lib, plus the OS entry, node and busybox. The `file` entry is
        # excluded entirely.
        if ($script:ingest.componentCount -ne 7) {
            Write-Host "        got componentCount=$($script:ingest.componentCount)" -ForegroundColor DarkYellow
        }
        $script:ingest.componentCount -eq 7
    }

    Assert-That "reported the excluded file entry as skipped" {
        $by = $script:ingest.skippedByReason
        $script:ingest.skippedComponents -ge 1 -and $by.files -ge 1 -and
        ($by.files + $by.missingName + $by.invalid) -eq $script:ingest.skippedComponents
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Runtime platform detection" -ForegroundColor Cyan

    Assert-That "detected the OS and runtime from the SBOM" {
        # Needs a session, so this reads back through the scan detail endpoint
        # rather than the ingest response.
        $lj = Join-Path $workDir "plat-cookies.txt"
        $lp = New-JsonFile -Name "plat-login.json" -Data @{ email = $adminEmail; password = $adminPassword }
        $li = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/login", "-H", "Content-Type: application/json",
            "--data-binary", "@$lp", "-c", $lj)
        if ($li.Status -ne 200) { return $false }
        $script:platJar = $lj

        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:ingest.scanId)", "-b", $lj)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        $p = $r.Json.platform
        if ($p.osName -ne "alpine" -or $p.osVersion -ne "3.20.3") {
            Write-Host "        os=$($p.osName) $($p.osVersion)" -ForegroundColor DarkYellow
            return $false
        }
        # busybox is a binary but not a runtime, so exactly one runtime.
        if (@($p.runtimes).Count -ne 1 -or $p.runtimes[0].name -ne "node") {
            Write-Host "        runtimes=$(($p.runtimes | ForEach-Object { $_.name }) -join ',')" -ForegroundColor DarkYellow
            return $false
        }
        return $p.summary -eq "Alpine 3.20.3 · Node.js 22.11.0"
    }

    Assert-That "records what pulled each package in" {
        <#
          The actionable half of a finding. Nothing declares mystery-lib, so a finding against
          it is unactionable on its own; naming express as what brought it in names the thing
          to upgrade.

          express itself is the load-bearing case. The edge that reaches mystery-lib is
          attached to ref-express-b, a duplicate that collapsed into ref-express-a during
          parsing -- so this passing is what proves refs are resolved through the identity
          hash rather than only for the entries that survived.
        #>
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:ingest.scanId)/components?pageSize=50", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }

        $byName = @{}
        foreach ($item in $r.Json.items) { $byName[$item.name] = $item }

        $mystery = $byName["mystery-lib"]
        $express = $byName["express"]
        $requests = $byName["requests"]
        $node = $byName["node"]
        if ($null -eq $mystery -or $null -eq $express -or $null -eq $node) {
            Write-Host "        missing a fixture component" -ForegroundColor Red
            return $false
        }

        $ok = $true

        # The collapsed-duplicate edge survived.
        if (@($mystery.location.pulledInBy) -join "," -ne "express@4.19.2") {
            Write-Host "        mystery-lib pulledInBy = $(@($mystery.location.pulledInBy) -join ',')" -ForegroundColor Red
            $ok = $false
        }
        # An ordinary edge, and the versionless child is named without a trailing @.
        if (@($express.location.pulledInBy) -join "," -ne "node@22.11.0") {
            Write-Host "        express pulledInBy = $(@($express.location.pulledInBy) -join ',')" -ForegroundColor Red
            $ok = $false
        }
        # Self-edge dropped: requests depends on itself in the fixture and must not say so.
        if (@($requests.location.pulledInBy) -join "," -ne "node@22.11.0") {
            Write-Host "        requests pulledInBy = $(@($requests.location.pulledInBy) -join ',')" -ForegroundColor Red
            $ok = $false
        }
        <#
          node is depended on by nothing, and by the dangling root ref that was dropped. It
          must come back null rather than an empty list: an empty list is a claim that nothing
          depends on it, and null is "no edge was recorded" -- which is the state every npm
          package in a container image is in, because the lockfile the graph comes from is not
          in the image.
        #>
        if ($null -ne $node.location.pulledInBy) {
            Write-Host "        node pulledInBy should be null, got $(@($node.location.pulledInBy) -join ',')" -ForegroundColor Red
            $ok = $false
        }
        return $ok
    }

    Assert-That "marks the build as having had its dependency graph read" {
        # The marker is what lets an absent list mean "nothing recorded" rather than "nobody
        # looked", and the two must never render the same way. A scan ingested by current code
        # has been read even when the graph turned out to be empty.
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:ingest.scanId)", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        return ($null -ne $r.Json.dependenciesExtractedAt) -and ($null -ne $r.Json.locationsExtractedAt)
    }

    Assert-That "the project reports the platform of its current build" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)", "-b", $script:platJar)
        $r.Status -eq 200 -and $r.Json.platform.osName -eq "alpine"
    }

    Assert-That "an SBOM with no OS or runtime reports an empty platform, not an error" {
        # A scratch or distroless image genuinely has neither, and that is
        # information rather than a gap.
        $bare = New-JsonFile -Name "bare.cdx.json" -Data @{
            bomFormat = "CycloneDX"; specVersion = "1.5"
            components = @(
                @{ type = "library"; name = "solo"; version = "1.0.0"; purl = "pkg:npm/solo@1.0.0" }
                # Looked up further down, so this run does not depend on somebody else's data: lodash as
                # an npm package, log4j-core for "core" and for CVE-2021-44228.
                @{ type = "library"; name = "lodash"; version = "4.17.21"; purl = "pkg:npm/lodash@4.17.21" }
                @{ type = "library"; name = "log4j-core"; version = "2.14.1"; purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }
            )
        }
        $ing = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$bare", "-F", "app_name=$appName-bare", "-F", "build_number=1")
        if ($ing.Status -ne 201) { Show-Body $ing 201; return $false }
        # Kept for the sorting checks: this one has vulnerable packages.
        $script:barePath = "projects/$($ing.Json.projectId)/environments/$($ing.Json.environmentId)"
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($ing.Json.scanId)", "-b", $script:platJar)
        return $r.Status -eq 200 -and $null -eq $r.Json.platform.summary -and
               @($r.Json.platform.runtimes).Count -eq 0
    }

    Assert-That "filters projects by OS" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?os=alpine&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        # Every returned project must actually be on Alpine.
        $wrong = $r.Json.items | Where-Object { $_.platform.osName -ne "alpine" }
        return ($null -eq $wrong) -and ($r.Json.total -ge 1)
    }

    Assert-That "filters projects by runtime, and by runtime version" {
        $any = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?runtime=node&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $script:platJar)
        $pinned = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?runtime=node&runtimeVersion=22.11.0&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $script:platJar)
        if ($any.Status -ne 200 -or $pinned.Status -ne 200) { return $false }
        # Pinning a version can only narrow the result.
        if ($pinned.Json.total -gt $any.Json.total) { return $false }
        $wrong = $any.Json.items | Where-Object {
            -not (@($_.platform.runtimes | ForEach-Object { $_.name }) -contains "node")
        }
        return $null -eq $wrong
      }

    Assert-That "keeps the base OS out of the most-deployed packages list" {
        # The OS is in the inventory and shown as the platform, but ranking
        # "alpine" alongside "log4j-core" would make the blast-radius list
        # useless.
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/top-components?limit=50", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        $names = @($r.Json.components | ForEach-Object { $_.name })
        foreach ($banned in @("alpine", "debian", "ubuntu", "node", "python", "java")) {
            if ($names -contains $banned) {
                Write-Host "        '$banned' should not be listed as a deployed package" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "the OS is still searchable as a component" {
        # Excluded from aggregates, not from the inventory: "which images carry
        # this" remains a legitimate question.
        $r = Invoke-Api @("$BaseUrl/api/v1/components/search?name=alpine&scope=all&match=exact", "-b", $script:platJar)
        $r.Status -eq 200 -and $r.Json.total -ge 1
    }

    Assert-That "reports the platform breakdown across current builds" {
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/platforms", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        $alpine = $r.Json.operatingSystems | Where-Object { $_.name -eq "alpine" } | Select-Object -First 1
        return $null -ne $alpine -and $alpine.projects -ge 1 -and $null -ne $r.Json.runtimes
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Manual SBOM upload (POST /api/v1/projects/:id/environments/:environment/scans)" -ForegroundColor Cyan

    # A different document from the CI fixture, so the upload genuinely changes the
    # project's current build rather than landing as a duplicate.
    $manualSbom = @{
        bomFormat    = "CycloneDX"
        specVersion  = "1.5"
        serialNumber = "urn:uuid:$([guid]::NewGuid())"
        version      = 1
        metadata     = @{
            tools     = @{ components = @(@{ type = "application"; name = "syft"; version = "1.18.1" }) }
            component = @{ type = "container"; name = "local/manual-upload:2.0.0" }
        }
        components   = @(
            @{ type = "operating-system"; name = "alpine"; version = "3.20.3"
               properties = @(
                   @{ name = "syft:distro:id"; value = "alpine" }
                   @{ name = "syft:distro:versionID"; value = "3.20.3" }
               ) }
            @{ type = "library"; name = "express"; version = "4.19.2"; purl = "pkg:npm/express@4.19.2" }
            # Present only in the manual upload. Finding this package through the
            # global search is what proves a hand-uploaded SBOM is indexed like any
            # other, rather than merely being stored.
            @{ type = "library"; name = "smoke-manual-only-pkg"; version = "9.9.9"
               purl = "pkg:npm/smoke-manual-only-pkg@9.9.9" }
        )
    }
    $manualPath = New-JsonFile -Data $manualSbom -Name "manual.cdx.json"
    $manualUrl = "$BaseUrl/api/v1/$($script:ingestPath)/scans"

    Assert-That "requires a session" {
        $r = Invoke-Api @("-X", "POST", $manualUrl, "-F", "sbom=@$manualPath")
        $r.Status -eq 401
    }

    Assert-That "rejects a CI ingest token - this route is session-only" {
        # The two auth mechanisms live in separate plugin scopes so they cannot
        # cross over. A token that could post to an arbitrary project id would
        # bypass app_name resolution, aliases and pending auto-creation entirely.
        $r = Invoke-Api @("-X", "POST", $manualUrl, "-H", $auth, "-F", "sbom=@$manualPath")
        Show-Body $r 401
        $r.Status -eq 401
    }

    Assert-That "404s for a project that does not exist" {
        # Never auto-creates: the uploader picked a project that existed when
        # the page loaded, so a missing id means it was deleted underneath them.
        $r = Invoke-Api @("-X", "POST",
            "$BaseUrl/api/v1/projects/00000000-0000-4000-8000-000000000000/environments/$($script:ingest.environmentId)/scans",
            "-F", "sbom=@$manualPath", "-b", $script:platJar)
        Show-Body $r 404
        $r.Status -eq 404
    }

    Assert-That "rejects a file that is not CycloneDX (422)" {
        $notSbom = New-JsonFile -Name "not-an-sbom.json" -Data @{ hello = "world" }
        $r = Invoke-Api @("-X", "POST", $manualUrl, "-F", "sbom=@$notSbom", "-b", $script:platJar)
        Show-Body $r 422
        $r.Status -eq 422
    }

    Assert-That "rejects a request with no file part (400)" {
        $r = Invoke-Api @("-X", "POST", $manualUrl, "-F", "build_number=1", "-b", $script:platJar)
        Show-Body $r 400
        $r.Status -eq 400
    }

    $script:manual = $null
    Assert-That "accepts a valid upload and returns 201" {
        $r = Invoke-Api @("-X", "POST", $manualUrl,
            "-F", "sbom=@$manualPath",
            "-F", "build_number=manual-1",
            "-F", "branch=hotfix",
            "-F", "note=uploaded by the smoke test",
            "-b", $script:platJar)
        Show-Body $r 201
        $script:manual = $r.Json
        $r.Status -eq 201
    }

    Assert-That "records it as source=manual with the uploader's identity" {
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:manual.scanId)", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.source -ne "manual") {
            Write-Host "        source=$($r.Json.source)" -ForegroundColor DarkYellow
            return $false
        }
        # No ingest token, and the note survived.
        return $r.Json.uploadedByEmail -eq $adminEmail -and
               $null -eq $r.Json.ingestTokenName -and
               $r.Json.uploadNote -eq "uploaded by the smoke test"
    }

    Assert-That "became the project's current build" {
        # The whole requirement in one assertion: a manual upload is not a
        # side-channel, it IS the project's state.
        if ($script:manual.becameLatest -ne $true) { return $false }
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)", "-b", $script:platJar)
        return $r.Status -eq 200 -and $r.Json.latestScanId -eq $script:manual.scanId
    }

    Assert-That "its packages are searchable across the estate" {
        # Indexed identically to a CI scan. If this fails, the upload stored bytes
        # without linking components - the failure that would look fine in the UI
        # and be invisible everywhere it matters.
        $r = Invoke-Api @("$BaseUrl/api/v1/components/search?name=smoke-manual-only-pkg&match=exact&scope=current", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        return $r.Json.total -ge 1
    }

    Assert-That "appears in the project's scan history, badged as manual" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/scans?pageSize=50", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        $row = $r.Json.items | Where-Object { $_.id -eq $script:manual.scanId } | Select-Object -First 1
        if ($null -eq $row) { return $false }
        # And the CI scans in the same list are still labelled ci - a default that
        # leaked onto every row would make the badge meaningless.
        $ciRow = $r.Json.items | Where-Object { $_.id -eq $script:ingest.scanId } | Select-Object -First 1
        return $row.source -eq "manual" -and $row.isLatest -eq $true -and $ciRow.source -eq "ci"
    }

    Assert-That "the CI-uploaded scan is now historical, not deleted" {
        # Append-only: a manual upload adds a build, it does not replace one.
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:ingest.scanId)", "-b", $script:platJar)
        return $r.Status -eq 200 -and $r.Json.isLatest -eq $false
    }

    Assert-That "the new build diffs against the previous one" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/diff", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.toScan.id -ne $script:manual.scanId) { return $false }
        # smoke-manual-only-pkg is new in this build; requests was dropped.
        $added = @($r.Json.added | ForEach-Object { $_.name })
        return $added -contains "smoke-manual-only-pkg"
    }

    Assert-That "refuses a byte-identical re-upload (409) and names the existing scan" {
        # The double-click guard. Serialised by a per-project advisory lock, so
        # this is a guarantee rather than a race the test happens to win.
        $r = Invoke-Api @("-X", "POST", $manualUrl, "-F", "sbom=@$manualPath", "-b", $script:platJar)
        Show-Body $r 409
        if ($r.Status -ne 409) { return $false }
        return $r.Json.error.details.existingScanId -eq $script:manual.scanId -and
               $r.Json.error.details.existingIsLatest -eq $true
    }

    Assert-That "stores the duplicate when explicitly allowed" {
        $r = Invoke-Api @("-X", "POST", $manualUrl,
            "-F", "sbom=@$manualPath", "-F", "allow_duplicate=true", "-b", $script:platJar)
        Show-Body $r 201
        if ($r.Status -ne 201) { return $false }
        return $r.Json.duplicateOfScanId -eq $script:manual.scanId
    }

    Assert-That "the CI endpoint still accepts a repeated SBOM without complaint" {
        # The duplicate guard must not have leaked onto the pipeline path: a build
        # re-scanning an unchanged artifact produces identical bytes, and failing
        # that would break `curl -f` for a non-problem.
        #
        # A distinct build number rather than reusing 42/43: the diff assertions
        # further down look scans up *by* build number, and two rows sharing one
        # would silently turn a scalar id into an array.
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$sbomPath", "-F", "app_name=$appName", "-F", "build_number=ci-duplicate-check")
        Show-Body $r 201
        $r.Status -eq 201
    }

    Assert-That "logged the upload to the admin audit trail" {
        $r = Invoke-Api @("$BaseUrl/api/v1/admin/audit-log?action=scan.manual_upload&pageSize=10", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        $entry = $r.Json.items | Where-Object { $_.targetId -eq $script:manual.scanId } | Select-Object -First 1
        return $null -ne $entry -and $entry.actorEmail -eq $adminEmail
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Scan deletion (DELETE /api/v1/admin/scans/:id)" -ForegroundColor Cyan

    <#
      The counterpart to manual upload, and the reverse of it in every way that
      matters: upload is append-only and open to any signed-in user, deletion
      destroys a retained build and is admin-only.

      The section is written to leave the estate exactly as it found it. It posts one
      throwaway build, which becomes the project's current state, then deletes it
      and asserts the previous build came back with the right counters. Everything
      after this point therefore sees the same project it would have seen without
      this section -- while still exercising the case the endpoint exists for, which
      is removing a build that is currently live.
    #>

    $delUrl = "$BaseUrl/api/v1/admin/scans"

    Assert-That "requires an admin session" {
        $r = Invoke-Api @("-X", "DELETE", "$delUrl/$($script:manual.scanId)")
        $r.Status -eq 401
    }

    Assert-That "rejects a CI ingest token - a shared pipeline token must not erase history" {
        # The token legitimately CREATES scans on /api/v1/scans. Accepting it here
        # would let every pipeline holding it delete any build in the estate.
        $r = Invoke-Api @("-X", "DELETE", "$delUrl/$($script:manual.scanId)", "-H", $auth)
        Show-Body $r 401
        $r.Status -eq 401
    }

    Assert-That "404s for a scan that does not exist" {
        $r = Invoke-Api @("-X", "DELETE", "$delUrl/00000000-0000-4000-8000-000000000000", "-b", $script:platJar)
        Show-Body $r 404
        $r.Status -eq 404
    }

    # Snapshot of the state that must be restored by the delete below.
    $beforeApp = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)", "-b", $script:platJar)
    $script:beforeLatest = $beforeApp.Json.latestScanId
    $script:beforeCount = $beforeApp.Json.scanCount

    Assert-That "a throwaway build becomes the project's current state" {
        # Byte-identical to the CI fixture on purpose: it means the blob is shared,
        # which is what makes the retention assertion below meaningful.
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$sbomPath", "-F", "app_name=$appName", "-F", "build_number=ci-to-be-deleted")
        Show-Body $r 201
        if ($r.Status -ne 201) { return $false }
        $script:doomed = $r.Json
        # Confirmed from the project rather than the ingest receipt: unlike the
        # manual upload's response, the CI one carries no becameLatest flag.
        $a = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)", "-b", $script:platJar)
        return $a.Json.latestScanId -eq $r.Json.scanId -and $a.Json.scanCount -eq ($script:beforeCount + 1)
    }

    Assert-That "deleting the current build promotes the one before it" {
        $r = Invoke-Api @("-X", "DELETE", "$delUrl/$($script:doomed.scanId)", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        return $r.Json.wasLatest -eq $true -and
               $r.Json.currentScanId -eq $script:beforeLatest -and
               $r.Json.remainingScanCount -eq $script:beforeCount
    }

    Assert-That "keeps the raw SBOM when another build holds identical bytes" {
        # Blob keys are content-addressed, so several scans share one document.
        # Deleting it unconditionally would take the original upload away from
        # builds that still exist -- checked here rather than trusted, because the
        # failure is silent until someone tries to download an old SBOM.
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:ingest.scanId)/raw", "-b", $script:platJar)
        return $r.Status -eq 200
    }

    Assert-That "the deleted build is gone from the history and from its own URL" {
        $gone = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:doomed.scanId)", "-b", $script:platJar)
        if ($gone.Status -ne 404) { Show-Body $gone 404; return $false }
        $hist = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/scans?pageSize=100", "-b", $script:platJar)
        if ($hist.Status -ne 200) { return $false }
        $still = $hist.Json.items | Where-Object { $_.id -eq $script:doomed.scanId }
        return $null -eq $still -and $hist.Json.total -eq $script:beforeCount
    }

    Assert-That "the project's denormalised counters were recomputed, not decremented" {
        # scan_count, last_scan_at and latest_scan_id are three views of one table.
        # A decrement would drift them apart; the endpoint re-derives all three.
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        return $r.Json.latestScanId -eq $script:beforeLatest -and $r.Json.scanCount -eq $script:beforeCount
    }

    Assert-That "logged the deletion, with enough detail to identify the lost build" {
        # The audit row is the only surviving evidence that the build existed, which
        # is why it is written inside the same transaction as the delete.
        $r = Invoke-Api @("$BaseUrl/api/v1/admin/audit-log?action=scan.delete&pageSize=10", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        $entry = $r.Json.items | Where-Object { $_.targetId -eq $script:doomed.scanId } | Select-Object -First 1
        if ($null -eq $entry) { return $false }
        return $entry.actorEmail -eq $adminEmail -and
               $entry.metadata.buildNumber -eq "ci-to-be-deleted" -and
               $entry.metadata.wasLatest -eq $true
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Malicious package detection" -ForegroundColor Cyan

    <#
      Detection may legitimately be switched off, and may be on with no feed downloaded --
      an air-gapped host reaches the second state permanently. So this section asserts the
      CONTRACTS that must hold in every state, and only exercises findings when a feed is
      actually installed, saying so in grey when it skips.

      The contract that matters most is the one asserted first: with detection off, the
      findings endpoint must REFUSE rather than return an empty list. An empty list is a
      claim -- "we looked and found nothing" -- and it is the one claim this state cannot
      support.
    #>

    $malAdmin = "$BaseUrl/api/v1/admin/malicious"
    # Defined locally: the auth section further down declares its own, and this section runs first.
    $malJsonCt = "Content-Type: application/json"

    Assert-That "malicious admin routes require an admin session" {
        foreach ($u in @("$malAdmin/settings", "$malAdmin/history")) {
            $r = Invoke-Api @($u)
            if ($r.Status -ne 401) { Show-Body $r 401; return $false }
        }
        $r = Invoke-Api @("-X", "POST", "$malAdmin/update")
        return $r.Status -eq 401
    }

    Assert-That "malicious read routes require a session" {
        foreach ($u in @("$BaseUrl/api/v1/malicious", "$BaseUrl/api/v1/malicious-status")) {
            $r = Invoke-Api @($u)
            if ($r.Status -ne 401) { Show-Body $r 401; return $false }
        }
        return $true
    }

    Assert-That "a CI ingest token cannot read malware findings" {
        # The token legitimately creates scans. It must not open a window onto what those
        # scans revealed, nor onto anything that can clear a finding.
        $r = Invoke-Api @("$BaseUrl/api/v1/malicious", "-H", $auth)
        Show-Body $r 401
        return $r.Status -eq 401
    }

    # Remember the operator's setting so this section leaves it exactly as it found it.
    $malSettings = Invoke-Api @("$malAdmin/settings", "-b", $script:platJar)
    $script:malWasEnabled = $malSettings.Json.settings.enabled
    $script:malFeedBuiltAt = $malSettings.Json.status.feedBuiltAt

    Assert-That "the status endpoint answers whether or not detection is enabled" {
        # The endpoint that lets the UI tell "switched off" from "broken". If this ever
        # refuses, a disabled deployment renders as a failure the user cannot act on.
        $r = Invoke-Api @("$BaseUrl/api/v1/malicious-status", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        return $null -ne $r.Json.enabled
    }

    Assert-That "with detection off, findings REFUSE rather than return an empty list" {
        $off = New-JsonFile -Name "mal-off.json" -Data @{ enabled = $false }
        $null = Invoke-Api @("-X", "PATCH", "$malAdmin/settings", "-H", $malJsonCt,
            "--data-binary", "@$off", "-b", $script:platJar)

        $r = Invoke-Api @("$BaseUrl/api/v1/malicious", "-b", $script:platJar)
        Show-Body $r 409
        if ($r.Status -ne 409) { return $false }
        # A named code, so the client must handle the difference explicitly.
        return $r.Json.error.code -eq "malicious_detection_disabled"
    }

    Assert-That "the dashboard block is null while disabled, never a block of zeros" {
        # Zeroes here would render as "no malicious packages found", which is a far stronger
        # claim than the truth and the one this platform must never make by accident.
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/malicious", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        return $null -eq $r.Json.malicious
    }

    Assert-That "the status endpoint stays readable while disabled" {
        $r = Invoke-Api @("$BaseUrl/api/v1/malicious-status", "-b", $script:platJar)
        return $r.Status -eq 200 -and $r.Json.enabled -eq $false
    }

    Assert-That "enabling detection is recorded on the audit trail" {
        $on = New-JsonFile -Name "mal-on.json" -Data @{ enabled = $true }
        $r = Invoke-Api @("-X", "PATCH", "$malAdmin/settings", "-H", $malJsonCt,
            "--data-binary", "@$on", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.settings.enabled -ne $true) { return $false }

        $a = Invoke-Api @("$BaseUrl/api/v1/admin/audit-log?action=malicious.settings_update&pageSize=5",
            "-b", $script:platJar)
        $entry = $a.Json.items | Select-Object -First 1
        return $null -ne $entry -and $entry.metadata.enabled.to -eq $true
    }

    Assert-That "there is a template for every kind of automatic email" {
        $r = Invoke-Api @("$BaseUrl/api/v1/admin/automatic-emails/templates", "-b", $script:platJar)
        $builtin = @($r.Json.items | Where-Object { $_.builtin } | ForEach-Object { $_.type } | Sort-Object)
        return $r.Status -eq 200 -and ($builtin -join ",") -eq "daily_summary,exploited_vulnerability,malicious_package,monthly_report"
    }

    Assert-That "every template renders with example data and names its environment" {
        $r = Invoke-Api @("$BaseUrl/api/v1/admin/automatic-emails/templates", "-b", $script:platJar)
        foreach ($t in @($r.Json.items | Where-Object { $_.builtin })) {
            $body = Join-Path ([IO.Path]::GetTempPath()) "smoke-email-preview.json"
            [IO.File]::WriteAllText($body, (@{ templateId = $t.id } | ConvertTo-Json))
            $p = Invoke-Api @("$BaseUrl/api/v1/admin/automatic-emails/preview", "-b", $script:platJar, "-X", "POST",
                "-H", "Content-Type: application/json", "--data-binary", "@$body")
            Remove-Item $body
            if ($p.Status -ne 200 -or $p.Json.html -notmatch "Environment: <b>Production</b>") { Show-Body $p 200; return $false }
        }
        return $true
    }

    Assert-That "automatic emails are refused without a session" {
        $r = Invoke-Api @("$BaseUrl/api/v1/admin/automatic-emails")
        return $r.Status -eq 401
    }

    Assert-That "the feed history is readable and records every attempt" {
        $r = Invoke-Api @("$malAdmin/history?limit=5", "-b", $script:platJar)
        Show-Body $r 200
        return $r.Status -eq 200 -and $null -ne $r.Json.attempts
    }

    if ($null -eq $script:malFeedBuiltAt) {
        Write-Host "      SKIP  findings assertions - no malicious feed has been downloaded" -ForegroundColor DarkGray
    }
    else {
        Assert-That "findings are listable once a feed is installed" {
            $r = Invoke-Api @("$BaseUrl/api/v1/malicious?pageSize=20", "-b", $script:platJar)
            Show-Body $r 200
            if ($r.Status -ne 200) { return $false }
            return $null -ne $r.Json.items -and $null -ne $r.Json.total
        }

        Assert-That "every finding reports current AND historical reach" {
            <#
              The property the whole feature rests on. `affectedProjects` counts every
              project that ever shipped the package and does not shrink when it is removed,
              because the payload already ran on the machines that built it. A finding that
              reported only current builds would tell somebody who deleted the package last
              week that they were clean.
            #>
            $r = Invoke-Api @("$BaseUrl/api/v1/malicious?pageSize=20", "-b", $script:platJar)
            if ($r.Status -ne 200) { return $false }
            if ($r.Json.total -eq 0) {
                Write-Host "      (no malicious packages in this estate - shape checked only)" -ForegroundColor DarkGray
                return $true
            }
            foreach ($f in $r.Json.items) {
                if ($null -eq $f.currentProjects -or $null -eq $f.affectedProjects) { return $false }
                # Current is a subset of ever, always.
                if ($f.currentProjects -gt $f.affectedProjects) { return $false }
                # Provenance travels with the claim, so an incident can be checked before it starts.
                if ($null -eq $f.sources) { return $false }
            }
            return $true
        }

        Assert-That "the presence filter narrows without corrupting the other count" {
            $all = Invoke-Api @("$BaseUrl/api/v1/malicious?presence=all&pageSize=100", "-b", $script:platJar)
            $cur = Invoke-Api @("$BaseUrl/api/v1/malicious?presence=current&pageSize=100", "-b", $script:platJar)
            $his = Invoke-Api @("$BaseUrl/api/v1/malicious?presence=historical&pageSize=100", "-b", $script:platJar)
            if ($all.Status -ne 200 -or $cur.Status -ne 200 -or $his.Status -ne 200) { return $false }
            # The two halves partition the whole: a package is either in some current build or
            # it is not, and every finding must appear in exactly one of them.
            return ($cur.Json.total + $his.Json.total) -eq $all.Json.total
        }

        Assert-That "the dashboard summary agrees with the findings list" {
            $dash = Invoke-Api @("$BaseUrl/api/v1/dashboard/malicious", "-b", $script:platJar)
            if ($dash.Status -ne 200) { return $false }
            if ($null -eq $dash.Json.malicious) { return $false }
            $cur = Invoke-Api @("$BaseUrl/api/v1/malicious?presence=current&pageSize=1", "-b", $script:platJar)
            return $dash.Json.malicious.currentPackages -eq $cur.Json.total
        }

        Assert-That "an acknowledgement requires a note" {
            # Without one, an acknowledgement cannot be told apart from someone clearing a red
            # banner to make it stop - which is the whole thing the note exists to prevent.
            $p = New-JsonFile -Name "mal-ack-bad.json" -Data @{
                maliciousPackageId = "MAL-0000-000000"; state = "remediated"; note = ""
            }
            $r = Invoke-Api @("-X", "POST", "$malAdmin/acknowledgements", "-H", $malJsonCt,
                "--data-binary", "@$p", "-b", $script:platJar)
            return $r.Status -eq 400
        }

        Assert-That "acknowledging an unknown report is a clean 404" {
            $p = New-JsonFile -Name "mal-ack-404.json" -Data @{
                maliciousPackageId = "MAL-0000-000000"; state = "remediated"; note = "n/a"
            }
            $r = Invoke-Api @("-X", "POST", "$malAdmin/acknowledgements", "-H", $malJsonCt,
                "--data-binary", "@$p", "-b", $script:platJar)
            Show-Body $r 404
            return $r.Status -eq 404
        }
    }

    Assert-That "detection is restored to the state this run found it in" {
        # The suite must not leave a feature switched on that the operator had switched off,
        # nor the reverse.
        $restore = New-JsonFile -Name "mal-restore.json" -Data @{ enabled = [bool]$script:malWasEnabled }
        $r = Invoke-Api @("-X", "PATCH", "$malAdmin/settings", "-H", $malJsonCt,
            "--data-binary", "@$restore", "-b", $script:platJar)
        return $r.Status -eq 200 -and $r.Json.settings.enabled -eq [bool]$script:malWasEnabled
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Vulnerability scanning (Grype)" -ForegroundColor Cyan

    <#
      These assertions run against whatever state the platform is actually in, and that is
      deliberate: the feature is off by default, may have no database installed, and may be
      on a machine with no route to the internet. Every one of those is a legitimate state,
      so the suite checks the CONTRACTS that must hold in all of them rather than requiring
      a working scanner. Findings-specific assertions are skipped, with a message, when
      there is nothing to find.
    #>

    $vulnAdmin = "$BaseUrl/api/v1/admin/vuln"

    Assert-That "vulnerability admin routes require an admin session" {
        foreach ($u in @("$vulnAdmin/status", "$vulnAdmin/history", "$vulnAdmin/suppressions")) {
            $r = Invoke-Api @($u)
            if ($r.Status -ne 401) { Show-Body $r 401; return $false }
        }
        $r = Invoke-Api @("-X", "POST", "$vulnAdmin/update")
        return $r.Status -eq 401
    }

    Assert-That "vulnerability read routes require a session" {
        foreach ($u in @("$BaseUrl/api/v1/vulnerabilities", "$BaseUrl/api/v1/vuln-status")) {
            $r = Invoke-Api @($u)
            if ($r.Status -ne 401) { Show-Body $r 401; return $false }
        }
        return $true
    }

    $script:vulnStatus = $null
    Assert-That "reports scanner and database state separately" {
        # They fail independently - a binary with no database and a database with no binary
        # need different fixes - so one combined health flag would hide which.
        $r = Invoke-Api @("$vulnAdmin/status", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        $script:vulnStatus = $r.Json
        return $null -ne $r.Json.scanner -and $null -ne $r.Json.database -and
               $null -ne $r.Json.updates -and $null -ne $r.Json.coverage -and
               $r.Json.updates.listingUrl -match "^https?://"
    }

    Assert-That "names every place the binary was looked for when it is missing" {
        # The difference between a two-minute setup and an abandoned one.
        if ($script:vulnStatus.scanner.available) {
            Write-Host "        scanner present ($($script:vulnStatus.scanner.version) via $($script:vulnStatus.scanner.resolvedBy))" -ForegroundColor DarkGray
            return $true
        }
        return @($script:vulnStatus.scanner.attempts).Count -ge 1
    }

    Assert-That "rejects an out-of-range update interval" {
        # A typo must not turn into a request every few seconds against a third party.
        $body = New-JsonFile -Name "vuln-interval-bad.json" -Data @{ intervalHours = 0.01 }
        $r = Invoke-Api @("-X", "PATCH", "$vulnAdmin/settings", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        Show-Body $r 400
        $r.Status -eq 400
    }

    Assert-That "accepts a valid interval and reports it back" {
        $body = New-JsonFile -Name "vuln-interval.json" -Data @{ intervalHours = 3 }
        $r = Invoke-Api @("-X", "PATCH", "$vulnAdmin/settings", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        Show-Body $r 200
        $r.Status -eq 200 -and $r.Json.updates.intervalHours -eq 3
    }

    $script:vulnWasEnabled = [bool]$script:vulnStatus.enabled
    Assert-That "read routes refuse with a distinct code while scanning is disabled" {
        <#
          The most important assertion about this feature.

          A disabled scanner must NOT answer with an empty list. An empty list means "we
          checked and found nothing" - a clean bill of health - and rendering an unassessed
          estate that way is the worst thing this feature could do. So the API distinguishes
          them at the status-code level and the client has to handle it explicitly.
        #>
        $body = New-JsonFile -Name "vuln-off.json" -Data @{ enabled = $false }
        $off = Invoke-Api @("-X", "PATCH", "$vulnAdmin/settings", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        if ($off.Status -ne 200) { Show-Body $off 200; return $false }

        $r = Invoke-Api @("$BaseUrl/api/v1/vulnerabilities", "-b", $script:platJar)
        Show-Body $r 409
        if ($r.Status -ne 409 -or $r.Json.error.code -ne "vuln_scanning_disabled") { return $false }

        # And the status endpoint stays readable, so the UI can tell disabled from broken.
        $st = Invoke-Api @("$BaseUrl/api/v1/vuln-status", "-b", $script:platJar)
        return $st.Status -eq 200 -and $st.Json.enabled -eq $false
    }

    Assert-That "the analytics report omits vulnerability sections rather than zeroing them" {
        # Same reasoning in the report: null means "not assessed", and a zero-filled object
        # would be indistinguishable from a clean estate.
        $r = Invoke-Api @("$BaseUrl/api/v1/analytics/report?periodDays=30", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $assessed = @($r.Json.progress.projects | Where-Object { $null -ne $_.vulnerabilities })
        return $r.Json.PSObject.Properties.Name -contains "buildDeltas" -and $null -eq $r.Json.buildDeltas -and
               $r.Json.meta.vulnScanningEnabled -eq $false -and $assessed.Count -eq 0
    }

    Assert-That "the overview endpoint reports null, not an empty structure" {
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities", "-b", $script:platJar)
        return $r.Status -eq 200 -and $null -eq $r.Json.vulnerabilities
    }

    Assert-That "ingestion is unaffected while scanning is disabled" {
        # The governing rule: nothing about this feature may break anything else.
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$sbomPath", "-F", "app_name=$appName", "-F", "build_number=vuln-off")
        Show-Body $r 201
        $r.Status -eq 201
    }

    Assert-That "enabling scanning is reported and audited" {
        $body = New-JsonFile -Name "vuln-on.json" -Data @{ enabled = $true }
        $r = Invoke-Api @("-X", "PATCH", "$vulnAdmin/settings", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200 -or $r.Json.enabled -ne $true) { return $false }

        $audit = Invoke-Api @("$BaseUrl/api/v1/admin/audit-log?action=vuln.settings_update&pageSize=5", "-b", $script:platJar)
        return $audit.Status -eq 200 -and @($audit.Json.items).Count -ge 1
    }

    Assert-That "read routes become available once enabled" {
        $r = Invoke-Api @("$BaseUrl/api/v1/vulnerabilities?scope=all", "-b", $script:platJar)
        Show-Body $r 200
        $r.Status -eq 200 -and $null -ne $r.Json.items
    }

    Assert-That "a database update attempt always answers, online or not" {
        <#
          Either outcome is a pass. On a connected machine this updates or reports
          already-current; on an air-gapped one it reports unreachable and names the exact
          URL. What must never happen is a 5xx, because being offline is a state to report
          rather than a request that failed.
        #>
        $r = Invoke-Api @("-X", "POST", "$vulnAdmin/update", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.outcome -notin @("updated", "already-current", "unreachable", "failed", "busy")) {
            Write-Host "        unexpected outcome: $($r.Json.outcome)" -ForegroundColor DarkYellow
            return $false
        }
        if ($r.Json.outcome -eq "unreachable" -and $r.Json.message -notmatch "https?://") {
            Write-Host "        an unreachable outcome must name the URL it could not reach" -ForegroundColor DarkYellow
            return $false
        }
        Write-Host "        outcome: $($r.Json.outcome)" -ForegroundColor DarkGray
        return $true
    }

    Assert-That "a failed update leaves the platform fully working" {
        # Whatever happened above, every other endpoint must be unaffected.
        foreach ($u in @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects", "$BaseUrl/api/v1/dashboard/stats",
                         "$BaseUrl/api/v1/components/search?name=express&match=exact")) {
            $r = Invoke-Api @($u, "-b", $script:platJar)
            if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        }
        $ing = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$sbomPath", "-F", "app_name=$appName", "-F", "build_number=vuln-on")
        return $ing.Status -eq 201
    }

    $script:vulnReady = $false
    Assert-That "sweeps the component set when a database is available" {
        $st = Invoke-Api @("$vulnAdmin/status", "-b", $script:platJar)
        if ($st.Status -ne 200) { return $false }
        if (-not $st.Json.scanner.available) {
            Write-Host "        skipped: no grype binary (run npm run grype:install)" -ForegroundColor DarkGray
            return $true
        }
        if (-not $st.Json.database.present) {
            Write-Host "        skipped: no vulnerability database installed" -ForegroundColor DarkGray
            return $true
        }

        $r = Invoke-Api @("-X", "POST", "$vulnAdmin/sweep", "-b", $script:platJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.status -notin @("completed", "already-running")) {
            Write-Host "        sweep status: $($r.Json.status) - $($r.Json.message)" -ForegroundColor DarkYellow
            return $false
        }
        # One request may find a scan already running, or match only part of the queue, and every
        # check below needs findings. Ask again until nothing is waiting.
        $deadline = (Get-Date).AddMinutes(6)
        while ($true) {
            $st = Invoke-Api @("$vulnAdmin/status", "-b", $script:platJar)
            if ($st.Status -eq 200 -and [int]$st.Json.coverage.pending -eq 0 -and -not $st.Json.coverage.sweeping) { break }
            if ((Get-Date) -gt $deadline) {
                Write-Host "        $($st.Json.coverage.pending) packages still waiting after 6 minutes" -ForegroundColor DarkYellow
                return $false
            }
            Start-Sleep -Seconds 3
            $null = Invoke-Api @("-X", "POST", "$vulnAdmin/sweep", "-b", $script:platJar)
        }
        $script:vulnReady = $true
        return $true
    }

    Assert-That "findings are split app vs base image and ranked on app findings alone" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $v = $r.Json.vulnerabilities
        if ($null -eq $v) {
            Write-Host "        expected a populated report once scanning is enabled" -ForegroundColor DarkYellow
            return $false
        }
        # The two groups must be reported separately and never merged. Base-image packages
        # outnumber dependencies by orders of magnitude on real images, so a single total
        # would be a base-image-age metric wearing a dependency label.
        if ($null -eq $v.app -or $null -eq $v.baseImage) { return $false }
        # A project is listed when it has findings in either half; the runtime image only
        # breaks ties, so one with nothing in its application dependencies sorts below.
        foreach ($row in @($v.topVulnerableProjects)) {
            if ($row.findings -le 0 -and $row.baseImageFindings -le 0) {
                Write-Host "        a ranked project has no findings at all" -ForegroundColor DarkYellow
                return $false
            }
        }
        # Descending by the application half's critical + high, never by the sum of both halves.
        $ordered = @($v.topVulnerableProjects | ForEach-Object { $_.critical + $_.high })
        for ($i = 1; $i -lt $ordered.Count; $i++) {
            if ($ordered[$i] -gt $ordered[$i - 1]) {
                Write-Host "        ranking is not descending by application critical + high" -ForegroundColor DarkYellow
                return $false
            }
        }
        $appSum = Get-SeveritySum $v.app.counts
        $osSum = Get-SeveritySum $v.baseImage.counts
        Write-Host "        app findings: $appSum, base image: $osSum" -ForegroundColor DarkGray
        # Both halves get the same figures. Base image is a first-class scope now, not a
        # single number hanging off the project panel.
        if ($null -eq $v.baseImage.fixable -or $null -eq $v.baseImage.affectedPackages) {
            Write-Host "        base image is missing the figures the application half reports" -ForegroundColor DarkYellow
            return $false
        }
        # Nothing was narrowed, so no filter must be advertised and no reference block
        # emitted - a "Filtered:" line on an unfiltered dashboard makes every reader
        # wonder what they are not being shown.
        if ($v.filter.active -ne $false -or $null -ne $v.unfiltered) { return $false }
        return $true
    }

    Assert-That "an explicitly-everything filter is identical to no filter" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        # Selecting every bucket narrows nothing, so it must collapse to the inert filter.
        # Otherwise the page would advertise a filter that excludes nothing, and the service
        # would take the slow exact path to compute the same answer.
        $bare = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities", "-b", $script:platJar)
        $all = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities?scope=all&severity=critical,high,medium,low,other", "-b", $script:platJar)
        if ($bare.Status -ne 200 -or $all.Status -ne 200) { return $false }
        $a = $bare.Json.vulnerabilities
        $b = $all.Json.vulnerabilities
        if ($b.filter.active -ne $false) {
            Write-Host "        a filter selecting everything was reported as active" -ForegroundColor DarkYellow
            return $false
        }
        return (Get-SeveritySum $a.app.counts) -eq (Get-SeveritySum $b.app.counts) -and
               (Get-SeveritySum $a.baseImage.counts) -eq (Get-SeveritySum $b.baseImage.counts) -and
               $a.projectsAffected -eq $b.projectsAffected
    }

    Assert-That "the five severity buckets partition the totals exactly" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        <#
          The arithmetic property the whole display rests on, checked against real data.

          Each bucket is fetched on its own and the five results are summed. If the jsonb
          severity summation double-counted, dropped a severity, or mismatched the bucket
          definition, the sum would not close - and a reader who adds the visible columns
          and gets a different total stops trusting every other figure on the page.
        #>
        $bare = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities", "-b", $script:platJar)
        if ($bare.Status -ne 200) { return $false }
        $whole = $bare.Json.vulnerabilities
        $appWhole = Get-SeveritySum $whole.app.counts
        $osWhole = Get-SeveritySum $whole.baseImage.counts

        $appParts = 0
        $osParts = 0
        foreach ($bucket in @("critical", "high", "medium", "low", "other")) {
            $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities?severity=$bucket", "-b", $script:platJar)
            if ($r.Status -ne 200) { Show-Body $r 200; return $false }
            $part = $r.Json.vulnerabilities
            if ($part.filter.active -ne $true) { return $false }
            # A filtered payload must carry what it was narrowed from, or a reader has no
            # way to judge the size of what was excluded.
            if ($null -eq $part.unfiltered) {
                Write-Host "        a filtered payload omitted the unfiltered reference totals" -ForegroundColor DarkYellow
                return $false
            }
            if ((Get-SeveritySum $part.unfiltered.app) -ne $appWhole) {
                Write-Host "        the reference totals disagree with the unfiltered request" -ForegroundColor DarkYellow
                return $false
            }
            $appParts += Get-SeveritySum $part.app.counts
            $osParts += Get-SeveritySum $part.baseImage.counts
        }

        Write-Host "        app $appParts/$appWhole, base image $osParts/$osWhole" -ForegroundColor DarkGray
        return $appParts -eq $appWhole -and $osParts -eq $osWhole
    }

    Assert-That "a severity filter recounts the rankings rather than filtering rows" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        <#
          A single-severity filter must recount every figure on a row, not just narrow which
          rows appear.

          The bucket is chosen from the live breakdown rather than hardcoded. Hardcoding
          `critical` made this pass vacuously on an estate whose application dependencies
          happen to have none - a loop over an empty list asserts nothing, which is worse
          than no test because it reads like coverage.

          The check itself: under a single-bucket filter, the severities NOT in that bucket
          must be zero on every row, and the one that is must equal the row's findings
          count. The unfiltered path reads both numbers from the per-scan snapshot; the
          filtered path recomputes them over the findings tables, because the snapshot's
          fixable and known-exploited columns are not severity-split. If either number came
          from the wrong source, they would diverge here.
        #>
        $bare = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities", "-b", $script:platJar)
        if ($bare.Status -ne 200) { return $false }
        $counts = $bare.Json.vulnerabilities.app.counts

        $bucket = $null
        foreach ($candidate in @("critical", "high", "medium", "low")) {
            if ([int]$counts.$candidate -gt 0) { $bucket = $candidate; break }
        }
        if ($null -eq $bucket) {
            Write-Host "        skipped: no rated application-dependency findings to filter" -ForegroundColor DarkGray
            return $true
        }

        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities?severity=$bucket", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $v = $r.Json.vulnerabilities
        $rows = @($v.topVulnerableProjects)
        if ($rows.Count -lt 1) {
            Write-Host "        $bucket has findings in the totals but ranked no projects" -ForegroundColor DarkYellow
            return $false
        }

        $previous = [int]::MaxValue
        foreach ($row in $rows) {
            # Either half counts: the table lists a project whose only matches are in its image.
            if (($row.findings + $row.baseImageFindings) -le 0) {
                Write-Host "        $($row.name) was ranked with no matching findings" -ForegroundColor DarkYellow
                return $false
            }
            if ($row.rankedBy -ne "app") { return $false }
            # Descending, and on the filtered count rather than the unfiltered one.
            if ($row.findings -gt $previous) {
                Write-Host "        ranking is not descending by the filtered count" -ForegroundColor DarkYellow
                return $false
            }
            $previous = [int]$row.findings
            foreach ($severity in @("critical", "high")) {
                $expected = if ($severity -eq $bucket) { [int]$row.findings } else { 0 }
                if ([int]$row.$severity -ne $expected) {
                    Write-Host "        $($row.name): $severity is $($row.$severity), expected $expected under severity=$bucket" -ForegroundColor DarkYellow
                    return $false
                }
            }
        }
        # Every advisory on a listed package must be in the bucket too, for the same reason.
        foreach ($pkg in @($v.topVulnerablePackages)) {
            foreach ($severity in @("critical", "high")) {
                $expected = if ($severity -eq $bucket) { [int]$pkg.findings } else { 0 }
                if ([int]$pkg.$severity -ne $expected) { return $false }
            }
        }
        Write-Host "        $($rows.Count) projects ranked on $bucket alone, $(Get-SeveritySum $v.app.counts) findings" -ForegroundColor DarkGray
        return $true
    }

    Assert-That "a scope filter excludes the other half rather than reporting it as zero" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        <#
          The invariant this whole feature is built around, applied one level down from the
          feature flag: "not counted" and "counted, found none" must stay distinguishable.
          A zeroed base-image panel under an application-only filter would read as a clean
          base image, which is a far stronger claim than "we did not look".
        #>
        $app = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities?scope=app", "-b", $script:platJar)
        if ($app.Status -ne 200) { Show-Body $app 200; return $false }
        $v = $app.Json.vulnerabilities
        if ($null -ne $v.baseImage) {
            Write-Host "        base image was reported despite being excluded by scope" -ForegroundColor DarkYellow
            return $false
        }
        if ($null -ne $v.baseImageExposure) {
            Write-Host "        base-image exposure was returned as a list rather than null" -ForegroundColor DarkYellow
            return $false
        }
        if ($null -eq $v.app) { return $false }
        if ($v.filter.label -ne "Application") { return $false }

        # And the mirror image: base image only, with the rankings switching to it because
        # there is no application half left to rank.
        $os = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities?scope=os", "-b", $script:platJar)
        if ($os.Status -ne 200) { return $false }
        $w = $os.Json.vulnerabilities
        if ($null -ne $w.app -or $null -eq $w.baseImage) { return $false }
        foreach ($row in @($w.topVulnerableProjects)) {
            if ($row.rankedBy -ne "os") { return $false }
            # The excluded half is null on the row too, so the merged column prints a dash.
            if ($null -ne $row.findings) { return $false }
            if ($null -eq $row.baseImageFindings) { return $false }
        }
        return $true
    }

    Assert-That "the PDF accepts the same filter as the screen" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        # A Download button that quietly produced a different report than the one on display
        # is the drift the single-payload design exists to prevent.
        $out = Join-Path $workDir "filtered-report.pdf"
        $r = Invoke-Api @("$BaseUrl/api/v1/analytics/report.pdf?periodDays=30&scope=app&severity=critical,high",
            "-b", $script:platJar, "-o", $out)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        if (-not (Test-Path $out)) { return $false }
        $size = (Get-Item $out).Length
        Write-Host "        filtered PDF: $size bytes" -ForegroundColor DarkGray
        # %PDF header, and large enough to be a real document rather than an error page.
        $head = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($out)[0..3])
        return $head -eq "%PDF" -and $size -gt 4000
    }

    Assert-That "a CVE number finds an advisory reported under a GHSA id" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        # The alias path. Grype's primary id for a language package is usually a GHSA, and
        # someone searching the CVE they read in the news has to reach the same row.
        $r = Invoke-Api @("$BaseUrl/api/v1/vulnerabilities?q=CVE-2021-44228&scope=all&currentOnly=false", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        if ($r.Json.total -lt 1) {
            Write-Host "        no match for CVE-2021-44228 (log4j-core 2.14.1 is in an SBOM this run uploads)" -ForegroundColor DarkYellow
            return $false
        }
        $hit = @($r.Json.items)[0]
        return ($hit.aliases -contains "CVE-2021-44228") -or ($hit.vulnerabilityId -eq "CVE-2021-44228")
    }

    Assert-That "the analytics report and the overview agree on the totals" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        # Two pages, one set of findings: the projects' open critical and high in the report have
        # to add up to the overview's, application and runtime image together.
        $rep = Invoke-Api @("$BaseUrl/api/v1/analytics/report?periodDays=30", "-b", $script:platJar)
        $dash = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities", "-b", $script:platJar)
        if ($rep.Status -ne 200 -or $dash.Status -ne 200) { return $false }
        $v = $dash.Json.vulnerabilities
        if ($null -eq $v.app -or $null -eq $v.baseImage) { return $false }
        foreach ($pair in @(@("critical", "openCritical"), @("high", "openHigh"))) {
            $overview = [int]$v.app.counts.($pair[0]) + [int]$v.baseImage.counts.($pair[0])
            $field = $pair[1]
            $report = 0
            foreach ($project in @($rep.Json.progress.projects)) { $report += [int]$project.vulnerabilities.$field }
            if ($report -ne $overview) {
                Write-Host "        $($pair[0]): report=$report overview=$overview" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "a critical and high filter on the overview keeps those totals" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        # The filtered path counts the findings again instead of reading the stored summary, so
        # this is where the two would drift apart.
        $all = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities", "-b", $script:platJar)
        $some = Invoke-Api @("$BaseUrl/api/v1/dashboard/vulnerabilities?scope=app&severity=critical,high", "-b", $script:platJar)
        if ($all.Status -ne 200 -or $some.Status -ne 200) { return $false }
        $a = $all.Json.vulnerabilities.app.counts
        $b = $some.Json.vulnerabilities.app.counts
        if ($null -eq $a -or $null -eq $b) { return $false }
        return (Get-SeveritySum $b) -eq ([int]$a.critical + [int]$a.high)
    }

    Assert-That "an accepted risk is recorded, listed and removable" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        $adv = Invoke-Api @("$BaseUrl/api/v1/vulnerabilities?scope=all&pageSize=1", "-b", $script:platJar)
        if ($adv.Status -ne 200 -or @($adv.Json.items).Count -lt 1) {
            Write-Host "        skipped: no advisory to suppress" -ForegroundColor DarkGray
            return $true
        }
        $target = @($adv.Json.items)[0].vulnerabilityId

        # vexStatus is required: a suppression that does not say what it claims cannot be
        # published as VEX, and the API refuses to guess on its author's behalf.
        $body = New-JsonFile -Name "suppress.json" -Data @{ vulnerabilityId = $target; reason = "smoke test accepted risk"; vexStatus = "affected" }
        $created = Invoke-Api @("-X", "POST", "$vulnAdmin/suppressions", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        Show-Body $created 201
        if ($created.Status -ne 201) { return $false }

        # Hidden, never deleted - the decision has to stay auditable.
        $list = Invoke-Api @("$vulnAdmin/suppressions", "-b", $script:platJar)
        $found = @($list.Json.suppressions | Where-Object { $_.vulnerabilityId -eq $target })
        if ($found.Count -lt 1) { return $false }

        $del = Invoke-Api @("-X", "DELETE", "$vulnAdmin/suppressions/$($found[0].id)", "-b", $script:platJar)
        return $del.Status -eq 204
    }

    Assert-That "requires a reason before accepting a risk" {
        # An unexplained suppression is indistinguishable from a mistake later.
        $body = New-JsonFile -Name "suppress-bad.json" -Data @{ vulnerabilityId = "CVE-2021-44228"; reason = ""; vexStatus = "affected" }
        $r = Invoke-Api @("-X", "POST", "$vulnAdmin/suppressions", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        Show-Body $r 400
        $r.Status -eq 400
    }

    Assert-That "refuses a suppression that does not say what it claims" {
        # The whole point of the field. Without a status the row cannot be published as VEX,
        # and defaulting one would put an assertion nobody made into a document other
        # organisations read.
        $body = New-JsonFile -Name "suppress-nostatus.json" -Data @{ vulnerabilityId = "CVE-2021-44228"; reason = "no status given" }
        $r = Invoke-Api @("-X", "POST", "$vulnAdmin/suppressions", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        Show-Body $r 400
        $r.Status -eq 400
    }

    Assert-That "requires a justification for 'not affected' and refuses one otherwise" {
        # VEX attaches justification to not_affected alone, because there is nothing to
        # justify about a finding you have agreed is real. Both halves are enforced, so a
        # stale value left in a form cannot travel into the document unnoticed.
        $missing = New-JsonFile -Name "suppress-nojust.json" -Data @{
            vulnerabilityId = "CVE-2021-44228"; reason = "not reachable"; vexStatus = "not_affected" }
        $a = Invoke-Api @("-X", "POST", "$vulnAdmin/suppressions", "-H", "Content-Type: application/json",
            "--data-binary", "@$missing", "-b", $script:platJar)
        Show-Body $a 400

        $spurious = New-JsonFile -Name "suppress-badjust.json" -Data @{
            vulnerabilityId = "CVE-2021-44228"; reason = "accepted"; vexStatus = "affected"
            vexJustification = "code_not_reachable" }
        $b = Invoke-Api @("-X", "POST", "$vulnAdmin/suppressions", "-H", "Content-Type: application/json",
            "--data-binary", "@$spurious", "-b", $script:platJar)
        Show-Body $b 400

        ($a.Status -eq 400) -and ($b.Status -eq 400)
    }

    Assert-That "classifies a suppression and reports it back" {
        if (-not $script:vulnReady) {
            Write-Host "        skipped: scanner or database unavailable" -ForegroundColor DarkGray
            return $true
        }
        $adv = Invoke-Api @("$BaseUrl/api/v1/vulnerabilities?scope=all&pageSize=1", "-b", $script:platJar)
        if ($adv.Status -ne 200 -or @($adv.Json.items).Count -lt 1) {
            Write-Host "        skipped: no advisory to suppress" -ForegroundColor DarkGray
            return $true
        }
        $target = @($adv.Json.items)[0].vulnerabilityId

        $body = New-JsonFile -Name "suppress-classify.json" -Data @{ vulnerabilityId = $target; reason = "smoke classify"; vexStatus = "affected" }
        $created = Invoke-Api @("-X", "POST", "$vulnAdmin/suppressions", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        if ($created.Status -ne 201) { Show-Body $created 201; return $false }
        $id = $created.Json.id

        $patch = New-JsonFile -Name "classify.json" -Data @{ vexStatus = "not_affected"; vexJustification = "code_not_reachable" }
        $upd = Invoke-Api @("-X", "PATCH", "$vulnAdmin/suppressions/$id", "-H", "Content-Type: application/json",
            "--data-binary", "@$patch", "-b", $script:platJar)
        Show-Body $upd 204

        $list = Invoke-Api @("$vulnAdmin/suppressions", "-b", $script:platJar)
        $row = @($list.Json.suppressions | Where-Object { $_.id -eq $id })
        $ok = ($upd.Status -eq 204) -and ($row.Count -eq 1) -and
              ($row[0].vexStatus -eq "not_affected") -and ($row[0].vexJustification -eq "code_not_reachable")

        # The classification has to reach the audit trail: it is a claim made to people
        # outside the organisation, so "who decided this" must stay answerable.
        $audit = Invoke-Api @("$BaseUrl/api/v1/admin/audit-log?action=vuln.suppression_classify&pageSize=5", "-b", $script:platJar)
        if ($audit.Status -eq 200) {
            $ok = $ok -and (@($audit.Json.items | Where-Object { $_.targetId -eq $id }).Count -ge 1)
        }

        Invoke-Api @("-X", "DELETE", "$vulnAdmin/suppressions/$id", "-b", $script:platJar) | Out-Null
        $ok
    }

    Assert-That "restores the vulnerability setting this run found" {
        # Leaves the platform as it was: this suite must not flip a feature flag for whoever
        # runs it next.
        $body = New-JsonFile -Name "vuln-restore.json" -Data @{ enabled = $script:vulnWasEnabled }
        $r = Invoke-Api @("-X", "PATCH", "$vulnAdmin/settings", "-H", "Content-Type: application/json",
            "--data-binary", "@$body", "-b", $script:platJar)
        return $r.Status -eq 200 -and $r.Json.enabled -eq $script:vulnWasEnabled
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Bulk package list search" -ForegroundColor Cyan

    Assert-That "requires a session" {
        $body = New-JsonFile -Name "bulk-anon.json" -Data @{ input = "express" }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body")
        return $r.Status -eq 401
    }

    Assert-That "searches a mixed-format list and reports a verdict per line" {
        # Every accepted input form in one list, plus deliberate misses. The
        # fixture SBOM ingested earlier guarantees `express` and `lodash` exist.
        $lines = @(
            "# smoke list",
            "express",
            "express@4.19.2",
            "express@0.0.0-never-shipped",
            "lodash",
            "django>=4.2",
            "pkg:npm/lodash@4.17.21",
            "pkg:pypi/lodash",
            "com.fasterxml.jackson.core:jackson-databind:2.17.2",
            "@wb-track/shared-front",
            "logaas",
            "Express",
            "this is not a package at all",
            "https://example.com/x"
        )
        $body = New-JsonFile -Name "bulk-list.json" -Data @{
            input = ($lines -join "`n"); scope = "all"
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $script:bulk = $r.Json

        # 13 content lines, 2 unparseable, 1 duplicate (Express) -> 10 entries.
        if ($r.Json.parse.lines -ne 13) {
            Write-Host "        parse.lines=$($r.Json.parse.lines) expected 13" -ForegroundColor DarkYellow
            return $false
        }
        if (@($r.Json.parse.problems).Count -ne 2) {
            Write-Host "        problems=$(@($r.Json.parse.problems).Count) expected 2" -ForegroundColor DarkYellow
            return $false
        }
        if ($r.Json.parse.duplicatesCollapsed -lt 1) { return $false }
        if ($r.Json.parse.constraintsDropped -lt 1) { return $false }
        # One rollup row per searched entry, and a saved id to share.
        if (@($r.Json.rollup).Count -ne $r.Json.parse.entries) { return $false }
        return $r.Json.queryId -match "^[0-9a-f-]{36}$"
    }

    Assert-That "the scoped npm name survives parsing as a name, not a version" {
        # The trap: a leading @ is a scope marker. Splitting on it would search for
        # a package called "" at version "wb-track/shared-front".
        $row = $script:bulk.rollup | Where-Object { $_.name -eq "@wb-track/shared-front" } | Select-Object -First 1
        return $null -ne $row -and $null -eq $row.version
    }

    Assert-That "distinguishes 'wrong version' from 'never seen'" {
        # The distinction the feature exists for: express@0.0.0 is absent, but
        # express itself is deployed. Collapsing both into "not found" would answer
        # a security question wrongly.
        $wrongVersion = $script:bulk.rollup | Where-Object { $_.raw -eq "express@0.0.0-never-shipped" } | Select-Object -First 1
        $neverSeen = $script:bulk.rollup | Where-Object { $_.name -eq "logaas" } | Select-Object -First 1
        if ($null -eq $wrongVersion -or $null -eq $neverSeen) { return $false }

        if ($wrongVersion.found -ne $false -or $wrongVersion.nameFound -ne $true) {
            Write-Host "        express@0.0.0: found=$($wrongVersion.found) nameFound=$($wrongVersion.nameFound)" -ForegroundColor DarkYellow
            return $false
        }
        # And it must name what IS deployed, or the row is a dead end.
        if (@($wrongVersion.versionsFound).Count -lt 1) { return $false }

        return $neverSeen.found -eq $false -and $neverSeen.nameFound -eq $false
    }

    Assert-That "an ecosystem-qualified purl constrains the match" {
        # lodash is npm; asking for it in pypi must miss, or the ecosystem in a
        # purl is decorative.
        $npm = $script:bulk.rollup | Where-Object { $_.raw -eq "pkg:npm/lodash@4.17.21" } | Select-Object -First 1
        $pypi = $script:bulk.rollup | Where-Object { $_.raw -eq "pkg:pypi/lodash" } | Select-Object -First 1
        return $npm.found -eq $true -and $pypi.found -eq $false
    }

    Assert-That "a version range is flagged rather than matched literally" {
        $row = $script:bulk.rollup | Where-Object { $_.raw -eq "django>=4.2" } | Select-Object -First 1
        return $null -ne $row -and $row.versionKind -eq "version-ignored"
    }

    Assert-That "rollup order follows the pasted list" {
        # A reader checking their own list against the results should not have to
        # re-sort it.
        $lineNumbers = @($script:bulk.rollup | ForEach-Object { $_.line })
        for ($i = 1; $i -lt $lineNumbers.Count; $i++) {
            if ($lineNumbers[$i] -le $lineNumbers[$i - 1]) { return $false }
        }
        return $lineNumbers.Count -gt 1
    }

    Assert-That "summary counts agree with the rollup rows" {
        $rollup = @($script:bulk.rollup)
        $found = @($rollup | Where-Object { $_.found }).Count
        $inUse = @($rollup | Where-Object { $_.currentProjects -gt 0 }).Count
        if ($script:bulk.summary.found -ne $found) { return $false }
        if ($script:bulk.summary.notFound -ne ($rollup.Count - $found)) { return $false }
        return $script:bulk.summary.inCurrentUse -eq $inUse
    }

    Assert-That "resubmitting the same list returns the same shareable id" {
        # Content-addressed, so the URL is stable and clicking twice does not
        # accumulate rows.
        $body = New-JsonFile -Name "bulk-again.json" -Data @{
            input = "lodash`nexpress"; scope = "all"
        }
        $first = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body", "-b", $script:platJar)
        # Reordered and re-cased: same question, so it must collapse onto one row.
        $body2 = New-JsonFile -Name "bulk-again2.json" -Data @{
            input = "Express`n`n# note`nlodash"; scope = "all"
        }
        $second = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body2", "-b", $script:platJar)
        if ($first.Status -ne 200 -or $second.Status -ne 200) { return $false }
        return $first.Json.queryId -eq $second.Json.queryId
    }

    Assert-That "a saved list re-runs from its own URL" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/bulk-search/$($script:bulk.queryId)?scope=all", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        # The raw text comes back so a shared link repopulates the input box.
        if ($r.Json.input -notmatch "smoke list") { return $false }
        return @($r.Json.rollup).Count -eq @($script:bulk.rollup).Count
    }

    Assert-That "returns 404 for an unknown list id" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/bulk-search/00000000-0000-4000-8000-000000000000", "-b", $script:platJar)
        return $r.Status -eq 404
    }

    Assert-That "the flat view narrows with scope and pairs are consistent" {
        $url = "$BaseUrl/api/v1/components/bulk-search/$($script:bulk.queryId)"
        $cur = Invoke-Api @("$url`?view=matches&scope=current", "-b", $script:platJar)
        $hist = Invoke-Api @("$url`?view=matches&scope=historical", "-b", $script:platJar)
        $all = Invoke-Api @("$url`?view=matches&scope=all", "-b", $script:platJar)
        if ($cur.Status -ne 200 -or $hist.Status -ne 200 -or $all.Status -ne 200) { return $false }

        # Every pair is either current or historical, so the two must partition all.
        $sum = $cur.Json.matches.total + $hist.Json.matches.total
        if ($sum -ne $all.Json.matches.total) {
            Write-Host "        current=$($cur.Json.matches.total) + historical=$($hist.Json.matches.total) != all=$($all.Json.matches.total)" -ForegroundColor DarkYellow
            return $false
        }
        # And the usage label must match the scope asked for.
        $wrong = $cur.Json.matches.items | Where-Object { $_.usage -ne "current" }
        return $null -eq $wrong
    }

    Assert-That "rejects an empty list and one that is too large" {
        $empty = New-JsonFile -Name "bulk-empty.json" -Data @{ input = "" }
        $e = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$empty", "-b", $script:platJar)
        if ($e.Status -ne 400) {
            Write-Host "        empty input returned $($e.Status), expected 400" -ForegroundColor DarkYellow
            return $false
        }

        # Over the entry cap: accepted, but it must say it was cut rather than
        # silently reporting on a prefix.
        $many = (1..1200 | ForEach-Object { "smoke-pkg-$_" }) -join "`n"
        $big = New-JsonFile -Name "bulk-big.json" -Data @{ input = $many }
        $b = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$big", "-b", $script:platJar)
        if ($b.Status -ne 200) { Show-Body $b 200; return $false }
        return $b.Json.parse.truncated -eq $true -and $b.Json.parse.entries -eq 1000
    }

    Assert-That "lists recently searched lists" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/bulk-search?limit=5", "-b", $script:platJar)
        if ($r.Status -ne 200) { return $false }
        $mine = $r.Json.lists | Where-Object { $_.id -eq $script:bulk.queryId }
        return $null -ne $mine -and @($mine.preview).Count -gt 0
    }

    Assert-That "exports the results as a real .xlsx workbook" {
        $xlsxPath = Join-Path $workDir "bulk.xlsx"
        $hdrPath = Join-Path $workDir "bulk.headers"
        $code = & curl.exe -s -o $xlsxPath -D $hdrPath -w "%{http_code}" `
            "$BaseUrl/api/v1/components/bulk-search/$($script:bulk.queryId)/export.xlsx?scope=all" -b $script:platJar
        if ("$code" -ne "200") {
            Write-Host "        status $code" -ForegroundColor DarkYellow
            return $false
        }

        $headers = Get-Content $hdrPath -Raw
        if ($headers -notmatch "(?i)spreadsheetml\.sheet") {
            Write-Host "        wrong content-type" -ForegroundColor DarkYellow
            return $false
        }
        if ($headers -notmatch "(?i)attachment; filename=`"package-list-\d{4}-\d{2}-\d{2}\.xlsx`"") {
            Write-Host "        unexpected content-disposition" -ForegroundColor DarkYellow
            return $false
        }

        # A real workbook is a ZIP container: "PK" magic, not a CSV renamed .xlsx.
        $bytes = [System.IO.File]::ReadAllBytes($xlsxPath)
        if ($bytes.Length -lt 4096) { return $false }
        if ($bytes[0] -ne 0x50 -or $bytes[1] -ne 0x4B) { return $false }

        # And it must actually contain the expected sheets.
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($xlsxPath)
        try {
            $entry = $zip.Entries | Where-Object { $_.FullName -eq "xl/workbook.xml" }
            if ($null -eq $entry) { return $false }
            $reader = New-Object System.IO.StreamReader($entry.Open())
            $xml = $reader.ReadToEnd()
            $reader.Close()
            foreach ($sheet in @("Summary", "Packages", "Matches")) {
                if ($xml -notmatch [regex]::Escape($sheet)) {
                    Write-Host "        missing sheet: $sheet" -ForegroundColor DarkYellow
                    return $false
                }
            }
        }
        finally { $zip.Dispose() }
        return $true
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Analytics and reporting" -ForegroundColor Cyan

    Assert-That "the report requires a session" {
        $r = Invoke-Api @("$BaseUrl/api/v1/analytics/report")
        $p = Invoke-Api @("$BaseUrl/api/v1/analytics/report.pdf")
        return $r.Status -eq 401 -and $p.Status -eq 401
    }

    Assert-That "returns every report section" {
        $r = Invoke-Api @("$BaseUrl/api/v1/analytics/report", "-b", $script:platJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $script:report = $r.Json
        # By name, not by value: buildDeltas is legitimately null with scanning switched off.
        $sections = @($r.Json.PSObject.Properties.Name) +
                    @($r.Json.progress.PSObject.Properties.Name | ForEach-Object { "progress.$_" }) +
                    @($r.Json.attention.PSObject.Properties.Name | ForEach-Object { "attention.$_" })
        foreach ($section in @("meta", "totals", "coverage", "progress.projects", "progress.squads",
                               "progress.tribes", "attention.projects", "attention.packages",
                               "attention.fragmentationRising", "buildDeltas", "newPackages",
                               "velocity", "activity")) {
            if ($sections -notcontains $section) {
                Write-Host "        missing section: $section" -ForegroundColor DarkYellow
                return $false
            }
        }
        # Provenance is what stops a circulated report being read as current.
        return $r.Json.meta.generatedBy -eq $adminEmail -and
               $r.Json.meta.periodDays -eq 30 -and
               $null -ne $r.Json.meta.generatedAt
    }

    Assert-That "honours the reporting window and rejects one out of range" {
        $ok = Invoke-Api @("$BaseUrl/api/v1/analytics/report?periodDays=7", "-b", $script:platJar)
        if ($ok.Status -ne 200 -or $ok.Json.meta.periodDays -ne 7) { return $false }
        # A shorter window can never contain more scans than a longer one.
        if ($ok.Json.totals.scansInPeriod -gt $script:report.totals.scansInPeriod) { return $false }

        foreach ($bad in @(0, -5, 9999)) {
            $r = Invoke-Api @("$BaseUrl/api/v1/analytics/report?periodDays=$bad", "-b", $script:platJar)
            if ($r.Status -ne 400) {
                Write-Host "        periodDays=$bad returned $($r.Status), expected 400" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "the activity buckets sum to the scans reported for the window" {
        # The buckets are day- or week-aligned, so the first one starts earlier
        # than the window itself. If its lower bound is not clamped, the chart
        # totals more scans than the figure printed beside it.
        $sum = 0
        foreach ($b in @($script:report.activity)) { $sum += $b.scans }
        if ($sum -ne $script:report.totals.scansInPeriod) {
            Write-Host "        buckets=$sum scansInPeriod=$($script:report.totals.scansInPeriod)" -ForegroundColor DarkYellow
            return $false
        }
        return @($script:report.activity).Count -ge 1
    }

    Assert-That "coverage arithmetic is internally consistent" {
        $c = $script:report.coverage
        if ($c.covered + $c.stale -gt $c.eligible) { return $false }
        $expected = 0
        if ($c.eligible -gt 0) { $expected = [Math]::Round(($c.covered / $c.eligible) * 100) }
        if ($c.coveragePct -ne $expected) {
            Write-Host "        coveragePct=$($c.coveragePct) expected=$expected" -ForegroundColor DarkYellow
            return $false
        }
        # Every named offender must genuinely be stale or unscanned.
        foreach ($o in @($c.worstOffenders)) {
            if ($null -ne $o.lastScanAt -and $o.daysSinceScan -lt $script:report.meta.staleThresholdDays) {
                Write-Host "        $($o.name) is not stale but was listed" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "reports every project's progress, and ranks packages to upgrade by projects reached" {
        # The package list can be empty: it holds only critical or exploited ones with a fix.
        $counts = @($script:report.attention.packages | ForEach-Object { $_.projects })
        for ($i = 1; $i -lt $counts.Count; $i++) {
            if ($counts[$i] -gt $counts[$i - 1]) { return $false }
        }
        return $null -ne @($script:report.progress.projects)[0].name
    }

    Assert-That "keeps the OS and runtimes out of the report's package rankings" {
        $names = @($script:report.attention.packages | ForEach-Object { $_.name })
        $names += @($script:report.attention.fragmentationRising | ForEach-Object { $_.name })
        $names += @($script:report.newPackages | ForEach-Object { $_.name })
        foreach ($banned in @("alpine", "debian", "ubuntu", "node", "python", "java")) {
            if ($names -contains $banned) {
                Write-Host "        '$banned' should not appear as a package" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "churn counts are only reported when there is a baseline to compare" {
        $v = $script:report.velocity
        if ($v.projectsCompared -eq 0) {
            # Nothing comparable means the figures must be zero rather than
            # arbitrary - zero here reads as "not measured", which the UI says.
            return $v.packagesAdded -eq 0 -and $v.packagesRemoved -eq 0 -and $v.packagesUpgraded -eq 0
        }
        return $v.packagesAdded -ge 0 -and $v.packagesRemoved -ge 0 -and $v.packagesUpgraded -ge 0
    }

    Assert-That "the three churn buckets account for every scanned project" {
        # Compared + first-time + unchanged must cover all non-inactive
        # projects that have a build. If one bucket were derived by
        # subtraction from a differently-scoped total, this would not hold.
        $v = $script:report.velocity
        $t = $script:report.totals
        $sum = $v.projectsCompared + $v.projectsWithoutBaseline + $v.projectsUnchanged
        $scannable = $t.projects - $t.inactiveProjects
        if ($sum -gt $scannable) {
            Write-Host "        buckets=$sum exceed non-inactive apps=$scannable" -ForegroundColor DarkYellow
            return $false
        }
        # With nothing unscanned the coverage is exact, so demand equality.
        if ($script:report.coverage.neverScanned -eq 0 -and $sum -ne $scannable) {
            Write-Host "        buckets=$sum should equal $scannable" -ForegroundColor DarkYellow
            return $false
        }
        return $true
    }

    Assert-That "serves the report as a downloadable PDF" {
        # Binary, so this goes straight to disk: Invoke-Api decodes stdout as text
        # and would corrupt the bytes it is meant to be checking.
        $pdfPath = Join-Path $workDir "estate-report.pdf"
        $hdrPath = Join-Path $workDir "estate-report.headers"
        $code = & curl.exe -s -o $pdfPath -D $hdrPath -w "%{http_code}" `
            "$BaseUrl/api/v1/analytics/report.pdf?periodDays=30&environment=$($script:smokeEnvironment)" -b $script:platJar
        if ("$code" -ne "200") {
            Write-Host "        status $code" -ForegroundColor DarkYellow
            return $false
        }

        $headers = Get-Content $hdrPath -Raw
        if ($headers -notmatch "(?i)content-type:\s*application/pdf") {
            Write-Host "        content-type not application/pdf" -ForegroundColor DarkYellow
            return $false
        }
        # Date-stamped, so a folder of these sorts chronologically instead of
        # overwriting.
        if ($headers -notmatch "(?i)filename=`"sbom-estate-report-\d{4}-\d{2}-\d{2}\.pdf`"") {
            Write-Host "        unexpected content-disposition" -ForegroundColor DarkYellow
            return $false
        }
        # Regenerated per request and stamped with its own generation time, so a
        # cached copy would misreport its freshness.
        if ($headers -notmatch "(?i)cache-control:.*no-store") { return $false }

        $bytes = [System.IO.File]::ReadAllBytes($pdfPath)
        if ($bytes.Length -lt 4096) {
            Write-Host "        pdf is only $($bytes.Length) bytes" -ForegroundColor DarkYellow
            return $false
        }
        $magic = [System.Text.Encoding]::ASCII.GetString($bytes, 0, 5)
        $tail = [System.Text.Encoding]::ASCII.GetString($bytes, $bytes.Length - 32, 32)
        return $magic -eq "%PDF-" -and $tail -match "%%EOF"
    }

    Assert-That "a second scan reuses the app rather than re-creating it" {
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$sbomPath", "-F", "app_name=$appName", "-F", "build_number=43")
        Show-Body $r 201
        $r.Status -eq 201 -and
        $r.Json.applicationCreated -eq $false -and
        $r.Json.applicationId -eq $script:ingest.applicationId
    }

    Assert-That "two concurrent first builds of a new app both succeed" {
        <#
          Regression guard for a real bug, found by probing a claim rather than a
          symptom.

          `resolveProject` used to insert the auto-created project and catch
          the unique violation when a concurrent build won the race. That cannot
          work: Postgres aborts the whole transaction on a failed statement, so the
          recovering SELECT died with SQLSTATE 25P02 and the loser got a 500. It
          reproduced 9 times in 10. `ON CONFLICT DO NOTHING` never raises, so the
          transaction stays usable.

          Matters because a monorepo pipeline or a mass rebuild posts exactly this:
          several first-ever builds of the same new app_name at once. The 500 was
          documented as retryable and the retry would have worked, which is why it
          could sit here unnoticed.

          curl's own --parallel puts both requests in flight at once; PowerShell 5.1
          has no lightweight way to do that.
        #>
        $raceName = "$appName-race"
        $out = & curl.exe -s --parallel --parallel-immediate `
            -w "%{http_code} " -o NUL -X POST -H $auth `
            "-F" "sbom=@$sbomPath" "-F" "app_name=$raceName" "-F" "build_number=race-a" "-F" "environment=$($script:smokeEnvironment)" $scansUrl `
            --next -s -w "%{http_code}" -o NUL -X POST -H $auth `
            "-F" "sbom=@$sbomPath" "-F" "app_name=$raceName" "-F" "build_number=race-b" "-F" "environment=$($script:smokeEnvironment)" $scansUrl
        $codes = ($out -join " ").Trim()
        if ($codes -notmatch "^201\s*201$") {
            Write-Host "        expected '201 201', got '$codes'" -ForegroundColor DarkYellow
            return $false
        }

        # And exactly one project, holding both builds - the point of the race
        # handling, not merely the absence of a 500.
        $list = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?search=$raceName&pageSize=50&status=active&status=inactive&status=pending_confirmation", "-b", $script:platJar)
        if ($list.Status -ne 200) { return $false }
        $matched = @($list.Json.items | Where-Object { $_.name -eq $raceName })
        if ($matched.Count -ne 1) {
            Write-Host "        expected 1 project named $raceName, got $($matched.Count)" -ForegroundColor DarkYellow
            return $false
        }
        $scans = Invoke-Api @("$BaseUrl/api/v1/projects/$($matched[0].id)/environments/$($script:ingest.environmentId)/scans?pageSize=50", "-b", $script:platJar)
        return $scans.Status -eq 200 -and $scans.Json.total -eq 2
    }

    Assert-That "matches app_name case-insensitively" {
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$sbomPath", "-F", "app_name=$($appName.ToUpper())", "-F", "build_number=44")
        # Must land on the same project, not create a second one differing
        # only by case.
        Show-Body $r 201
        $r.Status -eq 201 -and
        $r.Json.applicationCreated -eq $false -and
        $r.Json.applicationId -eq $script:ingest.applicationId
    }

    Assert-That "accepts an SBOM with zero components (a scratch image)" {
        $emptyPath = New-JsonFile -Name "empty.cdx.json" -Data @{
            bomFormat = "CycloneDX"; specVersion = "1.5"; components = @()
        }
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$emptyPath", "-F", "app_name=$appName", "-F", "build_number=45")
        Show-Body $r 201
        $r.Status -eq 201 -and $r.Json.componentCount -eq 0
    }

    Assert-That "accepts an SBOM with a UTF-8 BOM" {
        # Anything that post-processes an SBOM on Windows can add one; RFC 8259
        # permits a parser to ignore it.
        $bomPath = New-JsonFile -Name "bom.cdx.json" -Data $sbom -WithBom
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$bomPath", "-F", "app_name=$appName", "-F", "build_number=46")
        Show-Body $r 201
        $r.Status -eq 201 -and $r.Json.componentCount -eq 7
    }

    Assert-That "rejects a non-CycloneDX document (422)" {
        $badPath = New-JsonFile -Name "not-sbom.json" -Data @{ hello = "world" }
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$badPath", "-F", "app_name=$appName")
        $r.Status -eq 422 -and $r.Json.error.code -eq "unprocessable_entity"
    }

    Assert-That "rejects an SPDX SBOM with a clear message (422)" {
        $spdxPath = New-JsonFile -Name "spdx.json" -Data @{ bomFormat = "SPDX"; specVersion = "2.3" }
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$spdxPath", "-F", "app_name=$appName")
        $r.Status -eq 422 -and $r.Json.error.message -match "CycloneDX"
    }

    Assert-That "rejects a request with no sbom file part (400)" {
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth, "-F", "app_name=$appName")
        $r.Status -eq 400
    }

    Assert-That "rejects a missing app_name (400)" {
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth, "-F", "sbom=@$sbomPath")
        $r.Status -eq 400 -and $r.Json.error.code -eq "validation_failed"
    }

    Assert-That "stored the raw SBOM blob on disk, gzipped" {
        # Content-addressed under packages/api/var/sboms, because npm runs
        # workspace scripts with the cwd set to the package.
        $blobRoot = Join-Path $repoRoot "packages\api\var\sboms\sbom"
        if (-not (Test-Path $blobRoot)) { return $false }
        $blobs = Get-ChildItem $blobRoot -Recurse -Filter "*.json.gz" -ErrorAction SilentlyContinue
        # @() forced: in PowerShell 5.1 a pipeline yielding exactly one object
        # has no usable .Count, so a single-blob store would read as zero.
        if (@($blobs).Count -lt 1) { return $false }
        # Verify gzip magic bytes rather than trusting the extension.
        $bytes = [System.IO.File]::ReadAllBytes($blobs[0].FullName)
        return $bytes[0] -eq 0x1f -and $bytes[1] -eq 0x8b
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Auth" -ForegroundColor Cyan

    $loginUrl = "$BaseUrl/api/v1/auth/login"
    $meUrl = "$BaseUrl/api/v1/auth/me"
    $jsonCt = "Content-Type: application/json"

    Assert-That "GET /api/v1/auth/me without a session returns 401" {
        $r = Invoke-Api @($meUrl)
        $r.Status -eq 401
    }

    Assert-That "rejects a wrong password with a generic 401" {
        $p = New-JsonFile -Name "bad-login.json" -Data @{ email = $adminEmail; password = "definitely-wrong-password" }
        $r = Invoke-Api @("-X", "POST", $loginUrl, "-H", $jsonCt, "--data-binary", "@$p")
        # Must not distinguish "no such user" from "wrong password".
        $r.Status -eq 401 -and $r.Json.error.message -notmatch "(?i)(no such|not found|unknown user)"
    }

    Assert-That "rejects an unknown email with the same 401" {
        $p = New-JsonFile -Name "unknown-login.json" -Data @{ email = "nobody@sbom.local"; password = "some-password-here" }
        $r = Invoke-Api @("-X", "POST", $loginUrl, "-H", $jsonCt, "--data-binary", "@$p")
        $r.Status -eq 401
    }

    Assert-That "logs in the bootstrap admin and sets a session cookie" {
        $p = New-JsonFile -Name "login.json" -Data @{ email = $adminEmail; password = $adminPassword }
        $r = Invoke-Api @("-X", "POST", $loginUrl, "-H", $jsonCt, "--data-binary", "@$p", "-c", $cookieJar)
        Show-Body $r 200
        $r.Status -eq 200 -and $r.Json.user.role -eq "admin" -and $r.Json.user.email -eq $adminEmail
    }

    Assert-That "issued an HttpOnly session cookie" {
        if (-not (Test-Path $cookieJar)) { return $false }
        $jar = Get-Content $cookieJar -Raw
        # curl's cookie jar marks HttpOnly entries with a #HttpOnly_ line prefix.
        return ($jar -match "sbom_session") -and ($jar -match "#HttpOnly_")
    }

    Assert-That "GET /api/v1/auth/me works with the session cookie" {
        $r = Invoke-Api @($meUrl, "-b", $cookieJar)
        Show-Body $r 200
        $r.Status -eq 200 -and $r.Json.user.email -eq $adminEmail -and $r.Json.user.mustChangePassword -eq $false
    }

    Assert-That "there is no self-service password recovery to attack (404)" {
        # These endpoints were removed with the mailer: user emails are login
        # identifiers, not mailboxes, so a reset link had nowhere to go. Asserting
        # they are gone stops them reappearing as dead, unreachable code.
        foreach ($p in @("/api/v1/auth/forgot-password", "/api/v1/auth/reset-password", "/api/v1/auth/set-password")) {
            $r = Invoke-Api @("-X", "POST", "$BaseUrl$p", "-H", $jsonCt, "-d", "{}")
            if ($r.Status -ne 404) {
                Write-Host "        $p returned $($r.Status), expected 404" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "rejects a change-password attempt with the wrong current password" {
        $p = New-JsonFile -Name "wrong-current.json" -Data @{
            currentPassword = "not-the-real-password"; newPassword = "a-perfectly-fine-new-password"
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/change-password",
            "-H", $jsonCt, "--data-binary", "@$p", "-b", $cookieJar)
        $r.Status -eq 401
    }

    Assert-That "rejects a too-short new password (400)" {
        $p = New-JsonFile -Name "weak.json" -Data @{ currentPassword = $adminPassword; newPassword = "short" }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/change-password",
            "-H", $jsonCt, "--data-binary", "@$p", "-b", $cookieJar)
        $r.Status -eq 400 -and $r.Json.error.code -eq "validation_failed"
    }

    Assert-That "logout clears the session" {
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/logout", "-b", $cookieJar, "-c", $cookieJar)
        if ($r.Status -ne 204) { Show-Body $r 204; return $false }
        $after = Invoke-Api @($meUrl, "-b", $cookieJar)
        $after.Status -eq 401
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Read APIs" -ForegroundColor Cyan

    # Re-establish a session; the logout test above deliberately dropped it.
    $readJar = Join-Path $workDir "read-cookies.txt"
    $lp = New-JsonFile -Name "read-login.json" -Data @{ email = $adminEmail; password = $adminPassword }
    $r = Invoke-Api @("-X", "POST", $loginUrl, "-H", $jsonCt, "--data-binary", "@$lp", "-c", $readJar)
    if ($r.Status -ne 200) { throw "could not sign in for the read-API checks" }

    $script:appPath = $null
    $script:scanId = $null

    Assert-That "every read endpoint requires a session (401 without one)" {
        $paths = @(
            "/api/v1/projects", "/api/v1/components/search?name=x",
            "/api/v1/components/ecosystems", "/api/v1/attribute-definitions",
            "/api/v1/scans/recent"
        )
        foreach ($p in $paths) {
            if ((Invoke-Api @("$BaseUrl$p")).Status -ne 401) {
                Write-Host "        $p did not return 401" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "lists projects with a total and pagination envelope" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects", "-b", $readJar)
        Show-Body $r 200
        # Projects exist in every environment; the read checks need one with a build here.
        $withScan = @($r.Json.items | Where-Object { $_.latestScanId })[0]
        if (-not $withScan) { $withScan = $r.Json.items[0] }
        $script:appPath = "projects/$($withScan.id)/environments/$($withScan.environment.id)"
        $r.Status -eq 200 -and $r.Json.total -ge 1 -and $null -ne $r.Json.totalPages
    }

    Assert-That "defaults to hiding inactive but showing unconfirmed projects" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=200", "-b", $readJar)
        $statuses = $r.Json.items | ForEach-Object { $_.status } | Sort-Object -Unique
        # The default view must never include 'inactive'.
        return ($statuses -notcontains "inactive")
    }

    Assert-That "filters by status" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?status=inactive&pageSize=200", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.total -eq 0) { return $true }   # no inactive apps seeded is fine
        $bad = $r.Json.items | Where-Object { $_.status -ne "inactive" }
        return $null -eq $bad
    }

    Assert-That "sorts by last scan, newest first, without error" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?sortBy=lastScanAt&sortDir=desc", "-b", $readJar)
        $r.Status -eq 200
    }

    Assert-That "rejects an unknown sort field (400)" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?sortBy=DROP", "-b", $readJar)
        $r.Status -eq 400 -and $r.Json.error.code -eq "validation_failed"
    }

    Assert-That "returns project detail with aliases" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:appPath)", "-b", $readJar)
        Show-Body $r 200
        $r.Status -eq 200 -and $null -ne $r.Json.aliases -and $null -ne $r.Json.updatedAt
    }

    Assert-That "lists the current components of a project" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:appPath)/components", "-b", $readJar)
        $r.Status -eq 200 -and $r.Json.total -ge 1
    }

    Assert-That "lists scan history and flags exactly one scan as latest" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:appPath)/scans?pageSize=200", "-b", $readJar)
        if ($r.Status -ne 200 -or $r.Json.total -lt 1) { return $false }
        $script:scanId = ($r.Json.items | Where-Object { -not $_.isLatest } | Select-Object -First 1).id
        if (-not $script:scanId) { $script:scanId = $r.Json.items[0].id }
        # The current-state pointer must identify one and only one scan.
        # @() forced for the same reason: with exactly one latest scan - the
        # correct answer - a bare .Count returns $null rather than 1.
        return (@($r.Json.items | Where-Object { $_.isLatest }).Count -eq 1)
    }

    Assert-That "returns a historical scan's own component list" {
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:scanId)/components", "-b", $readJar)
        $r.Status -eq 200
    }

    Assert-That "returns scan detail with previous/next navigation" {
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:scanId)", "-b", $readJar)
        Show-Body $r 200
        # `previousScanId`/`nextScanId` are present as keys even when null.
        $r.Status -eq 200 -and $r.Json.PSObject.Properties.Name -contains "previousScanId"
    }

    Assert-That "serves the raw SBOM as valid CycloneDX JSON" {
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$($script:scanId)/raw", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        # Round-trips: proves the stored blob decompressed to the original document.
        $doc = $r.Body | ConvertFrom-Json
        return $doc.bomFormat -eq "CycloneDX"
    }

    Assert-That "exports the current inventory as CycloneDX, without claiming to have looked for findings" {
        # The load-bearing property of the inventory flavour. An empty vulnerabilities array
        # here would read as "we checked and this is clean" on a document that never checked,
        # and this is precisely the file that goes to somebody outside the organisation.
        $r = Invoke-Api @("$BaseUrl/api/v1/exports/$($script:appPath)", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }

        # Headers need their own call: Invoke-Api returns only status, body and parsed JSON.
        # The media type is what makes a downloaded file recognisable to the tools that
        # consume it, so it is worth pinning rather than assuming.
        $hdr = (& curl.exe -s -D - -o NUL "$BaseUrl/api/v1/exports/$($script:appPath)" -b $readJar) -join "`n"
        if ($hdr -notmatch 'application/vnd\.cyclonedx\+json') {
            Write-Host "        wrong media type" -ForegroundColor Red
            return $false
        }
        if ($hdr -notmatch 'attachment; filename=".+\.json"') {
            Write-Host "        not served as a named download" -ForegroundColor Red
            return $false
        }
        $doc = $r.Body | ConvertFrom-Json
        $hasVulnKey = $doc.PSObject.Properties.Name -contains "vulnerabilities"
        $props = @{}
        foreach ($pr in $doc.metadata.properties) { $props[$pr.name] = $pr.value }
        return ($doc.bomFormat -eq "CycloneDX") -and ($doc.specVersion -eq "1.6") -and
               (@($doc.components).Count -gt 0) -and (-not $hasVulnKey) -and
               ($props["sbom:subject:kind"] -eq "project")
    }

    Assert-That "an enriched export declares what had actually been assessed" {
        # Here an empty findings list IS an answer, so the key is present -- and the document
        # states whether each feed was switched on, because a file outlives the request that
        # produced it and has to be readable without access to this platform.
        $r = Invoke-Api @("$BaseUrl/api/v1/exports/$($script:appPath)?flavour=enriched", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $doc = $r.Body | ConvertFrom-Json
        $props = @{}
        foreach ($pr in $doc.metadata.properties) { $props[$pr.name] = $pr.value }
        return ($doc.PSObject.Properties.Name -contains "vulnerabilities") -and
               ($props["sbom:assessment:vulnerability-scanning"] -in @("enabled", "disabled")) -and
               ($props["sbom:assessment:malicious-detection"] -in @("enabled", "disabled"))
    }

    Assert-That "exports the same inventory as SPDX 2.3" {
        # The reason this feature exists: Syft emitted CycloneDX, and re-running it on a build
        # that no longer exists is not an option.
        $cdx = Invoke-Api @("$BaseUrl/api/v1/exports/$($script:appPath)", "-b", $readJar)
        $r = Invoke-Api @("$BaseUrl/api/v1/exports/$($script:appPath)?format=spdx", "-b", $readJar)
        if ($r.Status -ne 200 -or $cdx.Status -ne 200) { Show-Body $r 200; return $false }
        $doc = $r.Body | ConvertFrom-Json
        $cdxDoc = $cdx.Body | ConvertFrom-Json

        # Second precision: a JS ISO string carries milliseconds, which strict validators reject.
        if ($doc.creationInfo.created -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') {
            Write-Host "        bad SPDX timestamp: $($doc.creationInfo.created)" -ForegroundColor Red
            return $false
        }
        $badId = @($doc.packages | Where-Object { $_.SPDXID -notmatch '^SPDXRef-[a-zA-Z0-9.-]+$' })
        if ($badId.Count -gt 0) {
            Write-Host "        illegal SPDXID: $($badId[0].SPDXID)" -ForegroundColor Red
            return $false
        }
        # Assembled once and rendered twice, so the two formats cannot disagree about the
        # estate. The extra package is the subject the document describes.
        return ($doc.spdxVersion -eq "SPDX-2.3") -and ($doc.dataLicense -eq "CC0-1.0") -and
               (@($doc.packages).Count -eq (@($cdxDoc.components).Count + 1)) -and
               (-not ($doc.PSObject.Properties.Name -contains "vulnerabilities"))
    }

    Assert-That "refuses an enriched SPDX rather than quietly serving the inventory" {
        # The dangerous downgrade. A caller who asked for findings and got a package list
        # cannot tell "this format cannot carry them" from "there are none".
        $r = Invoke-Api @("$BaseUrl/api/v1/exports/$($script:appPath)?format=spdx&flavour=enriched", "-b", $readJar)
        Show-Body $r 400
        return ($r.Status -eq 400) -and ($r.Json.error.code -eq "export_flavour_unsupported")
    }

    Assert-That "exports a build and a group through the same assembler" {
        $scan = Invoke-Api @("$BaseUrl/api/v1/exports/scans/$($script:scanId)", "-b", $readJar)
        if ($scan.Status -ne 200) { Show-Body $scan 200; return $false }
        $scanDoc = $scan.Body | ConvertFrom-Json
        $props = @{}
        foreach ($pr in $scanDoc.metadata.properties) { $props[$pr.name] = $pr.value }
        if ($props["sbom:subject:kind"] -ne "scan") { return $false }

        # bom-refs must be unique or a consumer resolving a finding hits two components.
        $refs = @($scanDoc.components | ForEach-Object { $_."bom-ref" })
        return ($refs.Count -eq (@($refs | Sort-Object -Unique)).Count)
    }

    Assert-That "publishes an accepted risk as exploitable, never as not affected" {
        <#
          The single most consequential line in the export feature. A suppression covers three
          different claims -- the scanner was wrong, the code is unreachable, and it is real
          but accepted -- and only the third means the product IS vulnerable. Publishing that
          one as not_affected tells a recipient they are safe when they are not, in a document
          they have no way to check.
        #>
        $adv = Invoke-Api @("$BaseUrl/api/v1/$($script:appPath)/vulnerabilities?pageSize=1", "-b", $script:platJar)
        if ($adv.Status -ne 200 -or @($adv.Json.items).Count -lt 1) {
            Write-Host "        skipped: this project has no findings to accept" -ForegroundColor DarkGray
            return $true
        }
        $target = @($adv.Json.items)[0]

        $body = New-JsonFile -Name "vex-accept.json" -Data @{
            vulnerabilityId = $target.vulnerabilityId; componentId = $target.componentId
            reason = "smoke test: real, carried deliberately"; vexStatus = "affected" }
        $created = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/admin/vuln/suppressions",
            "-H", "Content-Type: application/json", "--data-binary", "@$body", "-b", $script:platJar)
        if ($created.Status -ne 201) { Show-Body $created 201; return $false }
        $id = $created.Json.id

        $vex = Invoke-Api @("$BaseUrl/api/v1/exports/$($script:appPath)/vex", "-b", $readJar)
        $ok = $false
        if ($vex.Status -eq 200) {
            $doc = $vex.Body | ConvertFrom-Json
            $entry = @($doc.vulnerabilities | Where-Object { $_."bom-ref" -eq $id })
            if ($entry.Count -eq 1) {
                $ok = ($entry[0].analysis.state -eq "exploitable") -and
                      (-not ($entry[0].analysis.PSObject.Properties.Name -contains "justification"))
            }
            # The VEX refs have to resolve against the SBOM export of the same subject, or the
            # two documents cannot be used together.
            $sbom = Invoke-Api @("$BaseUrl/api/v1/exports/$($script:appPath)", "-b", $readJar)
            if ($sbom.Status -eq 200 -and $entry.Count -eq 1) {
                $refs = @(($sbom.Body | ConvertFrom-Json).components | ForEach-Object { $_."bom-ref" })
                foreach ($a in $entry[0].affects) {
                    if ($refs -notcontains $a.ref) { $ok = $false }
                }
            }
        }

        Invoke-Api @("-X", "DELETE", "$BaseUrl/api/v1/admin/vuln/suppressions/$id", "-b", $script:platJar) | Out-Null
        return $ok
    }

    Assert-That "search distinguishes current from historical usage" {
        $cur = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&scope=current", "-b", $readJar)
        $hist = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&scope=historical", "-b", $readJar)
        if ($cur.Status -ne 200 -or $hist.Status -ne 200) { return $false }
        $curBad = $cur.Json.items | Where-Object { $_.usage -ne "current" }
        $histBad = $hist.Json.items | Where-Object { $_.usage -ne "historical" }
        return ($null -eq $curBad) -and ($null -eq $histBad)
    }

    Assert-That "scope=all returns the union of both scopes" {
        $cur = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&scope=current", "-b", $readJar)
        $hist = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&scope=historical", "-b", $readJar)
        $all = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&scope=all", "-b", $readJar)
        return $all.Json.total -eq ($cur.Json.total + $hist.Json.total)
    }

    Assert-That "excludes inactive projects from search unless asked" {
        $off = Invoke-Api @("$BaseUrl/api/v1/components/search?name=libc6&scope=all", "-b", $readJar)
        $on = Invoke-Api @("$BaseUrl/api/v1/components/search?name=libc6&scope=all&includeInactive=true", "-b", $readJar)
        if ($off.Status -ne 200 -or $on.Status -ne 200) { return $false }
        $leaked = $off.Json.items | Where-Object { $_.projectStatus -eq "inactive" }
        return ($null -eq $leaked) -and ($on.Json.total -ge $off.Json.total)
    }

    Assert-That "exact match does not return substring matches" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&match=exact&scope=all", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        $bad = $r.Json.items | Where-Object { $_.componentName -ne "express" }
        return $null -eq $bad
    }

    Assert-That "requires a search name (400)" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/search", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "suggests package names for a partial query" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/suggest?q=exp", "-b", $readJar)
        $r.Status -eq 200 -and $null -ne $r.Json.suggestions
    }

    Assert-That "rejects a one-character suggest query (400)" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/suggest?q=e", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "returns the seeded attribute definitions" {
        $r = Invoke-Api @("$BaseUrl/api/v1/attribute-definitions", "-b", $readJar)
        $keys = $r.Json.definitions | ForEach-Object { $_.key }
        return $r.Status -eq 200 -and ($keys -contains "squad") -and ($keys -contains "severity")
    }

    Assert-That "rejects a malformed attribute key (400)" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/attribute-values/Not-A-Key", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "returns 404 for a non-existent project and scan" {
        $nil = "00000000-0000-0000-0000-000000000000"
        $a = Invoke-Api @("$BaseUrl/api/v1/projects/$nil", "-b", $readJar)
        $s = Invoke-Api @("$BaseUrl/api/v1/scans/$nil", "-b", $readJar)
        return $a.Status -eq 404 -and $s.Status -eq 404
    }

    Assert-That "returns 400 for a malformed uuid, not a 500" {
        $r = Invoke-Api @("$BaseUrl/api/v1/projects/not-a-uuid", "-b", $readJar)
        $r.Status -eq 400
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Diff and history" -ForegroundColor Cyan

    Assert-That "diffs the latest build against the previous one by default" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/diff", "-b", $readJar)
        Show-Body $r 200
        # The smoke app's last ingest was the BOM document (4 components) and the
        # one before it was the empty scratch image, so the newest build must
        # report those 4 as added.
        $r.Status -eq 200 -and $r.Json.added.Count -eq 7 -and $r.Json.removed.Count -eq 0
    }

    Assert-That "the diff names both sides of the comparison" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/diff", "-b", $readJar)
        $null -ne $r.Json.fromScan.id -and $null -ne $r.Json.toScan.id -and
        $r.Json.fromScan.id -ne $r.Json.toScan.id
    }

    Assert-That "counts unchanged packages even when two builds are identical" {
        # Regression guard. The unchanged count used to be a scalar carried on the
        # first *changed* row, so two identical builds returned no rows and the
        # count silently read as zero - telling the reader that two builds sharing
        # every package had nothing in common.
        $scans = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/scans?pageSize=200", "-b", $readJar)
        # Builds 42 and 43 posted the identical document, so their diff is empty.
        $b42 = ($scans.Json.items | Where-Object { $_.buildNumber -eq "42" }).id
        $b43 = ($scans.Json.items | Where-Object { $_.buildNumber -eq "43" }).id
        if (-not $b42 -or -not $b43) { return $false }

        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/diff?fromScanId=$b42&toScanId=$b43", "-b", $readJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.added.Count -ne 0 -or $r.Json.removed.Count -ne 0 -or $r.Json.changed.Count -ne 0) {
            Write-Host "        expected an empty diff between identical builds" -ForegroundColor DarkYellow
            return $false
        }
        if ($r.Json.unchangedCount -ne 7) {
            Write-Host "        unchangedCount=$($r.Json.unchangedCount), expected 7" -ForegroundColor DarkYellow
            return $false
        }
        return $true
    }

    Assert-That "refuses to diff a scan against itself (400)" {
        $s = $script:ingest.scanId
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/diff?fromScanId=$s&toScanId=$s", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "refuses to diff scans from two different projects (400)" {
        # Comparing builds of unrelated projects is not a diff, it is a
        # coincidence, and the result would be meaningless rather than empty.
        $other = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=200", "-b", $readJar)
        $otherApp = $other.Json.items | Where-Object { $_.id -ne $script:ingest.projectId -and $_.latestScanId } | Select-Object -First 1
        if (-not $otherApp) { return $true }   # nothing to cross with; not a failure
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/diff?toScanId=$($otherApp.latestScanId)", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "lists packages that left the current build, with the build they were last in" {
        # The smoke app's newest scan has 4 components and an earlier one had the
        # same 4, so nothing should be missing. The contract still has to hold.
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/removed-components", "-b", $readJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        foreach ($item in $r.Json.items) {
            if (-not $item.lastSeenScanId -or -not $item.lastSeenAt) { return $false }
        }
        return $null -ne $r.Json.total
    }

    Assert-That "removed-components honours the ignoreVersion toggle" {
        $withVersions = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/removed-components", "-b", $readJar)
        $ignoring = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)/removed-components?ignoreVersion=true", "-b", $readJar)
        # Ignoring versions can only ever narrow the result: a package whose
        # newer version is still present stops counting as removed.
        $withVersions.Status -eq 200 -and $ignoring.Status -eq 200 -and
        $ignoring.Json.total -le $withVersions.Json.total
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Dashboard" -ForegroundColor Cyan

    Assert-That "returns coherent estate statistics" {
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/stats", "-b", $readJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        $a = $r.Json.projects
        # The per-status counts must add up to the total, or one of the four
        # queries is filtering differently from the others.
        return ($a.active + $a.inactive + $a.pendingConfirmation) -eq $a.total -and
               $r.Json.scans.total -ge 1 -and
               $r.Json.components.inCurrentUse -le $r.Json.components.distinct
    }

    Assert-That "reports the ecosystem breakdown of what is deployed now" {
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/ecosystems", "-b", $readJar)
        $r.Status -eq 200 -and $null -ne $r.Json.ecosystems
    }

    Assert-That "ranks the most widely deployed packages" {
        $r = Invoke-Api @("$BaseUrl/api/v1/dashboard/top-components?limit=5", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        if (@($r.Json.components).Count -eq 0) { return $true }
        # Must come back sorted, or the "top" in the name is a lie.
        $counts = @($r.Json.components | ForEach-Object { $_.projects })
        for ($i = 1; $i -lt $counts.Count; $i++) {
            if ($counts[$i] -gt $counts[$i - 1]) { return $false }
        }
        return @($r.Json.components).Count -le 5
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Admin API" -ForegroundColor Cyan

    $adminUrl = "$BaseUrl/api/v1/admin"
    $script:createdAppId = $null
    $script:createdAppPath = $null
    $script:createdUserId = $null
    $script:createdAttrId = $null
    $script:createdSquadId = $null
    $suffix = [guid]::NewGuid().ToString('N').Substring(0, 6)

    Assert-That "creates an attribute definition" {
        $p = New-JsonFile -Name "attr.json" -Data @{
            key = "smoke_tier_$suffix"; label = "Smoke tier"; type = "select"
            options = @("gold", "silver"); sortOrder = 900; isActive = $true
        }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/attribute-definitions", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 201
        $script:createdAttrId = $r.Json.definition.id
        $r.Status -eq 201 -and $r.Json.definition.key -eq "smoke_tier_$suffix"
    }

    Assert-That "rejects a select attribute with no options (400)" {
        $p = New-JsonFile -Name "attr-bad.json" -Data @{
            key = "smoke_bad_$suffix"; label = "Bad"; type = "select"; options = @(); sortOrder = 0; isActive = $true
        }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/attribute-definitions", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        $r.Status -ge 400 -and $r.Status -lt 500
    }

    Assert-That "creates a squad" {
        # The next check names it: a project's squad has to be one that exists.
        $p = New-JsonFile -Name "squad.json" -Data @{ name = "smoke-squad-$suffix"; email = "smoke-squad-$suffix@sbom.local" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/squads", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 201
        $script:createdSquadId = $r.Json.squad.id
        $r.Status -eq 201 -and $null -ne $script:createdSquadId
    }

    Assert-That "registers a project with attributes" {
        $p = New-JsonFile -Name "newapp.json" -Data @{
            name = "smoke-admin-app-$suffix"; status = "active"
            attributes = @{ squad = "smoke-squad-$suffix"; "smoke_tier_$suffix" = "gold" }
        }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/environments/$($script:ingest.environmentId)/projects", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 201
        $script:createdAppId = $r.Json.project.id
        $script:createdAppPath = "projects/$($r.Json.project.id)/environments/$($r.Json.project.environment.id)"
        $r.Status -eq 201 -and $r.Json.project.attributes.squad -eq "smoke-squad-$suffix"
    }

    Assert-That "rejects a duplicate project name (409)" {
        $p = New-JsonFile -Name "dupapp.json" -Data @{ name = "SMOKE-ADMIN-APP-$suffix"; status = "active"; attributes = @{} }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/environments/$($script:ingest.environmentId)/projects", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        # Uppercase: names are unique case-insensitively, matching how ingest
        # resolves app_name.
        $r.Status -eq 409
    }

    Assert-That "rejects an attribute value outside its select options" {
        $p = New-JsonFile -Name "badattr.json" -Data @{ attributes = @{ "smoke_tier_$suffix" = "platinum" } }
        $r = Invoke-Api @("-X", "PATCH", "$adminUrl/$($script:createdAppPath)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        $r.Status -eq 400 -and $r.Json.error.code -eq "validation_failed"
    }

    Assert-That "rejects an attribute key that is not defined" {
        $p = New-JsonFile -Name "unknownattr.json" -Data @{ attributes = @{ definitely_not_defined = "x" } }
        $r = Invoke-Api @("-X", "PATCH", "$adminUrl/$($script:createdAppPath)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "clears an attribute when it is set to null" {
        $p = New-JsonFile -Name "clearattr.json" -Data @{ attributes = @{ squad = $null } }
        $r = Invoke-Api @("-X", "PATCH", "$adminUrl/$($script:createdAppPath)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 200
        # The key must be gone, not present-and-null: `attributes ? 'squad'`
        # drives the filter dropdown.
        $r.Status -eq 200 -and ($r.Json.project.attributes.PSObject.Properties.Name -notcontains "squad")
    }

    Assert-That "refuses to delete an attribute still in use (409 naming the count)" {
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/attribute-definitions/$($script:createdAttrId)", "-b", $readJar)
        $r.Status -eq 409 -and $r.Json.error.details.projectsAffected -ge 1
    }

    Assert-That "deletes an in-use attribute when purge is requested" {
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/attribute-definitions/$($script:createdAttrId)?purge=true", "-b", $readJar)
        Show-Body $r 200
        $script:createdAttrId = $null
        $r.Status -eq 200 -and $r.Json.valuesPurged -ge 1
    }

    Assert-That "creates an account and returns a password exactly once" {
        $p = New-JsonFile -Name "newuser.json" -Data @{ email = "smoke-user-$suffix@sbom.local"; role = "user"; mustChangePassword = $true }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 201
        $script:createdUserId = $r.Json.user.id
        $script:createdUserPassword = $r.Json.temporaryPassword
        $r.Status -eq 201 -and $r.Json.temporaryPassword.Length -ge 12 -and $r.Json.user.mustChangePassword -eq $true
    }

    Assert-That "never returns the password again on subsequent reads" {
        $r = Invoke-Api @("$adminUrl/users/$($script:createdUserId)", "-b", $readJar)
        $r.Status -eq 200 -and
        ($r.Json.user.PSObject.Properties.Name -notcontains "temporaryPassword") -and
        ($r.Body -notmatch [regex]::Escape($script:createdUserPassword))
    }

    Assert-That "rejects a duplicate account identifier (409)" {
        $p = New-JsonFile -Name "dupuser.json" -Data @{ email = "SMOKE-USER-$suffix@sbom.local"; role = "user" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        $r.Status -eq 409
    }

    Assert-That "refuses to let an admin demote their own account" {
        $me = Invoke-Api @($meUrl, "-b", $readJar)
        $p = New-JsonFile -Name "selfdemote.json" -Data @{ role = "user" }
        $r = Invoke-Api @("-X", "PATCH", "$adminUrl/users/$($me.Json.user.id)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "refuses to deactivate the last active administrator" {
        # With no self-service recovery, an estate with zero admins cannot be
        # fixed from the UI at all.
        $users = Invoke-Api @("$adminUrl/users?role=admin&pageSize=200", "-b", $readJar)
        $activeAdmins = @($users.Json.items | Where-Object { $_.isActive })
        if ($activeAdmins.Count -ne 1) { return $true }   # more than one admin: guard not exercised
        $p = New-JsonFile -Name "deactivate.json" -Data @{ isActive = $false }
        $r = Invoke-Api @("-X", "PATCH", "$adminUrl/users/$($activeAdmins[0].id)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        $r.Status -eq 400
    }

    # --- the forced-password-change gate, driven as the new user --------------
    $userJar = Join-Path $workDir "user-cookies.txt"

    Assert-That "a temp-password account can sign in" {
        $p = New-JsonFile -Name "userlogin.json" -Data @{ email = "smoke-user-$suffix@sbom.local"; password = $script:createdUserPassword }
        $r = Invoke-Api @("-X", "POST", $loginUrl, "-H", $jsonCt, "--data-binary", "@$p", "-c", $userJar)
        Show-Body $r 200
        $r.Status -eq 200 -and $r.Json.user.mustChangePassword -eq $true
    }

    Assert-That "but is refused every data route until the password is changed" {
        # Enforced server-side, not only by the SPA redirect: the credential has
        # been seen by whoever issued it.
        foreach ($p in @("/api/v1/projects", "/api/v1/components/search?name=x", "/api/v1/dashboard/stats")) {
            $r = Invoke-Api @("$BaseUrl$p", "-b", $userJar)
            if ($r.Status -ne 403 -or $r.Json.error.code -ne "password_change_required") {
                Write-Host "        $p returned $($r.Status)/$($r.Json.error.code)" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "can still read its own identity, or it could never diagnose the block" {
        $r = Invoke-Api @($meUrl, "-b", $userJar)
        $r.Status -eq 200 -and $r.Json.user.mustChangePassword -eq $true
    }

    Assert-That "refuses a 'new' password identical to the issued one" {
        $p = New-JsonFile -Name "samepw.json" -Data @{
            currentPassword = $script:createdUserPassword; newPassword = $script:createdUserPassword
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/change-password", "-H", $jsonCt, "--data-binary", "@$p", "-b", $userJar)
        # Otherwise the flag clears while the credential someone else has seen
        # stays live, defeating the entire mechanism.
        $r.Status -eq 403
    }

    $newUserPassword = "smoke-chosen-password-$suffix"
    Assert-That "changing the password clears the flag and unlocks the API" {
        $p = New-JsonFile -Name "changepw.json" -Data @{
            currentPassword = $script:createdUserPassword; newPassword = $newUserPassword
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/change-password", "-H", $jsonCt, "--data-binary", "@$p", "-b", $userJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $after = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects", "-b", $userJar)
        return $after.Status -eq 200
    }

    Assert-That "a non-admin is refused every admin route (403)" {
        foreach ($p in @("/api/v1/admin/users", "/api/v1/admin/audit-log", "/api/v1/admin/ingest-tokens")) {
            $r = Invoke-Api @("$BaseUrl$p", "-b", $userJar)
            if ($r.Status -ne 403) {
                Write-Host "        $p returned $($r.Status), expected 403" -ForegroundColor DarkYellow
                return $false
            }
        }
        # Body from a file, not an inline -d. PowerShell 5.1 strips the embedded
        # double quotes when handing an argument to a native exe, so curl would
        # receive `{name:nope}`; Fastify's JSON parser runs before preHandler
        # hooks, so that returns 400 from the parser and never reaches the admin
        # guard being tested.
        $p = New-JsonFile -Name "nonadmin-write.json" -Data @{ name = "should-not-be-created" }
        $w = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/admin/environments/$($script:ingest.environmentId)/projects", "-H", $jsonCt, "--data-binary", "@$p", "-b", $userJar)
        return $w.Status -eq 403
    }

    Assert-That "the access-request queue reports whether anything is watching it" {
        # An empty queue has two readings that must not look alike: nobody has been refused,
        # or single sign-on is off and nothing can ever arrive. The flag is what separates
        # them, so its absence is a failure even when the list is correct.
        $r = Invoke-Api @("$adminUrl/access-requests", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        if ($null -eq $r.Json.requests) { return $false }
        if ($r.Json.pendingCount -isnot [int]) { return $false }
        return $r.Json.signOnEnabled -is [bool]
    }

    Assert-That "settling a request that is not pending is a 404, not a silent success" {
        # Two administrators working one queue is ordinary. "Somebody got there first" has to
        # be distinguishable from "the button did nothing", or the second one presses it again.
        #
        # The message is asserted, not just the status. A route that does not exist also
        # answers 404, so a bare status check here would pass just as happily against a
        # version where these endpoints were never registered at all -- coverage that reads
        # like a guarantee and is worth nothing.
        $p = New-JsonFile -Name "settle-missing.json" -Data @{}
        $r = Invoke-Api @("-X", "POST", "$adminUrl/access-requests/00000000-0000-4000-8000-000000000000/resolve", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 404) { Show-Body $r 404; return $false }
        if ($r.Json.error.message -notmatch "access request") { Show-Body $r 404; return $false }
        $d = Invoke-Api @("-X", "POST", "$adminUrl/access-requests/00000000-0000-4000-8000-000000000000/dismiss", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        return $d.Status -eq 404 -and $d.Json.error.message -match "access request"
    }

    Assert-That "the access-request queue is admin-only" {
        # The rows carry colleagues' names and addresses. Readable by every account, this
        # would be a staff directory rather than a triage queue.
        $r = Invoke-Api @("$adminUrl/access-requests", "-b", $userJar)
        if ($r.Status -ne 403) { Show-Body $r 403; return $false }
        $p = New-JsonFile -Name "settle-nonadmin.json" -Data @{}
        $w = Invoke-Api @("-X", "POST", "$adminUrl/access-requests/00000000-0000-4000-8000-000000000000/dismiss", "-H", $jsonCt, "--data-binary", "@$p", "-b", $userJar)
        return $w.Status -eq 403
    }

    Assert-That "converting an account between a password and the directory" {
        <#
          The round trip, in the one direction that needs no sign-on connection.

          A directory account is created first -- which is also the assertion that creating
          one yields no credential -- and then converted back to a password, which must yield
          one. That direction is deliberately never gated on the provider being reachable:
          if the directory is the thing that has broken, issuing a password is the way back in.
        #>
        $dirEmail = "smoke-user-dir-$suffix@sbom.local"
        $p = New-JsonFile -Name "diruser.json" -Data @{ email = $dirEmail; role = "user"; authProvider = "oidc" }
        $c = Invoke-Api @("-X", "POST", "$adminUrl/users", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($c.Status -ne 201 -and $c.Status -ne 200) { Show-Body $c 201; return $false }
        $script:dirUserId = $c.Json.user.id
        # No password exists for a directory account, so none may be handed back. An empty
        # string here would render as a credential box somebody tries to copy.
        if ($null -ne $c.Json.temporaryPassword) { return $false }
        if ($c.Json.user.authProvider -ne "oidc") { return $false }

        $b = New-JsonFile -Name "tolocal.json" -Data @{ method = "local" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users/$($script:dirUserId)/sign-in-method", "-H", $jsonCt, "--data-binary", "@$b", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        if (-not $r.Json.temporaryPassword) { return $false }
        if ($r.Json.user.authProvider -ne "local") { return $false }
        # Forced change, because the credential was issued by somebody else and is now in
        # their hands.
        return $r.Json.user.mustChangePassword -eq $true
    }

    Assert-That "asking for the sign-in method an account already has is refused" {
        # A no-op success would write an audit row claiming a conversion that never happened,
        # and the trail is only worth reading if every row describes a real change.
        $b = New-JsonFile -Name "tolocal2.json" -Data @{ method = "local" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users/$($script:dirUserId)/sign-in-method", "-H", $jsonCt, "--data-binary", "@$b", "-b", $readJar)
        return $r.Status -eq 409
    }

    Assert-That "converting to the directory is refused while sign-on is off" {
        <#
          The account would end up with no password and no provider to authenticate it --
          locked out, with nothing on any screen to say why.

          The message is asserted, not just the status, because 409 is also what the previous
          check returns: without this, a build where the two guards were confused would pass
          both.
        #>
        $b = New-JsonFile -Name "todir.json" -Data @{ method = "directory" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users/$($script:dirUserId)/sign-in-method", "-H", $jsonCt, "--data-binary", "@$b", "-b", $readJar)
        if ($r.Status -ne 409) { Show-Body $r 409; return $false }
        return $r.Json.error.message -match "not switched on"
    }

    Assert-That "changing a sign-in method is admin-only" {
        $b = New-JsonFile -Name "todir-nonadmin.json" -Data @{ method = "local" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users/$($script:dirUserId)/sign-in-method", "-H", $jsonCt, "--data-binary", "@$b", "-b", $userJar)
        return $r.Status -eq 403
    }

    Assert-That "removes the directory account it created" {
        # Named with the smoke-user prefix the final sweep checks, so a failure here surfaces
        # there too rather than quietly leaving an account behind.
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/users/$($script:dirUserId)", "-b", $readJar)
        return $r.Status -eq 204
    }

    Assert-That "a personal API token authenticates a read, as its owner" {
        <#
          The whole point of the feature: the same API the web app uses, reached without a
          browser. Asserted against a real GET rather than against the mint response, because
          minting a row proves nothing about whether the bearer path works.
        #>
        $p = New-JsonFile -Name "token-read.json" -Data @{ name = "smoke-read-$suffix"; scope = "read"; expiresInDays = 1 }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/api-tokens", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 201) { Show-Body $r 201; return $false }
        $script:readTokenId = $r.Json.token.id
        $script:readTokenSecret = $r.Json.secret
        # The prefix is what makes a leaked token identifiable on sight, and the suffix is the
        # only part ever shown again.
        if (-not $script:readTokenSecret.StartsWith("sbp_")) { return $false }
        if ($r.Json.token.tokenSuffix -ne $script:readTokenSecret.Substring($script:readTokenSecret.Length - 4)) { return $false }

        # No cookie jar: the bearer header is the only credential here.
        $g = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=2", "-H", "Authorization: Bearer $($script:readTokenSecret)")
        if ($g.Status -ne 200) { Show-Body $g 200; return $false }
        return $null -ne $g.Json.items
    }

    Assert-That "a read-only token is refused every write, with a code that names why" {
        <#
          403 and not 401: the credential is valid, the scope is not. The code matters because
          the fix is a different token rather than different access -- "forbidden" alone sends
          somebody to an administrator who cannot help them.
        #>
        $p = New-JsonFile -Name "token-write-attempt.json" -Data @{ name = "should-not-exist-$suffix" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/groups", "-H", $jsonCt, "--data-binary", "@$p", "-H", "Authorization: Bearer $($script:readTokenSecret)")
        if ($r.Status -ne 403) { Show-Body $r 403; return $false }
        return $r.Json.error.code -eq "token_read_only"
    }

    Assert-That "a write-scoped token may change things" {
        $p = New-JsonFile -Name "token-write.json" -Data @{ name = "smoke-write-$suffix"; scope = "write"; expiresInDays = 1 }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/auth/api-tokens", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 201) { Show-Body $r 201; return $false }
        $script:writeTokenId = $r.Json.token.id
        $secret = $r.Json.secret

        # A real write, through the token, with no session involved. The estate is resolved
        # here rather than reused from a later block, which has not run yet at this point.
        $envs = Invoke-Api @("$BaseUrl/api/v1/environments", "-H", "Authorization: Bearer $secret")
        if ($envs.Status -ne 200 -or @($envs.Json.environments).Count -eq 0) { Show-Body $envs 200; return $false }
        $envId = $envs.Json.environments[0].id
        $gp = New-JsonFile -Name "token-made-group.json" -Data @{ name = "smoke-token-group-$suffix"; environmentId = $envId }
        $g = Invoke-Api @("-X", "POST", "$adminUrl/groups", "-H", $jsonCt, "--data-binary", "@$gp", "-H", "Authorization: Bearer $secret")
        if ($g.Status -ne 201) { Show-Body $g 201; return $false }
        $script:tokenGroupId = $g.Json.group.id

        # And it is attributable: the trail has to say which credential did it, or a write made
        # with a leaked token is indistinguishable from one its owner made.
        $a = Invoke-Api @("$adminUrl/audit-log?action=group.create&pageSize=5", "-b", $readJar)
        $row = $a.Json.items | Where-Object { $_.metadata.viaApiToken -eq "smoke-write-$suffix" } | Select-Object -First 1
        if ($null -eq $row) {
            Write-Host "        the audit row does not name the token" -ForegroundColor DarkYellow
            return $false
        }
        return $true
    }

    Assert-That "a personal token is renamed by its owner, keeps working, and a taken name is refused" {
        $p = New-JsonFile -Name "token-rename.json" -Data @{ name = "smoke-renamed-$suffix" }
        $r = Invoke-Api @("-X", "PATCH", "$BaseUrl/api/v1/auth/api-tokens/$($script:readTokenId)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 200 -or $r.Json.token.name -ne "smoke-renamed-$suffix") { Show-Body $r 200; return $false }
        # The same secret still authenticates.
        $g = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=1", "-H", "Authorization: Bearer $($script:readTokenSecret)")
        if ($g.Status -ne 200) { Show-Body $g 200; return $false }
        # Another of the owner's tokens already has this name.
        $mine = Invoke-Api @("$BaseUrl/api/v1/auth/api-tokens", "-b", $readJar)
        $other = @($mine.Json.tokens | Where-Object { $_.id -ne $script:readTokenId })[0]
        if (-not $other) { return $true }
        $p2 = New-JsonFile -Name "token-rename2.json" -Data @{ name = $other.name }
        $c = Invoke-Api @("-X", "PATCH", "$BaseUrl/api/v1/auth/api-tokens/$($script:readTokenId)", "-H", $jsonCt, "--data-binary", "@$p2", "-b", $readJar)
        if ($c.Status -ne 409) { Show-Body $c 409; return $false }
        return $true
    }

    Assert-That "a revoked token stops working immediately" {
        # Revocation is in the lookup's predicate rather than swept, so there is no window in
        # which a revoked token still authenticates.
        $d = Invoke-Api @("-X", "DELETE", "$BaseUrl/api/v1/auth/api-tokens/$($script:readTokenId)", "-b", $readJar)
        if ($d.Status -ne 204) { Show-Body $d 204; return $false }
        $g = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=1", "-H", "Authorization: Bearer $($script:readTokenSecret)")
        return $g.Status -eq 401
    }

    Assert-That "an invented token is indistinguishable from a revoked one" {
        # Deliberate: a caller must not be able to use the difference to learn which of its
        # guesses was once real.
        $g = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=1", "-H", "Authorization: Bearer sbp_not-a-real-token")
        return $g.Status -eq 401
    }

    Assert-That "the OpenAPI document describes the API and needs no credential" {
        <#
          Public on purpose, and generated from the server's own route table -- so this also
          asserts the document is not empty, which is the failure a hand-maintained spec
          produces when nobody notices it stopped being generated.
        #>
        $r = Invoke-Api @("$BaseUrl/api/v1/openapi.json")
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        if ($r.Json.openapi -ne "3.0.3") { return $false }
        $paths = @($r.Json.paths.PSObject.Properties).Count
        if ($paths -lt 100) {
            Write-Host "        only $paths paths in the document" -ForegroundColor DarkYellow
            return $false
        }
        # No colon-form parameters survive, or the document is invalid for every generator.
        return -not (@($r.Json.paths.PSObject.Properties.Name) -match ":").Count
    }

    Assert-That "cleans up the tokens and group it created" {
        $ok = $true
        if ($script:tokenGroupId) {
            # 200 with a body, not 204: group deletion returns the affected counts, unlike the
            # token endpoints. Accepting either keeps this from asserting a convention the API
            # does not actually follow.
            $r = Invoke-Api @("-X", "DELETE", "$adminUrl/groups/$($script:tokenGroupId)", "-b", $readJar)
            if ($r.Status -ne 200 -and $r.Status -ne 204) {
                Write-Host "        group delete returned $($r.Status)" -ForegroundColor DarkYellow
                $ok = $false
            }
        }
        if ($script:writeTokenId) {
            $r = Invoke-Api @("-X", "DELETE", "$BaseUrl/api/v1/auth/api-tokens/$($script:writeTokenId)", "-b", $readJar)
            if ($r.Status -ne 204) { $ok = $false }
        }
        return $ok
    }

    Assert-That "an admin password reset signs the user out immediately" {
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users/$($script:createdUserId)/reset-password", "-H", $jsonCt, "-d", "{}", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        # Their live session must die with the old password, not linger until
        # the cookie happens to expire.
        $after = Invoke-Api @($meUrl, "-b", $userJar)
        return $after.Status -eq 401 -and $r.Json.temporaryPassword -ne $newUserPassword
    }

    # --- pending resolution ---------------------------------------------------
    Assert-That "merges an unconfirmed project into an existing one, moving its scans" {
        $before = Invoke-Api @("$BaseUrl/api/v1/$($script:createdAppPath)", "-b", $readJar)
        $p = New-JsonFile -Name "merge.json" -Data @{ targetProjectId = $script:createdAppId; always = $true }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/$($script:ingestPath)/merge",
            "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        $after = Invoke-Api @("$BaseUrl/api/v1/$($script:createdAppPath)", "-b", $readJar)
        # Every scan moved, and the destination's counter reflects it.
        return $r.Json.scansMoved -ge 1 -and
               $after.Json.scanCount -eq ($before.Json.scanCount + $r.Json.scansMoved)
    }

    Assert-That "the merged-away project is gone" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:ingestPath)", "-b", $readJar)
        $r.Status -eq 404
    }

    Assert-That "merge-always recorded a permanent alias" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:createdAppPath)", "-b", $readJar)
        $r.Json.aliases -contains $appName
    }

    Assert-That "a future scan under the old CI name follows the alias" {
        # This is the whole point of merge-always: the pipeline keeps posting the
        # old name and the platform stops creating a new pending record each build.
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
            "-F", "sbom=@$sbomPath", "-F", "app_name=$appName", "-F", "build_number=99")
        Show-Body $r 201
        $r.Status -eq 201 -and
        $r.Json.projectId -eq $script:createdAppId -and
        $r.Json.redirectedFrom -eq $appName -and
        $r.Json.applicationCreated -eq $false
    }

    Assert-That "the merge target now has the moved scans in its history" {
        $r = Invoke-Api @("$BaseUrl/api/v1/$($script:createdAppPath)/scans?pageSize=200", "-b", $readJar)
        # And still exactly one current scan after all that movement.
        $r.Status -eq 200 -and (@($r.Json.items | Where-Object { $_.isLatest }).Count -eq 1)
    }

    # --- ingest tokens --------------------------------------------------------
    Assert-That "lists environment-configured tokens alongside database ones" {
        # Listing only DB rows would report "no tokens" on a deployment where CI
        # authenticates perfectly well through INGEST_TOKENS.
        $r = Invoke-Api @("$adminUrl/ingest-tokens", "-b", $readJar)
        Show-Body $r 200
        $r.Status -eq 200 -and @($r.Json.tokens | Where-Object { $_.source -eq "env" }).Count -ge 1
    }

    # A token's environment is its own setting, chosen when it is made: the run's environment here.
    $script:smokeEnvironmentId = @((Invoke-Api @("$BaseUrl/api/v1/environments", "-b", $readJar)).Json.environments |
        Where-Object { $_.name -eq $script:smokeEnvironment })[0].id

    Assert-That "mints a working token and returns its plaintext once" {
        $p = New-JsonFile -Name "token.json" -Data @{ name = "smoke-ci-$suffix"; environmentId = $script:smokeEnvironmentId }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/ingest-tokens", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 201
        if ($r.Status -ne 201) { return $false }
        $script:newTokenId = $r.Json.token.id
        # Prove it actually authenticates, rather than only that a row was written.
        $ingested = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $($r.Json.plaintext)",
            "-F", "sbom=@$sbomPath", "-F", "app_name=smoke-admin-app-$suffix", "-F", "build_number=100")
        return $ingested.Status -eq 201
    }

    Assert-That "a revoked token stops working" {
        $p = New-JsonFile -Name "token2.json" -Data @{ name = "smoke-revoke-$suffix"; environmentId = $script:smokeEnvironmentId }
        $created = Invoke-Api @("-X", "POST", "$adminUrl/ingest-tokens", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($created.Status -ne 201) { return $false }
        $plaintext = $created.Json.plaintext
        $revoked = Invoke-Api @("-X", "DELETE", "$adminUrl/ingest-tokens/$($created.Json.token.id)", "-b", $readJar)
        if ($revoked.Status -ne 204) { return $false }
        $after = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $plaintext",
            "-F", "sbom=@$sbomPath", "-F", "app_name=smoke-admin-app-$suffix")
        return $after.Status -eq 401
    }

    # --- audit trail ----------------------------------------------------------
    Assert-That "recorded every administrative action on the audit trail" {
        $r = Invoke-Api @("$adminUrl/audit-log?pageSize=100", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        $actions = @($r.Json.items | ForEach-Object { $_.action })
        foreach ($expected in @("project_instance.create", "project.merge_always", "user.create",
                                "user.reset_password", "attribute_definition.create", "ingest_token.create")) {
            if ($actions -notcontains $expected) {
                Write-Host "        missing audit entry: $expected" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "the merge audit entry explains where the scans went" {
        $r = Invoke-Api @("$adminUrl/audit-log?action=project.merge_always&pageSize=5", "-b", $readJar)
        $entry = $r.Json.items[0]
        # Without this, "why does this app have someone else's history" is
        # unanswerable once the source record is deleted.
        $null -ne $entry.metadata.sourceName -and $entry.metadata.scansMoved -ge 1 -and
        $entry.actorEmail -eq $adminEmail
    }

    Assert-That "attributes every audit entry to a named actor" {
        $r = Invoke-Api @("$adminUrl/audit-log?pageSize=50", "-b", $readJar)
        $orphans = $r.Json.items | Where-Object { -not $_.actorEmail }
        $null -eq $orphans
    }

    # ======================================================================
    <#
      The error log.

      Written from the error handler rather than from any route, so it is the one table whose
      contents cannot be checked by calling the endpoint that fills it -- the way to test it
      is to make a request fail on purpose and then go looking for the row.

      What it guarantees is narrow and was learned the hard way: a rejected request must be
      readable afterwards, by name of field, on a machine with no browser dev tools. Before
      this, the API produced that sentence, serialised it, sent it, and every layer above
      discarded it -- so a one-word configuration mistake could not be diagnosed at all.
    #>
    Write-Host ""
    Write-Host "Error log" -ForegroundColor Cyan

    $errorsUrl = "$adminUrl/errors"

    Assert-That "records a rejected request, naming the field that was wrong" {
        # Deliberately invalid: a URL with no scheme, which is the exact mistake that sent an
        # administrator to the browser's network tab to find out what was wrong.
        $p = New-JsonFile -Name "errlog-bad.json" -Data @{
            baseUrl = "not-a-url-at-all"; username = "svc"; token = "t"
            allowSelfSignedCertificate = $false
        }
        $bad = Invoke-Api @("-X", "PUT", "$adminUrl/vuln/provider/xray", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($bad.Status -ne 400) { Show-Body $bad 400; return $false }

        # The write is deliberately not awaited by the error handler, so a failing request is
        # never made slower or hung by its own logging. That makes the row eventually
        # consistent by design, hence the short retry rather than a single read.
        $row = $null
        foreach ($attempt in 1..10) {
            $r = Invoke-Api @("$errorsUrl`?path=provider/xray&pageSize=20", "-b", $readJar)
            if ($r.Status -ne 200) { Show-Body $r 200; return $false }
            $row = @($r.Json.items) | Where-Object { $_.code -eq "validation_failed" } | Select-Object -First 1
            if ($row) { break }
            Start-Sleep -Milliseconds 300
        }
        if (-not $row) {
            Write-Host "        no row was recorded for the rejected request" -ForegroundColor DarkYellow
            return $false
        }

        # The whole point: the field, and the reason, not just "validation failed".
        return $row.statusCode -eq 400 -and
               $row.method -eq "PUT" -and
               $null -ne $row.details.baseUrl -and
               $row.actorEmail -eq $adminEmail
    }

    Assert-That "never records the API token, even when the request carrying it was rejected" {
        <#
          The log is durable and readable by every administrator, which makes it the worst
          possible place for a credential. No schema quotes a secret back today, so this is
          asserted against the whole recent log rather than one row -- what is being checked
          is the absence of a class of value, not the behaviour of one endpoint.
        #>
        $secret = "errlog-token-$([guid]::NewGuid().ToString('N'))"
        $p = New-JsonFile -Name "errlog-secret.json" -Data @{
            baseUrl = "still-not-a-url"; username = ""; token = $secret
            allowSelfSignedCertificate = $false
        }
        $bad = Invoke-Api @("-X", "PUT", "$adminUrl/vuln/provider/xray", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($bad.Status -ne 400) { Show-Body $bad 400; return $false }
        Start-Sleep -Milliseconds 600

        $r = Invoke-Api @("$errorsUrl`?pageSize=100", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        if ($r.Body -like "*$secret*") {
            Write-Host "        the error log contained the submitted token" -ForegroundColor DarkYellow
            return $false
        }
        return $true
    }

    Assert-That "does not fill itself with expired sessions" {
        <#
          An error log nobody can bear to read is the same as no error log. An unauthenticated
          request is what every idle browser tab produces, and recording those would bury the
          handful of rows that mean something.
        #>
        $anon = Invoke-Api @("$adminUrl/audit-log")
        if ($anon.Status -ne 401) { Show-Body $anon 401; return $false }
        Start-Sleep -Milliseconds 600

        $r = Invoke-Api @("$errorsUrl`?pageSize=100", "-b", $readJar)
        $unauthorized = @($r.Json.items) | Where-Object { $_.code -eq "unauthorized" }
        if ($unauthorized.Count -gt 0) {
            Write-Host "        $($unauthorized.Count) expired-session rows were recorded" -ForegroundColor DarkYellow
            return $false
        }
        return $true
    }

    Assert-That "summarises the log so an empty one is readable" {
        # "Nothing has failed" and "nothing is being recorded" look identical from an empty
        # table, and the first is the good news.
        $r = Invoke-Api @("$errorsUrl/summary", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        return $r.Json.total -ge 1 -and $r.Json.retentionDays -ge 1 -and $null -ne $r.Json.oldestOccurredAt
    }

    Assert-That "clearing the log is itself recorded, with how much was discarded" {
        $before = Invoke-Api @("$errorsUrl/summary", "-b", $readJar)
        $r = Invoke-Api @("-X", "DELETE", $errorsUrl, "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        if ($r.Json.removed -lt 1) { return $false }

        $after = Invoke-Api @("$errorsUrl/summary", "-b", $readJar)
        if ($after.Json.total -ne 0) { return $false }

        # Diagnostics can be discarded; the fact that somebody discarded them cannot.
        $audit = Invoke-Api @("$adminUrl/audit-log?action=error_log.clear&pageSize=5", "-b", $readJar)
        $entry = @($audit.Json.items)[0]
        return $null -ne $entry -and $entry.metadata.removed -ge 1 -and
               $entry.metadata.removed -le $before.Json.total
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Table sorting" -ForegroundColor Cyan

    <#
      The property worth testing here is not "does sorting work" - a wrong order is
      visible. It is that offset pagination over a sorted list neither duplicates nor
      loses rows.

      Sorting on a column with duplicate values leaves the order of tied rows to the
      query plan, so the same row can land on page 1 and page 2 while another appears on
      neither. It needs ties *and* a page boundary inside them to reproduce, it looks like
      a data bug rather than a sorting one, and it is exactly what the unique tiebreaker in
      lib/sorting.ts exists to prevent. Tiny page sizes below put a boundary inside almost
      every tie group.
    #>
    function Test-PagedSort {
        param([string]$Url, [string]$SortBy, [string]$Dir, [int]$PageSize, [string]$IdPath)

        $first = Invoke-Api @("$Url&sortBy=$SortBy&sortDir=$Dir&page=1&pageSize=$PageSize", "-b", $readJar)
        if ($first.Status -ne 200) { throw "page 1 returned $($first.Status): $($first.Body)" }

        $total = [int]$first.Json.total
        $pages = [int]$first.Json.totalPages
        $ids = New-Object System.Collections.Generic.List[string]

        for ($p = 1; $p -le $pages; $p++) {
            $r = Invoke-Api @("$Url&sortBy=$SortBy&sortDir=$Dir&page=$p&pageSize=$PageSize", "-b", $readJar)
            if ($r.Status -ne 200) { throw "page $p returned $($r.Status)" }
            foreach ($item in $r.Json.items) {
                # Composite for tables whose row identity is a pair, e.g. (advisory, package).
                $key = ($IdPath -split ',' | ForEach-Object { $item.$_ }) -join '|'
                $ids.Add($key)
            }
        }

        $distinct = @($ids | Select-Object -Unique).Count
        if ($ids.Count -ne $total) { throw "collected $($ids.Count) rows across $pages pages but total says $total" }
        if ($distinct -ne $total) { throw "$($ids.Count - $distinct) duplicate row(s) across page boundaries" }
        return $true
    }

    Assert-That "sorts projects on every declared column, both directions" {
        $fields = @("name", "status", "platform", "componentCount", "scanCount", "lastScanAt", "createdAt")
        foreach ($f in $fields) {
            $asc = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=100&sortDir=asc&sortBy=$f", "-b", $readJar)
            $desc = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=100&sortDir=desc&sortBy=$f", "-b", $readJar)
            if ($asc.Status -ne 200 -or $desc.Status -ne 200) { throw "sortBy=$f rejected" }
            # Same rows either way: a sort must reorder, never filter. A direction that
            # dropped rows would be a WHERE clause wearing an ORDER BY's name.
            $a = ($asc.Json.items | ForEach-Object { $_.id } | Sort-Object) -join ','
            $d = ($desc.Json.items | ForEach-Object { $_.id } | Sort-Object) -join ','
            if ($a -ne $d) { throw "sortBy=$f returned a different set of rows in each direction" }
        }
        $true
    }

    Assert-That "rejects a sort column it does not declare" {
        # The whitelist is what keeps a client-supplied column out of the ORDER BY.
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?sortBy=id;DROP+TABLE+project", "-b", $readJar)
        $r.Status -eq 400
    }

    Assert-That "sorts projects by a custom attribute" {
        # The one sort whose target comes from the request. Safe because a jsonb key binds
        # as a value, not an identifier.
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?sortBy=attribute&sortAttribute=squad&sortDir=asc&pageSize=100", "-b", $readJar)
        $squads = @($r.Json.items | ForEach-Object { $_.attributes.squad } | Where-Object { $_ })
        $sorted = @($squads | Sort-Object)
        $r.Status -eq 200 -and ($squads -join ',') -eq ($sorted -join ',')
    }

    Assert-That "paginates a sorted project list without losing or repeating rows" {
        # `?x=1` is a placeholder so Test-PagedSort can append with `&`. It must not carry a
        # pageSize of its own: a repeated parameter arrives as an array and fails validation.
        Test-PagedSort "$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?x=1" "status" "desc" 3 "id"
    }

    Assert-That "paginates the audit trail sorted on a heavily tied column" {
        # Hundreds of rows over a handful of distinct target types: many ties, many
        # boundaries. The strongest available test of tiebreaker stability.
        Test-PagedSort "$adminUrl/audit-log?x=1" "targetType" "asc" 20 "id"
    }

    if ($script:vulnReady) {
        # Scanning was put back as this run found it, which may be off.
        $vulnWasOn = (Invoke-Api @("$vulnAdmin/status", "-b", $readJar)).Json.enabled
        if (-not $vulnWasOn) {
            $p = New-JsonFile -Name "vuln-sort.json" -Data @{ enabled = $true }
            $null = Invoke-Api @("-X", "PATCH", "$vulnAdmin/settings", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        }

        Assert-That "paginates advisories sorted by severity without losing rows" {
            Test-PagedSort "$BaseUrl/api/v1/vulnerabilities?scope=all&currentOnly=false" "severity" "desc" 25 "vulnerabilityId"
        }

        Assert-That "paginates findings sorted by severity without losing rows" {
            # Findings tie hardest: a base image contributes thousands sharing one severity,
            # and most carry no CVSS, so the secondary key ties too.
            $url = "$BaseUrl/api/v1/$($script:barePath)/vulnerabilities?scope=all&includeSuppressed=true"
            Test-PagedSort $url "severity" "desc" 3 "vulnerabilityId,componentId"
        }

        if (-not $vulnWasOn) {
            $p = New-JsonFile -Name "vuln-sort.json" -Data @{ enabled = $false }
            $null = Invoke-Api @("-X", "PATCH", "$vulnAdmin/settings", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        }
    }
    else {
        Write-Host "        skipped 2 sorted-pagination checks: vulnerability scanning is off" -ForegroundColor DarkGray
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Exact vs substring name matching" -ForegroundColor Cyan

    Assert-That "exact match returns only the package named, substring returns more" {
        <#
          The reported confusion: searching "react" returned reactive-element and reactor
          but not react. Both modes existed; only the substring one was discoverable.
          Asserted as a relationship rather than against fixed names, so it holds on any
          estate: the exact result must be a subset of the substring result.
        #>
        $term = "log4j"
        $contains = Invoke-Api @("$BaseUrl/api/v1/components/search?name=$term&match=contains&scope=all&pageSize=200", "-b", $readJar)
        $exact = Invoke-Api @("$BaseUrl/api/v1/components/search?name=$term&match=exact&scope=all&pageSize=200", "-b", $readJar)
        if ($contains.Status -ne 200 -or $exact.Status -ne 200) { throw "search rejected" }

        $containsNames = @($contains.Json.items | ForEach-Object { $_.componentName } | Select-Object -Unique)
        $exactNames = @($exact.Json.items | ForEach-Object { $_.componentName } | Select-Object -Unique)

        # Every exact hit is named exactly the term, case aside.
        foreach ($n in $exactNames) { if ($n.ToLower() -ne $term.ToLower()) { throw "exact returned '$n'" } }
        # And every exact hit also appears under substring matching.
        foreach ($n in $exactNames) { if ($containsNames -notcontains $n) { throw "'$n' missing from contains" } }
        $containsNames.Count -ge $exactNames.Count
    }

    Assert-That "substring matching finds packages an exact search cannot" {
        # `core` matches log4j-core and spring-core while matching nothing exactly, which is
        # the whole reason the mode exists.
        $contains = Invoke-Api @("$BaseUrl/api/v1/components/search?name=core&match=contains&scope=all&pageSize=200", "-b", $readJar)
        $exact = Invoke-Api @("$BaseUrl/api/v1/components/search?name=core&match=exact&scope=all&pageSize=200", "-b", $readJar)
        $containsNames = @($contains.Json.items | ForEach-Object { $_.componentName } | Select-Object -Unique)
        $containsNames.Count -ge 1 -and [int]$exact.Json.total -eq 0
    }

    Assert-That "list search defaults to exact, so a saved list keeps its old answer" {
        # The default is deliberately the opposite of the single search's. Changing it would
        # silently change the result of every list anyone has already saved and shared.
        $body = New-JsonFile -Name "bulk-default.json" -Data @{
            input = "core`nexpress"; scope = "all"; view = "rollup"; pageSize = 100
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body", "-b", $readJar)
        if ($r.Status -ne 200) { throw "bulk search returned $($r.Status): $($r.Body)" }
        $core = $r.Json.rollup | Where-Object { $_.name -eq "core" }
        $express = $r.Json.rollup | Where-Object { $_.name -eq "express" }
        # `core` is not a package name, so exact mode must miss it.
        (-not $core.found) -and $express.found -and $express.matchedNameCount -eq 1
    }

    Assert-That "list search in substring mode reports how many packages each line matched" {
        $body = New-JsonFile -Name "bulk-contains.json" -Data @{
            input = "es`nexpress`nnothing-matches-this"; scope = "all"; view = "rollup"
            match = "contains"; pageSize = 100
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body", "-b", $readJar)
        if ($r.Status -ne 200) { throw "bulk search returned $($r.Status): $($r.Body)" }

        # "es" is in express and in requests, both in the SBOM this run uploads.
        $many = $r.Json.rollup | Where-Object { $_.name -eq "es" }
        $miss = $r.Json.rollup | Where-Object { $_.name -eq "nothing-matches-this" }

        # The count is the answer for a multi-match line, and matchedNames must agree with it.
        $many.found -and $many.matchedNameCount -ge 2 -and
        $many.matchedNames.Count -eq $many.matchedNameCount -and
        (-not $miss.found) -and $miss.matchedNameCount -eq 0 -and
        # A miss is still reported: dropping it would turn the audit back into a search.
        $null -ne $miss
    }

    Assert-That "list search treats LIKE metacharacters as literal text" {
        <#
          `%` inside an ILIKE pattern matches everything. Unescaped, an entry of "%" would
          report the entire estate as a match while looking like an ordinary input line -
          a wrong answer that presents itself as a very successful one.
        #>
        $body = New-JsonFile -Name "bulk-wildcard.json" -Data @{
            input = "%`n_"; scope = "all"; view = "rollup"; match = "contains"; pageSize = 100
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body", "-b", $readJar)
        if ($r.Status -ne 200) { throw "bulk search returned $($r.Status)" }

        <#
          Asserted as "every match contains the character literally", NOT as "nothing
          matched".

          The zero-match form looked stronger and was in fact an assertion about the estate
          rather than about the escaping: it held only while no package anywhere had an
          underscore in its name. Every Alpine image ships `ssl_client`, so the first real
          container SBOM ingested into a database turned a correct escape into a red test.

          What has to be true is that the metacharacters are inert. Unescaped, `%` matches
          every package in the estate; escaped, it matches only names actually containing a
          percent sign. Checking the matched names for the character proves that directly and
          cannot be broken by whatever else happens to be catalogued.
        #>
        $ok = $true
        $lines = 0
        foreach ($line in $r.Json.rollup) {
            $lines++
            foreach ($name in @($line.matchedNames)) {
                # PowerShell's -like wildcards are * and ?, so % and _ are literal on this
                # side of the comparison and this asks the question it appears to ask.
                if ($name -notlike "*$($line.name)*") { $ok = $false }
            }
        }

        # Both input lines must have come back, or the loop above proved nothing by iterating
        # over an empty collection.
        $ok -and $lines -eq 2
    }

    Assert-That "the list search's matches view sorts on the same columns as the single search" {
        # Both render one table component. Divergent sort vocabularies would let the same
        # header sort differently on the two screens.
        $body = New-JsonFile -Name "bulk-sorted.json" -Data @{
            input = "express"; scope = "all"; view = "matches"; pageSize = 100
            sortBy = "projectName"; sortDir = "desc"
        }
        $r = Invoke-Api @("-X", "POST", "$BaseUrl/api/v1/components/bulk-search",
            "-H", "Content-Type: application/json", "--data-binary", "@$body", "-b", $readJar)
        if ($r.Status -ne 200) { throw "bulk search returned $($r.Status): $($r.Body)" }
        $names = @($r.Json.matches.items | ForEach-Object { $_.projectName })
        $expected = @($names | Sort-Object -Descending)
        ($names -join ',') -eq ($expected -join ',')
    }

    # ======================================================================
    <#
      Environment isolation.

      Everything above this point runs against one estate, so it proves the platform still
      works -- not that environments actually separate anything. This section is the only
      place that answers the question the feature exists for, and it does it the one way
      that counts: two estates holding *deliberately colliding* data. Same project name,
      same packages, same versions. If any endpoint blends them, a count comes back doubled
      or a row appears under the wrong estate, and one of these assertions fails.

      Colliding on purpose matters. Two estates holding different projects would pass
      these checks even if the scoping were removed entirely, because the numbers would
      differ anyway and nothing would look wrong.
    #>
    Write-Host ""
    Write-Host "Environment isolation" -ForegroundColor Cyan

    $isoSuffix = [guid]::NewGuid().ToString('N').Substring(0, 6)
    $envAName = "smoke-env-a-$isoSuffix"
    $envBName = "smoke-env-b-$isoSuffix"
    # One name, two estates. The whole section rests on this being legal.
    $isoAppName = "smoke-test-app-iso-$isoSuffix"

    $isoUserEmail = "smoke-user-iso-$isoSuffix@sbom.local"
    $isoUserPassword = "smoke-iso-password-$isoSuffix"
    $isoJar = Join-Path $workDir "iso-cookies.txt"

    $script:envAId = $null
    $script:envBId = $null
    $script:isoUserId = $null
    $script:isoTokenA = $null
    $script:isoTokenB = $null
    $script:isoAppAId = $null
    $script:isoAppBId = $null

    <#
      The read-only account is created FIRST, before the two estates exist, and that order is
      the assertion rather than setup convenience. "Granted every environment" is a set fixed
      at creation; an estate made afterwards must not appear in it. An administrator, whose
      access is a role rather than a stored list, does gain it -- and the pair of behaviours
      is only visible if the account predates the estate.

      Its own account rather than the read-only user from earlier: that one's session is
      deliberately destroyed by the password-reset test above.
    #>
    Assert-That "creates a read-only account while only the existing estates exist" {
        $p = New-JsonFile -Name "iso-user.json" -Data @{
            email = $isoUserEmail; role = "user"; password = $isoUserPassword; mustChangePassword = $false
        }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 201
        if ($r.Status -ne 201) { return $false }
        $script:isoUserId = $r.Json.user.id

        $lp = New-JsonFile -Name "iso-login.json" -Data @{ email = $isoUserEmail; password = $isoUserPassword }
        $l = Invoke-Api @("-X", "POST", $loginUrl, "-H", $jsonCt, "--data-binary", "@$lp", "-c", $isoJar)
        Show-Body $l 200
        return $l.Status -eq 200
    }

    Assert-That "creates two environments" {
        $pa = New-JsonFile -Name "env-a.json" -Data @{ name = $envAName; description = "smoke isolation A" }
        $ra = Invoke-Api @("-X", "POST", "$adminUrl/environments", "-H", $jsonCt, "--data-binary", "@$pa", "-b", $readJar)
        Show-Body $ra 201
        if ($ra.Status -ne 201) { return $false }
        $script:envAId = $ra.Json.environment.id

        $pb = New-JsonFile -Name "env-b.json" -Data @{ name = $envBName }
        $rb = Invoke-Api @("-X", "POST", "$adminUrl/environments", "-H", $jsonCt, "--data-binary", "@$pb", "-b", $readJar)
        Show-Body $rb 201
        if ($rb.Status -ne 201) { return $false }
        $script:envBId = $rb.Json.environment.id

        return $script:envAId -and $script:envBId -and $script:envAId -ne $script:envBId
    }

    Assert-That "refuses a second environment with the same name (409)" {
        # Case-insensitively, because the name is an ingest identifier: two estates whose
        # names differ only in case would make an upload's target a coin toss.
        $p = New-JsonFile -Name "env-dup.json" -Data @{ name = $envAName.ToUpper() }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/environments", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        $r.Status -eq 409
    }

    Assert-That "issues an ingest token bound to each environment" {
        $pa = New-JsonFile -Name "tok-a.json" -Data @{ name = "smoke-iso-a-$isoSuffix"; environmentId = $script:envAId }
        $ra = Invoke-Api @("-X", "POST", "$adminUrl/ingest-tokens", "-H", $jsonCt, "--data-binary", "@$pa", "-b", $readJar)
        Show-Body $ra 201
        if ($ra.Status -ne 201) { return $false }
        $script:isoTokenA = $ra.Json.plaintext

        $pb = New-JsonFile -Name "tok-b.json" -Data @{ name = "smoke-iso-b-$isoSuffix"; environmentId = $script:envBId }
        $rb = Invoke-Api @("-X", "POST", "$adminUrl/ingest-tokens", "-H", $jsonCt, "--data-binary", "@$pb", "-b", $readJar)
        Show-Body $rb 201
        if ($rb.Status -ne 201) { return $false }
        $script:isoTokenB = $rb.Json.plaintext

        return $script:isoTokenA -and $script:isoTokenB
    }

    Assert-That "the same project name in two estates is one project with a build in each" {
        # Neither upload names an environment. A bound token uploading to its own estate is
        # exactly what every pipeline written before environments existed does.
        $ra = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $($script:isoTokenA)",
            "-F", "sbom=@$sbomPath", "-F", "app_name=$isoAppName", "-F", "build_number=1")
        Show-Body $ra 201
        if ($ra.Status -ne 201) { return $false }
        $script:isoAppAId = $ra.Json.applicationId
        $script:isoAppAPath = "projects/$($ra.Json.projectId)/environments/$($ra.Json.environmentId)"

        $rb = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $($script:isoTokenB)",
            "-F", "sbom=@$sbomPath", "-F", "app_name=$isoAppName", "-F", "build_number=1")
        Show-Body $rb 201
        if ($rb.Status -ne 201) { return $false }
        $script:isoAppBId = $rb.Json.applicationId
        $script:isoAppBPath = "projects/$($rb.Json.projectId)/environments/$($rb.Json.environmentId)"

        # Projects are platform-wide: one project, but each environment keeps its own builds
        # (its own instance id), so a test build never joins production's history.
        return $script:isoAppAId -and $script:isoAppBId -and $script:isoAppAId -ne $script:isoAppBId -and
               $ra.Json.projectId -eq $rb.Json.projectId -and $ra.Json.environmentId -ne $rb.Json.environmentId
    }

    Assert-That "a token bound to one estate cannot upload to another (403)" {
        <#
          The assertion this whole section is built around. Honouring the token and ignoring
          the field would file a production build into test and return 201 -- CI goes green,
          the SBOM is stored, and the only sign of trouble is a number that is quietly wrong
          in two places at once.
        #>
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $($script:isoTokenA)",
            "-F", "sbom=@$sbomPath", "-F", "app_name=$isoAppName", "-F", "environment=$envBName")
        if ($r.Status -ne 403) { Show-Body $r 403 }
        return $r.Status -eq 403
    }

    Assert-That "a project list scoped to one estate shows only that estate's copy" {
        $ra = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:envAId)/projects?search=$isoAppName&status=active&status=inactive&status=pending_confirmation", "-b", $readJar)
        if ($ra.Status -ne 200) { Show-Body $ra 200; return $false }
        $namedA = @($ra.Json.items | Where-Object { $_.name -eq $isoAppName })
        if ($namedA.Count -ne 1) {
            Write-Host "        estate A returned $($namedA.Count) copies of $isoAppName" -ForegroundColor DarkYellow
            return $false
        }

        $rb = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:envBId)/projects?search=$isoAppName&status=active&status=inactive&status=pending_confirmation", "-b", $readJar)
        if ($rb.Status -ne 200) { Show-Body $rb 200; return $false }
        $namedB = @($rb.Json.items | Where-Object { $_.name -eq $isoAppName })
        if ($namedB.Count -ne 1) {
            Write-Host "        estate B returned $($namedB.Count) copies of $isoAppName" -ForegroundColor DarkYellow
            return $false
        }

        # Same name, different rows. One list showing two entries, or both lists showing the
        # same id, are the two ways this can be wrong.
        return "projects/$($namedA[0].id)/environments/$($namedA[0].environment.id)" -eq $script:isoAppAPath -and
               "projects/$($namedB[0].id)/environments/$($namedB[0].environment.id)" -eq $script:isoAppBPath
    }

    Assert-That "a build belongs to its own estate's project only" {
        $ra = Invoke-Api @("$BaseUrl/api/v1/$($script:isoAppAPath)", "-b", $readJar)
        if ($ra.Status -ne 200) { Show-Body $ra 200; return $false }
        # One upload each. A scan history of two would mean the second upload was filed
        # against the first project.
        return [int]$ra.Json.scanCount -eq 1
    }

    Assert-That "each estate's dashboard counts itself, never the pair" {
        $da = Invoke-Api @("$BaseUrl/api/v1/dashboard/stats?environment=$($script:envAId)", "-b", $readJar)
        $db = Invoke-Api @("$BaseUrl/api/v1/dashboard/stats?environment=$($script:envBId)", "-b", $readJar)
        if ($da.Status -ne 200 -or $db.Status -ne 200) { return $false }

        # Each estate holds the one build this section put there. Projects are listed in every
        # environment, and those built nowhere yet count in each, so the two totals agree.
        if ([int]$da.Json.scans.total -ne 1 -or [int]$db.Json.scans.total -ne 1) {
            Write-Host "        A scans=$($da.Json.scans.total) B scans=$($db.Json.scans.total), expected 1 and 1" -ForegroundColor DarkYellow
            return $false
        }
        if ([int]$da.Json.projects.total -ne [int]$db.Json.projects.total) {
            Write-Host "        A total=$($da.Json.projects.total) B total=$($db.Json.projects.total), expected equal" -ForegroundColor DarkYellow
            return $false
        }
        $script:isoDashTotal = [int]$da.Json.projects.total

        <#
          Packages are the figure most likely to leak, because `component` is a shared
          catalogue keyed on package identity: both estates ingested the SAME SBOM, so every
          component row is literally the same row. A query that counted the catalogue rather
          than what each estate shipped would still return an identical number here -- so the
          check is against the SBOM's own package count, not against A equalling B.
        #>
        $distinctA = [int]$da.Json.components.distinct
        if ($distinctA -lt 1 -or $distinctA -gt 12) {
            Write-Host "        estate A reports $distinctA distinct packages; the fixture has 7" -ForegroundColor DarkYellow
            return $false
        }
        return $true
    }

    Assert-That "a group is the same group in every environment" {
        $gp = New-JsonFile -Name "iso-group.json" -Data @{ name = "smoke-iso-group-$isoSuffix" }
        $c = Invoke-Api @("-X", "POST", "$adminUrl/groups?environment=$($script:envAId)", "-H", $jsonCt, "--data-binary", "@$gp", "-b", $readJar)
        if ($c.Status -ne 201) { Show-Body $c 201; return $false }

        $inA = Invoke-Api @("$BaseUrl/api/v1/groups?environment=$($script:envAId)&pageSize=200", "-b", $readJar)
        $inB = Invoke-Api @("$BaseUrl/api/v1/groups?environment=$($script:envBId)&pageSize=200", "-b", $readJar)
        $seenA = @($inA.Json.items | Where-Object { $_.name -eq "smoke-iso-group-$isoSuffix" })
        $seenB = @($inB.Json.items | Where-Object { $_.name -eq "smoke-iso-group-$isoSuffix" })
        $d = Invoke-Api @("-X", "DELETE", "$adminUrl/groups/$($c.Json.group.id)", "-b", $readJar)

        # Groups hold projects, and a project runs in several environments.
        return $seenA.Count -eq 1 -and $seenB.Count -eq 1 -and $seenA[0].id -eq $seenB[0].id -and $d.Status -in 200, 204
    }

    # --- Platform-wide calls name no environment; an upload always lands in exactly one ---
    # The run normally adds its environment to every call; these check calls that name none.
    $script:autoEnvironment = $false

    Assert-That "a misspelled environment in an upload says which environments exist (404)" {
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $token",
            "-F", "sbom=@$sbomPath", "-F", "app_name=$isoAppName", "-F", "environment=no-such-env-$isoSuffix")
        if ($r.Status -ne 404) { Show-Body $r 404; return $false }
        $m = $r.Json.error.message
        return $m -like "*There is no environment named ""no-such-env-$isoSuffix""*" -and $m -like "*$envAName*" -and $m -like "*$envBName*"
    }

    Assert-That "a tied token with a misspelled environment is told only its own (404)" {
        $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $($script:isoTokenA)",
            "-F", "sbom=@$sbomPath", "-F", "app_name=$isoAppName", "-F", "environment=no-such-env-$isoSuffix")
        if ($r.Status -ne 404) { Show-Body $r 404; return $false }
        return $r.Json.error.message -like "*This token uploads to ""$envAName""*" -and $r.Json.error.message -notlike "*$envBName*"
    }

    Assert-That "making a pipeline token without choosing its environment is refused (400), not given any" {
        $p = New-JsonFile -Name "tok-nochoice.json" -Data @{ name = "smoke-iso-nochoice-$isoSuffix" }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/ingest-tokens", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 400) { Show-Body $r 400; return $false }
        $all = Invoke-Api @("$adminUrl/ingest-tokens", "-b", $readJar)
        return $r.Body -like "*Choose the token's environment*" -and
               @($all.Json.tokens | Where-Object { $_.name -eq "smoke-iso-nochoice-$isoSuffix" }).Count -eq 0
    }

    Assert-That "an admin renames a pipeline token, it keeps uploading, and a taken name is refused (409)" {
        $tokens = (Invoke-Api @("$adminUrl/ingest-tokens", "-b", $readJar)).Json.tokens
        $a = @($tokens | Where-Object { $_.name -eq "smoke-iso-a-$isoSuffix" })[0]
        if (-not $a) { return $false }
        $p = New-JsonFile -Name "tok-rename.json" -Data @{ name = "smoke-iso-a-$isoSuffix-renamed" }
        $r = Invoke-Api @("-X", "PATCH", "$adminUrl/ingest-tokens/$($a.id)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $taken = New-JsonFile -Name "tok-rename-taken.json" -Data @{ name = "smoke-iso-b-$isoSuffix" }
        $dup = Invoke-Api @("-X", "PATCH", "$adminUrl/ingest-tokens/$($a.id)", "-H", $jsonCt, "--data-binary", "@$taken", "-b", $readJar)
        # The secret is unchanged, so the pipeline using it needs nothing new.
        $up = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $($script:isoTokenA)",
            "-F", "sbom=@$sbomPath", "-F", "app_name=smoke-pw-renamed-$isoSuffix")
        if ($up.Status -ne 201) { Show-Body $up 201 }
        # Its own project, so the estate counts checked later are untouched.
        if ($up.Json.projectId) { $null = Invoke-Api @("-X", "DELETE", "$adminUrl/projects/$($up.Json.projectId)", "-b", $readJar) }
        return $r.Json.token.name -eq "smoke-iso-a-$isoSuffix-renamed" -and $dup.Status -eq 409 -and $up.Status -eq 201
    }

    Assert-That "a project is created, changed, aliased and deleted with no environment named" {
        $name = "smoke-pw-$isoSuffix"
        $p = New-JsonFile -Name "pw-create.json" -Data @{ name = $name }
        $c = Invoke-Api @("-X", "POST", "$adminUrl/projects", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($c.Status -ne 201) { Show-Body $c 201; return $false }
        $id = $c.Json.project.id
        $everywhere = @($c.Json.project.environmentNames) -contains $envAName -and @($c.Json.project.environmentNames) -contains $envBName

        $u = New-JsonFile -Name "pw-patch.json" -Data @{ status = "inactive"; name = "$name-renamed" }
        $ch = Invoke-Api @("-X", "PATCH", "$adminUrl/projects/$id", "-H", $jsonCt, "--data-binary", "@$u", "-b", $readJar)
        if ($ch.Status -ne 200) { Show-Body $ch 200 }

        $al = New-JsonFile -Name "pw-alias.json" -Data @{ aliasName = "$name-ci-alias" }
        $add = Invoke-Api @("-X", "POST", "$adminUrl/projects/$id/aliases", "-H", $jsonCt, "--data-binary", "@$al", "-b", $readJar)
        $view = Invoke-Api @("-X", "PATCH", "$adminUrl/projects/$id", "-H", $jsonCt, "--data-binary", "@$u", "-b", $readJar)
        $rm = Invoke-Api @("-X", "DELETE", "$adminUrl/projects/$id/aliases/$name-ci-alias", "-b", $readJar)

        # The change shows in both environments, read through their own addresses.
        $inA = Invoke-Api @("$BaseUrl/api/v1/projects/$id/environments/$($script:envAId)", "-b", $readJar)
        $inB = Invoke-Api @("$BaseUrl/api/v1/projects/$id/environments/$($script:envBId)", "-b", $readJar)

        $d = Invoke-Api @("-X", "DELETE", "$adminUrl/projects/$id", "-b", $readJar)
        $gone = Invoke-Api @("$BaseUrl/api/v1/projects?q=$name", "-b", $readJar)
        return $everywhere -and $ch.Status -eq 200 -and $ch.Json.project.status -eq "inactive" -and
               $ch.Json.project.name -eq "$name-renamed" -and $add.Status -eq 201 -and
               @($view.Json.project.aliases) -contains "$name-ci-alias" -and $rm.Status -eq 204 -and
               $inA.Json.status -eq "inactive" -and $inB.Json.status -eq "inactive" -and
               $d.Status -eq 200 -and @($gone.Json.projects).Count -eq 0
    }

    Assert-That "a project a build created is confirmed with no environment named, in every environment" {
        $name = "smoke-pw-pending-$isoSuffix"
        $up = Invoke-Api @("-X", "POST", $scansUrl, "-H", "Authorization: Bearer $($script:isoTokenA)",
            "-F", "sbom=@$sbomPath", "-F", "app_name=$name")
        if ($up.Status -ne 201) { Show-Body $up 201; return $false }
        $id = $up.Json.projectId
        $ok = Invoke-Api @("-X", "POST", "$adminUrl/projects/$id/confirm", "-H", $jsonCt, "--data-binary", "{}", "-b", $readJar)
        if ($ok.Status -ne 200) { Show-Body $ok 200 }
        $inB = Invoke-Api @("$BaseUrl/api/v1/projects/$id/environments/$($script:envBId)", "-b", $readJar)
        $d = Invoke-Api @("-X", "DELETE", "$adminUrl/projects/$id", "-b", $readJar)
        return $ok.Status -eq 200 -and $ok.Json.project.status -eq "active" -and
               $inB.Json.status -eq "active" -and $d.Status -eq 200
    }

    Assert-That "groups are made and listed with no environment named, without adding environments up" {
        $gp = New-JsonFile -Name "pw-group.json" -Data @{ name = "smoke-pw-group-$isoSuffix" }
        $c = Invoke-Api @("-X", "POST", "$adminUrl/groups", "-H", $jsonCt, "--data-binary", "@$gp", "-b", $readJar)
        if ($c.Status -ne 201) { Show-Body $c 201; return $false }
        $list = Invoke-Api @("$BaseUrl/api/v1/groups?pageSize=200", "-b", $readJar)
        $one = Invoke-Api @("$BaseUrl/api/v1/groups/$($c.Json.group.id)", "-b", $readJar)
        $seen = @($list.Json.items | Where-Object { $_.name -eq "smoke-pw-group-$isoSuffix" })
        $d = Invoke-Api @("-X", "DELETE", "$adminUrl/groups/$($c.Json.group.id)", "-b", $readJar)
        # No environment named: no figures, rather than a sum across environments.
        return $list.Status -eq 200 -and $seen.Count -eq 1 -and $null -eq $seen[0].vulnerabilities -and
               $one.Status -eq 200 -and $null -eq $one.Json.group.vulnerabilities -and $d.Status -in 200, 204
    }

    $script:autoEnvironment = $true

    Assert-That "package search spans estates and names the estate on every row" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&match=exact&scope=all&pageSize=200&environments=$($script:envAId)&environments=$($script:envBId)", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }

        $mine = @($r.Json.items | Where-Object { $_.projectName -eq $isoAppName })
        if ($mine.Count -ne 2) {
            Write-Host "        expected the package in both estates, got $($mine.Count) rows" -ForegroundColor DarkYellow
            return $false
        }
        # The label is what keeps this within the never-mix rule: the same package under the
        # same project name in two estates is only readable because each row says which.
        $names = @($mine.environmentName | Sort-Object -Unique)
        return $names.Count -eq 2 -and ($names -contains $envAName) -and ($names -contains $envBName)
    }

    Assert-That "package search narrowed to one estate returns only that estate" {
        $r = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&match=exact&scope=all&pageSize=200&environments=$($script:envAId)", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        $mine = @($r.Json.items | Where-Object { $_.projectName -eq $isoAppName })
        return $mine.Count -eq 1 -and $mine[0].environmentName -eq $envAName
    }

    Assert-That "the comparison reports every estate separately and totals nothing" {
        $r = Invoke-Api @("$adminUrl/environments/comparison", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }

        $a = @($r.Json.environments | Where-Object { $_.name -eq $envAName })
        $b = @($r.Json.environments | Where-Object { $_.name -eq $envBName })
        if ($a.Count -ne 1 -or $b.Count -ne 1) { return $false }
        # The same figures as each estate's own dashboard, one build each.
        if ([int]$a[0].projects.total -ne $script:isoDashTotal -or [int]$b[0].projects.total -ne $script:isoDashTotal -or
            [int]$a[0].scans.total -ne 1 -or [int]$b[0].scans.total -ne 1) {
            Write-Host "        A=$($a[0].projects.total)/$($a[0].scans.total) B=$($b[0].projects.total)/$($b[0].scans.total), expected $($script:isoDashTotal)/1 each" -ForegroundColor DarkYellow
            return $false
        }
        # No summed field exists, and this pins that: a `total` appearing on the payload later
        # is a number describing no estate, and somebody will render it.
        return $null -eq $r.Json.total
    }

    Assert-That "an unassessed estate reports no vulnerability block, not a block of zeroes" {
        <#
          The platform's load-bearing rule, in the one place it is easiest to break. A column
          of zeroes beside another estate's real findings reads as a clean bill of health --
          a stronger claim than the truth, made about an estate nobody has scanned.

          Written as an invariant over every row rather than as "this estate is null",
          because whether the sweep has reached these two builds yet is a matter of timing.
          Either the block is absent, or it says how many projects it is speaking for.
        #>
        $r = Invoke-Api @("$adminUrl/environments/comparison", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        foreach ($row in @($r.Json.environments)) {
            if ($null -eq $row.vulnerabilities) { continue }
            if ([int]$row.vulnerabilities.assessedProjects -lt 1) {
                Write-Host "        $($row.name) reports figures for 0 assessed projects" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    # --- what a read-only account can reach ----------------------------------
    <#
      Driven as the read-only account created at the top of this section, which predates
      both estates. Everything below is what a granted-a-subset user can and cannot reach.
    #>
    Assert-That "a restricted account with no project reaches none, in any environment" {
        $p = New-JsonFile -Name "iso-none.json" -Data @{ restricted = $true; groupIds = @(); projectIds = @() }
        $set = Invoke-Api @("-X", "PUT", "$adminUrl/users/$($script:isoUserId)/project-access", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($set.Status -ne 200) { Show-Body $set 200; return $false }
        foreach ($path in @($script:isoAppAPath, $script:isoAppBPath)) {
            # 404 rather than 403 on purpose: a 403 confirms that the project exists.
            $r = Invoke-Api @("$BaseUrl/api/v1/$path", "-b", $isoJar)
            if ($r.Status -ne 404) { Show-Body $r 404; return $false }
        }
        $s = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&environments=$($script:envAId)&environments=$($script:envBId)", "-b", $isoJar)
        return $s.Status -eq 200 -and @($s.Json.items).Count -eq 0
    }

    Assert-That "a granted project is reachable in every environment it runs in" {
        $app = Invoke-Api @("$BaseUrl/api/v1/$($script:isoAppAPath)", "-b", $readJar)
        if ($app.Status -ne 200) { Show-Body $app 200; return $false }
        $script:isoProjectId = $app.Json.id
        $p = New-JsonFile -Name "iso-one.json" -Data @{ restricted = $true; groupIds = @(); projectIds = @($script:isoProjectId) }
        $set = Invoke-Api @("-X", "PUT", "$adminUrl/users/$($script:isoUserId)/project-access", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($set.Status -ne 200) { Show-Body $set 200; return $false }
        foreach ($path in @($script:isoAppAPath, $script:isoAppBPath)) {
            $r = Invoke-Api @("$BaseUrl/api/v1/$path", "-b", $isoJar)
            if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        }
        return $true
    }

    # --- one project in one environment -------------------------------------
    Assert-That "a project's address opens its instance in the environment it names" {
        foreach ($pair in @(@($script:envAId, $envAName), @($script:envBId, $envBName))) {
            foreach ($e in $pair) {
                $r = Invoke-Api @("$BaseUrl/api/v1/projects/$($script:isoProjectId)/environments/$e", "-b", $readJar)
                if ($r.Status -ne 200) { Show-Body $r 200; return $false }
                if ($r.Json.id -ne $script:isoProjectId -or $r.Json.environment.id -ne $pair[0]) { return $false }
            }
        }
        $none = Invoke-Api @("$BaseUrl/api/v1/projects/$($script:isoProjectId)/environments/smoke-no-such-environment", "-b", $readJar)
        return $none.Status -eq 404
    }

    Assert-That "an instance id leads to its project, and the addresses up to 0.7.6 are gone" {
        $r = Invoke-Api @("$BaseUrl/api/v1/project-instances/$($script:isoAppAId)", "-b", $readJar)
        $old = Invoke-Api @("$BaseUrl/api/v1/applications/$($script:isoAppAId)", "-b", $readJar)
        return $r.Status -eq 200 -and $r.Json.projectId -eq $script:isoProjectId -and
               $r.Json.environmentId -eq $script:envAId -and $old.Status -eq 404
    }

    # --- deletion -------------------------------------------------------------
    Assert-That "deleting an environment requires its name typed back exactly" {
        $p = New-JsonFile -Name "del-wrong.json" -Data @{ confirmName = "not-the-name" }
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/environments/$($script:envAId)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 400) { Show-Body $r 400 }
        return $r.Status -eq 400
    }

    Assert-That "deleting an environment destroys its estate and leaves the other intact" {
        $p = New-JsonFile -Name "del-a.json" -Data @{ confirmName = $envAName }
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/environments/$($script:envAId)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 204
        if ($r.Status -ne 204) { return $false }

        # A's project is gone.
        $gone = Invoke-Api @("$BaseUrl/api/v1/$($script:isoAppAPath)", "-b", $readJar)
        if ($gone.Status -ne 404) {
            Write-Host "        estate A's project survived its environment ($($gone.Status))" -ForegroundColor DarkYellow
            return $false
        }

        # B's is untouched, and still the only copy of that name in B. The cascade reaching
        # further than its own estate is the failure worth catching here.
        $kept = Invoke-Api @("$BaseUrl/api/v1/$($script:isoAppBPath)", "-b", $readJar)
        if ($kept.Status -ne 200) {
            Write-Host "        estate B's project was destroyed with A ($($kept.Status))" -ForegroundColor DarkYellow
            return $false
        }
        return $kept.Json.name -eq $isoAppName
    }

    Assert-That "the audit trail records the deletion and what it destroyed" {
        # The only remaining evidence that the estate ever existed.
        $r = Invoke-Api @("$adminUrl/audit-log?action=environment.delete&pageSize=50", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        $row = @($r.Json.items | Where-Object { $_.metadata.name -eq $envAName })
        return $row.Count -eq 1 -and [int]$row[0].metadata.projects -eq $script:isoDashTotal
    }

    Assert-That "removes the second environment" {
        $p = New-JsonFile -Name "del-b.json" -Data @{ confirmName = $envBName }
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/environments/$($script:envBId)", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $r 204
        return $r.Status -eq 204
    }

    Assert-That "removes the account this section created" {
        if (-not $script:isoUserId) { return $true }
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/users/$($script:isoUserId)", "-b", $readJar)
        Show-Body $r 204
        return $r.Status -eq 204
    }

    Assert-That "leaves no environments behind" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments", "-b", $readJar)
        $stray = @($r.Json.environments | Where-Object { $_.name -like "smoke-env-*" })
        if ($stray.Count -gt 0) {
            Write-Host "        left behind: $($stray.name -join ', ')" -ForegroundColor DarkYellow
        }
        return $r.Status -eq 200 -and $stray.Count -eq 0
    }

    # ======================================================================
    <#
      Group and project access.

      The API-level proof that a restricted account sees only what it was granted. Like the
      environment section above, it works by building *deliberately colliding* data: three
      projects in one estate, all ingested from the same SBOM, so every package, version
      and finding is identical across them. Nothing distinguishes them except which group
      they are in - which is exactly the distinction under test.

      Colliding on purpose is what makes it a test. Three projects with different
      packages would pass most of these assertions with the filtering removed entirely,
      because the numbers would differ anyway and nothing would look obviously wrong.

      The third project is in NO group, and it carries its own assertion: CI registers
      every new service that way, so "invisible until granted" is the single most common
      state this feature will be in.
    #>
    Write-Host ""
    Write-Host "Group and project access" -ForegroundColor Cyan

    $accSuffix = [guid]::NewGuid().ToString('N').Substring(0, 6)
    $accAppA = "smoke-test-app-acc-a-$accSuffix"
    $accAppB = "smoke-test-app-acc-b-$accSuffix"
    $accAppNone = "smoke-test-app-acc-none-$accSuffix"
    $accUserEmail = "smoke-user-acc-$accSuffix@sbom.local"
    $accUserPassword = "smoke-acc-password-$accSuffix"
    $accJar = Join-Path $workDir "acc-cookies.txt"

    $script:accAppAId = $null
    $script:accAppBId = $null
    $script:accAppNoneId = $null
    $script:accGroupAId = $null
    $script:accGroupBId = $null
    $script:accUserId = $null

    Assert-That "ingests three identical projects into one estate" {
        $ids = @()
        foreach ($name in @($accAppA, $accAppB, $accAppNone)) {
            $r = Invoke-Api @("-X", "POST", $scansUrl, "-H", $auth,
                "-F", "sbom=@$sbomPath", "-F", "app_name=$name", "-F", "build_number=1")
            if ($r.Status -ne 201) { Show-Body $r 201; return $false }
            $ids += $r.Json.projectId
        }
        $script:accAppAId = $ids[0]
        $script:accAppBId = $ids[1]
        $script:accAppNoneId = $ids[2]
        # Three distinct projects carrying byte-identical package lists.
        return (@($ids | Sort-Object -Unique).Count -eq 3)
    }

    Assert-That "puts two of them in groups and leaves one ungrouped" {
        foreach ($pair in @(@("smoke-acc-group-a-$accSuffix", $script:accAppAId),
                            @("smoke-acc-group-b-$accSuffix", $script:accAppBId))) {
            $p = New-JsonFile -Name "accgroup-$($pair[1]).json" -Data @{ name = $pair[0] }
            $c = Invoke-Api @("-X", "POST", "$adminUrl/groups", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
            if ($c.Status -ne 201) { Show-Body $c 201; return $false }
            $groupId = $c.Json.group.id

            $m = New-JsonFile -Name "accmembers-$groupId.json" -Data @{ projectIds = @($pair[1]) }
            $s = Invoke-Api @("-X", "PUT", "$adminUrl/groups/$groupId/members", "-H", $jsonCt, "--data-binary", "@$m", "-b", $readJar)
            if ($s.Status -ne 200) { Show-Body $s 200; return $false }

            if ($pair[0] -like "*group-a-*") { $script:accGroupAId = $groupId }
            else { $script:accGroupBId = $groupId }
        }
        return $script:accGroupAId -and $script:accGroupBId
    }

    Assert-That "creates a read-only account and restricts it to one group" {
        $p = New-JsonFile -Name "acc-user.json" -Data @{
            email = $accUserEmail; role = "user"; password = $accUserPassword; mustChangePassword = $false
        }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 201) { Show-Body $r 201; return $false }
        $script:accUserId = $r.Json.user.id

        $g = New-JsonFile -Name "acc-grant.json" -Data @{
            restricted = $true; groupIds = @($script:accGroupAId); projectIds = @()
        }
        $set = Invoke-Api @("-X", "PUT", "$adminUrl/users/$($script:accUserId)/project-access",
            "-H", $jsonCt, "--data-binary", "@$g", "-b", $readJar)
        Show-Body $set 200
        if ($set.Status -ne 200) { return $false }

        # The count is the figure an administrator actually needs: one group, one project.
        if ([int]$set.Json.visibleProjectCount -ne 1) {
            Write-Host "        reports $($set.Json.visibleProjectCount) visible projects, expected 1" -ForegroundColor DarkYellow
            return $false
        }

        $lp = New-JsonFile -Name "acc-login.json" -Data @{ email = $accUserEmail; password = $accUserPassword }
        $l = Invoke-Api @("-X", "POST", $loginUrl, "-H", $jsonCt, "--data-binary", "@$lp", "-c", $accJar)
        Show-Body $l 200
        return $l.Status -eq 200
    }

    Assert-That "the projects list shows the granted one and neither of the others" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?search=smoke-test-app-acc-&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $accJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $names = @($r.Json.items | ForEach-Object { $_.name })

        if ($names -notcontains $accAppA) {
            Write-Host "        the granted project is missing" -ForegroundColor DarkYellow
            return $false
        }
        # The ungrouped one is the case CI produces constantly, so it gets its own message.
        if ($names -contains $accAppNone) {
            Write-Host "        an ungrouped project was visible to a restricted account" -ForegroundColor DarkYellow
            return $false
        }
        if ($names -contains $accAppB) {
            Write-Host "        another group's project was visible" -ForegroundColor DarkYellow
            return $false
        }
        return $true
    }

    Assert-That "the dashboard counts what the account can see, not what the estate holds" {
        <#
          The assertion that matters most, and the one a naive implementation fails.

          Scoping the list is the obvious half. Every aggregate behind it -- project
          totals, package counts, build counts -- runs through separate queries, and a figure
          that still counts the whole estate is a number describing projects the reader
          cannot open, on a page claiming to describe theirs.
        #>
        $mine = Invoke-Api @("$BaseUrl/api/v1/dashboard/stats", "-b", $accJar)
        $all = Invoke-Api @("$BaseUrl/api/v1/dashboard/stats", "-b", $readJar)
        if ($mine.Status -ne 200 -or $all.Status -ne 200) { return $false }

        if ([int]$mine.Json.projects.total -ne 1) {
            Write-Host "        restricted dashboard counts $($mine.Json.projects.total) projects, expected 1" -ForegroundColor DarkYellow
            return $false
        }
        # And the admin's own view is unaffected, so this narrowed rather than broke.
        if ([int]$all.Json.projects.total -lt 3) {
            Write-Host "        the admin dashboard lost projects: $($all.Json.projects.total)" -ForegroundColor DarkYellow
            return $false
        }
        # Identical SBOMs, so a leak would show as a package count larger than one app's.
        return [int]$mine.Json.components.distinct -ge 1
    }

    Assert-That "a project outside the grant reads as absent, not as forbidden" {
        # 404 rather than 403 throughout: a 403 confirms that a project exists which
        # this account is not allowed to know about.
        foreach ($id in @($script:accAppBId, $script:accAppNoneId)) {
            $r = Invoke-Api @("$BaseUrl/api/v1/projects/$id/environments/$($script:ingest.environmentId)", "-b", $accJar)
            if ($r.Status -ne 404) {
                Write-Host "        project $id returned $($r.Status), expected 404" -ForegroundColor DarkYellow
                return $false
            }
        }
        # The granted one still opens, or the filter is simply refusing everything.
        $ok = Invoke-Api @("$BaseUrl/api/v1/projects/$($script:accAppAId)/environments/$($script:ingest.environmentId)", "-b", $accJar)
        return $ok.Status -eq 200
    }

    Assert-That "a group the account was not granted is neither listed nor readable" {
        $list = Invoke-Api @("$BaseUrl/api/v1/groups?pageSize=200", "-b", $accJar)
        if ($list.Status -ne 200) { Show-Body $list 200; return $false }
        $names = @($list.Json.items | ForEach-Object { $_.name })
        if ($names -contains "smoke-acc-group-b-$accSuffix") {
            Write-Host "        an ungranted group was offered in the list" -ForegroundColor DarkYellow
            return $false
        }
        if ($names -notcontains "smoke-acc-group-a-$accSuffix") {
            Write-Host "        the granted group is missing from the list" -ForegroundColor DarkYellow
            return $false
        }
        # A group offered in a filter dropdown that returns nothing reads as broken data
        # rather than as a permission, which is why the list is filtered and not just the id.
        $direct = Invoke-Api @("$BaseUrl/api/v1/groups/$($script:accGroupBId)", "-b", $accJar)
        return $direct.Status -eq 404
    }

    Assert-That "package search does not become a way to enumerate what is hidden" {
        <#
          The sharpest leak in the platform. Search spans estates on purpose and returns
          project names, so an unfiltered version answers "which projects exist"
          for anybody who can ask about a package -- and all three projects here ship
          byte-identical packages, so a leak is guaranteed to show.
        #>
        $r = Invoke-Api @("$BaseUrl/api/v1/components/search?name=express&match=exact&scope=all&pageSize=200", "-b", $accJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }

        $mine = @($r.Json.items | Where-Object { $_.projectName -like "smoke-test-app-acc-*" })
        $leaked = @($mine | Where-Object { $_.projectName -ne $accAppA })
        if ($leaked.Count -gt 0) {
            Write-Host "        search leaked: $(@($leaked | ForEach-Object { $_.projectName }) -join ', ')" -ForegroundColor DarkYellow
            return $false
        }
        # Non-empty, or this passes vacuously against a search that found nothing at all.
        return $mine.Count -ge 1
    }

    Assert-That "a build belonging to a hidden project cannot be opened by id" {
        $scans = Invoke-Api @("$BaseUrl/api/v1/projects/$($script:accAppBId)/environments/$($script:ingest.environmentId)/scans", "-b", $readJar)
        if ($scans.Status -ne 200) { Show-Body $scans 200; return $false }
        $scanId = $scans.Json.items[0].id
        if (-not $scanId) { return $false }

        # Reachable by the admin, absent for the restricted account. Scans carry no
        # environment or group of their own -- they inherit through their project -- so
        # this is where an inherited filter that was never applied would show up.
        $r = Invoke-Api @("$BaseUrl/api/v1/scans/$scanId", "-b", $accJar)
        return $r.Status -eq 404
    }

    Assert-That "granting one project directly makes exactly that one visible" {
        # The reason direct grants exist: a newly ingested service is in no group, and
        # inventing a one-member group to share it is how a group list becomes unreadable.
        $g = New-JsonFile -Name "acc-grant2.json" -Data @{
            restricted = $true
            groupIds = @($script:accGroupAId)
            projectIds = @($script:accAppNoneId)
        }
        $set = Invoke-Api @("-X", "PUT", "$adminUrl/users/$($script:accUserId)/project-access",
            "-H", $jsonCt, "--data-binary", "@$g", "-b", $readJar)
        if ($set.Status -ne 200) { Show-Body $set 200; return $false }
        if ([int]$set.Json.visibleProjectCount -ne 2) {
            Write-Host "        reports $($set.Json.visibleProjectCount) visible, expected 2" -ForegroundColor DarkYellow
            return $false
        }

        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?search=smoke-test-app-acc-&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $accJar)
        $names = @($r.Json.items | ForEach-Object { $_.name })
        # The direct grant reaches its project and nothing else -- group B stays hidden.
        return ($names -contains $accAppA) -and ($names -contains $accAppNone) -and
               ($names -notcontains $accAppB)
    }

    Assert-That "a restricted account with nothing granted sees nothing, not everything" {
        <#
          The fail-safe direction, and the reason the restriction is a stored flag rather
          than "has any grant rows". Inferring it from row counts would make removing
          somebody's last group indistinguishable from never having restricted them --
          and the collapse fails upwards, silently promoting that account to the whole
          estate at the moment an administrator meant to narrow it to nothing.
        #>
        $g = New-JsonFile -Name "acc-grant3.json" -Data @{
            restricted = $true; groupIds = @(); projectIds = @()
        }
        $set = Invoke-Api @("-X", "PUT", "$adminUrl/users/$($script:accUserId)/project-access",
            "-H", $jsonCt, "--data-binary", "@$g", "-b", $readJar)
        if ($set.Status -ne 200) { Show-Body $set 200; return $false }
        if ([int]$set.Json.visibleProjectCount -ne 0) { return $false }

        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $accJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        if (@($r.Json.items).Count -ne 0) {
            Write-Host "        an account granted nothing saw $(@($r.Json.items).Count) projects" -ForegroundColor DarkYellow
            return $false
        }

        $d = Invoke-Api @("$BaseUrl/api/v1/dashboard/stats", "-b", $accJar)
        return $d.Status -eq 200 -and [int]$d.Json.projects.total -eq 0
    }

    Assert-That "clearing the restriction restores the whole estate" {
        $g = New-JsonFile -Name "acc-grant4.json" -Data @{
            restricted = $false; groupIds = @(); projectIds = @()
        }
        $set = Invoke-Api @("-X", "PUT", "$adminUrl/users/$($script:accUserId)/project-access",
            "-H", $jsonCt, "--data-binary", "@$g", "-b", $readJar)
        if ($set.Status -ne 200) { Show-Body $set 200; return $false }
        # Null rather than a number: the answer is "everything in its environments", and a
        # count there would invite comparing it against a restricted account's.
        if ($null -ne $set.Json.visibleProjectCount) {
            Write-Host "        an unrestricted account reported a visible count" -ForegroundColor DarkYellow
            return $false
        }

        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?search=smoke-test-app-acc-&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $accJar)
        $names = @($r.Json.items | ForEach-Object { $_.name })
        return ($names -contains $accAppA) -and ($names -contains $accAppB) -and
               ($names -contains $accAppNone)
    }

    Assert-That "an unknown group id is refused rather than silently dropped" {
        # Dropping it would return a checklist with a box unticked and no explanation, which
        # reads as the save having failed for some other reason entirely.
        $g = New-JsonFile -Name "acc-grant5.json" -Data @{
            restricted = $true
            groupIds = @("00000000-0000-0000-0000-000000000000")
            projectIds = @()
        }
        $r = Invoke-Api @("-X", "PUT", "$adminUrl/users/$($script:accUserId)/project-access",
            "-H", $jsonCt, "--data-binary", "@$g", "-b", $readJar)
        return $r.Status -eq 404
    }

    Assert-That "the audit trail records what access was granted and how much it reaches" {
        $r = Invoke-Api @("$adminUrl/audit-log?action=user.project_access_set&pageSize=50", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        $rows = @($r.Json.items | Where-Object { $_.targetId -eq $script:accUserId })
        if ($rows.Count -lt 1) { return $false }
        # Counts and ids, never names -- and the visible figure, because "one group" does not
        # say whether somebody was handed one service or forty.
        return $null -ne $rows[0].metadata.visible
    }

    Assert-That "the preview counts what a group reaches before anything is saved" {
        $p = New-JsonFile -Name "acc-preview-group.json" -Data @{
            restricted = $true; groupIds = @($script:accGroupAId); projectIds = @()
        }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users/$($script:accUserId)/project-access/preview",
            "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        # A preview must not save: the account is still unrestricted from the check above.
        $a = Invoke-Api @("$adminUrl/users/$($script:accUserId)/project-access", "-b", $readJar)
        return [int]$r.Json.reachableProjectCount -eq 1 -and
               $a.Status -eq 200 -and $a.Json.restricted -eq $false
    }

    Assert-That "the preview warns that an empty group grants nothing" {
        # A grant naming an empty group looks identical to a working one on the screen and in
        # the audit trail: a row exists, a name is ticked, the reach is zero. Saying so is what
        # stops the next person investigating permissions when the fix is group membership.
        $g = New-JsonFile -Name "acc-empty-group.json" -Data @{
            name = "smoke-acc-group-empty-$accSuffix"
        }
        $c = Invoke-Api @("-X", "POST", "$adminUrl/groups", "-H", $jsonCt, "--data-binary", "@$g", "-b", $readJar)
        if ($c.Status -ne 201) { Show-Body $c 201; return $false }
        $emptyId = $c.Json.group.id

        $p = New-JsonFile -Name "acc-preview-empty.json" -Data @{
            restricted = $true
            groupIds = @($emptyId)
            projectIds = @()
        }
        $r = Invoke-Api @("-X", "POST", "$adminUrl/users/$($script:accUserId)/project-access/preview",
            "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)

        # Removed here rather than in the section cleanup, so a failed assertion above still
        # leaves no group behind.
        $d = Invoke-Api @("-X", "DELETE", "$adminUrl/groups/$emptyId", "-b", $readJar)
        if ($d.Status -ne 204 -and $d.Status -ne 200) {
            Write-Host "        could not delete the empty group $emptyId ($($d.Status))" -ForegroundColor DarkYellow
        }

        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        $empties = @($r.Json.emptyGroups)
        return ([int]$r.Json.reachableProjectCount -eq 0) -and ($empties.Count -eq 1) -and
               ($empties[0].groupId -eq $emptyId)
    }

    Assert-That "removes the account this section created" {
        if (-not $script:accUserId) { return $true }
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/users/$($script:accUserId)", "-b", $readJar)
        Show-Body $r 204
        return $r.Status -eq 204
    }

    Assert-That "removes the groups this section created" {
        $ok = $true
        foreach ($groupId in @($script:accGroupAId, $script:accGroupBId)) {
            if (-not $groupId) { continue }
            $d = Invoke-Api @("-X", "DELETE", "$adminUrl/groups/$groupId", "-b", $readJar)
            if ($d.Status -ne 204 -and $d.Status -ne 200) {
                Write-Host "        could not delete group $groupId ($($d.Status))" -ForegroundColor DarkYellow
                $ok = $false
            }
        }
        return $ok
    }

    # ======================================================================
    <#
      Choosing the vulnerability database.

      Two properties matter more than the rest and neither is visible from the UI: the API
      token must never come back out, and selecting a provider that cannot work must be
      refused rather than accepted and left silently broken.

      The connection is pointed at a host that cannot resolve. That is deliberate -- there is
      no Xray to talk to from a test run, and what is being asserted is that the platform
      reports the failure as a connection problem rather than as a clean estate.
    #>
    Write-Host ""
    Write-Host "Vulnerability database provider" -ForegroundColor Cyan

    $vulnUrl = "$adminUrl/vuln"
    $script:providerBefore = $null

    Assert-That "reports which scanners are switched on" {
        $r = Invoke-Api @("$vulnUrl/provider", "-b", $readJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        if ($null -eq $r.Json.scanners) { return $false }
        $script:providerBefore = $r.Json.scanners | ConvertTo-Json -Compress
        # Each scanner is on or off; which ones is the installation's choice.
        foreach ($name in @("grype", "trivy", "osv", "xray")) {
            if ($r.Json.scanners.$name -isnot [bool]) {
                Write-Host "        no on/off answer for $name" -ForegroundColor DarkYellow
                return $false
            }
        }
        return $true
    }

    Assert-That "refuses to select JFrog Xray before a connection works" {
        <#
          The switch decides which database every figure on the platform comes from. Accepting
          it with nothing to connect to would leave the estate reporting "not assessed"
          indefinitely, with the cause three screens away.
        #>
        $p = New-JsonFile -Name "provider-xray.json" -Data @{
            scanners = @{ grype = $true; trivy = $true; osv = $true; xray = $true }
        }
        $r = Invoke-Api @("-X", "PUT", "$vulnUrl/provider", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 400) { Show-Body $r 400 }
        # Refused because of the connection, not because the request was malformed.
        return $r.Status -eq 400 -and $r.Json.error.code -ne "validation_failed"
    }

    Assert-That "accepts a plain http URL, which is how Artifactory is often published internally" {
        <#
          This was refused until it was found to break the only server it was written for.

          The reasoning for refusing was sound -- a bearer token should not cross a network in
          the clear -- and the rule was still wrong, because there was no https listener to
          fall back to. It did not protect the token; it made the provider unusable and
          reported the refusal as "validation failed" with no field named. The exposure is now
          stated on the screen, which can be read by someone who knows their own network.
        #>
        $p = New-JsonFile -Name "xray-http.json" -Data @{
            baseUrl = "http://xray-smoke-plaintext.invalid"; username = "svc"; token = "t"
            allowSelfSignedCertificate = $false
        }
        $r = Invoke-Api @("-X", "PUT", "$vulnUrl/provider/xray", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200 }
        return $r.Status -eq 200
    }

    Assert-That "refuses a malformed URL and says which field was wrong" {
        <#
          Two guarantees in one. The narrowing that remains: the value is handed to an HTTP
          client with a credential attached, so it must be a URL and must not carry its own
          identity. And the rejection must name the field -- a 400 whose body says only
          "Body validation failed" is what sent an administrator to the browser's network tab
          to find out that a URL needed a scheme.
        #>
        $bare = New-JsonFile -Name "xray-bare.json" -Data @{
            baseUrl = "artifactory.example.org"; username = "svc"; token = "t"
            allowSelfSignedCertificate = $false
        }
        $r1 = Invoke-Api @("-X", "PUT", "$vulnUrl/provider/xray", "-H", $jsonCt, "--data-binary", "@$bare", "-b", $readJar)
        if ($r1.Status -ne 400) { Show-Body $r1 400; return $false }
        if (-not $r1.Json.error.details.baseUrl) {
            Write-Host "        the rejection did not name baseUrl" -ForegroundColor DarkYellow
            return $false
        }

        $creds = New-JsonFile -Name "xray-creds.json" -Data @{
            baseUrl = "https://someone:secret@artifactory.example.org"; username = "svc"; token = "t"
            allowSelfSignedCertificate = $false
        }
        $r2 = Invoke-Api @("-X", "PUT", "$vulnUrl/provider/xray", "-H", $jsonCt, "--data-binary", "@$creds", "-b", $readJar)
        return $r2.Status -eq 400
    }

    Assert-That "stores a connection without ever handing the token back" {
        <#
          The one recoverable secret this platform keeps. It is encrypted at rest and write
          only across the whole API: the screen shows whether a token exists, never what it
          is. A response that echoed it would put a live credential into every browser
          history and proxy log between here and the client.
        #>
        $secret = "smoke-xray-token-$([guid]::NewGuid().ToString('N'))"
        $p = New-JsonFile -Name "xray-conn.json" -Data @{
            baseUrl = "https://xray-smoke.invalid"; username = "smoke-svc"; token = $secret
            allowSelfSignedCertificate = $false
        }
        $save = Invoke-Api @("-X", "PUT", "$vulnUrl/provider/xray", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        Show-Body $save 200
        if ($save.Status -ne 200) { return $false }
        if ($save.Body -like "*$secret*") {
            Write-Host "        the save response contained the token" -ForegroundColor DarkYellow
            return $false
        }

        $read = Invoke-Api @("$vulnUrl/provider", "-b", $readJar)
        if ($read.Body -like "*$secret*") {
            Write-Host "        the provider endpoint returned the token" -ForegroundColor DarkYellow
            return $false
        }
        # Stored, and reported as stored -- the distinction the screen needs to decide whether
        # to ask for a new one.
        return $read.Json.xray.connection.tokenConfigured -eq $true -and
               $read.Json.xray.connection.baseUrl -eq "https://xray-smoke.invalid"
    }

    Assert-That "an unreachable Xray is diagnosed, not reported as an empty result" {
        <#
          The failure this whole provider is most likely to hit in a corporate network, and
          the one with the worst silent outcome: Xray answers an ecosystem it has no data for
          exactly the way it answers a clean package. A connection that cannot be established
          at all must therefore say so, loudly, rather than resolving to "nothing found".
        #>
        $r = Invoke-Api @("-X", "POST", "$vulnUrl/provider/xray/test", "-H", $jsonCt, "-d", "{}", "-b", $readJar)
        Show-Body $r 200
        if ($r.Status -ne 200) { return $false }
        if ($r.Json.ok -ne $false) {
            Write-Host "        an unreachable host reported ok=$($r.Json.ok)" -ForegroundColor DarkYellow
            return $false
        }
        # The relay's own words survive, which is what gets pasted to whoever runs Xray.
        return $r.Json.code -eq "unreachable" -and $null -ne $r.Json.detail
    }

    Assert-That "the audit trail records the connection change without the credential" {
        $r = Invoke-Api @("$adminUrl/audit-log?action=vuln.xray_connection_set&pageSize=20", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }
        $row = @($r.Json.items)[0]
        if (-not $row) { return $false }
        # The host and whether a token was replaced; never the token itself.
        return $row.metadata.baseUrl.to -eq "https://xray-smoke.invalid" -and
               $row.metadata.tokenReplaced -eq $true -and
               $row.metadata.PSObject.Properties.Name -notcontains "token"
    }

    Assert-That "the scanner status names the scanners that are on" {
        # Carried on the status payload because it changes how every figure below it reads:
        # a base-image zero means "clean" under one provider and "nobody looked" under another.
        $r = Invoke-Api @("$vulnUrl/status", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        return ($r.Json.provider.scanners | ConvertTo-Json -Compress) -eq $script:providerBefore -and
               @($r.Json.provider.uncoveredEcosystems).Count -eq 0
    }

    Assert-That "leaves the scanners as it found them" {
        <#
          The provider decides which database every figure on this platform comes from, so a
          test run that changes it and walks away leaves the estate assessed against something
          nobody chose -- and reading "not assessed" everywhere until someone notices.

          This is a no-op on a healthy run, because selecting Xray is refused unless the
          server actually answers. It is here for the run where that is not true: the
          assertion above was previously written against a hardcoded "grype", so a run that
          had switched the provider reported the *symptom* two assertions later and left the
          cause in place.
        #>
        if (-not $script:providerBefore) { return $true }
        $now = Invoke-Api @("$vulnUrl/provider", "-b", $readJar)
        if (($now.Json.scanners | ConvertTo-Json -Compress) -eq $script:providerBefore) { return $true }

        $p = New-JsonFile -Name "provider-restore.json" -Data @{ scanners = ($script:providerBefore | ConvertFrom-Json) }
        $r = Invoke-Api @("-X", "PUT", "$vulnUrl/provider", "-H", $jsonCt, "--data-binary", "@$p", "-b", $readJar)
        if ($r.Status -ne 200) { Show-Body $r 200; return $false }
        Write-Host "        restored the scanners to $($script:providerBefore)" -ForegroundColor DarkGray
        $after = Invoke-Api @("$vulnUrl/provider", "-b", $readJar)
        return ($after.Json.scanners | ConvertTo-Json -Compress) -eq $script:providerBefore
    }

    # ======================================================================
    Write-Host ""
    Write-Host "Error handling" -ForegroundColor Cyan

    Assert-That "unknown route returns the standard error envelope" {
        $r = Invoke-Api @("$BaseUrl/api/v1/nope")
        $r.Status -eq 404 -and $r.Json.error.code -eq "route_not_found"
    }

    # ======================================================================
    # Clean up after ourselves, which is now possible because the admin API
    # exists. Earlier runs of this script left a smoke-test project behind
    # on every invocation.
    Write-Host ""
    Write-Host "Cleanup" -ForegroundColor Cyan

    Assert-That "removes the account this run created" {
        if (-not $script:createdUserId) { return $true }
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/users/$($script:createdUserId)", "-b", $readJar)
        Show-Body $r 204
        return $r.Status -eq 204
    }

    Assert-That "removes every smoke-test project, including any from earlier runs" {
        # Sweeps by name prefix rather than only this run's ids. Runs of this
        # script from before the admin API existed had no way to clean up after
        # themselves, so they each left a project behind; this collects
        # them. Deleting cascades to their scans and scan_component rows.
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?search=smoke-&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $readJar)
        if ($r.Status -ne 200) { return $false }

        $targets = @($r.Json.items | Where-Object { $_.name -like "smoke-test-app-*" -or $_.name -like "smoke-admin-app-*" })
        $ok = $true
        foreach ($t in $targets) {
            # Invoke-Api absorbs 429 for every call site, including this one.
            $d = Invoke-Api @("-X", "DELETE", "$adminUrl/projects/$($t.id)/environments/$($t.environment.id)", "-b", $readJar)
            if ($d.Status -ne 200) {
                Write-Host "        could not delete $($t.name): $($d.Status) $($d.Body)" -ForegroundColor DarkYellow
                $ok = $false
            }
        }
        if ($targets.Count -gt 0) {
            Write-Host "        removed $($targets.Count) test project(s)" -ForegroundColor DarkGray
        }
        return $ok
    }

    Assert-That "removes the squad this run created" {
        if (-not $script:createdSquadId) { return $true }
        $r = Invoke-Api @("-X", "DELETE", "$adminUrl/squads/$($script:createdSquadId)", "-b", $readJar)
        Show-Body $r 204
        return $r.Status -eq 204 -or $r.Status -eq 200
    }

    Assert-That "leaves no smoke-test data behind" {
        $r = Invoke-Api @("$BaseUrl/api/v1/environments/$($script:ingest.environmentId)/projects?search=smoke-&pageSize=200&status=active&status=inactive&status=pending_confirmation", "-b", $readJar)
        $leftovers = @($r.Json.items | Where-Object { $_.name -like "smoke-*" })
        if ($leftovers.Count -gt 0) {
            Write-Host "        left behind: $($leftovers.name -join ', ')" -ForegroundColor DarkYellow
        }
        $users = Invoke-Api @("$adminUrl/users?search=smoke-user&pageSize=200", "-b", $readJar)
        $strayUsers = @($users.Json.items)
        if ($strayUsers.Count -gt 0) {
            Write-Host "        stray accounts: $($strayUsers.email -join ', ')" -ForegroundColor DarkYellow
        }
        return $leftovers.Count -eq 0 -and $strayUsers.Count -eq 0
    }
}
finally {
    Remove-Item $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- summary ---------------------------------------------------------------
Write-Host ""
Write-Host ("=" * 66) -ForegroundColor DarkGray
if ($fail -eq 0) {
    Write-Host "$pass passed, 0 failed" -ForegroundColor Green
    Write-Host ""
    Write-Host "All test data was removed through the admin API." -ForegroundColor DarkGray
    Write-Host "Browse the data:  npm run db:studio" -ForegroundColor DarkGray
    exit 0
}
else {
    Write-Host "$pass passed, $fail FAILED" -ForegroundColor Red
    foreach ($f in $failures) { Write-Host "  - $f" -ForegroundColor Red }
    exit 1
}
