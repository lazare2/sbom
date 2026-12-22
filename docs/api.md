# API

Everything is under `/api/v1`. The running server describes every address at `/api/v1/docs`, and as
an OpenAPI document at `/api/v1/openapi.json`. That list is generated from the code, so trust it
over the tables below.

| Who calls | Signs in with |
|---|---|
| A pipeline uploading an SBOM | A pipeline token, from **API Tokens → Pipeline Tokens** (administrators) |
| A script | A personal token, from **API Tokens → My Tokens** |
| The web app | A session cookie |

## Ingestion API

### `POST /api/v1/scans`

`multipart/form-data`, authenticated with `Authorization: Bearer <ingest-token>`.

| Field | Required | Notes |
|---|---|---|
| `sbom` | yes | CycloneDX JSON file from `syft -o cyclonedx-json` |
| `app_name` | yes | Matched case-insensitively against project names, then aliases |
| `commit_sha` | no | |
| `build_number` | no | |
| `pipeline_id` | no | |
| `image_ref` | no | Falls back to the SBOM's `metadata.component` name |
| `branch` | no | |
| `repository_id` | no | Since 0.10. GitLab's `CI_PROJECT_ID`. Only used to suggest a repository link |
| `repository_url` | no | Since 0.10. GitLab's `CI_PROJECT_URL` or Jenkins' `GIT_URL`. A user name or token in it is dropped before storing |
| `environment` | depends | Name of the environment; see below |

**Which environment a build goes to.** A token made for one environment always uploads there, and
naming a different one is refused (403). A token made for any environment must be sent with
`environment` (400 without it). Tokens from the server's `INGEST_TOKENS` setting are tokens for any
environment: there is no default environment. An administrator can change a token's environment
later (**API Tokens → Pipeline Tokens → Edit**, or `PATCH /admin/ingest-tokens/:id`); the
token stays the same and the change applies from its next upload.

| Token | Upload sends | Result |
|---|---|---|
| Tied to *test* | no `environment` | Stored in *test* |
| Tied to *test* | `environment=test` (any case) | Stored in *test* |
| Tied to *test* | `environment=Production` | 403: the token may only upload to "test" |
| Any environment | no `environment` | 400: add an `environment` field |
| Any environment | `environment=Production` | Stored in *Production* |
| Either | a name no environment has | 404: *There is no environment named "prod". Environments: test, preprod, Production.* A tied token is told only its own environment |

**Everything else that is platform-wide names no environment.** Making, renaming and changing
tokens; registering, changing, confirming, merging, aliasing and deleting projects; groups, users,
squads, tribes and settings. Only data that belongs to one environment needs one: builds,
findings, scan history, dashboards and reports.

**A new `app_name` creates the project in every environment.** Projects are platform-wide: name,
status, attributes, squads, tribes, aliases, access and accepted risks are the project's. Only the
scan is stored in the environment the upload went to.

```bash
curl -f -H "Authorization: Bearer $SBOM_TOKEN" \
  -F sbom=@sbom.json \
  -F app_name=payments-api \
  -F commit_sha=$GIT_COMMIT \
  -F build_number=$BUILD_NUMBER \
  -F image_ref=registry.example.com/payments/api:1.42.0 \
  -F branch=main \
  https://sbom.internal.example.com/api/v1/scans
```

Status codes are the contract, because pipelines call this with `curl -f`:

| Code | Meaning |
|---|---|
| 201 | Scan committed and queryable |
| 400 | Malformed request (missing/empty `sbom`, invalid `app_name`) - retrying won't help |
| 401 | Bad or revoked ingest token |
| 413 | SBOM exceeds `INGEST_MAX_SBOM_BYTES` |
| 415 | Not `multipart/form-data` |
| 422 | File is not a CycloneDX SBOM |
| 5xx | Transient - safe to retry |

**An unknown `app_name` is not an error.** It auto-creates a project with
status `pending_confirmation` and ingests the scan against it. Losing a build's
SBOM because nobody pre-registered the repo would be worse than giving an admin a
queue to resolve.

### `POST /api/v1/projects/:id/environments/:environment/scans`

The same ingestion, reached by a signed-in person instead of a pipeline. Used by
the **Upload SBOM** button on a project's Scan history tab, for the case
where a pipeline is not wired up yet - or not wired up at all - and someone has a
CycloneDX file in hand.

`multipart/form-data`, authenticated with the **session cookie**. An ingest token
does *not* work here, and that is deliberate: the two auth mechanisms live in
separate plugin scopes so they cannot cross over, and a CI token able to post
against an arbitrary project id would bypass `app_name` resolution, aliasing
and pending auto-creation entirely.

| Field | Required | Notes |
|---|---|---|
| `sbom` | yes | CycloneDX JSON, same parser and same `INGEST_MAX_SBOM_BYTES` limit |
| `commit_sha` | no | |
| `build_number` | no | |
| `image_ref` | no | Falls back to the SBOM's `metadata.component` name |
| `branch` | no | |
| `note` | no | Why this was uploaded by hand; shown on the scan detail page |
| `allow_duplicate` | no | `true` to store an SBOM this project already holds |

**The resulting scan is a normal scan.** It becomes the project's current
build, its packages are searchable across the estate, and it appears in diffs, the
dashboard and the analytics report. This is enforced structurally rather than by
convention: the route calls `IngestionService.ingestManual()`, which shares one
private `store()` with the CI path, so the two cannot drift.

Four differences from the CI endpoint, each because a human is on the other end
rather than a `curl -f`:

1. **The project comes from the URL.** Nothing is auto-created; an unknown id
   is a 404. Someone uploading from a page they navigated to has already chosen
   the target, and letting the SBOM's contents redirect it elsewhere would be a
   surprise, not a convenience.
2. **A byte-identical re-upload is a 409**, whose `error.details` names the
   existing scan so the UI can link to it. A double-clicked button is far more
   likely than a genuine need for the duplicate. Serialised by a per-project
   advisory lock, so the check is a guarantee rather than a race. The CI endpoint
   keeps the old behaviour - a pipeline re-scanning an unchanged artifact produces
   identical bytes legitimately, and failing that would break builds over a
   non-problem.
3. **The uploader is recorded** on the scan (`source`, `uploaded_by_user_id`,
   `uploaded_by_email`) and on the admin audit log as `scan.manual_upload`.
4. **20 requests/minute**, against the CI endpoint's 600. Nobody uploads SBOMs by
   hand at pipeline speed.

```bash
curl -f -b cookies.txt \
  -F sbom=@sbom.json \
  -F build_number=402 \
  -F branch=main \
  -F 'note=pipeline not wired up yet' \
  https://sbom.internal.example.com/api/v1/projects/$PROJECT_ID/environments/$ENVIRONMENT/scans
```

**Any authenticated user may upload, not only admins.** This matches the trust
level of the path it mirrors: CI ingest is authenticated by a token shared across
pipelines, auto-creates projects with no human approval, and is usable by any
pipeline author. Restricting the *named, audited* equivalent to admins while
leaving the anonymous-by-design one open would be backwards, and it would block
the case the feature exists for. The write is also append-only - history is never
overwritten, and a wrong upload is corrected by uploading the right one. To make
it admin-only, change the single `fastify.requireAuth` hook in
`manual-upload.routes.ts` to `fastify.requireAdmin`.

### Ingest tokens

Tokens attest "a trusted CI system is calling", not which project is
reporting - project identity comes entirely from `app_name`. Configure them
two ways:

- `INGEST_TOKENS=jenkins:<token>,gitlab:<token>` in the environment (also the
  break-glass path if every DB token is revoked)
- Named rows in `ingest_token`, created on the API Tokens page or through
  `POST /admin/ingest-tokens`, individually revocable and renamable. The body chooses the
  token's environment: `environmentId`, or `unrestricted: true` for any. Neither is refused
  (400), so a forgotten field never makes the broader token

Only SHA-256 hashes are stored. A leaked token can write a scan under any
project name; named tokens exist so the blast radius can be scoped and
rotated per environment.

### `scripts/scan_images.py` - scanning images without a pipeline

For images that no pipeline builds: a vendor appliance, a base image tracked on
its own, a project whose CI is not wired up yet. It holds a dictionary of
project name to image reference, and for each entry runs `docker pull`, then
`syft`, then posts the SBOM to `POST /api/v1/scans`.

```python
IMAGES = {
    "checkout-web":   "registry.example.com/checkout/web:1.4.2",
    "payments-api":   "docker pull registry.example.com/payments/api:3.0.1",
}
```

The value can be a bare reference or the whole `docker pull ...` command, so a list
pasted from a runbook works unedited. Flags survive and reach the pull -
`docker pull --platform linux/amd64 nginx:1.27` does what it reads as - while the
reference alone is what gets scanned and recorded on the build, because
`--platform` describes how the image was fetched, not which image it is. The
reference must be the last word, which is where docker wants it anyway.

```bash
export SBOM_API_URL=https://sbom.example.com
export SBOM_INGEST_TOKEN=<from API Tokens -> Pipeline Tokens>
python scripts/scan_images.py
```

Standard library only - no `pip install` - so it runs on a locked-down machine.
It needs Python 3.8+, `docker`, and `syft` on PATH.

| Flag | Effect |
|---|---|
| `--only NAME` | Process one entry. Repeatable |
| `--no-pull` | Scan the local copy instead of pulling |
| `--dry-run` | Pull and scan, but upload nothing |
| `--no-proxy` | Ignore `HTTP_PROXY`/`HTTPS_PROXY` when uploading |
| `--branch`, `--build-number` | Recorded on every scan in the run |

The results are ordinary scans, indistinguishable from a pipeline's: current-build
components, a diff against the previous run, vulnerability findings, and inclusion
in the dashboard and reports. Re-running is the intended usage - each run adds a
build, and the CI endpoint accepts an unchanged SBOM without complaint, so an image
that has not moved records another build rather than failing.

**A key that names no existing project creates one**, as `pending_confirmation`
in Admin → Pending. That is how onboarding is meant to work, but it also means a
typo makes a second project instead of an error - worth checking that queue
after a first run. Names match case-insensitively, so `Checkout-Web` and
`checkout-web` are one project.

One image failing does not stop the rest; the run reports what failed and exits
non-zero, so a scheduled invocation is visibly broken rather than quietly
half-done. Only 5xx and transport errors are retried - a 4xx means the request
itself is wrong and will be wrong again.

**If an upload dies with the connection closed and no reply**, the API is rarely
the culprit: it accepts up to `INGEST_MAX_SBOM_BYTES` (64 MB by default) and
answers an oversized body with a 413. Silence means something in between hung up
instead - a reverse proxy's `client_max_body_size` (the bundled nginx sets `1g`,
but a proxy in front of it may not), or a corporate proxy. The script names any
proxy it is using in its header line, and `--no-proxy` bypasses it. To tell the
script apart from the network path, post the same file by hand:

```bash
curl -f -H "Authorization: Bearer $SBOM_INGEST_TOKEN"   -F sbom=@sbom.json -F app_name=my-service   "$SBOM_API_URL/api/v1/scans"
```

---

## The rest of the API

All under `/api/v1`, with the session cookie or a personal token. Read routes need any
signed-in user; everything under `/admin` needs `role = admin`.

### Read

A project in one environment is addressed as `/projects/:id/environments/:environment`, where the
environment is its id or its name. Rows about one project in one environment also carry an
`instanceId`; `GET /project-instances/:id` says which project and environment that is.

Up to 0.7.6 this was called an *application*, at `/applications/:id`, with `applicationId` and
`applicationName` in the answers. **Those addresses and fields are gone.** The one exception is the CI
upload, `POST /scans`: it takes `app_name` and answers with `applicationId`, `applicationName`,
`applicationStatus` and `applicationCreated` as before, so no pipeline has to change. In the web
app, bookmarks to the old pages still lead to the project.

Access is given by project and covers every environment it runs in: see [access](access.md).

| Route | Purpose |
|---|---|
| `GET /projects`, `GET /projects/:id` | Projects, and one project across its environments |
| `GET /projects/:id/deploy-diff` | What deploying one environment's build to another would change |
| `GET /environments/overview` | Every project with its build in each environment |
| `GET /my-projects`, `GET /my-teams` | A person's own projects (no longer shown by the web app), and the squads they lead |
| `GET /projects/:id/environments/:environment/action-plan` | What to do in this project |
| `GET /find` | The header search: projects, packages, CVEs |
| `GET /exports/projects/:id/environments/:environment` | SBOM download (CycloneDX or SPDX); add `/vex` for a VEX document. Also for scans and groups |
| `GET /environments/:environment/projects` | List with search, attribute filters (`squad` and `tribe` match assignments), staleness, sorting |
| `GET /projects/:id/environments/:environment` | Detail, including CI aliases |
| `GET /projects/:id/environments/:environment/components` | Current build's packages |
| `GET /projects/:id/environments/:environment/scans` | Scan history, each row carrying `source`, `uploadedByEmail` and `vulnerabilities` (`today`, `whenReplaced`, `replacedAt`) |
| `POST /projects/:id/environments/:environment/scans` | Manual SBOM upload - see the ingestion section above |
| `GET /projects/:id/environments/:environment/removed-components` | Ever shipped, not in the current build, with last-seen build |
| `GET /projects/:id/environments/:environment/diff` | Compare two builds; defaults to latest vs. previous |
| `GET /scans/:id` | Build provenance, with previous/next ids |
| `GET /scans/:id/components` | That build's packages |
| `GET /scans/:id/raw` | The original CycloneDX bytes, as uploaded |
| `GET /components/packages` | Package-first search: one row per package per environment, with usage and advisory counts |
| `GET /components/packages/detail` | One package in one environment: its versions and every project that uses or used it |
| `GET /components/search` | Cross-project package search, one row per project and version (`scope=current\|historical\|all`) |
| `POST /components/bulk-search` | Search a pasted package list; returns a verdict per line, the package rows per line (`packages`, the one-package search's rows with a `line`) and a saved-list id. Takes `environments` like the one-package search |
| `GET /components/bulk-search/:id` | Re-run a saved list, with its original text. Same options |
| `GET /components/bulk-search/:id/export.xlsx` | The results as a four-sheet Excel workbook |
| `GET /components/bulk-search` | Recently searched lists |
| `GET /dashboard/stats` | Estate counters |
| `GET /dashboard/top-components` | Packages by project count |
| `GET /dashboard/platforms` | OS and runtime counts; also the filter options |
| `GET /inventory/report` | Most-used and most-vulnerable packages, base images, runtimes, ecosystems, fragmentation (`?squad=&tribe=&group=&limit=`) |
| `GET /analytics/management` | The management report as JSON (`?period=last_month\|last_2_weeks\|last_90_days\|custom&from=&to=&history=`, plus `squad`, `tribe`, `group`) |
| `GET /analytics/management.pdf` | The same report as a four-page PDF |
| `GET /analytics/report` | The team detail report as JSON (`?periodDays=7\|30\|90\|365`, plus the vulnerability filter) |
| `GET /analytics/report.pdf` | The same report as a PDF, curl-able and date-stamped. Accepts the same filter, and prints it |
| `GET /vuln-status` | Whether scanning is enabled, database age, sweep coverage. Readable when disabled |
| `GET /vulnerabilities` | Estate-wide advisory search - "who is affected by CVE-X". 409 when disabled |
| `GET /vulnerabilities/:id` | One advisory's blast radius: projects and the packages carrying it |
| `GET /projects/:id/environments/:environment/vulnerabilities` | Findings for a project's current build, with the app/base-image split |
| `GET /projects/:id/environments/:environment/vulnerabilities/recommendations` | One upgrade target per vulnerable package (`scope=all\|app\|os`, `verify=true\|false`) |
| `GET /scans/:id/vulnerabilities` | Findings for one build, evaluated against today's database |
| `GET /malicious` | Malicious-package findings. **409** `malicious_detection_disabled` when off |
| `GET /malicious/:id` | One report, with every project it ever reached |
| `GET /malicious-status` | Feature state. Readable in every condition, including disabled |
| `GET /dashboard/malicious` | Estate summary. `null` when off or no feed installed |
| `GET /dashboard/vulnerabilities` | Estate posture for the overview. `null` when disabled. `?scope=app\|os\|all&severity=critical,high,…` |
| `GET /secrets-access` | Whether secret scanning is on and whether this person may see the Secrets area. Readable when off |
| `GET /secrets/overview[?mine=1]` | Open findings, new and closed per month, scan coverage. 403 when the person's role may not see secrets; 409 when off |
| `GET/POST /secrets/one-off`, `GET /secrets/one-off/:id/findings`, `DELETE /secrets/one-off/:id`, `GET /secrets/one-off/regular` | One-off scans, administrators only: list; ask for one `{ serverId, repoId, branch? }` (202); its findings, 50 a page; delete; whether a repository (`server`, `repository`) is already scanned regularly |
| `GET /secrets/trends` | New, closed and open findings by month, in all and by squad and tribe. `months` (3, 6, 12), `squad`, `tribe` (names) |
| `GET /secrets/findings` | Findings, `{ items, page, pageSize, total, totalPages, rules }`. Filters: `status` (open, closed, all, or one), `q`, `rule`, `kind`, `where` (current, history), `allowed` (yes, no), `project`, `repository`, `mine=1`. A masked hint, never the secret |
| `GET /secrets/findings/:id`, `PUT /secrets/findings/:id/decision` | One finding in full; mark it `{ status, reason, everywhere }` (reason needed except for open). Administrators and leads of the project's squads; `everywhere: true` (every copy of the value, and later ones) administrators only. `status=hidden` on the list gives what the detection rules hide |
| `GET /secrets/projects`, `GET /secrets/projects/:id`, `POST /secrets/projects/:id/scan` | Projects with scanned repositories, ranked; one project's repositories; scan them now (202) |
| `GET /secrets/repositories`, `POST /secrets/repositories/:id/scan` | Repositories in scope and their last scans; scan one now (202) |

### Admin

| Route | Purpose |
|---|---|
| `POST /admin/projects` | Register a project, in every environment |
| `PATCH /admin/projects/:id` | Change name, status, attributes, squads, tribes; applies everywhere |
| `DELETE /admin/projects/:id` | Delete a project and its history, everywhere |
| `POST /admin/projects/:id/confirm` | Resolve a pending project |
| `POST /admin/projects/:id/merge` | Merge into another, optionally aliasing |
| `POST/DELETE /admin/projects/:id/aliases[/:aliasName]` | Manage CI name aliases |
| `.../projects/:id/environments/:environment[/confirm\|/merge\|/aliases]`, `POST /admin/environments/:environment/projects` | The same, at the addresses from before 0.9.2. Still work; the environment changes nothing |
| `DELETE /admin/scans/:id` | Remove one build from a project's history |
| `GET/PATCH /admin/malicious/settings` | Enable detection, interval, feed URL |
| `GET/POST /admin/automatic-emails`, `PUT/DELETE /admin/automatic-emails/:id`, `PUT .../:id/enabled` | Automatic emails. Exactly one `environmentId`; switching on an alert takes `includeExisting` |
| `POST /admin/automatic-emails/reach`, `POST .../preview`, `POST .../test`, `GET .../choices` | Who would receive it and why not; the email as HTML and text; a test to your own notification email; who can be picked |
| `GET /admin/automatic-emails/history`, `POST .../history/:id/retry` | Messages of 180 days, filtered by `email`, `environmentId`, `result`; send a failed one again |
| `GET /admin/automatic-emails/templates`, `PUT/DELETE .../templates/:id`, `POST .../templates/:id/duplicate\|restore` | Templates, and the blocks and placeholders they can use |
| `GET/PUT /admin/reports/settings` | The mail server and time zone. Recipients and text moved to automatic emails in 0.14.1 |
| `GET/PATCH /auth/profile` | Your notification email (read only) and `dailySummary` on or off |
| `POST /admin/malicious/update` | Fetch the feed now. 200 with `unreachable` when offline |
| `GET /admin/malicious/history` | Feed refresh attempts, successful or not |
| `POST/DELETE /admin/malicious/acknowledgements[/:id]` | Record or withdraw a decision |
| `GET/PUT /admin/secrets/rules`, `POST /admin/secrets/rules/preview` | Detection rules (`disabledRules`, `skipPaths`, `placeholderWords`, `skipTestFolders`); the preview counts what they would hide and changes nothing. A bad pattern is a 400 naming it |
| `GET /admin/secrets/groups?server=&q=`, `POST /admin/secrets/groups/preview` | GitLab groups by name; how many repositories chosen groups `{ groups }` hold and add |
| `GET /admin/secrets`, `PUT /admin/secrets/enabled`, `PUT /admin/secrets/config`, `POST /admin/secrets/scan-all` | Secret scanning: switch, settings (visibility, roles, scope, schedule, window, parallel, limits), gitleaks and git, coverage, queue; scan everything in scope now (202) |
| `GET/POST /admin/repositories/servers`, `PATCH/DELETE /admin/repositories/servers/:id` | GitLab servers. The token is write-only: never returned, an omitted one is kept |
| `POST /admin/repositories/servers/test` | Test a saved server (`{ id }`, result kept) or a form as typed (`{ connection }`). Always 200; `code` names the failed step |
| `GET /admin/repositories/search?server=&q=&page=` | One page (20) of repositories whose names contain `q` (3+ characters), or one by its address, each with `linkedTo` (the projects it is linked to). 502 when GitLab cannot answer, 429 when it asked to slow down |
| `GET /admin/repositories/links/:projectId`, `POST /admin/repositories/links`, `DELETE /admin/repositories/links/:id` | A project's repository links. `POST { projectId, serverId, repoId }` reads the repository from GitLab first; 409 when already linked |
| `GET /admin/repositories/check`, `PUT /admin/repositories/check/settings`, `POST /admin/repositories/check/run` | The scheduled check of linked repositories: settings (`enabled`, `everyHours` 6/12/24/48/168, `lookForSuggestions`), last run, next run and the links with a problem; run now (202) |
| `GET /admin/repositories/projects?q=` | Projects by name, platform-wide, to choose one to link |
| `GET /admin/repositories/suggestions[?project=]`, `POST .../suggestions/scan`, `POST .../suggestions/:id/accept`, `POST .../suggestions/:id/dismiss` | Suggested links and the background look for them (one GitLab request at a time). A dismissed suggestion is not made again |
| `GET/POST/PATCH/DELETE /admin/users[/:id]` | Account management |
| `POST /admin/users/:id/reset-password` | Issue a new password, returned once |
| `POST/PATCH/DELETE /admin/attribute-definitions[/:id]` | Attribute schema |
| `GET/POST/PATCH/DELETE /admin/ingest-tokens[/:id]` | CI credentials, each with an optional `description`. PATCH changes `description` and/or `environmentId` (null: any environment). DELETE revokes; `?permanent=true` deletes and frees the name |
| `GET /admin/projects/scans?project=<id>` | Each project's last scan and scan count in every environment, never added up |
| `GET/POST/PATCH/DELETE /admin/squads[/:id]` | Squads |
| `PUT /admin/squads/:id/members`, `PUT /admin/squads/:id/access` | A squad's members, and its granted groups and projects |
| `GET/PUT /admin/users/:id/squads` | One account's squads |
| `GET/PUT /admin/squads/settings` | Whether every squad must belong to a tribe |
| `GET/POST/PATCH/DELETE /admin/tribes[/:id]` | Tribes |
| `PUT /admin/tribes/:id/squads`, `PUT /admin/tribes/:id/projects` | A tribe's squads, and the projects assigned to it |
| `GET /admin/vuln/status` | Scanner, database, schedule and coverage, reported separately |
| `PATCH /admin/vuln/settings` | Enable/disable scanning; set the check interval |
| `POST /admin/vuln/update` | Update the database now. 200 with `unreachable` when offline |
| `POST /admin/vuln/import` | Install a database from an uploaded archive (air-gapped) |
| `POST /admin/vuln/sweep` | Match any pending packages now |
| `PUT /admin/vuln/provider/xray/round` | Hours within which Xray is asked about every package once |
| `GET /admin/vuln/history` | Every update attempt, including the ones with no route to the internet |
| `GET/POST/DELETE /admin/vuln/suppressions[/:id]` | Accepted risks |
| `GET /admin/audit-log` | Administrative history |
