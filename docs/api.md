# API

Everything is under `/api/v1`. The running server describes every address at `/api/v1/docs`, and as
an OpenAPI document at `/api/v1/openapi.json`. [Every address](#every-address) at the end of this page
is generated from the same source; the tables before it explain the most used ones.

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
| `commit_sha` | no | The full commit id. Needed to read source packages |
| `build_number` | no | |
| `pipeline_id` | no | |
| `image_ref` | no | Falls back to the SBOM's `metadata.component` name |
| `branch` | no | |
| `repository_id` | no | GitLab's `CI_PROJECT_ID`. Used to suggest a repository link and to find the lock file |
| `repository_url` | no | GitLab's `CI_PROJECT_URL` or Jenkins' `GIT_URL`; `git@host:group/name.git` and `ssh://` work too. A user name, token, query or fragment in it is dropped before storing |
| `image_digest` | no | `sha256:` and 64 hex characters |
| `version_tag` | no | The version, for example `v1.4.0` |
| `build_url` | no | Link to the CI job, `http` or `https`. A user name, password, query and fragment are dropped |
| `environment` | depends | Name of the environment; see below |

A build detail that cannot be used is ignored and written to the server's log. It never fails the upload.

**Source packages.** When this is switched on (Administration, GitLab, Source Packages), the platform
reads the project's lock file from GitLab at `commit_sha`, after the upload has been answered. GitLab
can be slow or down without any effect on the upload. See [scanning.md](scanning.md#source-packages).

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
under **Admin → Projects → Awaiting Confirmation**. That is how onboarding is meant to work, but it also means a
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
`applicationStatus` and `applicationCreated` as before, so no pipeline has to change. `skippedComponents`
counts the entries that were not stored, and `skippedByReason` says why: `files` (type `file`, not packages:
normal), `missingName` and `invalid` (faults in the SBOM). In the web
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
| `GET /packages/check?ecosystem=&name=&version=` | Asks the scanners about one version of a package, used here or not: its advisories, which scanners answered and which did not, and whether it is reported as malicious. 30 a minute |
| `GET /components/search` | Cross-project package search, one row per project and version (`scope=current\|historical\|all`) |
| `POST /components/bulk-search` | Search a pasted package list; returns a verdict per line, the package rows per line (`packages`, the one-package search's rows with a `line`) and a saved-list id. Takes `environments` like the one-package search |
| `GET /components/bulk-search/:id` | Re-run a saved list, with its original text. Same options |
| `GET /components/bulk-search/:id/export.xlsx` | The results as a four-sheet Excel workbook |
| `GET /components/bulk-search` | Recently searched lists |
| `GET /dashboard/stats` | Estate counters |
| `GET /dashboard/top-components` | Packages by project count |
| `GET /dashboard/platforms` | OS and runtime counts; also the filter options |
| `GET /inventory/report` | Most-used and most-vulnerable packages, runtime images, runtimes, ecosystems, fragmentation (`?squad=&tribe=&group=&limit=`) |
| `GET /analytics/management` | The management report as JSON (`?period=last_month\|last_2_weeks\|last_90_days\|custom&from=&to=&history=`, plus `squad`, `tribe`, `group`) |
| `GET /analytics/management.pdf` | The same report as a four-page PDF |
| `GET /analytics/report` | The team detail report as JSON (`?periodDays=7\|30\|90\|365`, plus the vulnerability filter) |
| `GET /analytics/report.pdf` | The same report as a PDF, curl-able and date-stamped. Accepts the same filter, and prints it |
| `GET /vuln-status` | Whether scanning is enabled, database age, sweep coverage. Readable when disabled |
| `GET /vulnerabilities` | Estate-wide advisory search - "who is affected by CVE-X". `nextStep=fixable\|decision\|waiting` filters by what can be done. 409 when disabled |
| `GET /vulnerabilities/:id` | One advisory's blast radius: projects and the packages carrying it |
| `GET /projects/:id/environments/:environment/vulnerabilities` | Findings for a project's current build, with the app/runtime-image split |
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

## Every address

Written by `npm run docs:api` from the server's own list of routes; a test fails when it is out of date.
Do not edit this part by hand.

<!-- routes:start -->
### Admin: automatic emails

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/automatic-emails/:id` | Delete an automatic email. Its history stays. | administrators |
| `DELETE /admin/automatic-emails/templates/:id` | Delete a template nobody uses. | administrators |
| `GET /admin/automatic-emails` | The automatic emails, with their last result. | administrators |
| `GET /admin/automatic-emails/choices` | The users, squads and tribes that can be picked as recipients. | administrators |
| `GET /admin/automatic-emails/history` | Messages of the last 180 days, by email, environment and result. | administrators |
| `GET /admin/automatic-emails/templates` | Templates, and the blocks and placeholders they can use. | administrators |
| `POST /admin/automatic-emails` | Create an automatic email. | administrators |
| `POST /admin/automatic-emails/history/:id/retry` | Send a failed message again. | administrators |
| `POST /admin/automatic-emails/preview` | Render a template with example data, or as one recipient would get it. | administrators |
| `POST /admin/automatic-emails/reach` | Who would receive an email now, and why others would not. | administrators |
| `POST /admin/automatic-emails/templates/:id/duplicate` | Copy a template. | administrators |
| `POST /admin/automatic-emails/templates/:id/restore` | Give a built-in template its default text back. | administrators |
| `POST /admin/automatic-emails/test` | Send a template once to your own notification email, marked as a test. | administrators |
| `PUT /admin/automatic-emails/:id` | Change an automatic email. Messages not sent yet are cancelled. | administrators |
| `PUT /admin/automatic-emails/:id/enabled` | Switch an automatic email on or off. | administrators |
| `PUT /admin/automatic-emails/templates/:id` | Change a template, for every automatic email that uses it. | administrators |

### Admin: groups

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/groups/:id` | Delete a group. Its members are untouched. | administrators |
| `PATCH /admin/groups/:id` | Rename a group or change its description. | administrators |
| `POST /admin/groups` | Create a project group. | administrators |
| `PUT /admin/groups/:id/members` | Replace a group's membership wholesale. | administrators |

### Admin: platform

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/database/previous/:name` | Deletes a previous database that a move left on this server. | administrators |
| `DELETE /admin/errors` | Clear the error log. | administrators |
| `DELETE /admin/ingest-tokens/:id` | Revoke a CI ingest token, or delete it. | administrators |
| `GET /admin/audit-log` | The append-only record of admin writes, filterable by actor, action and target. | administrators |
| `GET /admin/auth/oidc` | The single sign-on connection. Never the client secret. | administrators |
| `GET /admin/database` | Where the platform keeps its data, how the last move ended, and previous databases on this server. Never the password. | administrators |
| `GET /admin/errors` | Recent API failures, with the request shape but never its body. | administrators |
| `GET /admin/errors/summary` | Failure counts grouped by route and status. | administrators |
| `GET /admin/ingest-tokens` | CI ingest tokens, with their estate and last use. | administrators |
| `GET /admin/settings` | Platform settings: the staleness threshold and related values. | administrators |
| `GET /admin/settings/attention` | When Analytics flags a project as needing attention: build-overdue mode and thresholds. | administrators |
| `PATCH /admin/ingest-tokens/:id` | Rename a pipeline token, or change its description or which environment it uploads to. | administrators |
| `PATCH /admin/settings` | Change platform settings. | administrators |
| `POST /admin/auth/oidc/test` | Probe the provider and report which of the failures happened. | administrators |
| `POST /admin/database/certificate` | The certificate a PostgreSQL server shows, to compare its fingerprint before trusting it. | administrators |
| `POST /admin/database/move` | Moves all data to a database on another server, or back. | administrators |
| `POST /admin/database/test` | Tests a PostgreSQL database on another server. Changes nothing. | administrators |
| `POST /admin/ingest-tokens` | Make a pipeline token. The secret is returned once. | administrators |
| `PUT /admin/auth/oidc` | Save the single sign-on connection. | administrators |
| `PUT /admin/database/connection` | Another address, password or certificate for the database in use, when it is on another server. | administrators |
| `PUT /admin/settings/attention` | Replace the needs-attention thresholds. Audited. | administrators |
| `PUT /admin/settings/severities` | Choose which severities tables show as columns for everyone: critical-high (default) or all. Audited. | administrators |

### Admin: projects

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/projects/:id` | Delete a project and its scan history, in every environment. | administrators |
| `DELETE /admin/projects/:id/aliases/:aliasName` | Remove an alias, in every environment. | administrators |
| `DELETE /admin/projects/:id/environments/:environment` | Delete a project and its scan history, in every environment. | administrators |
| `DELETE /admin/projects/:id/environments/:environment/aliases/:aliasName` | Remove an alias, in every environment. | administrators |
| `DELETE /admin/scans/:id` | Delete one build and its stored SBOM. | administrators |
| `GET /admin/projects/scans` | Each project's last scan in every environment, for Admin -> Projects. | administrators |
| `GET /admin/scans/backfill-sbom` | How much of the estate still needs that backfill. | administrators |
| `PATCH /admin/projects/:id` | Change a project's name, status, attributes, squads or tribes, in every environment. | administrators |
| `PATCH /admin/projects/:id/environments/:environment` | Change a project's status or attributes. Applies in every environment. | administrators |
| `POST /admin/environments/:environment/projects` | Register a project before any scan arrives. It is created in every environment. | administrators |
| `POST /admin/projects` | Register a project before any scan arrives. It is created in every environment. | administrators |
| `POST /admin/projects/:id/aliases` | Add an alias, so a differently-named CI job lands on this project. Applies in every environment. | administrators |
| `POST /admin/projects/:id/confirm` | Accept an auto-created project, in every environment, optionally renaming it. | administrators |
| `POST /admin/projects/:id/environments/:environment/aliases` | Add an alias, so a differently-named CI job lands on this project. Applies in every environment. | administrators |
| `POST /admin/projects/:id/environments/:environment/confirm` | Accept an auto-created project, in every environment, optionally renaming it. | administrators |
| `POST /admin/projects/:id/environments/:environment/merge` | Merge this project into another, moving its scans in every environment. | administrators |
| `POST /admin/projects/:id/merge` | Merge an auto-created project into another, moving its scans in every environment. | administrators |
| `POST /admin/scans/backfill-sbom` | Re-extract stored SBOMs to fill in data added after they were ingested. | administrators |

### Admin: reports

| Address | What it does | Who |
|---|---|---|
| `GET /admin/reports` | Past report runs, with their period and delivery outcome. | administrators |
| `GET /admin/reports/:id` | One report run. | administrators |
| `GET /admin/reports/:id.pdf` | A report run's PDF. | administrators |
| `GET /admin/reports/settings` | The mail server and time zone that automatic emails use. | administrators |
| `POST /admin/reports` | Generate a report for a period, or return the existing run for it. | administrators |
| `POST /admin/reports/settings/test` | Send a test email now. | administrators |
| `POST /admin/reports/settings/verify` | Check the mail relay answers, without sending anything. | administrators |
| `PUT /admin/reports/settings` | Change the mail server and time zone. | administrators |

### Admin: scanning

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/malicious/acknowledgements/:id` | Withdraw an acknowledgement. | administrators |
| `DELETE /admin/vuln/suppressions/:id` | Withdraw a suppression, so its findings count again. | administrators |
| `GET /admin/malicious/history` | Past feed updates and their outcomes. | administrators |
| `GET /admin/malicious/settings` | Malicious-package feed settings. | administrators |
| `GET /admin/vuln/fix-sources` | Where fixes come from besides the scanners, and for how many packages the advisories are read. | administrators |
| `GET /admin/vuln/history` | Past database updates and their outcomes. | administrators |
| `GET /admin/vuln/provider` | Which scanner is active, and how to reach it. Never the token. | administrators |
| `GET /admin/vuln/status` | Scanner state, database age, sweep progress and ecosystem coverage. | administrators |
| `GET /admin/vuln/storage` | How much disk the vulnerability database occupies. | administrators |
| `GET /admin/vuln/suppressions` | Accepted risks, and what each one covers. | administrators |
| `PATCH /admin/malicious/settings` | Change the malicious-package feed settings. | administrators |
| `PATCH /admin/vuln/settings` | Turn scanning on or off, and set the update interval. | administrators |
| `PATCH /admin/vuln/suppressions/:id` | Change a suppression's reason or expiry. | administrators |
| `POST /admin/malicious/acknowledgements` | Acknowledge a malicious-package match, with a reason. | administrators |
| `POST /admin/malicious/update` | Fetch the malicious-package feed now. | administrators |
| `POST /admin/malicious/xray-check` | Run the JFrog Xray malicious-package check now. | administrators |
| `POST /admin/vuln/cve-records/import` | Load the vendors' CVE records from an uploaded archive, for a server without internet. | administrators |
| `POST /admin/vuln/cve-records/load` | Load the vendors' CVE records now. Answers at once; the state is in GET /admin/vuln/fix-sources. | administrators |
| `POST /admin/vuln/import` | Install a vulnerability database from an uploaded archive, for an air-gapped host. | administrators |
| `POST /admin/vuln/package-versions/test` | Read one well-known package's versions, from the public registries or from the package repository. | administrators |
| `POST /admin/vuln/provider/xray/test` | Probe Xray, and measure which ecosystems it actually covers. | administrators |
| `POST /admin/vuln/suppressions` | Accept a risk, estate-wide or for one project or package version. | administrators |
| `POST /admin/vuln/sweep` | Re-match every current build against the database now. | administrators |
| `POST /admin/vuln/update` | Fetch the vulnerability database now. | administrators |
| `PUT /admin/vuln/fix-sources` | Switch the sources of fixes on or off. The stored findings are worked out again in the background. | administrators |
| `PUT /admin/vuln/package-repository` | The organization's package repository: an address and an optional token per kind of package. | administrators |
| `PUT /admin/vuln/provider` | Select the active scanner. | administrators |
| `PUT /admin/vuln/provider/xray` | Save the JFrog Xray connection. | administrators |
| `PUT /admin/vuln/provider/xray/parallel` | How many requests go to JFrog Xray at the same time (1 to 8, default 2). | administrators |
| `PUT /admin/vuln/provider/xray/round` | Within how many hours JFrog Xray is asked about every package once (6 to 168, default 24). | administrators |

### Admin: squads

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/squads/:id` | Delete a squad. Members keep their accounts and lose only what it granted. | administrators |
| `GET /admin/squads` | Every squad, with member, grant and reach counts. | administrators |
| `GET /admin/squads/:id` | One squad, with its members and what it is granted. | administrators |
| `GET /admin/squads/settings` | Squad-wide rules: whether every squad must belong to a tribe. | administrators |
| `PATCH /admin/squads/:id` | Rename a squad, or change its address or description. | administrators |
| `POST /admin/squads` | Create a squad. | administrators |
| `PUT /admin/squads/:id/access` | Replace the groups and projects a squad is granted. | administrators |
| `PUT /admin/squads/:id/members` | Replace a squad's members. | administrators |
| `PUT /admin/squads/:id/members/:userId/lead` | Mark a squad member as squad lead, or not. | administrators |
| `PUT /admin/squads/settings` | Change the squad-wide rules. | administrators |

### Admin: tribes

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/tribes/:id` | Delete a tribe. Its squads stay; their members lose only the tribe's projects. | administrators |
| `GET /admin/tribes` | Every tribe, with squad, project and member counts. | administrators |
| `GET /admin/tribes/:id` | One tribe, with its squads and the projects assigned to it. | administrators |
| `PATCH /admin/tribes/:id` | Rename a tribe, or change its address or description. | administrators |
| `POST /admin/tribes` | Create a tribe. | administrators |
| `PUT /admin/tribes/:id/managers` | Replace a tribe's managers. | administrators |
| `PUT /admin/tribes/:id/projects` | Replace the projects assigned to a tribe directly. | administrators |
| `PUT /admin/tribes/:id/squads` | Replace the squads under a tribe. | administrators |

### Admin: users

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/users/:id` | Delete an account and end its sessions. Audit entries are kept. | administrators |
| `GET /admin/access-requests` | People the directory authenticated who have no account here. | administrators |
| `GET /admin/roles` | The four roles: names, descriptions, what each may do and how many people hold it. | administrators |
| `GET /admin/sign-ins` | Every sign-in attempt of the last 90 days, newest first. | administrators |
| `GET /admin/users` | Accounts, paginated, with role, status and live session count. | administrators |
| `GET /admin/users/:id` | One account. | administrators |
| `GET /admin/users/:id/project-access` | Which groups and projects an account is narrowed to. | administrators |
| `GET /admin/users/:id/roles` | One person's roles: account role, squads (and which they lead) and managed tribes. | administrators |
| `GET /admin/users/:id/squads` | The squads an account is on. | administrators |
| `PATCH /admin/users/:id` | Change an account's role or active status. | administrators |
| `POST /admin/access-requests/:id/dismiss` | Set a request aside without creating anything. | administrators |
| `POST /admin/access-requests/:id/resolve` | Mark a request dealt with, naming the account created for it. | administrators |
| `POST /admin/users` | Create an account. Returns a one-time password unless it is directory-backed. | administrators |
| `POST /admin/users/:id/project-access/preview` | Score a candidate grant set without saving it. | administrators |
| `POST /admin/users/:id/reset-password` | Issue a new password and end every session for that account. | administrators |
| `POST /admin/users/:id/sign-in-method` | Convert an account between a local password and the directory. | administrators |
| `PUT /admin/roles` | Rename roles and change their descriptions. What a role may do does not change. | administrators |
| `PUT /admin/users/:id/project-access` | Replace an account's group and project grants. | administrators |
| `PUT /admin/users/:id/roles` | Set one person's roles together: account role, squads, squads led and tribes managed. | administrators |
| `PUT /admin/users/:id/squads` | Replace the squads an account is on. | administrators |

### Analytics

| Address | What it does | Who |
|---|---|---|
| `GET /analytics/coverage` | Scan coverage on its own: which projects are current, stale or unscanned. | signed in |
| `GET /analytics/management` | The management report: open vulnerabilities at the end of a period, what was added and fixed, new and removed projects, the top projects, packages, CVEs, squads and tribes, and the same movement for earlier periods. | signed in |
| `GET /analytics/management.pdf` | The management report as a four-page PDF: overview, projects, packages and CVEs, teams. | signed in |
| `GET /analytics/report` | The analytics report: progress per project, squad and tribe, projects and packages needing attention, and build-to-build movement. | signed in |
| `GET /analytics/report.pdf` | The same report, rendered as a PDF. | signed in |
| `GET /inventory/report` | What the estate is made of: most-used and most-vulnerable packages, distributions, runtimes. | signed in |

### API tokens

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/api-tokens/:id` | Revoke anybody's API token, or delete it. | administrators |
| `DELETE /auth/api-tokens/:id` | Revoke one of your own tokens, or delete it. Takes effect on the next request. | signed in |
| `GET /admin/api-tokens` | Every API token on the platform, with its owner, scope and last use. | administrators |
| `GET /auth/api-access` | The API's base URL, the spec's address, and how many live tokens you hold. | signed in |
| `GET /auth/api-tokens` | Your own API tokens. Never the secrets - only hashes are stored. | signed in |
| `PATCH /auth/api-tokens/:id` | Rename one of your own tokens. The secret, scope and expiry stay the same. | signed in |
| `POST /auth/api-tokens` | Mint a token for yourself. The secret is returned exactly once. | signed in |

### Attributes

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/attribute-definitions/:id` | Remove an attribute definition. | administrators |
| `GET /attribute-definitions` | The attribute keys projects can carry, and their types. | signed in |
| `PATCH /admin/attribute-definitions/:id` | Change an attribute's label, type or select options. | administrators |
| `POST /admin/attribute-definitions` | Define a new project attribute. | administrators |

### Authentication

| Address | What it does | Who |
|---|---|---|
| `GET /auth/me` | The calling account: id, email, role and whether a password change is pending. | signed in (browser only) |
| `GET /auth/oidc/callback` | Where the provider returns. Verifies the token and issues a session. | anyone |
| `GET /auth/oidc/enabled` | Whether single sign-on is offered, and whether the password form takes AD passwords. Two booleans and nothing else. | anyone |
| `GET /auth/oidc/start` | Begin a directory sign-in. Redirects the browser to the provider. | anyone |
| `GET /auth/profile` | Your own notification email and whether you get the Daily Summary. | signed in (browser only) |
| `GET /auth/role-labels` | The roles' names and descriptions as configured, for labelling screens. | signed in (browser only) |
| `PATCH /auth/profile` | Turn your own Daily Summary on or off. | signed in (browser only) |
| `POST /auth/change-password` | Change your own password, which also ends your other sessions. | signed in (browser only) |
| `POST /auth/login` | Exchange an email and password for a session cookie. | anyone |
| `POST /auth/logout` | End the calling session. Idempotent - 204 whether or not one existed. | anyone |
| `POST /auth/logout-all` | End every session for the calling account, including this one. | signed in (browser only) |

### Components

| Address | What it does | Who |
|---|---|---|
| `GET /components/bulk-search` | Recently submitted bulk searches, so one can be reopened. | signed in |
| `GET /components/bulk-search/:id` | The results of a previously submitted bulk search. | signed in |
| `GET /components/bulk-search/:id/export.xlsx` | A bulk search's results as an Excel workbook. | signed in |
| `GET /components/ecosystems` | Ecosystems present in the estate, for filter options. | signed in |
| `GET /components/packages` | Find packages by name: one row per package per environment, with where each is used. | signed in |
| `GET /components/packages/detail` | One package in one environment: its versions and every project that uses or used it. | signed in |
| `GET /components/search` | Find a package across the estate, by exact name or substring. | signed in |
| `GET /components/suggest` | Name completions for a partial package name. | signed in |
| `GET /components/versions` | Versions of one package, and which projects ship each. | signed in |
| `POST /components/bulk-search` | Look up many packages at once from a pasted list or purl set. | signed in |

### Dashboard

| Address | What it does | Who |
|---|---|---|
| `GET /dashboard/ecosystems` | Package counts per ecosystem across the estate. | signed in |
| `GET /dashboard/malicious` | Malicious-package exposure across the estate. | signed in |
| `GET /dashboard/platforms` | Which OS and language runtime each project currently ships. | signed in |
| `GET /dashboard/stats` | Estate totals: projects, scans, packages and staleness. | signed in |
| `GET /dashboard/top-components` | The most widely deployed packages. | signed in |
| `GET /dashboard/vulnerabilities` | Estate vulnerability figures, split application versus runtime image. | signed in |

### Developer view

| Address | What it does | Who |
|---|---|---|
| `GET /admin/developer/targets` | Target dates: days to fix a KEV vulnerability (used in real attacks), a critical one and a high one. | administrators |
| `GET /find` | One search box: projects, packages and vulnerabilities (CVE, GHSA) matching the text. | signed in |
| `GET /my-projects` | The caller's own projects - through their squads or granted to them - most urgent first. | signed in |
| `GET /my-teams` | For each squad the caller leads: projects by status, late actions, accepted risks and the four-week trend. | signed in |
| `GET /my-teams/pdf` | The same as a PDF. | signed in |
| `GET /my-teams/squads` | The squads My Teams shows, each with its project count in the selected environment. Light: no reports. | signed in |
| `GET /my-teams/squads/:id` | One squad's My Teams report: projects by status, late actions, accepted risks and the four-week trend. | signed in |
| `GET /projects/:id/environments/:environment/action-plan` | One project's status in one environment and its action plan: one line per thing to do. | signed in |
| `PUT /admin/developer/targets` | Change the target dates. Applies at once to every project's action plan and status. | administrators |

### Directory

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/directory/squad-links/:id` | Unlinks a squad. Its members stay, as hand-added members. | administrators |
| `GET /admin/directory` | The directory connection and whether the module is on. Never the password, only whether one is stored. | administrators |
| `GET /admin/directory/candidates` | Groups the squad-group rule found that no squad is linked to, waiting for approval. ?dismissed=true lists the dismissed ones. | administrators |
| `GET /admin/directory/groups` | Searches the directory's groups by name (q, at least two characters), for linking squads. | administrators |
| `GET /admin/directory/groups/:id` | One directory group: everybody in it (nested groups included), each with their account here, and its squad. | administrators |
| `GET /admin/directory/people/:id` | One directory person: every group they are in (nested included), and their squads here and how they got there. | administrators |
| `GET /admin/directory/search` | Searches the directory's people (name, email, sign-in name) and groups (name), q at least two characters. | administrators |
| `GET /admin/directory/squad-links` | Every squad that takes its members from a directory group, with the group as last seen. | administrators |
| `GET /admin/directory/sync` | The sync's settings (hours between runs, squad-group rule, removal limits), the server's time zone, and the last run with its plan. | administrators |
| `POST /admin/directory/candidates/:groupId/approve` | Makes a waiting group a squad and fills it from the group at once. | administrators |
| `POST /admin/directory/candidates/:groupId/dismiss` | Hides a waiting group. It stays hidden on later syncs until restored. | administrators |
| `POST /admin/directory/candidates/:groupId/restore` | Puts a dismissed group back on the waiting list. | administrators |
| `POST /admin/directory/detect-base-dn` | Asks the directory server for its domain (defaultNamingContext), to fill in the base DN. | administrators |
| `POST /admin/directory/rule/preview` | Tries a squad-group rule on the directory now: the groups it matches, with any squad already linked. Changes nothing. | administrators |
| `POST /admin/directory/sync` | Sync now: linked squads' members made equal to their directory groups, and the waiting list refreshed. | administrators |
| `POST /admin/directory/sync/preview` | What a sync would do now - per squad who joins and who leaves, accounts deactivated, people not matched. Changes nothing. | administrators |
| `POST /admin/directory/test` | Connects, signs in with the service account, checks the base DN and runs one sample group search. | administrators |
| `PUT /admin/directory` | Saves the directory connection (Active Directory over LDAPS, StartTLS or plain LDAP). | administrators |
| `PUT /admin/directory/password-sign-in` | Switches signing in with the AD user name and password on the login form. | administrators |
| `PUT /admin/directory/squad-links/:id` | Links a squad to a directory group (or moves its link): its members then come from the group. | administrators |
| `PUT /admin/directory/sync/settings` | Sets the hours between syncs, the squad-group rule and the limits above which a sync waits for approval. | administrators |

### Environments

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/environments/:id` | Delete an empty environment. | administrators |
| `GET /admin/environments/comparison` | Every estate's figures side by side. Never summed. | administrators |
| `GET /environments` | Environments this account may read. | signed in |
| `GET /environments/:id` | One environment, by id or by name. | signed in |
| `GET /environments/overview` | Every visible project across every environment, in stage order. | signed in |
| `GET /projects` | Projects this account can see, with the environments each is deployed to. | signed in |
| `GET /projects/:id` | One project across its environments: each build, and every open finding listed once. | signed in |
| `GET /projects/:id/deploy-diff` | What deploying one environment's build to another would change. | signed in |
| `PATCH /admin/environments/:id` | Rename an environment or change its description. | administrators |
| `POST /admin/environments` | Create an environment. | administrators |

### Exports

| Address | What it does | Who |
|---|---|---|
| `GET /exports/groups/:id` | A group's combined inventory as CycloneDX JSON. | signed in |
| `GET /exports/groups/:id/vex` | A group's findings as a CycloneDX VEX document. | signed in |
| `GET /exports/projects/:id/environments/:environment` | A project's current inventory in one environment, as CycloneDX JSON. | signed in |
| `GET /exports/projects/:id/environments/:environment/vex` | A project's findings in one environment, as a CycloneDX VEX document. | signed in |
| `GET /exports/scans/:id` | One build's inventory as CycloneDX JSON. | signed in |
| `GET /exports/scans/:id/vex` | One build's findings as a CycloneDX VEX document. | signed in |

### Groups

| Address | What it does | Who |
|---|---|---|
| `GET /groups` | Project groups. Platform-wide; `?environment=` adds that environment's figures. | signed in |
| `GET /groups/:id` | One group and its member projects. `?environment=` adds that environment's figures. | signed in |
| `GET /groups/:id/advisories` | Distinct advisories affecting a group's members. | signed in |

### Health

| Address | What it does | Who |
|---|---|---|
| `GET /health` | Liveness probe. Answers 200 as soon as the process is serving. | anyone |
| `GET /health/ready` | Readiness probe. Answers 200 only once the database is reachable. | anyone |

### Malicious packages

| Address | What it does | Who |
|---|---|---|
| `GET /malicious` | Known-malicious packages matched against the estate. | signed in |
| `GET /malicious-status` | Whether malicious-package matching is on, and how fresh the feed is. | signed in |
| `GET /malicious/:id` | One malicious package, its corroboration and where it was found. | signed in |
| `GET /malicious/build-packages` | Over the current builds you may see: how many have a lock file, and for how many of those the build packages are not checked yet. Null while they are not checked at all. | signed in |

### Modules

| Address | What it does | Who |
|---|---|---|
| `GET /modules` | The platform's modules and which of them are switched on. | signed in |
| `PATCH /admin/modules/:id` | Switch a module on or off. Its data is kept either way. | administrators |

### Projects

| Address | What it does | Who |
|---|---|---|
| `GET /environments/:environment/attribute-values/:key` | Distinct values in use for one attribute, for building a filter. | signed in |
| `GET /environments/:environment/projects` | Projects in one environment, paginated, filterable and sortable. | signed in |
| `GET /project-instances/:id` | The project and environment an instance id stands for. | signed in |
| `GET /projects/:id/environments/:environment` | One project in one environment, with its current build, platform and attributes. | signed in |
| `GET /projects/:id/environments/:environment/components` | Packages in the project's current build there. | signed in |
| `GET /projects/:id/environments/:environment/diff` | Added, removed and changed packages between two builds. | signed in |
| `GET /projects/:id/environments/:environment/ecosystems` | Package counts per ecosystem for the current build. | signed in |
| `GET /projects/:id/environments/:environment/removed-components` | Packages the current build dropped relative to the previous one. | signed in |
| `GET /projects/:id/environments/:environment/scans` | Build history, newest first, badged by source. | signed in |
| `GET /projects/:id/environments/:environment/source` | What is known about the current build's source: its state, the lock files, and what an unchecked build leaves out. | signed in |
| `POST /projects/:id/environments/:environment/source/build-packages/check` | Reads the current build's packages for building only now, and checks them for malware. 202 with the state. | signed in |
| `POST /projects/:id/environments/:environment/source/check` | Reads the current build's source now, or tries again. 202 with the state. | signed in |
| `PUT /projects/:id/environments/:environment/source/choice` | Chooses the project's lock files (paths), or none of them (imageOnly). | signed in |

### Reference

| Address | What it does | Who |
|---|---|---|
| `GET /docs` | A browsable reference, rendered from this document. | anyone |
| `GET /openapi.json` | This document, as OpenAPI 3.0 JSON. | anyone |

### Repositories

| Address | What it does | Who |
|---|---|---|
| `DELETE /admin/repositories/links/:id` | Removes a link. Audited as project_repository.unlink. | administrators |
| `DELETE /admin/repositories/servers/:id` | Removes a server and its stored token. | administrators |
| `GET /admin/repositories/check` | The scheduled check of linked repositories: its settings, last run, next run, and the links with a problem. | administrators |
| `GET /admin/repositories/links/:projectId` | A project's repositories in full: server, GitLab id, path, state, who linked it and when. | administrators |
| `GET /admin/repositories/look` | How the look at repositories stands: settings, each server's round, the counts, and whether links were looked for. | administrators |
| `GET /admin/repositories/look/groups` | GitLab groups by a part of their name, to choose which repositories are looked at. | administrators |
| `GET /admin/repositories/look/list` | Repositories with who checks them, their languages, base images and PHP version, a page at a time. | administrators |
| `GET /admin/repositories/look/list/:server/:repo` | One repository in full: branch, commit, why it is incomplete or could not be read. | administrators |
| `GET /admin/repositories/look/tokens` | GitLab tokens that were refused or expire within 30 days. Never a token. | administrators |
| `GET /admin/repositories/packages` | How reading the packages of repositories stands: the setting, how many are read, and how many packages only repositories have. | administrators |
| `GET /admin/repositories/packages/:server/:repo` | One repository's packages in short: counts, lock files, malicious packages, and why something is missing. | administrators |
| `GET /admin/repositories/packages/:server/:repo/list` | Its packages with the lock files that name them, a page at a time. | administrators |
| `GET /admin/repositories/packages/:server/:repo/vulnerabilities` | Its vulnerabilities one by one, with the same filters as a project's. | administrators |
| `GET /admin/repositories/packages/:server/:repo/vulnerabilities/by-package` | The same as one row per package and next step. | administrators |
| `GET /admin/repositories/packages/notices` | What needs somebody: malicious packages nobody has seen, and repositories with an unreadable lock file. | administrators |
| `GET /admin/repositories/projects` | Projects whose names contain q, platform-wide, to choose one to link (20 at most). | administrators |
| `GET /admin/repositories/search` | One page (20) of a server's repositories whose names contain q, as GitLab ranks them. | administrators |
| `GET /admin/repositories/servers` | The connected repository servers (GitLab). Never a token, only whether one is stored. | administrators |
| `GET /admin/repositories/source` | The source packages setting (off, chosen, all), the chosen projects, and current builds per state and environment. | administrators |
| `GET /admin/repositories/source/attention` | Current builds that need somebody: choose a lock file, different repository, could not be read. | administrators |
| `GET /admin/repositories/source/build-packages` | Checking packages used for building only: the switch, how far it is, and current builds per state and environment. | administrators |
| `GET /admin/repositories/source/not-linked` | Projects not checked because no repository is linked, each with its best proposed link. | administrators |
| `GET /admin/repositories/suggestions` | Links the platform proposes, strongest first, and the state of the look for them. ?project= for one project. | administrators |
| `GET /admin/repositories/two-repositories` | Projects whose builds named more than one repository (repository_id or repository_url) in the last 90 days. | administrators |
| `GET /projects/:id/environments/:environment/dockerfiles` | What the Dockerfiles in the project's own repositories start from. | signed in |
| `PATCH /admin/repositories/servers/:id` | Changes a server's name, address, token or CA certificate. An omitted token keeps the stored one. | administrators |
| `POST /admin/repositories/check/run` | Starts a check now, in the background. 202; nothing happens while one runs. | administrators |
| `POST /admin/repositories/links` | Links a project to a repository: { projectId, serverId, repoId }. Platform-wide, not per environment. | administrators |
| `POST /admin/repositories/look/link` | Links repositories to the projects that probably use them, 200 at most. | administrators |
| `POST /admin/repositories/look/not-this` | Says a repository is not this project's: the pair is not proposed again. | administrators |
| `POST /admin/repositories/look/run` | Starts a round now, outside the time window too. 202; 409 while it is switched off. | administrators |
| `POST /admin/repositories/look/stop` | Ends the running round. What was read stays; the next round reads the rest. | administrators |
| `POST /admin/repositories/packages/:server/:repo/again` | Reads its lock files again in the running or next round. 409 when its packages are not read. | administrators |
| `POST /admin/repositories/packages/:server/:repo/seen` | Notes that somebody saw a malicious package: it leaves the notices. | administrators |
| `POST /admin/repositories/packages/choose` | Reads the packages of these repositories (read), or stops reading them (stop). 500 at most. | administrators |
| `POST /admin/repositories/packages/choose-all` | Reads the packages of every repository that has no sign of a check now. | administrators |
| `POST /admin/repositories/servers` | Adds a GitLab server: a name, its address and a token (read_api is enough). | administrators |
| `POST /admin/repositories/servers/test` | Tests a server: reaches it, checks the token and reads one repository. | administrators |
| `POST /admin/repositories/source/accept-links` | Accepts up to 200 proposed links at once (ids of suggestions). | administrators |
| `POST /admin/repositories/source/build-packages/again` | Reads the build packages of every current build again, slowly and behind new builds. 202 with how many. | administrators |
| `POST /admin/repositories/source/retry` | Tries every current build again that could not be read. 202 with how many. | administrators |
| `POST /admin/repositories/source/test` | Tries, per server, whether the token may list and download files of a linked repository. | administrators |
| `POST /admin/repositories/suggestions/:id/accept` | Accepts a suggestion: the link is made as with POST /links. | administrators |
| `POST /admin/repositories/suggestions/:id/dismiss` | Dismisses a suggestion. It is kept, so the same repository is not proposed for the project again. | administrators |
| `POST /admin/repositories/suggestions/scan` | Starts looking for suggestions in the background, one GitLab request at a time. | administrators |
| `PUT /admin/repositories/check/settings` | Switches the scheduled check, sets how often (6, 12, 24, 48 or 168 hours) and whether it also looks for suggestions. | administrators |
| `PUT /admin/repositories/look/settings` | Which repositories are looked at (off, chosen groups, all), personal ones, and the time window. | administrators |
| `PUT /admin/repositories/packages/settings` | Whose packages are read: off, chosen repositories, or every one with no sign of a check. | administrators |
| `PUT /admin/repositories/source/build-packages/settings` | Switches checking build packages on or off. | administrators |
| `PUT /admin/repositories/source/settings` | Switches reading source packages: off, for chosen projects (projectIds) or for all. | administrators |

### Scans

| Address | What it does | Who |
|---|---|---|
| `GET /scans/:id` | One build, with its provenance, platform and tooling. | signed in |
| `GET /scans/:id/components` | Packages in one build. | signed in |
| `GET /scans/:id/ecosystems` | Package counts per ecosystem for one build. | signed in |
| `GET /scans/:id/raw` | The original SBOM as submitted, decompressed. | signed in |
| `GET /scans/recent` | The most recent builds across the estate. | signed in |
| `POST /projects/:id/environments/:environment/scans` | Upload an SBOM for this project, in this environment, by hand. | signed in |
| `POST /scans` | The CI ingest endpoint. Submit a CycloneDX SBOM for a build. | pipeline token |

### Secret scanning

| Address | What it does | Who |
|---|---|---|
| `DELETE /secrets/one-off/:id` | Deletes a one-off scan and its results. 204. | signed in (browser only) |
| `GET /admin/secrets` | Secret scanning: on or off, its settings, gitleaks and git on the server, coverage and the queue. | administrators |
| `GET /admin/secrets/groups` | GitLab groups whose name contains ?q= on ?server=, for the chosen-groups setting. 20 at most. | administrators |
| `GET /admin/secrets/rules` | The detection rules, how many open findings they hide, and the rules seen among findings. | administrators |
| `GET /secrets-access` | Whether secret scanning is on and whether this person may see the Secrets area. | signed in (browser only) |
| `GET /secrets/findings` | Findings, 50 a page, filtered: status, q, rule, kind, where, allowed, project, repository, mine. | signed in (browser only) |
| `GET /secrets/findings/:id` | One finding: where in the code, who introduced it, gitleaks:allow, the same secret elsewhere, the decision. | signed in (browser only) |
| `GET /secrets/one-off` | One-off scans of the last 30 days, newest first. | signed in (browser only) |
| `GET /secrets/one-off/:id/findings` | What a one-off scan found, 50 a page. | signed in (browser only) |
| `GET /secrets/one-off/regular` | Whether the regular scans already cover a repository: ?server= and ?repository= (GitLab's id). | signed in (browser only) |
| `GET /secrets/overview` | Open findings, new and closed per month, scan coverage. ?mine=1 for the person's own squads. | signed in (browser only) |
| `GET /secrets/projects` | Projects with scanned repositories, most open findings in the current code first. 10 a page. | signed in (browser only) |
| `GET /secrets/projects/:id` | A project's repositories and how their scans went. | signed in (browser only) |
| `GET /secrets/repositories` | Repositories in scope with their findings and last scan. ?unlinked=1: only those linked to no project, while every repository is in scope. | signed in (browser only) |
| `GET /secrets/trends` | New, closed and open findings by month, in all and by squad and tribe. ?months=3, 6 or 12, ?squad=, ?tribe=. | signed in (browser only) |
| `POST /admin/secrets/groups/preview` | How many repositories chosen groups hold and would add. Changes nothing. | administrators |
| `POST /admin/secrets/rules/preview` | What a set of rules would hide among the findings stored now. Changes nothing. | administrators |
| `POST /admin/secrets/scan-all` | Puts every repository in scope in the queue now. 202 with how many. | administrators |
| `POST /secrets/one-off` | Scans one repository of a connected GitLab server once: serverId, repoId, and a branch (default: its default branch). 202. | signed in (browser only) |
| `POST /secrets/projects/:id/scan` | Scans every repository of the project now (to the front of the queue). 202. | signed in (browser only) |
| `POST /secrets/repositories/:id/scan` | Scans one repository now (to the front of the queue). 202. | signed in (browser only) |
| `PUT /admin/secrets/config` | Who sees findings, which repositories are scanned, the schedule and the limits. | administrators |
| `PUT /admin/secrets/enabled` | Switches secret scanning on or off. | administrators |
| `PUT /admin/secrets/rules` | Rules turned off, skipped paths, placeholder words, skip test folders. | administrators |
| `PUT /secrets/findings/:id/decision` | Marks a finding open, revoked, false_positive or test_data. A reason is needed except for open. | signed in (browser only) |

### Vulnerabilities

| Address | What it does | Who |
|---|---|---|
| `GET /packages/check` | Is this version safe to add? Puts one package version to the scanner. | signed in |
| `GET /packages/recommendation` | The recommended version of a package in the selected environment - the same one every action plan names. | signed in |
| `GET /projects/:id/environments/:environment/vulnerabilities` | Findings for one project in one environment, split into its own dependencies and the runtime image. | signed in |
| `GET /projects/:id/environments/:environment/vulnerabilities/by-package` | The current build's findings by package, with the version that clears them and what to do. | signed in |
| `GET /projects/:id/environments/:environment/vulnerabilities/recommendations` | Which version to upgrade each vulnerable package to, for the current build. | signed in |
| `GET /scans/:id/vulnerabilities` | Findings for one build. | signed in |
| `GET /scans/:id/vulnerabilities/by-package` | One build's findings by package, with the version that clears them and what to do. | signed in |
| `GET /vuln-status` | Whether scanning is on, which provider is active, how fresh its data is, and which severities tables show. | signed in |
| `GET /vulnerabilities` | Advisories affecting the estate, filterable by severity and scope. | signed in |
| `GET /vulnerabilities/:vulnerabilityId` | One advisory, and everywhere it lands. | signed in |
| `GET /vulnerabilities/affected-projects` | The advisory search as one row per advisory and project - every project that has a given CVE. | signed in |
| `POST /projects/:id/accepted-risks` | Accept a risk on one project, in every environment: for its squad leads, its tribe managers and administrators. | signed in |
| `POST /projects/:id/accepted-risks/batch` | Accept several findings of one project at once: all of them, or none. | signed in |
<!-- routes:end -->
