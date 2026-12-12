# Internal SBOM / Dependency Management Platform

An SBOM inventory, search, and analytics platform. CI/CD runs Syft against a built
image, posts the CycloneDX JSON here, and the platform keeps a permanent,
searchable history of every project's dependencies.

Vulnerability scanning is built in, backed by **Grype**, and **off by default**. With
it switched off the platform is exactly the dependency inventory described above. With
it on, every package is matched against Grype's vulnerability database and the findings
appear on the dashboards, in the report, and in a "who is affected by CVE-X" search.

---

## Status

| Phase | Scope | State |
|---|---|---|
| 1 | Data model + migrations | ✅ done |
| 2 | Auth (local password, RBAC) | ✅ done |
| 3 | Ingestion API + CycloneDX parsing | ✅ done |
| 4 | Project list + detail pages | ✅ done |
| 5 | Global component search | ✅ done |
| 6 | Admin panel | ✅ done |
| 7 | History / diff view | ✅ done |
| 8 | Stale detection, dashboard | ✅ done |
| 9 | Vulnerability scanning (Grype) | ✅ done |
| 10 | Monthly management report | ✅ done |

All ten phases are implemented. The two roles are `admin` (writes) and `user` (reads);
a `user` is further narrowed by environment, by group and project grants, and by
the squads they are on and the tribes above them - see [Squads](#squads) and
[Tribes](#tribes).

---

## Stack

- **Postgres 16** with `pg_trgm` for partial package-name search
- **Fastify 5** + TypeScript - streaming multipart handles multi-MB SBOM uploads
- **Drizzle ORM** + drizzle-kit for typed queries and reviewable SQL migrations
- **argon2id** password hashing, Postgres-backed session cookies
- **React 19** + Vite + react-router + TanStack Query, Tailwind v4
- npm workspaces monorepo; Zod schemas in `packages/shared` are the single
  source of truth for the API contract on both sides of the wire

---

## Layout

```
packages/
  shared/                 Zod schemas + DTO types shared by API and web
  api/
    drizzle/              Generated SQL migrations (reviewed, checked in)
    src/
      config.ts           Env validation - the only place process.env is read
      context.ts          Dependency graph for the whole app
      db/schema.ts        Complete relational schema
      lib/                Errors, crypto, validation helpers
      modules/
        auth/             AuthProvider interface + local provider, sessions
        ingestion/        CycloneDX parser, purl handling, ingest service + route
        scans/            Scan history, scan detail, raw SBOM download
        components/       Global cross-project package search
        attributes/       Attribute definitions (read side)
        diff/             Build-to-build comparison + "no longer used" history
        dashboard/        Estate-wide aggregates
        admin/            Every write: users, projects, attributes, audit
        vulnerabilities/  Grype sweep, findings, advisory search, suppressions,
                          estate posture (vuln-report.service.ts) and the
                          app/base-image split (scope.ts)
        settings/         Admin-editable runtime settings (the scanning flag)
        health/
      plugins/            Fastify plugins: context, auth guards, error handler
      services/
        blob-store/       Raw SBOM storage (fs | s3)
        scanner/          Grype adapter: binary resolution, matching, DB updates
    test/unit/            Unit tests, no database required (npm test)
  web/
    src/
      lib/                API client, query hooks, URL-state, sorting, formatting
      auth/               Session context and the route guard
      components/         Layout, UI primitives, severity and findings blocks,
                          the shared vulnerability filter (VulnFilter.tsx)
      pages/              Dashboard, projects, detail, scan, diff, search
      pages/admin/        Admin panel: projects, pending, users, attributes,
                          CI tokens, vulnerability scanning, audit log
    nginx.conf            Serves the SPA and proxies /api in production
ci-templates/
  jenkins/vars/sbomScan.groovy         Shared-library step
  gitlab/sbom-scan.gitlab-ci.yml       Includable CI template
deploy/                   Copied verbatim into the offline bundle
  docker-compose.yml      Image-only compose, no build contexts
  start.ps1 / start.sh    Target-side installer: load, generate secrets, start
  README.md               Offline install, backup and upgrade guide
scripts/
  setup-local-db.ps1      One-time local Postgres role + database
  install-grype.mjs       Fetches the pinned Grype build, checksum-verified
  build-offline-bundle.ps1  Builds + saves images into a copyable folder
  smoke-test.ps1          187 end-to-end API assertions
  ui-drive.mjs            Drives the real UI in Chromium and screenshots it
                          (shots land in var/ui-shots unless a path is given)
```

---

## Running it locally

Needs Node 24+ and a PostgreSQL 14+ server. Either a native install or the bundled
`docker compose` will do - pick one.

### Option A - native PostgreSQL (Windows)

The Windows installer does not add `psql` to `PATH` and creates only the
`postgres` superuser, so one setup step is needed to create the app's role and
database:

```powershell
npm install
npm run setup:db          # prompts for your postgres superuser password
npm run db:migrate        # apply migrations
npm run db:seed           # attribute definitions + bootstrap admin
npm run dev               # API on http://127.0.0.1:3000
```

`setup:db` creates a `sbom` role and a `sbom` database owned by it, grants the
`public` schema (PostgreSQL 15+ no longer makes it world-writable), and installs
`pg_trgm` and `pgcrypto`. It is idempotent, and it never stores the superuser
password - the prompt is read into a `SecureString` and passed only to the child
`psql` process.

The `sbom` role is intentionally **not** a superuser. Migrations still work
because `pg_trgm` and `pgcrypto` are marked `trusted = true` in PostgreSQL 13+,
which lets a database owner install them. On a locked-down production server where
that is not true, have a DBA create both extensions once and the migration's
`CREATE EXTENSION IF NOT EXISTS` becomes a no-op.

### Option B - Docker, the whole stack

Runs everything in containers. Needs a `.env` at the repo root: copy
`.env.example` and set at minimum `SESSION_SECRET`, `BOOTSTRAP_ADMIN_EMAIL` and
`BOOTSTRAP_ADMIN_PASSWORD`.

```bash
docker compose up -d --build
```

That builds the API and web images, starts PostgreSQL, applies migrations, seeds
the attribute definitions and the first admin, and serves the app on
<http://localhost:8080>. nginx serves the built SPA and proxies `/api` to the
API, so the browser sees one origin and the session cookie needs no CORS
handling. Only port 8080 is published - PostgreSQL and the API are reachable
only inside the compose network.

The API container migrates and seeds on every start. Migrations are
transactional and idempotent, so restarts and a second replica starting
concurrently are both safe.

### Option C - Postgres in Docker, app on the host

Useful when you want watch-reload on the app but do not want to install
PostgreSQL:

```bash
docker compose up -d db
npm install
npm run db:migrate
npm run db:seed
npm run dev
```

### Configuration

`.env` at the repo root is loaded by every script via Node's
`--env-file-if-exists`, so there is no `dotenv` dependency and a deployment that
injects real environment variables needs no `.env` at all. Copy `.env.example`
if you need to regenerate it:

```bash
node -e "console.log(require('node:crypto').randomBytes(48).toString('base64'))"  # SESSION_SECRET
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"     # an ingest token
```

Set `BOOTSTRAP_ADMIN_EMAIL` before seeding to get a usable admin account. With
`BOOTSTRAP_ADMIN_PASSWORD` set, that password is used as-is. Leave it blank and
`npm run db:seed` generates one, prints it once, and requires it to be changed at
first sign-in.

There is no mail configuration, and none is needed. See
[Accounts and passwords](#accounts-and-passwords).

### Runtime platform

Every SBOM already says what the image is built on, and the platform reads it out:
the OS distribution from the `operating-system` component's `syft:distro:*`
properties, and language runtimes from Syft's binary classifier. It surfaces as
`Alpine 3.20.3 · Node.js 22.11.0` in four places:

| Where | What |
|---|---|
| **Overview → Operating systems / Language runtimes** | Project counts per OS and per runtime; every row links to the filtered list |
| **Projects list → "Runs on"** | Per-project chips, plus **Operating system** and **Runtime** filters |
| **Project detail → Runs on** | The current build's platform; chips link to "what else runs this" |
| **Scan detail → Build provenance** | That build's platform, so a base-image bump is visible between two scans |

The filters are the point: `?runtime=node&runtimeVersion=18.20.5` answers "which
projects are still on Node 18".

Two things this deliberately does not claim:

- **It is not the base image name.** An SBOM describes a flattened filesystem,
  not layer ancestry, so nothing here can report that the Dockerfile said
  `FROM node:22-alpine` - only that Alpine and Node 22 files are present. Two
  images from different bases with identical contents produce identical SBOMs.
- **Only a closed list of runtimes counts.** A container has dozens of binaries;
  reporting `busybox` and `bash` as "the runtime" would bury the one fact worth
  surfacing. A library merely *named* `node` is not the interpreter either - only
  binary-cataloged components are considered.

`component.kind` records whether a row is a `library`, the `os`, or a `runtime`.
All three stay searchable - "which images carry nginx" is a real question - but
the OS and runtimes are excluded from the dependency aggregates, because ranking
`alpine` alongside `log4j-core` would make the blast-radius list useless.

Scans ingested before this existed show no platform. Because the raw SBOMs are
retained, they can be filled in rather than lost:

```bash
npm run db:backfill:platform
```

That re-parses every stored blob, is idempotent, and is resumable if interrupted.

### Exact or substring name matching

Both searches take an **Exact name match** checkbox, and they default the opposite way on
purpose.

The single search defaults to **substring**, because you usually do not know the whole
name - searching `log4j` should find `log4j-core`. The cost is that a search for `react`
returns `reactive-element` and `reactor`, and if `react` itself is not deployed it returns
nothing that looks like an answer. Ticking the box switches to a case-insensitive
whole-name comparison; the two run genuinely different queries against different indexes
(`component_name_lower_idx` for exact, the pg_trgm GIN index for substring), so this is a
mode rather than a filter applied afterwards.

The list search defaults to **exact**, because a pasted list is an audit: 200 names in,
200 verdicts out. Substring matching there is available but changes what a row means - one
line can match many packages, so the row reports the count and expands to name them, and
each line is capped at 50 packages with the row saying when it hit the cap. The cap counts
packages rather than (name, version) rows; `libc6` alone ships five versions here, so a
row-based cap would let one deb package exhaust an entry's whole budget and then report
"1 package matched (partial)".

Exact is also the default the other way round for a practical reason: every list anyone has
already saved and shared was run under exact matching, and re-opening one must not silently
return a different answer.

### Counts that open

Any table cell showing a project count expands to name the projects: widely deployed
packages, ecosystem mix, operating systems, language runtimes, vulnerable packages, and both
counts on an advisory row. One cell component, so "click the number to see who" is learned
once instead of per table.

Every one of those lists is produced by the **same aggregate, under the same WHERE clause and
the same FILTER, as the number it opens from**. That is a correctness constraint rather than a
convenience. The app/base-image split is a shared SQL predicate rather than a column, so a
list fetched from a separate endpoint could not be narrowed to the count's scope, and a
scoped count of 3 above an unscoped list of 8 is a contradiction the reader cannot resolve.
Entries are keyed to match what the count counts - name *and* version for packages, because
eight vulnerable versions of `openssl` is one name and eight rows, and the difference is the
whole finding.

Lists are capped at `EXPANDABLE_LIST_CAP` and a row says so when it stops. Truncation is
derived as `count > list.length` rather than carried as a flag, so it cannot drift out of step
with the list. A count of **zero renders as a plain number**, not an expandable one: a control
that opens onto an empty box is worse than the number it replaced.

### Sorting any table

Every table column that has a meaningful order is sortable by clicking its header. The
caret cycles `↕` → the column's **natural** direction → the reverse, and alternates from
there. There is no third click back to unsorted, because a table is always in some order;
the neutral caret means "not sorting by this column".

Natural direction comes from the column's type, declared once per table in
`packages/shared/src/schemas/sort.ts` and consumed by both ends: text opens A→Z, counts and
dates open at the largest and newest. That is the click that answers the question the column
is usually opened for.

Two things are deliberately not sortable. The `critical → low` severity breakdowns already
carry their meaning in their order, and reordering one destroys the thing it is showing.
Free-text and composite cells - an audit entry's jsonb detail, a list of versions, a
`name + version` tool cell - have no single value to order by.

The **Vulnerable Projects** and **Vulnerable Packages** rankings sort, but they are a
case worth stating plainly, because the obvious implementation is wrong. The server sends
only its worst N rows, so sorting reorders those N and nothing else: ascending shows the
least vulnerable **of the worst N**, which reads as "our safest projects" and is the
opposite of the truth. Both titles therefore carry the row count - `Vulnerable Projects
· top 10` - and both subtitles say outright that the sort does not rank the estate. The cap
is part of the answer rather than decoration; without it on screen, one click turns a
ranking into a claim it cannot support. Sorting the merged `38 / 28` findings column orders
on the ranked half alone, for the same reason the column is merged: a sort on the sum would
rank base-image age.

Underneath, the split matters more than the arrows. A **paginated** table must sort
server-side: reordering the 50 rows on screen while the other 4,000 stay put is a control
that looks like it works and answers a different question. So sort state lives in the URL
alongside the filters, and every ORDER BY ends in a **unique** column. Without that last
part, sorting on a column with duplicate values leaves tied rows in whatever order the plan
chooses, and offset pagination then genuinely loses data - the same row appearing on two
pages while another appears on none. It needs ties *and* a page boundary inside them to
reproduce, and it reads as a data bug rather than a sorting one. `scripts/smoke-test.ps1`
pages through several sorted lists with a page size of 3 and asserts the collected rows are
exactly the total, with no duplicates.

Sort columns are never interpolated from the request: each service maps its validated
`sortBy` through a `switch` over literals. The one exception is sorting the projects
list by a custom attribute, where the target is administrator-defined and cannot be a fixed
enum - safe because a jsonb key is a *value* (`attributes->>$1`) and binds as an ordinary
parameter.

### Resizing columns

Every table's columns can be resized by dragging the right edge of a heading; double-clicking
an edge puts the table back to its default layout. Widths are remembered in the browser,
keyed by the table's column headings, so the same list keeps its layout across projects.
Columns that name a project start at a 280px minimum (`NAME_COLUMN_MIN_WIDTH`) so the
name does not wrap beside fixed-width neighbours.

The first drag measures every column and switches the table to fixed layout. Under automatic
layout, widening one column makes the browser quietly redistribute all the others, which reads
as the control not working.

### Exporting a table

Every table on a page has an **Export table** button that downloads it as an Excel workbook:
the rows as the table currently shows them, under its current filters and in its current sort
order. For a paginated table that means every matching page, not the page on screen; the
browser walks the same API call the table makes, 200 rows per request, and stops at 50,000
rows. A second sheet records what was exported, when, from which view, and whether the cap
cut it short.

- **Same data, same permissions.** The rows come from the reader's own session and
  environment, so an export never holds anything its reader could not already see.
- **Columns are declared per table, not scraped from the screen.** A severity breakdown
  becomes four sortable columns, dates are real Excel dates, and lists that open on screen
  (project names behind a count) are written out in full.
- **Built in the browser.** The workbook is written by `packages/shared/src/xlsx.ts`, a small
  dependency-free writer. Every string is an inline-string cell, so a value such as
  `=HYPERLINK(...)` in a branch name stays text and is never evaluated.

The SBOM download on project, build and group pages is now labelled **Export SBOM…** so
the two are not confused. Package-list search keeps its own multi-sheet **Download Excel**.

### Searching a list of packages

**Package search → A list** takes a pasted list and checks all of it against the
estate at once. A different question from the single search, and the difference
shapes the output: "who ships log4j" wants projects, but "of these 40 packages
from an advisory, which are we exposed to" wants a verdict on all 40 -
**including the misses**, because if three are present the answer is mostly about
the other thirty-seven.

One package per line, with or without a version. The parser accepts the forms
people actually have on their clipboard:

| Input | Read as |
|---|---|
| `express` | every version of express |
| `express@4.19.2` | that exact version |
| `@wb-track/shared-front@2.1.0` | scoped npm name, split on the **last** `@` |
| `django==4.2.1` | pip pin |
| `django >= 4.2` | range - **specifier dropped**, name matched across all versions |
| `express 4.19.2` | whitespace, tab or comma separated |
| `pkg:npm/keyv@6.0.0` | purl; the ecosystem constrains the match |
| `com.fasterxml…:jackson-databind:2.17.2` | maven coordinate, matched on the artifact id |
| `# note` | ignored |

Parsing is **server-side** so the rules are one testable contract, `curl
--data-binary @list.txt` works, and the response can echo back how every line was
read. That echo is the point: silently misreading one line of a 200-line audit is
the failure nobody notices. Lines that parse as nothing are reported as *not
searched* rather than dropped.

Four verdicts per package, not two:

| Verdict | Meaning |
|---|---|
| **in use** | in at least one project's current build |
| **removed** | shipped once, no current build has it |
| **other version** | the package is deployed, but not at the version you asked for - the versions that *are* present are listed |
| not found | never seen in any scan |

"Other version" has to be its own answer. `express@4.0.0` being absent while
express runs at 4.19.2 in four projects is a different and far more useful
result than a bare "not found", and collapsing them would answer a security
question wrongly.

Three properties worth knowing:

- **Every list gets a shareable URL.** The list travels in a POST body - several
  hundred packages will not fit in a request line - so it is persisted and the
  results live at `/search/list/:id`. Content-addressed, so resubmitting the same
  list (reordered, re-cased, differently commented) returns the same link instead
  of accumulating rows. Only the *question* is stored: results are recomputed on
  every open, because a cached answer behind a permanent link would be stale data
  wearing a current URL.
- **Excel, not CSV.** `GET /components/bulk-search/:id/export.xlsx` returns a real
  `.xlsx` - which earns its place by carrying four sheets in one file: provenance
  and totals, the per-package verdict, the flat package × project matrix, and
  the lines that could not be parsed. Headers are frozen and filtered, because the
  first thing anyone does with a 200-row audit is filter it to the misses.
- **Scope narrows the projects, not the verdict.** Whether a package exists at
  all is always answered against full retained history, so "not found" means never
  seen - not merely absent today.

The list is capped at 1000 entries, and going over says so rather than silently
reporting on a prefix. The query passes the parsed list to Postgres as arrays and
`unnest`s them, which keeps it to four bind parameters regardless of length (a
generated `IN (…)` list would hit the 65535-parameter ceiling) and gives every
input line a row that a `LEFT JOIN` preserves even when nothing matches.

Submitting persists a row as a signed-in user, which makes this the one read-scope
route that writes. Rows are a few KB, bounded by the global rate limit, and
`package_query.last_accessed_at` is indexed so a retention sweep can be added
without a migration.

### Analytics and the PDF report

**Analytics** in the main nav has two tabs: **Report** (the default), the management report,
and **Team detail**, the project-level view squads work from. Each has a **Download PDF**.

#### Report

Where vulnerabilities stand at the end of a period, what changed during it, and how it
compares with the periods before - written to be sent to management, and short enough to be
read: four PDF pages.

| Page | Contents |
|---|---|
| **Overview** | Projects scanned, new projects, open critical / high / medium / low with the change over the period, findings known to be exploited; the **what changed** table; open, added and fixed per severity for each period |
| **Projects** | Top 10 projects by critical + high (with squad, tribe and exploited count); projects with exploited vulnerabilities and their CVEs |
| **Packages and CVEs** | Top 10 packages by critical and high CVEs, with versions in use, projects and the fixed version; top 10 CVEs by how many projects have them |
| **Teams** | Top 10 squads by critical + high, with how many of their projects have any; every tribe with its squads, projects and critical / high; the 5 squads with the most fixes and the 5 with the fewest |

Settings, all URL state and carried by the PDF link: the **period** (last full month - the
default -, last 2 weeks, last 90 days, or custom dates), the **history** (how many periods of
the same length to show, 4 by default, the report's own included), and the squad / tribe /
group filter.

How the figures are made:

- **End of day.** Every figure is the state at the end of a day in the report time zone,
  from each project's latest build, read from the nightly vulnerability history (below). A
  finished period reads the same whenever the report is opened.
- **What changed** runs from the end of the day before the period to the end of its last day.
  Added and fixed count only projects present at both ends; projects that first appear during
  the period, and projects deleted or deactivated during it, get their own lines. So the
  table always adds up - start + added - fixed + new projects - removed projects = end - and a
  wave of newly onboarded projects is never read as findings added.
- **Fixed** in that table is anything that left an existing project; the line under it says
  how many were real fixes, accepted risks or advisories the database withdrew. The squad fix
  rankings count real fixes only.
- **One finding** is one advisory on one package in one project, whatever number of versions
  of the package the project carries. The Vulnerabilities page counts per version, so its
  totals can be higher.
- **Packages built from one source** (libssl3, libcrypto3 and openssl from openssl) are one
  row in the package table, named after the source, with the installed names under it.
- Critical, high, medium and low only; accepted risks are left out everywhere.

`GET /api/v1/analytics/management` returns the report as JSON and
`GET /api/v1/analytics/management.pdf` as a PDF; both take `period`, `from`, `to`, `history`,
`squad`, `tribe` and `group`.

#### The vulnerability history

A background job records, once a night just after midnight in the report time zone, each
project's open findings at the end of the day (`vuln_snapshot_day`) and when each finding
appeared and left (`vuln_finding_span`, written only when something changes). A missed night
is caught up at the next start; a day with no record reads as the one before it.

The first time it runs - a couple of minutes after the first start of a version that has it -
it rebuilds the past from each project's build history, judged by today's vulnerability
database and today's accepted risks. Those days are marked as rebuilt, and the report says so
for any period that reaches into them. Deleting a project does not change the history: past
reports keep it.

#### Team detail

Each tab and its PDF are rendered from one call. That is deliberate: a printed report and a
screen that disagree about the same figure is the failure that destroys trust in a reporting
tool, and the only reliable prevention is for them to be two renderings of one payload rather
than two query paths that happen to be written similarly.

Team detail is about movement per project - what the inventory looks like is the Inventory
page. Every section describes the projects the reader can see in
the selected environment, never inactive ones, and can be narrowed to squads, tribes or
groups (`?squad=...&tribe=...&group=...`); the narrowing reaches every section. Its PDF is
`GET /api/v1/analytics/report.pdf?periodDays=30`.

| Section | What it measures |
|---|---|
| **Projects that need attention** | Projects with at least one flag, each with the sentence that explains it: an open known-exploited advisory; a critical finding with a fix open longer than the configured days; a build overdue against the project's own pace (or a fixed limit); builds in the window that introduced more findings than they fixed |
| **Progress** | Per project, squad or tribe (a toggle): findings fixed and introduced by builds in the window, the net, open critical / high now and the change since the start of the window, builds in the window, the average days between builds, and the mean days a critical or high finding stayed before a build removed it |
| **Build to build** | What each build did to the findings of the build before it - fixed, introduced and unchanged, with critical and high apart - averaged per build over the window and for the latest build, application dependencies and base image separately |
| **Packages to upgrade first** | Application dependencies with critical or known-exploited advisories that have a fix, by how many projects one upgrade clears |
| **Fragmentation getting worse** | Dependencies now run in more versions than at the start of the window |
| **Dependency churn**, **New to the estate**, **Coverage gaps** | As before: package churn against each project's last build before the window, the supply-chain review queue, and the longest-silent projects |

Three rules decide what the vulnerability figures mean:

- **Today's knowledge.** Every build is compared using today's database, so "introduced"
  means a change to a project's dependencies or base image brought a finding in. An
  advisory published between two builds appears in both and counts as unchanged.
- **Finding identity** is a package name within its ecosystem plus an advisory, so an
  upgrade from one affected version to another is unchanged rather than one fixed and one
  introduced.
- **Identical rebuilds** - an SBOM byte-identical to the build before - are skipped in the
  comparisons, since they changed nothing. They still count as builds for the build pace.

Accepted risks are excluded everywhere. With scanning switched off the page shows build
activity only, never zeros.

The flag thresholds live under **Administration → Configuration → Needs attention**. Build
overdue has two modes: a **fixed** number of days for every project, or each project's
**average** days between builds over a recent window (90 days by default), with an optional
multiplier for slack (1.5× by default) and a floor (7 days) so a project that builds several
times a day is not flagged after a quiet afternoon. A project with too few builds in that
window (fewer than 3 by default) falls back to the fixed limit, and its flag says so. The
critical-fix age (30 days by default) is set in the same place.

The window (7 / 30 / 90 / 365 days) and the filter are URL state, and the PDF link carries
both, so what you print is what you were looking at.

### The monthly management report

**Administration → Monthly report**, with its delivery settings under
**Administration → Configuration**. The monthly report *is* the management report: the
same payload and the same four-page PDF as **Analytics → Report → Download PDF**, generated
for one environment over the month that just finished, with four months of history, and
emailed with the headline figures in the body. One document, so what management is sent
never disagrees with what the screen shows.

Each run stores the report it was generated from alongside its PDF, so a report re-read a
year later says exactly what it said when it was sent - live data and the vulnerability
database will have moved on. The PDF is cached in the blob store, so the emailed
attachment and a later download are the same bytes.

Reports filed with the earlier analytics report keep rendering in that layout. Reports filed
before that format (which compared monthly snapshots and attributed each change to a cause)
keep their stored PDFs and remain downloadable from the history. Their
snapshots were dropped by migration `0027`; the project count they were filed with is
kept, and the figures they did not measure show as blank rather than zero.

**Generate now** produces the report for the month so far, up to yesterday (on the first of
the month, for the month before). It is not emailed and never stands in for the scheduled
monthly report.

#### Scheduling and delivery

Sent on the **first working day of each month** (weekends skipped) at an hour and timezone
set in the panel, covering the month that has just finished. If the service is down at that
hour it sends when it comes back.

It cannot send the same month twice. That guarantee lives in the database - a unique index
on `(environment, kind, period_start)` and a conditional claim on `sent_at` - not in application logic,
because a process that is restarting is precisely the process that cannot be trusted to
remember what it already did.

Mail settings (server, port, encryption, sender, recipients, subject and body template) are
edited in the panel rather than the environment. That is a deliberate exception to this
project's rule that configuration belongs to whoever deploys: a relay address is not a
credential or an executable path, and correcting it should not need a redeploy.

The exception stops at credentials. **There is no password field**, and the host is
validated as a bare hostname - `smtp://user:pass@host:25/` pasted into that box is rejected
rather than interpreted. If your relay needs authenticating, that belongs in the
environment with everything else secret.

Template placeholders (`{{period}}`, `{{findings}}`, `{{critical}}`, `{{exploited}}`,
`{{newProjects}}`, and the rest listed in the panel) are substituted literally.
`{{attention}}` belongs to the earlier report and reads `n/a` in the current one. No expressions, no property access: the body is
authored through a web form and rendered by the server. An unknown placeholder is left
visible, so a typo arrives as `{{aplications}}` rather than as a blank.

#### Filtering the vulnerability figures

The overview has one filter: **scope** (application dependencies
/ base image / both) and **severity** (Critical, High, Medium, Low, Other). It is URL
state (`?scope=app&severity=critical,high`), so a filtered dashboard can be pasted into a
ticket, and the unfiltered totals are printed alongside as the reference point.

Four properties are load-bearing, each pinned by a test:

- **It narrows the vulnerability section only.** Severity means nothing for coverage,
  churn, fragmentation or platform mix, so those always describe the whole estate. The
  control sits inside the section rather than in the page toolbar for that reason.
- **It recounts rather than filtering rows.** Under `severity=critical`, a project's
  findings count *is* its critical count, and the rankings reorder accordingly - so "worst
  on criticals" is answerable, not just "which projects have a critical".
- **An excluded scope reads as excluded, never as zero.** `app` and `baseImage` come back
  `null`, the base-image exposure section is dropped rather than shown empty, and the page
  says "nothing here was counted, so this is not a statement that there are none". Same
  rule as the feature flag, one level down.
- **Rankings never use the combined total.** Application dependencies unless the filter
  asks for base image alone. See [Application dependencies vs base image](#application-dependencies-vs-base-image).

`Other` folds negligible together with advisories no upstream feed has rated, so the five
visible buckets always sum to the total. Unrated is a real answer rather than missing
data - promoting it to Low would invent an assessment nobody made.

Selecting every severity bucket is normalised back to selecting none, so "everything" has
one representation. Without that the page would advertise a filter that excludes nothing,
and the service would take the slow exact path to compute an answer the pre-aggregated
snapshot already had.

Three details worth knowing, because each is a number that would otherwise be
quietly wrong:

- **Churn is counted by package name, not by exact version.** A patch bump is one
  upgrade, not one addition plus one removal. Counting identities would render a
  routine dependency-update round as thousands added and thousands removed -
  true, and useless.
- **Projects with no build before the window are excluded from churn** and
  reported separately, because every package in a first build would otherwise
  register as an addition and swamp the real churn. A third count covers
  projects that did not build inside the window at all, so the three buckets
  account for every scanned project.
- **The activity chart reconciles with the scans-in-window figure.** Buckets are
  day- or week-aligned, so the first one starts earlier than the window; its lower
  bound is clamped, or the bars would total more than the number printed beside
  them.

The PDF is generated server-side with `pdfkit` - vector text in a ~12 KB file, no
headless browser in the API image, and a curl-able URL a scheduled job can archive
monthly. `Cache-Control: no-store`, because the response embeds its own generation
time and a cached copy would misreport its freshness.

### Seeing the drift tracking work

`npm run db:seed:drift` creates a single project, `drift-demo-service`, with
five hand-written builds covering every category of change exactly once, and
prints the expected result so the UI can be checked against it:

| Package | What happens across the five builds |
|---|---|
| `lodash 4.17.21` | present in all five - must **never** appear as removed |
| `express` | upgraded once, so `4.18.2` is gone |
| `log4j-core` | upgraded twice, leaving **two** dead versions behind |
| `request 2.88.2` | dropped in build 103 and never came back |
| `moment` | dropped in 103, **returned** in 104 at `2.30.1` |
| `openssl` | rolling OS patches, two dead versions |
| `axios` | added in 103, upgraded in 105 |
| `commons-io 2.11.0` | shipped in build 104 only, then dropped |

Open **drift-demo-service → No longer used**. It lists 9 rows. Tick *Hide
version upgrades* and it drops to 2: `request` and `commons-io` - the only two
packages with no remaining version.

`moment 2.29.4` is the row worth understanding. It appears in the default view
because that exact version really is gone, and disappears under the filter
because `moment 2.30.1` is back. Which of those two answers is the useful one
depends on whether you are chasing a specific bad release or asking whether a
dependency was dropped at all, which is why both views exist.

The expected table is computed in the seed script independently of the SQL that
serves the page, so the two agreeing is a real check rather than a tautology.

### Deploying from a git clone

The target needs **Docker and git**, nothing else - no Node, no npm, no
PostgreSQL, no compiler. Everything is built inside the images.

```bash
git clone <repo-url> sbom
cd sbom
cp .env.docker.example .env     # then set SESSION_SECRET and BOOTSTRAP_ADMIN_PASSWORD
docker compose up -d --build
```

The first build takes several minutes: it installs dependencies, compiles both
workspaces, and downloads the Grype binary. Then open `http://localhost:8080`.

Use `.env.docker.example`, **not** `.env.example`. The latter configures a
native development run - `DATABASE_URL` on `localhost` and `PUBLIC_URL` on the
Vite port - and a compose deployment that inherits `PUBLIC_URL=…:5173` rejects
the browser's requests as a cross-origin.

Data lives in three named Docker volumes rather than in the clone, so
`docker compose down`, a reboot, a `git pull`, or a rebuild all leave it intact.
Only `docker compose down -v` destroys it. See
[Backups](deploy/README.md#backups).

Pulling the published images instead of building is the lighter path when the
machine can reach a registry - two files and no build. See
[deploy/README.md](deploy/README.md).

### Deploying to a machine with no internet

`npm run bundle:offline` produces a folder that runs the whole platform -
PostgreSQL included - on a machine that has only Docker. No Node, no npm
registry, no PostgreSQL install, no compiler for the argon2 native module.

```powershell
npm run bundle:offline            # ~330 MB in dist-offline/
```

Copy the folder across, then on the target:

```powershell
.\start.ps1          # Windows
./start.sh           # Linux / macOS
```

It loads the bundled images, generates a session secret, a CI ingest token, a
database password and an admin password **on that machine**, brings the stack
up, and waits until it actually serves before reporting success. Open
`http://localhost:8080` and sign in with the `CREDENTIALS.txt` it writes.

Secrets are generated on the target rather than baked into the bundle, so
copying it to two machines produces two independent deployments instead of two
machines sharing a signing key. Build it on a connected machine; the build pulls
base images and npm packages.

Full details, backups, and upgrades: [deploy/README.md](deploy/README.md).

### Commands

| Command | Needs Postgres | Needs `npm run dev` | What it does |
|---|---|---|---|
| `npm test` | no | no | Unit tests (343) - pure logic plus PDF and Excel output, no I/O |
| `npm run typecheck` | no | no | Typecheck all workspaces |
| `npm run build` | no | no | Compile all workspaces |
| `npm run setup:db` | yes | no | One-time: create the local `sbom` role and database |
| `npm run db:migrate` | yes | no | Apply pending migrations |
| `npm run db:seed` | yes | no | Attribute definitions + bootstrap admin |
| `npm run db:generate` | no | no | Generate a migration after editing `db/schema.ts` |
| `npm run db:studio` | yes | **no** | Browse the database in a web UI |
| `npm run db:seed:demo` | yes | no | Generate demo projects and scan history |
| `npm run db:seed:drift` | yes | no | One project with a hand-designed drift history (see below) |
| `npm run db:backfill:platform` | yes | no | Fill in OS/runtime for scans ingested before that existed |
| `npm run dev` | yes | - | Start the API with watch-reload |
| `npm run dev:web` | yes | yes | Start the frontend on :5173 |
| `npm run smoke` | yes | **yes** | 174 end-to-end API assertions (cleans up after itself) |
| `npm run grype:install` | no | no | Fetch the pinned Grype build into `var/bin/` (checksum-verified) |
| `npm run ui:drive` | yes | **yes** + `dev:web` | Drive the UI in Chromium, screenshot each view |
| `npm run bundle:offline` | no | no | Build the offline Docker bundle (needs Docker + internet) |

`npm run smoke` is an HTTP client, so the API has to already be running in another
terminal - it checks this first and tells you if it isn't. `npm run db:studio`
talks to Postgres directly and does not care whether the API is up; note that it
serves its UI from the hosted `local.drizzle.studio` frontend over a local
websocket, so the page needs internet access even though your data stays local.

Schema changes always go through `db:generate` and are reviewed as SQL. Never push
a schema directly.

### Trying the ingest endpoint by hand

```bash
# Generate a real SBOM if you have syft, or use any CycloneDX JSON file.
syft alpine:latest -o cyclonedx-json=sbom.json

curl -f -H "Authorization: Bearer <token from INGEST_TOKENS in .env>" \
  -F sbom=@sbom.json \
  -F app_name=my-test-app \
  -F build_number=1 \
  http://127.0.0.1:3000/api/v1/scans
```

`my-test-app` does not need to exist - it is auto-created with status
`pending_confirmation`.

---

## The UI

Two dev servers: `npm run dev` (API, :3000) and `npm run dev:web` (frontend, :5173).
Open <http://localhost:5173>.

The Vite dev server proxies `/api` to the API rather than relying on CORS. That is
deliberate - it makes the app same-origin in development exactly as it is behind
nginx in production, so the session cookie behaviour being tested locally is the
real one. A CORS-relaxed dev setup can hide a cookie problem until deploy.

**Projects** lists the inventory with filters for name, squad, owner, severity,
status, and staleness, plus sortable columns. Unconfirmed projects are shown to
everyone with a badge; inactive ones are hidden until asked for.

**Overview** is the landing page, and it answers one question: *does anything need
me today?* Project counts by status, scan volume, the severity split, the
projects carrying the most findings in their own dependencies, and **Needs
attention** - the projects that have gone quiet, plus any registered by a build
under a name nobody has matched yet. Every counter that can be filtered for links
into the filtered list.

Deliberately no inventory tables. Nothing about the ecosystem mix or the platform
breakdown changes between one morning and the next, so it does not earn space on a
page opened every day; Analytics owns all of it, and no table appears on both.

**Package search** has two modes behind one toggle. *One package* answers who
ships X - one row per package, opening into where it is used - now or at any point
in history. *A list* checks a whole pasted list at
once and reports a verdict per package - see
[Searching a list of packages](#searching-a-list-of-packages).

**Inventory** answers *what is the estate made of?* The application dependencies in
the most projects and the ones with the most critical and high advisories against
the versions in use (distinct advisories, accepted risks left out), the base images by
how many projects run them with those projects' base-image findings and the
average per project, language runtimes, the ecosystem mix, version fragmentation,
and the largest projects by package count (a size ranking, not a risk one).
Base-image packages appear only in the base-image table: ranked beside
dependencies they would take every row. Everything describes current builds of the
projects the reader can see in the selected environment, and can be narrowed to
some squads, tribes or groups (`?squad=…&tribe=…&group=…`, by name).

**Analytics** answers *how is it moving?* Its **Report** tab is the management report:
where vulnerabilities stand at the end of a period, what was added and fixed, new and
removed projects, the top projects, packages, CVEs, squads and tribes, against a few earlier
periods - downloadable as a PDF, which is also what the monthly email carries. Its **Team
detail** tab shows which projects are fixing more than they introduce, how often each one
builds, which need attention and why, what each build did to the findings of the build
before it, and which packages to upgrade first. See
[Analytics and the PDF report](#analytics-and-the-pdf-report).

The split between the two pages runs along *who acts on it*. The overview ranks
**projects**, because that is who gets chased; analytics ranks **packages and
advisories**, because that is what gets fixed - usually once, centrally, clearing
several projects at a stroke.

**Project detail** has these tabs:

| Tab | What it shows |
|---|---|
| Current components | The latest build's dependencies |
| Latest build changes | Removed / version-changed / added against the previous build |
| Vulnerabilities | *Findings* (opens on all packages; narrow to application dependencies or base image) and *Recommendations* - one upgrade target per package, see [Fix recommendations](#fix-recommendations). Shown only while scanning is on |
| No longer used | Everything ever shipped that the current build does not contain, each with the build it was last seen in |
| Scan history | Every build that submitted an SBOM, with its application and image vulnerabilities as Critical / High / Medium / Low (see below), plus **Upload SBOM** and, for admins, per-build **Delete** |

Any historical build opens its own page with that build's component list and
provenance - commit, branch, image, Syft version, and the SBOM SHA-256, so a
downloaded SBOM can be verified against what was uploaded. "Compare with previous"
opens a diff of any two builds, with the pair in the URL.

**Vulnerabilities per build.** Each row of the Scan history tab shows the build's own
dependencies (*Application vulns*) and its base image (*Image vulns*) separately, each as
Critical / High / Medium / Low. A replaced build shows two lines: **Today**, counted
against the current vulnerability database and moving with every update, and
**Replaced**, the count saved at the moment a newer build became current and never
changed afterwards. Together they separate "this build got worse because new CVEs were
published" from "it was already this bad when it shipped". Builds replaced before
this was recorded show `Replaced: -`; deleting the current build makes the one before it
current again and clears its replaced figure.

**Upload SBOM** on the Scan history tab takes a CycloneDX file and processes it
exactly as a pipeline's - it becomes the project's current build. The dialog
says so before you submit, because that is the consequence someone needs to know
about rather than discover. Rows uploaded this way carry a `manual` badge whose
tooltip names the uploader, and the build page shows *Uploaded by* where a CI scan
shows its ingest token, along with the reason given. CI scans are not badged: the
overwhelming default labelled on every row is noise, but a hand-uploaded build
that looked identical to a pipeline's would misrepresent where the data came from.

**Delete** appears on each history row for administrators, and on a build's own
page. It is admin-only while upload is open to every signed-in user, and the
asymmetry is deliberate: upload is append-only - a wrong SBOM is corrected by
uploading the right one, with the wrong one still visible and attributed - whereas
deletion destroys a record that diffs, the *No longer used* view and past reports
point at, and nothing brings it back.

Deleting the **current build is allowed**, and is the case the feature mostly
exists for: an SBOM uploaded against the wrong project becomes its current
state immediately, and the fix has to be able to reach it. The build before it is
promoted, and the project's component list, findings and its contribution to
every dashboard and analytics figure revert with it. The confirmation says which
of those is about to happen - it reads differently for a current build, an older
one, and a project's only build - because the history table cannot show it.
Full contract in
[`POST /api/v1/projects/:id/environments/:environment/scans`](#post-apiv1projectsidenvironmentsenvironmentscans).

*Latest build changes* folds a version bump into a single `changed` row rather
than reporting it as one removal plus one addition. On a typical build almost
every difference is an upgrade, and without that folding the genuine adds and
drops are buried. Where the pairing is ambiguous - two versions added, one removed
- the rows stay unpaired rather than being matched arbitrarily.

**Package search** answers the cross-project question, package first. Each
row is one package (its name within an ecosystem, once per environment - a total summed
across estates would mix them) with the projects that use it now, the projects
that dropped it, how many versions are in use, and - with scanning on - the distinct
advisories against the versions in current builds and how many of those projects
are affected. Accepted risks are left out, as everywhere else. Opening a row lists every
version with its own counts and every project that uses or used the package,
vulnerable or not, each linked to the build it was last seen in.

An upgrade is not a removal: a project that moved from 1.0 to 1.1 still uses the
package. The usage selector decides which packages are listed:

| Scope | Question it answers |
|---|---|
| Currently used | Which packages does some project ship today, in any version? |
| Previously used, not now | Which packages did some project *drop* entirely - and in which build was it last seen? |
| Both | Everything, with both counts on every row |

The second scope is why full scan history is retained. *Export every project*
still produces the flat project × version list for a spreadsheet.

All filter and pagination state lives in the URL, so a filtered view can be pasted
into a ticket and opens the same way for the next person.

### Admin panel

Visible only to admins, at `/admin`.

- **Projects** - register one before its first scan so CI lands on a confirmed
  record with its attributes already set, edit name / status / attributes, or
  delete. Deleting destroys the scan history; *inactive* exists so "we don't build
  this any more" does not require that.
- **Awaiting confirmation** - the triage queue for projects the ingest endpoint
  auto-created because `app_name` matched nothing. Four resolutions: confirm,
  merge once, merge and record a permanent alias, or delete. *Merge always* is the
  one that fixes the cause rather than the occurrence: the alias redirects every
  future build posting that name.
- **Access** - everything that decides who sees which project, as four sub-tabs:
  - **Users** - create accounts, record first and last names, change roles,
    deactivate, delete, and reset passwords. The last active admin cannot be demoted,
    deactivated or deleted, and an admin cannot do any of those to their own account.
    The *No access yet* filter lists accounts that can sign in but reach nothing -
    typically the ones single sign-on just created.
  - **Tribes** - groups of squads, with projects of their own; see [Tribes](#tribes).
  - **Squads** - teams of people granted groups and projects together, searchable
    by name; see [Squads](#squads).
  - **Groups** - named sets of projects in one environment.

  The old `/admin/users`, `/admin/squads` and `/admin/groups` addresses redirect here.
- **Attributes** - add, edit, hide, or delete the attribute definitions, and mark any
  of them **Required**. Deleting one that projects still carry values for is
  refused with the count, and offers to purge those values as a separate, deliberate
  step. *Tribe* and *Squad* are linked to Access and cannot be deleted; see
  [Squad and tribe attributes](#squad-and-tribe-attributes).
- **CI tokens** - mint, revoke and delete ingest tokens. Revoking keeps the row (and
  its name); deleting removes it so the name can be reused. Scans record the token's
  name as text, so their provenance survives the deletion. Personal API tokens on the
  *API* page can be deleted the same way. Environment-configured tokens are
  listed too, marked as such, because listing only database rows would report "no
  tokens" on a deployment where CI is authenticating perfectly well.
- **Scanners** - vulnerability scanning and malicious-package detection, as two
  sub-tabs. The old `/admin/vulnerabilities` and `/admin/malicious` addresses redirect.
- **Monthly report** - generate the management report, switch scheduled sending on
  or off, and see the history of what was sent and whether it arrived. See
  [The monthly management report](#the-monthly-management-report).
- **Configuration** - every value set once and forgotten: the staleness threshold,
  how often to check for a vulnerability database, and the mail relay, recipients
  and email template for the monthly report. See
  [The Configuration tab](#the-configuration-tab).
- **Audit log** - every administrative write, kept indefinitely. This exists mainly
  for merges: a merge moves scan history between projects and then deletes the
  source, so without it "why does this app have someone else's builds" is
  unanswerable.

### The Configuration tab

**Administration → Configuration** gathers the values an administrator sets during setup
and rarely touches again: the staleness threshold, the vulnerability database check
interval, and the monthly report's relay, recipients, schedule and email template. Each
section saves to its own endpoint with its own button - one button spanning three would
produce partial failures with no way to report which half succeeded.

Master on/off switches deliberately stay where the evidence for flipping them is.
Vulnerability scanning is enabled on its own tab, beside the scanner status and database
age that make the decision meaningful; scheduled report delivery is switched on beside the
history that shows whether delivery works. Each of those tabs shows its current setting
read-only and links here to change it.

The older single-field `/admin/settings` page is now this tab, and that URL redirects.

### Accounts and passwords

User "emails" are **login identifiers, not mailboxes**. Nothing is ever sent to an
account's address - no invites, no notifications, no reset links - so `admin@localhost`
is a perfectly valid account.

The one thing the platform mails is the monthly report, and it goes to an explicitly
configured recipient list that has nothing to do with account addresses. A deployment
that never configures it never opens an SMTP connection at all.

That makes password recovery entirely admin-driven:

1. An admin creates the account, or resets an existing one, in the admin panel.
2. The password is generated (or typed) and shown **once**. Only its argon2 hash
   is stored; it cannot be retrieved again. If it is lost, reset again.
3. The account is flagged `must_change_password`. The user can sign in and read
   their own identity, but every other route returns
   `403 password_change_required` until they choose their own password.

Step 3 is enforced server-side, not just by the client redirect: an admin-issued
password has by construction been seen by someone other than its owner, often via
a chat message. Re-entering the issued password as the "new" one is rejected for
the same reason. Resetting a password also revokes every live session for that
account immediately - which is why sessions are Postgres-backed rather than JWTs.

### Accounts created by single sign-on

With **Create an account the first time somebody signs in** ticked on the
Authentication tab (the default), a person your identity provider authenticates who
has no account here gets one on the spot: a read-only `user`, narrowed to nothing, in
no environment. They can sign in and are told they have no access yet; nothing is
visible until an admin grants projects or adds them to a squad. First and last
name come from the `given_name`/`family_name` claims, or are split from `name` when
the provider sends only that (Entra's default), and are filled only while empty, so a
correction typed by an admin is never overwritten. The creation is audited as
`user.provision` with no actor.

An optional domain list limits which addresses get an account; anything outside it,
or a token with no address, goes to the access-request queue as before. An address
already held by a *password* account is refused (`local_account`) rather than taken
over - converting it is an admin decision. With the box unticked, the old
pre-provisioning behaviour applies unchanged.

### Squads

A squad is a team of people with a name, an optional team email and a set of granted
groups and projects. Every member reaches what the squad is granted **in addition
to** their own grants, and the environments those projects live in come along
with them - a squad owning one production service opens that service, not the rest of
production. Adding or removing a member is the whole change; no project has to be
re-ticked. Group grants follow the group, so a project added to it later is
visible to every member.

Squads are managed under **Admin → People & access → Squads**, or from the person's side in
their *Edit Access* dialog, whose preview names the squad (and tribe) each project
is reached through. The team email is stored for reporting about the squad's
projects; nothing is sent to it yet. A squad can sit under several tribes; the
*Every squad must belong to a tribe* switch on the Squads tab (off by default) makes
choosing at least one mandatory when a squad is created or its tribes are edited.

On **Admin → People & access → Users** an account's squads take at most one line: the first two
alphabetically, then a **+N more** badge that opens the full list (searchable from ten
squads up). The **Squad** filter beside the role and access filters lists the members of
one squad, or the accounts on no squad at all (`GET /admin/users?squad=<id>|none`).

In *Edit Access*, squads are picked from a searchable list rather than a block of
checkboxes. The search matches squad **and tribe** names, so "commerce" lists every squad
in that tribe. Each row shows the squad's tribes, how many projects it reaches and
how many members it has. The current squads sit above the list as chips with a remove
button, so they stay visible while the list is filtered. **Selected only** and
**Select shown** cover the bulk cases.

### Tribes

Tribe → squad → user. A tribe has a name, an optional email and description, the
squads under it, and projects assigned to it directly. It has no members of its own:
its people are the members of its squads. Every member of every squad in a tribe sees
the tribe's projects, on top of what their own squads reach, and the environments
those projects live in come along exactly as they do for a squad grant. Managed under
**Admin → People & access → Tribes**.

### Squad and tribe attributes

A project's **Squad** and **Tribe** attributes are the squads and tribes it is assigned
to directly, kept in step with those assignments in both directions:

- Granting a squad a project (Squads → *Members & access*), or assigning a project to
  a tribe, writes the name into the project's attribute. Removing the grant, renaming
  the squad or tribe, or deleting it updates every attribute that named it.
- Typing names into the attribute - on the edit form, through the API, or with
  `scripts/set_project_attribute.py` - assigns the project to exactly those squads or
  tribes, comma-separated (`payments, storefront`). A name that does not exist is
  refused (`400`, naming each unknown one); the edit form flags it and offers
  **Create squad** / **Create tribe** with the name filled in.
- Only direct assignments are listed. A squad that reaches a project through a group
  grant still has access but does not appear in the attribute.

Filtering the Projects list by squad or tribe matches on the assignments, so a
project on two squads appears under both. On upgrade, migration `0023` turns every
value already in a `squad` (or `tribe`) attribute into a squad (or tribe) with no
members and assigns the project to it - nobody gains access from that until members
are added. Names differing only in case become one squad, spelled the way most
projects spelled it. Squad and tribe names cannot contain commas.

### Required attributes

Any attribute can be marked **Required** on the Attributes tab. A required attribute
must have a value when an administrator creates or confirms a project, and cannot be
cleared on an edit; the forms say which ones are missing before saving. CI uploads are
never refused over one - losing a build's SBOM over a missing label would lose the one
thing that cannot be recovered later.

---

## Vulnerability scanning

Built in, backed by [Grype](https://github.com/anchore/grype), and **off by default**.
Enable it under **Admin → Scanning → Vulnerabilities**; the update interval is under
**Admin → Configuration**.

Grype ships inside the container image (`COPY --from=anchore/grype:v0.115.0`), pinned so
findings are reproducible - results shift between releases, and the database schema is
tied to the binary version. On a native install, `npm run grype:install` fetches the same
pinned build into `var/bin/` after verifying its SHA-256 against a checksum committed in
the script. Binaries already on `PATH` are used as-is.

The **vulnerability database is not in the image.** It is ~141 MB compressed, expands to
~1.9 GB, and Anchore rebuilds it about daily, so a baked copy would arrive stale and
triple the image size. It lives on a volume and is fetched at runtime when an
administrator asks for it. A fresh `docker compose up` downloads nothing.

### Several scanners, one set of findings

Every package is matched against **Grype, Trivy and OSV.dev**, and their findings are
merged. **JFrog Xray** can be added from the same screen, and is off until an administrator
ticks it. The switches are under **Admin → Scanning → Vulnerabilities**.

No single database is complete. CVE-2026-47892 against spring-webflux 6.2.0 shows why:

- **Grype** reported it with no fix. That is not a gap in Grype. GitHub's advisory records
  the 6.2 line as "last affected 6.2.19" because the 6.2.20 fix is an *Enterprise
  support only* Spring release that never reached Maven Central.
- **Trivy and OSV** both report the open-source fix on the next release line, **7.0.9**.
- The merged finding says "fixed in 7.0.9 · newer release line", and its hover text shows
  what each scanner said.

How it works:

- **One finding per flaw.** Findings on the same package are the same finding when they
  share a name: Grype's GHSA with a CVE alias, Trivy's CVE with the GHSA as a vendor id,
  OSV's GHSA or distro id with the CVE upstream. A CVE links findings only when it is the
  one CVE a finding is about, so a Debian bulletin that covers eight CVEs cannot chain eight
  findings into one. Two ids from the *same* scanner stay two findings, except when Grype
  reports one flaw under both its CVE and its GitHub advisory: those merge when that
  advisory is the only one for the CVE on the package and neither names another CVE.
- **Stable ids.** The merged finding keeps an id whose risk was accepted, else the id the
  platform already stores for it, so accepted risks, history and links carry over. Otherwise it takes Grype's id, then a GHSA,
  then a CVE.
- **What it says.** Severity is the highest any scanner gave. Fix versions are every fix any
  of them named that is newer than the installed version, lowest first. Descriptions,
  aliases, CWEs and references are combined. `component_vulnerability.found_by` records
  which scanners reported it, and `source_details` records what each one said: its own
  id, severity, fix state and versions, and the version range it matched.
- **"No fix yet", "fix unknown" and "won't fix" are three different answers** and are shown
  as such. They used to render identically.
- **Run the ones that work.** A scanner that is switched on but cannot run (binary missing,
  database not downloaded, address not yet allowed through the firewall) is left out of
  the sweep, and the admin screen says why. The sweep's watermark is the moment the set of
  usable scanners or any of their databases last changed, so a database update, a scanner
  switched on or off, or one that comes back all re-queue the estate. A scanner that fails
  mid-match sits out for 30 minutes rather than blocking everything.
- **Everything matches locally.** Each scanner downloads its database through the service's
  proxy settings and matches offline. Nothing about the estate leaves the network except,
  for OSV, the names of the ecosystems in use. Firewall openings needed:

| Scanner | Downloads from | Volume |
|---|---|---|
| Grype | `grype.anchore.io` | `/data/grype-db`, ~4 GB |
| Trivy | `mirror.gcr.io` (an OCI registry; set `TRIVY_DB_REPOSITORY` to use an internal mirror) | `/data/trivy-db`, ~2 GB |
| OSV.dev | `osv-vulnerabilities.storage.googleapis.com` (one archive per ecosystem; not the malicious-package feed's address, which is GitHub) | `/data/osv-db`, ~1 GB |
| JFrog Xray | your Xray server | none |

Two measured exclusions keep the merged set fast and honest:

- **Ubuntu is not sent to OSV** (`OSV_SKIP_DISTROS`). OSV's Ubuntu archive is about 800 MB,
  and osv-scanner took 291 seconds just to load it for a single package, so every batch
  holding one Ubuntu package timed out. The data is Canonical's own security notices, which
  Grype and Trivy both read directly, so Ubuntu packages are still covered twice. With it
  skipped, all three scanners assess this estate's 1,692 packages in about 100 seconds.
- **Kernel header packages** (`linux-libc-dev`, `linux-headers-*`, `kernel-headers`) are not
  sent to Trivy or OSV. Grype already ignores them by default: their source package is the
  kernel, so every kernel CVE matches them, but a container runs on its host's kernel. On
  this estate they were 1,601 of the 1,734 findings Trivy reported that Grype did not. The
  other 133 are real coverage Grype lacked.

Trivy has two quirks the adapter handles. It refuses an SBOM that mixes OS package types,
and it matches Debian packages only by their *source* package. So each batch is split per
distribution, and the source name is taken from Syft's `upstream` purl qualifier. OSV
matches Debian by source package too.

Trivy (`aquasec/trivy:0.76.1`) and osv-scanner (2.7.0, SHA-256-checked) ship in the API
image beside Grype. On a native install, `npm run scanners:install` fetches both into
`var/bin/`, checksum-verified. **Import from file** accepts Grype's `.tar.zst` or Trivy's
`db.tar.gz`. OSV's databases can only be downloaded.

### How findings are stored, and why it matters

Findings are keyed on the **component**, not the scan - `component_vulnerability` joins a
package version to an advisory. Three things follow:

- **Re-evaluating the whole estate after a database update is one pass over distinct
  packages.** Measured: 50,000 components in ~1m41s, against ~9s *per project* if each
  build were scanned separately. That is what makes "rescan everything when the database
  changes" cheap enough to do on every update.
- **Every retained build is re-evaluated for free.** Opening a release from six months ago
  shows what is known *today*, so a CVE published this morning immediately lists the
  projects that have been shipping the affected version for months.
- **Unconfirmed projects are covered with no special handling.** An SBOM whose
  `app_name` matched nothing still auto-creates a `pending_confirmation` project, its
  components are matched like any others, and its vulnerabilities are visible immediately.

There is no job queue. The work list is derived from two columns:

```sql
WHERE vuln_scanned_at IS NULL
   OR vuln_db_built_at IS NULL
   OR vuln_db_built_at < <installed database build>
```

Installing a database moves the build timestamp, which makes every package pending again.
The same expression covers a newly ingested package, the first time scanning is enabled, a
new database, and a sweep killed halfway - so a restart needs no recovery logic, because
there was never a queue to lose.

### Application dependencies vs base image

Every count is reported in two groups. Measured on a realistic container SBOM: **2,845
findings, 2,817 of them (99%) from base-image OS packages.**

The dashboards show a combined total *and* the split, with the split given the visual
weight - the combined figure is the one that gets quoted in a meeting, and on a typical
estate it is mostly a statement about base-image age. **No ranking is ever computed on the
combined figure**: **Vulnerable Projects** ranks on application dependencies (or on
base image alone, if the filter excludes dependencies), because ranking on the sum would
order projects by base-image age and bury the handful of findings a team actually chose
and can act on. Each row shows both halves in one column - `38 / 28` - so the pair reads as
a pair rather than as two numbers to add up.

### Where a package actually is

Every finding - a CVE or a malicious package - carries the paths where the package was found
in that build, and a label saying whether it belongs to the application or to the image
underneath it.

The data was already arriving and being thrown away. Syft records locations in the CycloneDX
`properties` array as `syft:location:N:path` and `syft:location:N:layerID`; the parser read
those properties only for the package type and discarded the rest. Nothing about how anyone
scans had to change.

**Paths live on the scan, not on the package.** `component` is a global, content-addressed
row shared by every project that ships that exact package - one `lodash@4.17.21` row
that a hundred scans point at - and the path is different in each of them. So the columns
hang off `scan_component`, the per-scan join row.

**OS packages deliberately store no path.** For `apk`, `deb` and `rpm`, the location Syft
records is the *package manager's database*, not the package:

```
apk   /lib/apk/db/installed          identical for all 18 apk packages in an image
deb   /var/lib/dpkg/info/<pkg>.list  185 of these in python:3.12-slim
deb   /var/lib/dpkg/status           87 more
```

One deb package carried 81 such locations, none of which tell you where its files are.
Showing them would send the reader to the wrong file, so they are dropped and the finding is
labelled *Base image (OS package)* instead. That also removes nearly all the storage cost,
since OS packages are the overwhelming majority of components in a container image.

#### The four origins

| Origin | How it is decided |
|---|---|
| **Base image (OS package)** | The ecosystem is a distro package manager. Certain, not inferred. |
| **Image** | The path is under a system prefix - `/usr/lib`, `/usr/local/lib`, `/opt`, … |
| **Application** | Anything else, including `/app` and `/usr/src/app`. |
| **Unknown** | No location was recorded. Never rendered as either of the two above. |

The middle two rest on a prefix list, which is the only heuristic in the feature. Two things
make it acceptable: the list is small and auditable, and **the label is never shown without
the path beside it** - a reader who sees *Image* above `/usr/src/app/node_modules/evil` can
see instantly that the label is wrong and the path is right.

Note what the list deliberately omits: a bare `/usr/` prefix. `/usr/src/app` is one of the
most common WORKDIRs there is, and folding it into "image" would misfile the application's
own dependencies in exactly the deployments most likely to be checking.

#### Why not image layers

The obvious rule - *a layer containing distro packages is the base image* - was measured
against real images and does not work:

```
node:20-alpine     layer A {npm: 203, binary: 1}    layer B {apk: 18, npm: 1}
python:3.12-slim   all three of its layers contain deb packages
```

On the first, the rule calls Node's 203 global npm packages "application" - but to anyone
whose Dockerfile says `FROM node:20-alpine`, those are base image. On the second it has no
discriminating power at all. The layer digest is still recorded, as ground truth to check
against when the derived label looks wrong.

#### Duplicates are merged, not dropped

Syft emits the same package twice when it finds it in two layers or via two catalogers, and
the parser collapses duplicates on identity hash. Those duplicate entries are precisely the
ones carrying a location the first entry did not have. Collapsing without merging discards
multi-location data on exactly the packages installed in more than one place - measured on
`node:20-alpine`, merging raised the maximum locations on a single package from 1 to 5.

Stored paths are capped at three per package per scan, with the true total kept alongside so
a truncated list reads "Showing 3 of 81" rather than implying it is complete.

#### Builds ingested before this existed

`scan.locations_extracted_at` records whether anyone has looked. That is what keeps "this
SBOM has no locations in it" distinct from "nobody has extracted this SBOM's locations yet" -
without it both would render as the same blank cell.

Older builds are recovered from the raw SBOMs already in the blob store, on the
**Configuration** tab under *Component locations*. It runs in batches and reports what is
left; each batch commits as it goes, so an interrupted run loses nothing. The card is not
shown at all once nothing is pending. A build whose raw SBOM has since been pruned is
reported as unreadable and left unmarked rather than being stamped as looked-at.

### One row per advisory

The estate advisory table on the vulnerabilities tab answers the other direction: not "how
bad is this project" but "how far does this CVE reach". One row per advisory, with the
packages it affects, the projects running them now, and the projects that dropped it.

The package cell is a **count that expands to the packages behind it**, and the reason it is
a count at all is that one advisory affects many packages - there is no single name to put in
the cell. The list travels on the row rather than being fetched when opened, which is a
correctness constraint rather than an optimisation: the app/base-image split is a shared SQL
predicate rather than a column, so a list fetched from the per-advisory endpoint could not be
narrowed to the same scope, and a scoped count of 3 above an unscoped list of 8 is a
contradiction the reader cannot resolve. One query, one WHERE clause, no disagreement
possible. Entries are keyed on name **and** version to match what the count counts - eight
vulnerable versions of `openssl` is one name and eight rows, and the difference is the whole
finding.

The project counts open the same way, and the two are not complements of each other.
A project shipping one affected version in an older build and a different affected
version in its current one appears under *both*, so the historical list means "has history
with this advisory" rather than "is clean now" - the second reading would turn a
still-vulnerable project into a resolved one. Note also that the historical count is
structurally zero in the default view, because restricting to current builds makes its own
filter unsatisfiable; tick **include historical** to populate it.

A count of zero renders as a plain number rather than an expandable one. A control that
opens onto an empty box is worse than the number it replaced.

A **top ten by blast radius** sits on the overview and analytics tabs. It defaults to
projects-reached descending, where the full table defaults to severity: a glance surface
answers "where are we most exposed", while a triage list must not bury a critical in one
project under a low-severity advisory in eight.

Both halves report the same figures, including fix availability and known-exploited counts.
That symmetry is why `scan_vuln_summary` carries `os_fixable` and `os_known_exploited`: "is
a rebuild going to fix this" is the first question a reader has when they select base image
as a scope, and it cannot be answered from a severity breakdown.

The split is by **ecosystem**, not by `component.kind`, and that distinction is subtle
enough to be worth stating: only the distro *marker* (`alpine 3.20`) is stored as
`kind = 'os'`. The ~1,500 individual `pkg:deb/debian/...` entries in a real Syft SBOM are
ordinary CycloneDX `library` components. Splitting on `kind` looks right on synthetic data
and silently files the entire base image under "application dependencies" on real data.
One definition lives in `modules/vulnerabilities/scope.ts` and every query uses it.

### Filtering the advisory list

**Vulnerabilities** has a filter panel over its one-row-per-advisory table:

| Group | Filters |
|---|---|
| Where it ships | project, squad, tribe, group (each several at once), owner |
| What it is | severity, package type, minimum CVSS, weakness (CWE), known exploited |
| Fix and risk | fix state (available / no fix / unknown / won't fix), minimum EPSS, scanners that found it, first seen between two dates |
| Also | CVE / GHSA / package search, package scope, current or also older builds, findings only one scanner reported, accepted risks |

Every filter narrows the rows the counts are taken from rather than hiding advisories
afterwards. An advisory in nine projects, filtered to squad Payments, shows the two
Payments projects and their packages. **Export table** downloads exactly that, with
the affected projects' squads and tribes as columns. CVSS and EPSS are sortable. The
filters live in the URL (`?squad=payments&cvssMin=7&fixState=fixed`), and the API takes
the same parameters on `GET /vulnerabilities`. Squads and tribes mean direct assignment,
as on the Projects list.

### What an advisory says

For a library package, Grype's primary record is usually a GitHub advisory, and its
`description` is only the advisory's title ("Spring Framework Header Predicate Bypass in
WebFlux Functional Endpoints"). The paragraph that explains the flaw and lists the affected
release lines arrives on the same match as a related NVD record. The parser now keeps both:
the longest text becomes `description`, and the shorter title becomes `summary`. It also
reads the CWE weakness ids, and takes CVSS, EPSS and reference links from the NVD record
when the primary record lacks them. Measured on spring-webflux 6.2.0, the NVD text was the
longer of the two for all fourteen advisories.

The advisory page shows the title, the full write-up, a plain-language reading of the CVSS
vector ("exploitable over the network, without any privileges…"), the EPSS probability and
percentile, the weakness class with its name, and the references grouped into advisories,
fixes and reports. Everything comes from data already in the database. Nothing is fetched
or generated. The findings table shows each advisory's title under its id, and the enriched
CycloneDX export carries the title as `description`, the full text as `detail` and the CWE
numbers as `cwes`.

Existing advisories pick up the fuller text the next time they are matched. Every database
update re-queues the estate, so that happens within a day without any backfill.

### Ingest stays fast

`POST /api/v1/scans` returns **201 as soon as the SBOM is stored**, exactly as before.
Matching happens in a background worker and findings appear seconds later. Synchronous
matching would put Grype's runtime on every build (~9s for a 3,000-package image) and would
force an impossible choice when Grype fails: fail a build whose SBOM stored perfectly, or
return 201 while silently recording no vulnerabilities.

Two settings are forced on every Grype invocation. `GRYPE_DB_AUTO_UPDATE=false` because
Grype otherwise downloads a database mid-scan - measured at **96s versus 1.8s** for the
same match - which on the ingest path would stall a CI request and on an air-gapped host
would fail it. `GRYPE_DB_VALIDATE_AGE=false` because Grype refuses to match against a
database older than five days, and a stale database still produces useful findings; the
age is reported prominently instead.

### Database updates

Automatic on a schedule (**default 3 hours**, editable in the panel, bounded 30 minutes to
7 days) and on demand with **Update now**. Both check the listing URL first, so an offline
deployment gets a precise answer:

```
No internet connection to https://grype.anchore.io/databases/v6/latest.json
```

That is reported as a **state, not a failure**: HTTP 200 with `outcome: "unreachable"`, the
previously installed database untouched, and nothing else in the platform affected.
Ingestion, search, the dashboards and the report all continue exactly as normal. A
permanently offline server does not log an error every three hours - the staleness warning
in the panel is the signal.

An update and a sweep are **mutually exclusive**, and the exclusion runs in both
directions. Installing a database means deleting the old file, and a sweep holds that file
open through the grype process it spawns. On Windows the unlink then fails - and it fails
*after* grype has removed `import.json`, so a working installation is left
present-but-invalid by an update that never landed. POSIX unlink-while-open hides the
symptom, but a sweep matching against a file being swapped underneath it would attribute
its findings to the wrong database build, so both orderings are refused everywhere:
`outcome: "busy"`, nothing written to the history table, and the scheduler retries on its
next tick. See `packages/api/test/unit/vuln-db-exclusion.test.ts`.

Installing by hand, for a host with no route to the listing at all: fetch
`latest.json`, take its **`path`** field - a filename, not a link - prepend the base URL,
and upload the `.tar.zst` under **Admin → Scanning → Vulnerabilities**. The upload ceiling is
`GRYPE_DB_MAX_UPLOAD_BYTES` (1 GiB), deliberately separate from `INGEST_MAX_SBOM_BYTES`:
they differ by more than an order of magnitude, and sharing one limit meant tightening the
ingest limit silently broke the only install path an air-gapped deployment has.

Anchore rebuilds roughly daily, so a 3-hour check is a small listing request that usually
transfers nothing, not eight 141 MB downloads a day.

For an air-gapped machine, **Import from file** takes the `.tar.zst` archive through
`grype db import`, with no network involved.

### What the admin panel shows

Scanner and database are reported **separately**, because they fail independently and need
different fixes. When the binary is missing, every resolution rule that was tried is listed
with the reason it failed - "not found" alone tells nobody where to put it.

There is deliberately **no field for the binary path.** A web form that sets an executable
the server then runs is a remote-code-execution primitive, and this project is meant to be
published; a default-on field like that becomes every deployer's vulnerability. The path is
`GRYPE_PATH` in the environment, where changing it needs deployment access.

### Accepted risks

An admin can accept a finding as a risk, with a required reason, scoped to one package
version, one project, or the whole estate. Accepted findings are **excluded from every
count and ranking but never deleted** - a dashboard that only grows is one people stop
reading, and a silently dropped finding is one nobody can audit later. They stay listed
under Accepted risks with who accepted them and why.

### Fix recommendations

Each finding carries its own *fixed in*, so a package with five advisories offers five
versions. The **Recommendations** view on a project's Vulnerabilities tab turns
those into one target per package (grouped by ecosystem and name, across every version
the build ships):

1. **Minimum** - for each advisory, the lowest fix above the installed version; the
   target is the highest of those, and never below a version already shipped. Three
   advisories fixed in 1.2, 2.3 and 1.8 give *at least 2.3*.
2. **Checked** - that version is put to the scanner as if it were a package (its purl
   with the version substituted, qualifiers such as `distro=` kept). If it is itself
   affected and a later fix exists, the next version is checked, up to five rounds. The
   row then reads *2.8 - no known vulnerabilities*, with *not 2.3 - it is affected too*
   beneath it, and **Why** shows the chain.

Statuses: *no known vulnerabilities*, *N unfixed remain* (the best version still carries
advisories with no fix), *not checked*, and *no fix published*. Packages with no fix are
hidden behind a toggle, since on a base image they are usually most of the list. The
scope filter (show all / application dependencies / base image) is shared with the
Findings view, and accepted risks are excluded as everywhere else.

The table is drawn first from stored findings, then the checked answer replaces it.
Checks are cached in `fix_candidate_check`, keyed on the purl and the database
watermark, so a new database re-checks and an unchanged one answers instantly. The first
check of a large base image costs a scanner run per round (about 45 s for 76 Debian
packages here); at most 400 packages are checked per request. A check holds the database
open, so a database replacement waits for it, exactly as for a sweep.

Version ordering is a cross-ecosystem heuristic (numeric runs, pre-release words, Debian
`~` and epochs); the scanner check is what catches its mistakes. These are
recommendations about vulnerabilities, not about compatibility.

### Disabled means "not assessed", never "zero"

The one invariant worth stating on its own. With scanning off:

- Read endpoints answer **409 `vuln_scanning_disabled`**, not an empty list.
- `analytics/report` and `dashboard/vulnerabilities` return `vulnerabilities: null`, not a
  zero-filled object.
- The nav item, the project tab and the dashboard cards are **absent**.
- The PDF prints "Not assessed … the absence of findings below is not a clean result -
  nothing was checked", and its methodology note tracks the flag.

An empty findings list means the packages were checked and are clean. Rendering an
unassessed estate the same way would be the most damaging thing this feature could do, so
the two are distinguished at the status-code level and the client has to handle it
explicitly rather than being able to fall into a plausible-looking zero.

The same rule applies to the dashboard filter, one level down. A scope the filter excluded
comes back as `null` rather than as zeros, the base-image exposure section is dropped rather
than rendered empty, and the panel says *"nothing here was counted, so this is not a
statement that there are none"*. Nullable types are what enforce it: a consumer cannot read
`app.counts.critical` without first deciding what to do when `app` is absent.

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `GRYPE_PATH` | unset | Explicit binary path. Highest-priority resolution rule. |
| `GRYPE_DB_CACHE_DIR` | `./var/grype-db` | Where the ~1.9 GB database lives. **Must be a volume in a container.** |
| `GRYPE_DB_UPDATE_URL` | `https://grype.anchore.io/databases` | Point at an internal mirror to keep traffic inside the network. |
| `GRYPE_DB_CA_CERT` | unset | CA for a mirror behind a TLS-inspecting proxy. |
| `GRYPE_BATCH_SIZE` | `5000` | Packages per Grype invocation. Bounds memory and gives the sweep resume points. |
| `GRYPE_SCAN_TIMEOUT_MS` | `600000` | Per-batch match timeout. |
| `GRYPE_DB_UPDATE_TIMEOUT_MS` | `1800000` | Download timeout - 141 MB on a slow link. |
| `GRYPE_REACHABILITY_TIMEOUT_MS` | `8000` | Listing probe. Short: it only answers "is there a route". |
| `TRIVY_PATH` | unset | Explicit Trivy binary path; otherwise `var/bin`, then `PATH`. |
| `TRIVY_CACHE_DIR` | `./var/trivy-db` | Trivy's ~1.7 GB database. **A volume in a container.** |
| `TRIVY_DB_REPOSITORY` | `mirror.gcr.io/aquasec/trivy-db:2` | Where Trivy pulls its database. Point at an internal registry mirror if needed. |
| `OSV_SCANNER_PATH` | unset | Explicit osv-scanner binary path. |
| `OSV_DB_DIR` | `./var/osv-db` | The per-ecosystem OSV archives. **A volume in a container.** |
| `OSV_SKIP_DISTROS` | `ubuntu` | Distributions not sent to OSV (or downloaded for it). See below. |

The timeouts and the CA directory (`GRYPE_DB_CA_DIR`) apply to all three local scanners.

Whether scanning is **on**, and the check interval, are not here - they are admin-editable
rows in `setting`, because they are runtime decisions rather than deployment ones.

Plan **~4 GB** for the database volume: 1.9 GB installed, plus the archive and its
expansion during a replacement.

---

## Malicious packages

A different problem from vulnerabilities, and treated as one throughout. A CVE is a flaw in a
package you chose deliberately, fixed by upgrading. A malicious package **is** the attack:

| | CVE | Malicious package |
|---|---|---|
| What is wrong | A legitimate package has a flaw | The package exists to attack you |
| Fix | Upgrade | Remove it, **then rotate every credential the installing machine could read** |
| Severity | CVSS 0-10 | Binary. There is no medium malware |
| When the harm happens | When the vulnerable path runs | **At install time**, before anyone looked |

That last row drives everything else. `npm install` runs `postinstall`; `pip install` runs
`setup.py`. The payload executed on developer laptops and CI runners before the package was ever
reported, so removing it does not undo the damage - the credentials on those machines are gone.

### Current *and* historical, always

Registries delete malicious packages once they are found; npm replaces them with a stub literally
described as a "security holding package". So the registry no longer proves you ever had it, and
neither does a lockfile whose version has moved on. **The retained scan history is the only
surviving record**, and this feature is built around that.

Every finding therefore carries two counts that are never collapsed:

- **In current builds** - what can be removed today by rebuilding.
- **Ever shipped** - every project that has ever contained it, in any retained build. This
  number does not fall when the package is removed, because the payload already ran. It is the set
  of pipelines whose secrets must be rotated.

A finding with **0 current and 4 ever** is not a clean result. It is four pipelines that nobody has
cleaned up, and a tool reporting only current builds would call that estate healthy.

### The feed

[OpenSSF `malicious-packages`](https://github.com/ossf/malicious-packages) - Apache-2.0, no account
and no API key, pooled from GitHub, Amazon Inspector, Checkmarx, Datadog and others in OSV format.
Roughly **236,000 reports**, overwhelmingly npm and PyPI, in a single ~41 MB archive.

Chosen over querying OSV.dev per package (one request per component, unusable at estate scale) and
over OSV's bulk archives, whose npm bundle is 220 MB because it carries every advisory rather than
only the malicious ones.

Matching needs no scanner binary and no multi-gigabyte database - it is a name lookup and a version
test - so it refreshes every 6 hours by default and re-checks the whole component set in seconds.
That speed is the point: a malicious release is usually pulled from its registry within a day, so a
check that waited for a nightly scan would frequently be looking after the fact.

Reports specify versions three ways, and all three are matched exactly:

| Shape | Share of feed | Meaning |
|---|---|---|
| Every version | 89.7% | A typosquat or dependency-confusion stub. The **name** is the signal |
| Explicit versions | 13.6% | A real package whose maintainer account was compromised. Only those releases |
| Version range | 0.7% | Compared; when versions cannot be ordered the match is **reported**, not dropped |

Withdrawn reports stop producing findings immediately - roughly 350 are retracted at any time - but
the row is retained, because somebody may already have acted on it.

### Acknowledging a finding

Findings are never hidden. An admin records a decision - *investigating*, *remediated*, *not
affected*, *false positive* - with a **mandatory note**, and the finding stays on the list carrying
that label. There is deliberately no "accept the risk": that is a reasonable thing to say about a
medium CVE in a library nobody calls, and not about a package whose purpose is to exfiltrate
credentials.

### Alerts

Off by default. When enabled, an email goes to a configured list as soon as a finding appears, once
per package per project - a package reaching a *second* project is news; the same pair
re-detected every sweep is not. It reuses the SMTP relay configured for the monthly report, with its
own recipient list, because the people who want a management summary monthly are rarely the people
who should be interrupted for this.

### What this is not

**Not heuristic.** There is no install-script analysis, obfuscation scoring or typosquat
edit-distance. One false "this looks malicious" against an internal package would destroy trust in
the whole feature, and the tuning never ends. Everything here is a named report from a public
database, with its reporters and a link to the original, so a claim can be checked before anyone
starts revoking keys.

**Not proof of safety.** These feeds are reactive. A package published in the last few hours may not
be reported yet, so an empty result renders as *"no known malicious packages, as of ‹feed date›"* -
never as a clean bill of health.

**Not a build gate.** Ingest never rejects a scan because of what is in it.

---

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
- Named rows in `ingest_token`, created through the admin API, individually
  revocable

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
export SBOM_INGEST_TOKEN=<from Admin -> Ingest tokens>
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

All under `/api/v1`, authenticated with the session cookie. Read routes need any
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

Access is given by project and covers every environment it runs in, so there is no longer a
per-user list of environments.

| Route | Purpose |
|---|---|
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
| `POST /components/bulk-search` | Search a pasted package list; returns a verdict per line and a saved-list id |
| `GET /components/bulk-search/:id` | Re-run a saved list, with its original text |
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

### Admin

| Route | Purpose |
|---|---|
| `POST/PATCH/DELETE /admin/projects/:id/environments/:environment` (register: `POST /admin/environments/:environment/projects`) | Register, edit, delete |
| `POST /admin/projects/:id/environments/:environment/confirm` | Resolve a pending project |
| `POST /admin/projects/:id/environments/:environment/merge` | Merge into another, optionally aliasing |
| `POST/DELETE /admin/projects/:id/environments/:environment/aliases` | Manage CI name aliases |
| `DELETE /admin/scans/:id` | Remove one build from a project's history |
| `GET/PATCH /admin/malicious/settings` | Enable detection, interval, feed URL, alert recipients |
| `POST /admin/malicious/update` | Fetch the feed now. 200 with `unreachable` when offline |
| `GET /admin/malicious/history` | Feed refresh attempts, successful or not |
| `POST/DELETE /admin/malicious/acknowledgements[/:id]` | Record or withdraw a decision |
| `GET/POST/PATCH/DELETE /admin/users[/:id]` | Account management |
| `POST /admin/users/:id/reset-password` | Issue a new password, returned once |
| `POST/PATCH/DELETE /admin/attribute-definitions[/:id]` | Attribute schema |
| `GET/POST/DELETE /admin/ingest-tokens[/:id]` | CI credentials. DELETE revokes; `?permanent=true` deletes and frees the name |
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
| `GET /admin/vuln/history` | Every update attempt, including the ones with no route to the internet |
| `GET/POST/DELETE /admin/vuln/suppressions[/:id]` | Accepted risks |
| `GET /admin/audit-log` | Administrative history |

---

## Design decisions worth knowing

**Attributes are JSONB, not columns.** `project_instance.attributes` holds squad /
owner / severity, described by rows in `attribute_definition`. Adding a fourth
attribute is an admin action, not a migration. GIN-indexed for filtering. The two
linked ones, `squad` and `tribe`, are a projection of `squad_project` and
`tribe_project`, rewritten whenever those change; the tables are the authority.

**Vulnerability findings are keyed on the package, not the build.** The consequence
worth knowing: re-evaluating the whole estate after a database update is one pass over
distinct components (~1m41s for 50,000) instead of one Grype run per project (~9s
each), and every historical build is re-evaluated for free. The trade is that a scan does
not carry a frozen record of what was known on its own scan date - `scan_vuln_summary`
keeps per-scan severity counts for that, which also serve as the pre-aggregation the
rankings read so they touch one row per project rather than millions of
`scan_component` rows.

**Manual upload and CI ingest are one code path, not two.** `ingest()` and
`ingestManual()` are thin wrappers over a private `store()` that does the parsing,
blob write, component linking and current-build pointer update. The alternative -
a second write path for the UI - is how a platform ends up with hand-uploaded
scans that are missing from search or that never became the current build, and
those failures look fine on the page that created them and are invisible
everywhere they matter. What differs between the two is pushed to the edges:
`IngestTarget` decides whether the project is resolved from a name or looked
up by id, and `Provenance` carries the token name or the uploader.

**A failed statement aborts the whole Postgres transaction, so catching a unique
violation and recovering inside it does not work.** `resolveProject` used to
insert the auto-created project, catch `23505` when a concurrent build won the
race, and re-read the winner's row. The recovering SELECT died with `25P02`
("current transaction is aborted") and the loser got a 500 - reproducibly, 9 times
in 10. `ON CONFLICT DO NOTHING` never raises, so the transaction stays usable. This
is the shape to reach for anywhere a write races on a unique index; a `SAVEPOINT`
is the other option, but it is more moving parts for the same outcome. Pinned by a
smoke assertion that fires both requests with `curl --parallel`.

`scan.source` is stored explicitly rather than inferred from
`uploaded_by_user_id IS NOT NULL`. The uploader reference is `ON DELETE SET NULL`,
so deleting an account would otherwise silently reclassify their uploads as CI
scans - and the whole point of the column is that a hand-uploaded build can always
be identified as one.

**Report output is generated server-side, from one payload.** `pdfkit` for the
analytics PDF and `exceljs` for the package-list workbook, rather than
HTML-to-PDF through a headless browser: the API image stays free of a 300 MB
Chromium, and both endpoints are plain curl-able GETs a scheduled job can archive.
Both render from the same service call the screen uses, because a printed
artifact and a UI that disagree about a figure is the failure that destroys trust
in a reporting tool.

`exceljs` pulls in `uuid@8`, which `npm audit` flags (moderate) for a missing
buffer bounds check in v3/v5/v6 when the caller supplies a `buf`. Not reachable
here: exceljs imports only `v4` and calls it with no arguments, in one file that
generates conditional-formatting ids.

**Sessions, not JWT.** An admin deactivating a user has to take effect on the next
request, which means a revocation lookup per request regardless - at which point a
JWT's only remaining advantage is gone, and it brings refresh-token complexity
with it. Cookie values are stored as SHA-256 hashes.

**Auth is behind an interface.** `AuthProvider` (`modules/auth/provider.ts`) has
three capability flags - `canProvisionOnLogin`, `supportsPasswordReset`,
`supportsPasswordChange` - that correspond exactly to how LDAP differs from local
passwords. Adding LDAP means writing one class and registering it in
`context.ts`; no route, session, or permission code changes.

**The admin guard is a scope, not a per-route annotation.** Every route in
`modules/admin/admin.routes.ts` sits behind one `requireAdmin` hook applied to the
whole plugin scope, so a route added to that file is protected whether or not its
author thought about it. A per-route `preHandler` is protected only if someone
remembered. A wiring test asserts the whole scope rejects anonymous callers.

**Merges run in one transaction, and reassign before deleting.**
`scan.instance_id` is `ON DELETE CASCADE`, so deleting the source project
first would destroy the history the merge exists to preserve. Scans and their
denormalised `scan_component.instance_id` move together, then the destination's
`latest_scan_id` and counters are fully recomputed rather than incremented -
merged builds can interleave with the target's own history, so the newest scan
overall may come from either side.

**Component identity is the purl, not name+version+ecosystem.** Two deb entries
can share a name and version but differ by architecture or epoch, which the purl
qualifiers capture and a bare triple silently collapses. Purls are normalised
(qualifiers sorted) before hashing, so a Syft upgrade that reorders them cannot
fork every OS package into a duplicate row.

**`scan_component` carries a denormalised `instance_id` and `created_at`.**
Global historical search becomes a single index scan with no join back to `scan`,
and `created_at` gives a range-partition key later without touching queries.

**Raw SBOMs are content-addressed.** The blob key is derived from the SHA-256 of
the upload, so a rebuild of unchanged code - byte-identical Syft output - stores
nothing new. It also means a blob can be shared by many scans, so deleting a scan
must never unconditionally delete its blob.

**Writes are ordered blob-then-database.** A committed `scan` row pointing at a
blob that was never written is an unrecoverable hole in the audit trail; an
orphaned blob is just garbage for the retention sweep to collect.

---

## Capacity notes

At roughly 1000 projects building a few times a day:

- **Raw SBOMs: ~1.5 GB/day gzipped, ~500 GB/year.** This is the real cost driver.
  Content-addressing removes the unchanged-rebuild fraction. `BLOB_RETENTION_DAYS`
  trims raw blobs independently of scan rows (default `0` = keep forever); scan
  history itself stays append-only.
- **`scan_component`: ~500M rows/year.** Fine for Postgres with the covering
  index, and the table is written so it can be range-partitioned by `created_at`
  later without changing the read layer.
- Both are worth revisiting before year two rather than at 3000 apps.

---

## What is deliberately not built

- **A risk score of the platform's own invention.** Severity, CVSS, EPSS and
  known-exploited status are reported as the upstream feeds state them. Nothing here
  combines them into a single number, because a weighting invented by this platform would
  be carried into a meeting and acted on as though it meant something.
- **General alerting.** No webhooks, and no messages about ordinary vulnerabilities. The
  platform is a place to look, not a thing that interrupts you. The one exception is a
  malicious package: an email goes to the recipient list set under **Admin → Scanning →
  Malicious packages**, because that is the one finding that cannot wait for somebody to
  look.
- **Elasticsearch or a search service.** Postgres with a trigram index is the
  right size for this.
- **Email to user accounts.** No invites, notifications, or password-reset links,
  so an account identifier never has to be a deliverable address. Recovery is
  admin-driven; see [Accounts and passwords](#accounts-and-passwords). The only
  outbound mail is the monthly report and the malicious-package alert, each to a
  recipient list configured on purpose, and a deployment that leaves mail
  unconfigured never connects to a relay.
- **Self-service signup with access.** Password accounts are created by an admin
  only. Single sign-on can create an account on first sign-in, but that account
  reaches nothing until an admin grants it something or adds it to a squad.
