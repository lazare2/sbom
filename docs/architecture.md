# How the platform is built

Read this before changing code. The first half explains the parts, the second half says which
files to touch for common changes.

## The three packages

| Package | What it is |
|---|---|
| `packages/shared` | Zod schemas and types for every request and answer, plus small rules both sides need (severity names, which advisory id to show). The API validates with them and the web app is typed by them. |
| `packages/api` | The Fastify server: HTTP API, background jobs, database, scanners. |
| `packages/web` | The React app. In production nginx serves it and passes `/api/` and `/health` to the API. |

`api` and `web` import `@sbom/shared` from its **built output**. After changing `shared`, run
`npm run build --workspace=@sbom/shared`, or the other two keep seeing the old version.

## What happens to an SBOM

1. CI sends `POST /api/v1/scans` with the file, an `app_name` and optionally an `environment`.
   The ingest token decides or checks the environment.
2. `modules/ingestion` parses the CycloneDX file. The project is found by name, then by alias. An
   unknown name creates a project marked *awaiting confirmation*; the upload is never refused.
3. The raw file goes to the blob store first, then one transaction writes the scan, links its
   packages and makes it the instance's current build.
4. The API answers 201. Vulnerability matching happens afterwards, in a background worker.
5. The worker runs the scanners on packages that were never checked, or were checked against an
   older database. Results are stored per package, so every build with that package is updated
   at once, old builds included.

A person uploading by hand on the project page goes through the same code.

## The main tables

```
project ──< project_instance >── environment
                  │
                  └──< scan ──< scan_component >── component ──< component_vulnerability >── vulnerability
```

| Table | Holds |
|---|---|
| `project` | The project and its name. Access, accepted risks and group membership point here. |
| `project_instance` | The project in one environment: its current build (`latest_scan_id`) and scans there. Every project has one in every environment. Status and attributes are stored here too but are the project's: they are always written to all of a project's rows together. |
| `environment` | Name, order on the way to production, which one is production. |
| `scan` | One build: commit, branch, image, who uploaded it. |
| `component` | One exact package version, identified by its purl. |
| `scan_component` | Which packages a build has, and where each one was found: in the image (`in_image`, paths), in a lock file (`source_paths`), or both. |
| `scan_source` | The state of a build's source packages. `method` says what was read, and so which builds can be compared; null means not checked. |
| `source_lock_file`, `source_choice`, `source_project` | Lock files already read, the lock files chosen per project and repository, and the projects chosen in the setting. |
| `vulnerability`, `component_vulnerability` | Advisories, and which packages have them. Severity and CVSS belong to the pair: read `cv.severity`, never `v.severity`, wherever a package or a project is involved, and `highestSeverity` (`vulnerabilities/scope.ts`) for one row over several packages. The columns on `vulnerability` are worked out from all current findings after every store (`refreshAdvisories`); KEV, EPSS and the text are read from there. |
| `scan_vuln_summary` | Ready-made severity counts per build, for lists and rankings. |
| `vulnerability_suppression` | Accepted risks. |
| `vuln_snapshot_day`, `vuln_finding_span` | Nightly history behind the Analytics report. |
| `user`, `squad`, `tribe`, `project_group` and their link tables | People and what they can reach. |
| `email_template`, `automatic_email`, `automatic_email_recipient` | Email templates, automatic emails (one environment each) and who receives them. |
| `automatic_email_message`, `automatic_email_alert_sent` | Every message with its result (kept 180 days), and which problem was already reported to whom. |
| `setting` | Everything an administrator can change at runtime. |
| `repository_server`, `project_repository`, `repository_link_suggestion` | GitLab servers (token sealed), project-to-repository links by GitLab's numeric id, suggested links. |
| `repository_list`, `repository_look`, `repository_base_image`, `repository_round` | Every repository a server lists (refreshed once a day), what the look at each one found, one row per `FROM`, and how far each server's round is. |
| `repository_packages`, `repository_lock_file`, `repository_package`, `repository_malicious_seen` | Packages of repositories no project checks: what was chosen and read, its lock files, their packages. |
| `repository_component` | Packages of `component` that a repository brought. While no build has one, everything about projects leaves it out. |
| `build_package`, `build_list`, `build_list_package`, `build_lock_file` | Packages used for building only: each once, the lists they form, and which lock file has which list. Never in `component`. |
| `scan_build_packages`, `scan_build_list` | Per current build: the queue and result of reading them, and its lists. |
| `build_package_malicious`, `scan_build_malicious`, `repository_build_malicious_seen` | Which are malicious, which builds had one (kept for older builds), and what somebody marked as seen. |
| `secret_repository`, `secret_scan_run`, `secret_finding` | Secret scanning: repositories in scope and their last scan, the scan queue, and findings (a hash and a masked hint, never the secret). Not tied to an environment. |

The full schema is `packages/api/src/db/schema.ts`; migrations are in `packages/api/drizzle`.

## How the API is put together

| File or folder in `packages/api/src` | Role |
|---|---|
| `config.ts` | The only place environment variables are read |
| `context.ts` | Builds every service and connects them. Reached as `ctx` |
| `app.ts` | Security, hooks and routes |
| `start.ts` | What the server image runs: waits for the database, migrates, seeds, runs `server.ts` as a child process and starts it again when asked (exit code 75). Answers for the platform while the server is not running, and carries out a move of the database (`db/database-move.ts`) |
| `server.ts` | Starts the server and the background jobs |
| `modules/<name>` | One folder per subject: routes, services, SQL |
| `modules/platform` | The module frame (next section) |
| `modules/projects/project-address.ts` | Turns `/projects/:id/environments/:environment` into the instance the services work with |
| `modules/environments/scope.ts` | Works out what the caller may read |
| `services/scanner` | Grype, Trivy, OSV and Xray, and the code that merges their answers. `decide-fix.ts` decides every fix, `advisories.ts` is what OSV says about all packages of an advisory, `cve-records.ts` what a vendor's CVE record says, `published.ts` what the lists of published versions say, `ecosystem-versions.ts` each registry's own order. Loading those is `modules/cve-records` and `modules/package-versions` |
| `services/blob-store` | Raw SBOM files, on disk or S3 |

### Modules

Optional parts are modules an administrator can switch off under **Admin → System → Modules**.
Switching one off hides it and pauses its jobs. Its data stays.

| Id | Adds | Can be switched off |
|---|---|---|
| `developer` | My Teams, the action plan, the search box in the header | no |
| `vulnerabilities` | Scanners, findings, recommendations, accepted risks | yes, off at first |
| `malicious` | The malicious-package feed | yes, off at first |
| `reports` | Inventory, Analytics, the monthly report, the nightly history | yes |
| `automatic-emails` | Monthly reports, daily summaries and alerts by email | no: each automatic email has its own switch |
| `organisation` | Groups (shown as "Organization"; the id keeps the old spelling because servers store it) | yes |
| `directory` | Squad members from Active Directory | yes, off at first |
| `repositories` | GitLab servers and searching their repositories | no: nothing reaches a server until one is added |
| `secrets` | Secret scanning of GitLab repositories with gitleaks, and the Secrets area | yes, off at first |

The server's list is `modules/platform/index.ts`; the web app's list, with the same ids, is
`packages/web/src/modules/index.tsx`. Menus, routes and admin pages are built from them.

### Who may read what

Two things limit every read: the **environment** chosen in the header, and the **projects** the
person was given. Both travel in one value, a `ReadScope`, which only `requireScope(request)` can
create. Services take it as a parameter, and their SQL uses `instanceInScope(...)`. A new query
that lists project data must do the same; `read-scope-leaks.test.ts` guards it.

Administrators see everything. Routes under `/admin` are protected as a whole.

## How the web app is put together

| File or folder in `packages/web/src` | Role |
|---|---|
| `main.tsx` | All page addresses |
| `modules/index.tsx` | Pages and menu entries that belong to modules |
| `pages`, `pages/admin` | One file per page |
| `components/ui.tsx` | Buttons, tables, popups, badges: use these before making new ones |
| `components/VulnerabilitySides.tsx` | Application / Runtime image columns and the popup's Vulnerabilities box: the only place that draws them |
| `components/ExportTable.tsx` | The Export table button |
| `components/AdvisoryId.tsx` | Shows an advisory, CVE first |
| `lib/queries.ts`, `lib/mutations.ts` | Every call to the API |
| `lib/api.ts` | The request itself; adds the chosen environment to each one |
| `lib/projectPaths.ts` | The only place project addresses are spelled |
| `lib/useUrlState.ts` | Filters, sorting and page numbers, kept in the address bar |

## Rules that hold everywhere

1. **Never add numbers up across environments.** Test and Production are different things.
   Package search shows several, but one row each.
2. **"Not checked" is never shown as zero.** With scanning off, the API answers 409 or `null`.
3. **Application dependencies and runtime image are counted apart**, and rankings never use the sum.
4. **CVE first.** Show an advisory by its CVE and keep the other ids behind it, with `preferCve`
   or `<AdvisoryId>`. Links, accepted risks and exports use the id the platform stores.
5. **Different findings are never merged.** Two scanners' records become one only when they are
   clearly the same flaw.
6. **No risk score of our own.** Show severity, CVSS, EPSS and KEV as published.
7. **Screen, PDF and export come from the same service call**, so they cannot disagree.
8. **Accepted risks leave every count but stay on record.**
9. **Account emails are only user names.** Never send mail to them; automatic emails go to the notification
   email. Add a template type, block or placeholder in `automatic-emails/registry.ts`.

## Where to change things

**A field in an existing answer**
1. Add it to the schema in `packages/shared/src/schemas`, and build `shared`.
2. Fill it in the service in `packages/api/src/modules`.
3. Show it on the page, and add it to the table's export columns if it has them.

**A new API address**
1. Put the schema in `shared`, the route in the module's `*.routes.ts`, the SQL in its service.
2. Describe it in `modules/openapi/route-catalog.ts`, or in the module's `routeDocs`. A test fails
   if you forget.
3. For one project, register it with `projectRoute(...)` so the address and access check are right.
4. Add it to `lib/queries.ts` or `lib/mutations.ts`.

**A new page**
1. Create it in `packages/web/src/pages`.
2. Add the address in `main.tsx`, or in `modules/index.tsx` if it belongs to a module.
3. Keep its filters in the address bar with `useUrlState`.
4. Add a step to `scripts/ui-drive.mjs`.

**A database change**
1. Edit `packages/api/src/db/schema.ts`.
2. Run `npm run db:generate`, then read the SQL it wrote. Prefer adding over changing or deleting:
   servers upgrade with real data.
3. Run `npm run db:migrate`.

**A setting an administrator can change**: `modules/settings/settings.service.ts`, a route under
`/admin`, and a card in `AdminSettingsPages.tsx` (or the page the setting belongs on). Use an environment variable only for what the
person installing the platform decides: secrets, addresses, file paths.

**A new module**: a `PlatformModule` in its own folder, listed in `modules/platform/index.ts`, and a
`WebModule` with the same id in `packages/web/src/modules/index.tsx`.

**Tokens**: personal tokens in `modules/auth` (`api-token.service.ts`, routes under `/auth/api-tokens`);
pipeline tokens in `modules/ingestion/ingest-token.service.ts` and under `/admin/ingest-tokens`. Which
environment an upload goes to is decided in one place, `resolveIngestScope` in `ingestion.routes.ts`.
Both kinds are shown on `ApiAccessPage.tsx` (pipeline tokens through `AdminTokensPage.tsx`).

**Active Directory**: `modules/directory`. `ldap-connector.ts` is every LDAP call (members are read by
following member lists, never with AD's in-chain rule over all accounts); `sync.service.ts` plans and
applies a sync; `links.service.ts` links squads to groups. Test against a real domain controller with
`scripts/test-directory-ad.ps1`.

**Repositories nobody checks**: `modules/repositories/look`. `files.ts` reads Dockerfiles and `composer.json` in a thread and knows
the images; `kinds.ts` is the table of file names; `reader.ts` looks at one repository; `round.service.ts` decides which one is
next and stops when GitLab refuses; `list.service.ts` is what the pages read. **Raise `LOOK_READER` when `files.ts` or `kinds.ts`
finds more than before**, so that every repository is read again. Its GitLab calls pass `background: true` and wait behind all others.

**Packages of these repositories**: `modules/repositories/packages`, read in the same round. `reader.ts` finds and reads lock files
(**raise `PACKAGES_READER` when it or `source/lockfiles.ts` finds more than before**), `packages.service.ts` chooses, stores and shows.
**A query that reads `component`, `component_vulnerability` or `component_malicious` without a build must use `ofBuilds`** from `only.ts`, or a
repository changes what projects show. `component-readers.test.ts` fails on a new query like that;
`repository-packages-figures.test.ts` compares every readable address before and after.

**Repositories (GitLab)**: `modules/repositories`. `gitlab-client.ts` is every call to GitLab and keeps
the load low (one page at a time, at most 4 requests per server at once, a pause after 429);
`repositories.service.ts` stores servers (tokens sealed with SECRETS_KEY), tests them and searches.
`links.service.ts` links projects to repositories (`project_repository`, by GitLab's numeric id, which
survives moves) and makes suggestions (`repository_link_suggestion`), scored locally against
`repository_list` (every repository a server lists, refreshed at most once a day); `twoRepositories()`
finds projects whose builds named more than one repository. Project answers carry
`repositories` from the same table; the search finder and the project's window are
`components/RepositoryFinder.tsx` and `components/ProjectRepositoriesModal.tsx`. `check.service.ts` is
the scheduled check (the module's job, a timer that looks once a minute whether it is due; settings and
last run in the `setting` row `repositories.check`).
The admin page is `AdminRepositoriesPage.tsx`; it and Directory share `components/PartsLayout.tsx`.

**Source packages**: `modules/source`. `source.service.ts` is the queue and everything that changes a build;
`reader.service.ts` asks GitLab (through `gitlab-client.ts`); `find.ts` picks the lock file; `lockfiles.ts` reads one, in a
thread of its own; `compare.ts` is the one place that decides whether a package was removed, added, newly
visible or not checked, once in TypeScript and once as SQL. Anything that compares two builds must use it.
`coverage.ts` counts for how many projects the source was checked. Web: `components/SourcePackages.tsx`, `pages/admin/SourcePackagesPart.tsx`.

**Build packages**: `modules/source/build`. `build.service.ts` is the queue for builds from before and all answers; `lists.ts` stores a
list once and has the state as SQL (`BUILD_STATE`). New builds are kept by a hook in `reader.service.ts`, repositories in their own round.
**Raise `BUILD_READER`** (`source/lockfiles.ts`) when more build packages are found than before: only those are read again.
**Whoever counts or lists malicious packages of projects reads `maliciousHits`** (`malicious/hits.ts`), which has those in the product and
those for building only. Web: `components/BuildPackages.tsx`, `pages/admin/BuildPackagesSettings.tsx`.

**Automatic emails**: `modules/automatic-emails`.
- `registry.ts`: every template type, block and placeholder. A new one is added here.
- `engine.ts`: a pass every minute and after each check plans what is due (`schedule.ts`), works out the
  recipients (`recipients.ts`), writes one `automatic_email_message` per recipient, sends two at a time
  and retries. Unique indexes stop anything going out twice.
- `email-data.ts`, `email-data.service.ts`: what one recipient may see, through a `ReadScope`. `render.ts`
  and `html.ts` turn it into HTML and plain text; every value is escaped.
- `automatic-emails.service.ts` and `.routes.ts`: the admin pages (`/admin/automatic-emails`). Web:
  `pages/admin/automatic-emails`, `pages/ProfilePage.tsx`.
- The mail server is a setting; `modules/reports/mailer.ts` is the only code that sends mail.

**Secret scanning**: `modules/secrets`.
- `git-scan.ts` is one scan of one repository, start to finish: `ls-remote`, a clone into a temporary
  folder (only new commits after the first time), the repository's own `.gitleaks.toml` and
  `.gitleaksignore` set aside, gitleaks over history and current files with the platform's rules
  file, `gitleaks:allow` and ignore-list entries traced to who added them, the folder deleted. Secrets
  become `secretHash` and `maskSecret` here and go no further.
- `secrets.service.ts` (`SecretScanningService`): the switch, settings (`secrets.config`), detection
  rules (`secrets.rules`, applied as `secret_finding.hidden_by`), who may see (`access`), which
  repositories are in scope (`syncScope`), the queue (`secret_scan_run`, a 15-second tick, a few at a
  time) and storing findings (`store`, one upsert keyed on repository, rule, file and hash).
- `secrets-read.service.ts` (`SecretsReadService`): everything the pages read, each query limited by
  `visibleRepo` (administrators everything, others repositories linked to projects they can open),
  and decisions (`decide`, including "everywhere").
- `group-scope.ts`: listing GitLab groups and their repositories. `one-off.service.ts`
  (`OneOffScans`): one-off scans, in tables of their own. `finding-sql.ts`: what both kinds share.
- `trends.ts`: the Trends page's figures from each repository's months (pure, tested).
- `secrets.routes.ts`: `/admin/secrets` (settings, rules, preview, scan all), `/secrets-access` (may
  this person see the area), `/secrets/...` (the pages). `module.ts` wires them and the job.
- Schemas in `packages/shared/src/schemas/secrets.ts`. Web: `pages/SecretsPages.tsx` (every Secrets
  page and the finding popup), `pages/admin/AdminSecretScanningPage.tsx` (settings and Detection
  Rules), the SBOM | Secrets switch and menu in `components/Layout.tsx`.
- gitleaks and git are found like the scanners (`GITLEAKS_TOOL`, `GIT_TOOL` in
  `services/scanner/grype-binary.ts`); the Dockerfile installs both. Test with the fake GitLab, see
  [development.md](development.md#trying-secret-scanning).

**Another scanner**: an adapter in `services/scanner`, added to the list in
`modules/vulnerabilities/services.ts`.
`merge.ts` combines the answers.
