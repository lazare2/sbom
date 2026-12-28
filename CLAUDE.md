# SBOM platform: start here

Stores the SBOM of every build, makes packages searchable, checks them for vulnerabilities and
malicious packages, and shows who owns what. Built for several environments, squads and tribes.

Read [docs/architecture.md](docs/architecture.md) before changing code. It says how the parts fit and
which files to touch for common changes. Other documents, when needed:

- [docs/development.md](docs/development.md): running, the demo, testing, known traps
- [docs/features.md](docs/features.md): every page. [docs/access.md](docs/access.md): roles and access
- [docs/scanning.md](docs/scanning.md): scanners, merging, accepted risks, malicious packages, secret scanning
- [docs/api.md](docs/api.md): addresses, tokens, upload rules. After changing an address: `npm run docs:api`. [docs/design-decisions.md](docs/design-decisions.md)
- [CHANGELOG.md](CHANGELOG.md): every release since 0.8.0, newest first
- [deploy/README.md](deploy/README.md): servers, Active Directory. [RELEASING.md](RELEASING.md): releases

## Where things stand

- Version **0.18.0** (2026-12-28; see GitHub for whether it is published): fixes from other sources (`services/scanner/decide-fix.ts`,
  `modules/cve-records`, `modules/package-versions`, `modules/vulnerabilities/fix-target.ts`), four switches, all off after an upgrade.
- 0.17.0 (2026-12-26): repositories nobody checks (`modules/repositories/look` in the API,
  `pages/admin/AdminRepositoryListPage.tsx`, `RepositoryLookPart.tsx`, `components/BaseImages.tsx`), and the packages in their lock files
  (`modules/repositories/packages`, `pages/admin/AdminRepositoryPackagesPage.tsx`, `lib/repository-packages.ts`), and build packages, malicious or not (`modules/source/build`, `malicious/hits.ts`,
  `components/BuildPackages.tsx`).
- 0.16.2 (2026-12-25): the data on a PostgreSQL server of your own
  (Admin > System > Database: `start.ts`, `db/database-move.ts`, three kinds of encryption in `db/connection-file.ts`), and rows of the
  vulnerabilities table that name every covered package.
- 0.16.1 (2026-12-25): the vulnerabilities table with one line per package (`components/PackageRows.tsx`, scanner answers only in the
  finding popup), and updates through a registry of your own (`deploy/linux/registry.sh`, `update-windows -Registry`,
  `update.sh --registry`; both address forms, CA per host name, login).
- 0.16.0 (2026-12-25): severity per finding (`cv.severity`), packages from GitLab
  lock files (`modules/source` in the API), the vulnerabilities table by package with one shared next step
  (`shared/next-step.ts`), status "KEV without a fix", and updates from the image registry (`.github/workflows/images.yml`,
  `deploy/linux/update.sh`, `deploy/windows/update-windows.ps1`).
- 0.15.0 (2026-12-23): PostgreSQL 19 (`deploy/move-database.sh` copies and compares, called by the
  start scripts; the old database stays until `remove-old-database.sh`), Debian updates for the VM
  (`deploy/windows/update-debian.ps1`), one Vulnerabilities box and KEV wording everywhere.
- 0.14.1 (2026-12-22): Automatic Emails (`modules/automatic-emails`: `registry.ts` has every
  template type, block and placeholder; `engine.ts` plans and sends), fix versions never older than the installed one (`fix-versions.ts`),
  Package Search "Check a version", a warning when Xray's data is outdated (`xray-lane.ts`), grouped
  columns resized as one. 0.14.0 (2026-12-22): Secrets Trends page, secret scanning of chosen GitLab groups,
  one-off scans (`one-off.service.ts`, own tables). 0.13.0 (2026-12-22): new uploads are checked first, Xray works at its own pace
  (`xray-lane.ts`), database updates are swapped in beside running scans (`local-gate.ts`), GitLab
  suggestions by project, the malicious feed survives bad reports. 0.12.1 (2026-12-22): email works through an internal relay with a self-signed
  certificate (Encryption "Automatic"). 0.12.0 (2026-12-21): Admin keeps its area, Secrets project pages, secret
  scanning by branches per environment, hints of 4 + 4 characters (one full re-scan after the
  upgrade), GitLab suggestions scored locally from a daily repository list, and the "One Project,
  Two Repositories" card. 0.11.1 fixed 0.11.0's check of recommended upgrade versions. GitHub
  `lazare2/sbom`.
- The owner runs it on a **Windows Server with Hyper-V** (a Debian VM, installed from the offline
  bundle). Its Group Policy allows only signed scripts, so the bundle carries `windows\*-paste.txt`
  versions to paste into PowerShell. It signs in through Active Directory over LDAPS (the domain's CA
  chain is pasted in Directory, CA certificate).
- Open work and decisions live in the session memory's to-do list, not here.

## Where code lives

- `packages/shared`: Zod schemas and types both sides use. **Build it after changing it.**
- `packages/api/src/modules/<subject>`: routes, services and SQL. `context.ts` connects services.
- `packages/api/src/services/scanner`: Grype, Trivy, OSV, Xray, and merging their answers.
- `packages/api/src/modules/cve-records`: loading the vendors' CVE records (`archive.ts` reads in a thread). Web: `pages/admin/CveRecordsPart.tsx`.
- `packages/api/src/modules/package-versions`: lists of published versions, from the public registries and an own repository
  (`registry-client.ts` is every request, `formats.ts` reads the answers). Rules: `services/scanner/published.ts`. Web: `pages/admin/PackageVersionsPart.tsx`.
- `packages/api/src/modules/directory`: Active Directory (`ldap-connector.ts`, `sync.service.ts`,
  `links.service.ts`).
- `packages/api/src/modules/repositories`: GitLab servers, project links, the nightly check
  (`gitlab-client.ts` is every GitLab call).
- `packages/api/src/modules/secrets`: secret scanning (`git-scan.ts` one scan, `secrets.service.ts`
  settings, rules, queue, storing; `secrets-read.service.ts` what the pages read). Web:
  `pages/SecretsPages.tsx`, `pages/admin/AdminSecretScanningPage.tsx`.
- `packages/api/src/modules/automatic-emails`: scheduled emails and alerts. Web:
  `pages/admin/automatic-emails`.
- `packages/api/src/start.ts`, `src/db/database-*.ts`, `modules/database`: the database on another server (test, move, the
  emergency command). Web: `pages/admin/AdminDatabasePage.tsx`, `components/NoDatabase.tsx`. Server: `deploy/linux/database.sh`.
- `packages/web/src/pages`, `components/ui.tsx`, `lib/queries.ts`: the web app.

## Words

A **project** exists once and, since 0.9.0, in every **environment**. A **project instance** is that
project in one environment, and owns builds, scan history and findings. Everything else belongs to the
project and is the same in every environment: name, status, attributes, aliases, access, groups,
accepted risks. Up to 0.7.6 an instance was called an *application*; that word survives only in old
migrations and in what CI uploads send and receive (`app_name`, `applicationId`), which must not change.

**Environment or not.** Reads of project data and uploads name an environment (`?environment=`, or
`/projects/:id/environments/:environment`). Platform-wide actions never ask for one: creating,
changing, confirming, merging and deleting projects (`/admin/projects/...`), aliases, groups. Group
figures appear only when an environment is named.

**Tokens** (one **API Tokens** page under Your Work):
- *Personal tokens* (My Tokens): act as their owner, read or read + write, expire. For scripts.
- *Pipeline tokens* (administrators): upload builds only, no person behind them. Tied to one
  environment, or "any environment". A tied token uploads to its own environment without
  `environment=`, and is refused with a clear message when told another; an "any" token must be
  told `environment=`. A new `app_name` creates the project platform-wide, waiting for an
  administrator's confirmation.
- Both can be renamed; the secret stays.

**Secrets.** Since 0.10.0 a second area, switched with **SBOM | Secrets** at the top: findings of
gitleaks in GitLab repositories linked to projects. Not tied to an environment (the header shows a
fixed "All environments"); since 0.12.0 a finding's environments come from its branches, through
the branch lists per environment in Administration (default branch plus the listed ones). The secret is never stored, only a hash and a masked hint, and no code is kept. Nothing in a
repository can hide a finding (`gitleaks:allow`, its `.gitleaksignore` and `.gitleaks.toml` are
reported or ignored). Detection rules hide false positives reversibly (`hidden_by`); hidden findings
count nowhere.

**Squads from Active Directory.** A regex rule names the AD groups that are squads; matching groups
wait for approval, then feed a squad. Members are matched to existing accounts by email (or UPN);
people without an account join at their first sign-in. A sync adds people at once and holds only
removals, deactivations and address changes for approval past the safety limits.

## Rules

- Never add numbers up across environments.
- "Not checked" is never shown as zero.
- Application dependencies and runtime image are counted apart; rankings never use the sum.
- Show the CVE first (`preferCve`, `<AdvisoryId>`); links and exports use the stored id.
- Never merge findings that may be different flaws.
- Severity and CVSS are the finding's (`cv.severity`), not the advisory's. One advisory over several packages
  shows and counts the highest once (`highestSeverity` in `vulnerabilities/scope.ts`).
- No invented risk score.
- `decideFix` (`services/scanner/decide-fix.ts`) decides every fix; in doubt the weaker answer. A possible fix is never an upgrade target, and
  no text says "replace with". Read `fix_state` and `fix_versions` for the final answer, `fix_answer` for where it comes from.
- A version is recommended only when it clears **all findings of the package that have a fix** (`nearestTarget`, `raise` in `fix-target.ts`). None is named otherwise.
  Whatever names a version also says how many findings stay open (`staysOpen`), and names the version the scanner's check ended at (`fixesForAll`, `walkCached`).
- Every query over project data takes a `ReadScope` and uses `instanceInScope`.
- The screen, PDF and export of one thing come from one service call.
- Account emails are only user names; never send mail to them. Automatic emails go to a user's notification
  email, which only administrators and the directory's `mail` attribute fill.
- Title Case for page titles, headings, popup titles and the side menu. Sentence case elsewhere.
- Write help texts in plain, short English.
- American spelling in visible text ("organization"). Stored ids keep their old spelling (`organisation`).
- Tables size their own columns (content width up to 200px, `MAX_COLUMN_PX`; spare room shared evenly). Do not give a `<Th>`
  a large `width`; mark a name column `wide` instead, and a row-number column `fit`. A column with no
  heading holds the row buttons and is never cut. Clicking a row opens its popup (`ui.tsx`); a table
  shapes it with `detail="skip"` on cells and `data-detail-part` tiles.
  Columns under a `<GroupTh>` are resized as one block, and no column goes below its minimum.
  A table with Application and Runtime image columns uses `components/VulnerabilitySides.tsx`, popup box
  included. **Its layout is settled: change it, or its test, only when the owner asks.**
- Say **Application** and **Runtime image** for the two sides, never "App" or "Base image". Squads and tribes,
  the last seen build and number tiles have one component each: `TeamCell`, `LastSeen`, `StatTile`.
- Say **KEV**, not "exploited" or "used in real attacks" (`KevBadge`, `KEV_TITLE`). Severity colors come from
  `components/Severity.tsx`.
- **Raise `LOOK_READER`** (`repositories/look/files.ts`) when the reader of Dockerfiles or file names finds more than before,
  and `PACKAGES_READER` (`repositories/packages/reader.ts`) when the reader of lock files does. `BUILD_READER` (`source/lockfiles.ts`) is only for packages used for building.
- Raise `CVE_READER` (`services/scanner/cve-records.ts`) when the vendors' CVE records are read differently. A record alone is a possible fix, never more.
- A version is "missing" only when `published.ts` says so. An error, an old list or an unknown package is "not checked" and changes nothing.
  Compare versions of the lists with `compareIn` and `isReleaseIn` (`ecosystem-versions.ts`), never with `compareVersions`.
- **The name of a package reaches a public registry only through `isPubliclyNamed`** (`package-versions.service.ts`), and never with a version.
- `scripts/measure-fixes.ts` measures how often confirmed fixes are right. Run it after changing `decideFix`; at most 1% may be too low.
- "Stays open": a finding without a fix is gone in a version only when it is known to be outside every affected range (`goneIn` in `fix-target.ts`).
  That no scanner reports it there is not enough.
- Malicious packages of projects are counted and listed through `maliciousHits` (`malicious/hits.ts`), never `component_malicious` alone.
- A query over `component` or its findings that goes through no build uses `ofBuilds` (`repositories/packages/only.ts`).

## Commands

```bash
npm run build --workspace=@sbom/shared   # after changing packages/shared
npm run typecheck
npm test
TEST_DATABASE_URL=postgres://sbom:sbom@127.0.0.1:5434/postgres npm run test:integration --workspace=@sbom/api   # automatic emails, finding severity; own databases
docker start sbom-envdev-db              # demo database
bash scripts/demo-api.sh --build         # demo API from this checkout, http://127.0.0.1:3310
cd packages/web && npx vite --config vite.envdemo.config.ts   # demo web, http://localhost:5190
bash scripts/demo-stop.sh                # stop the demo (and only the demo) when done
bash scripts/fake-gitlab/make-repos.sh && node scripts/fake-gitlab/server.mjs   # fake GitLab for secret scanning (port 18929)
```

Demo login: `admin@demo.local` / `Demo-Password-2026!`. Before calling a screen change done, look at it
in the demo. `scripts/smoke-test.ps1` (API, run from PowerShell) and `scripts/ui-drive.mjs` (browser)
cover the rest; [docs/development.md](docs/development.md) says how, and which of their results are
known noise.

## Working with the owner

- **Show a new or changed screen first**: a screenshot of it in the demo, and wait for an OK before
  calling it done.
- Answer in plain words, with a table when comparing. Put a question needing a decision last, alone.
- The owner does not use the demo; start it to test, stop it after (`scripts/demo-stop.sh`).

## Be careful

- `http://localhost:8088` and the database on port 5432 (containers `sbom-platform-*`) are the
  owner's **real local installation**. Do not change, restart or test on it. Use the demo.
- Do not stop other Docker containers on this PC; they belong to other work.
- Commit, push and release only when asked. Work on a branch, not on `main`.
- Never put passwords or tokens in files that are in git. `var/` and `.env` are ignored. Not even
  made-up ones in tests: GitHub's push protection refuses token-shaped text. Build fake tokens at run
  time (`["glpat", "..."].join("-")`).
- The scripts in `deploy/windows` and `deploy/linux/registry.sh` are also shipped as blocks to paste: no backticks, plain
  ASCII (a test checks it), and nothing long inside an ssh command (`Invoke-VmScript` sends it as input).
- Database changes must keep existing data: servers upgrade in place.
- No backticks in comments inside `` sql`...` ``. `.ps1` files with non-ASCII text need a UTF-8 BOM.
- The working copy has Windows line endings: edit with tools that keep them.

## Keep this current

When a change affects how something works, update the matching document and `CHANGELOG.md` in the same
commit. After a release, update "Where things stand" above.
