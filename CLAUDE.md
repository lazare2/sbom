# SBOM platform: start here

Stores the SBOM of every build, makes packages searchable, checks them for vulnerabilities and
malicious packages, and shows who owns what. Built for several environments, squads and tribes.

Read [docs/architecture.md](docs/architecture.md) before changing code. It says how the parts fit and
which files to touch for common changes. Other documents, when needed:

- [docs/development.md](docs/development.md): running, the demo, testing, known traps
- [docs/features.md](docs/features.md): every page. [docs/access.md](docs/access.md): roles and access
- [docs/scanning.md](docs/scanning.md): scanners, merging, accepted risks, malicious packages
- [docs/api.md](docs/api.md), [docs/design-decisions.md](docs/design-decisions.md)
- [CHANGELOG.md](CHANGELOG.md): what is new and not released yet
- [deploy/README.md](deploy/README.md): servers. [RELEASING.md](RELEASING.md): releases

## Where code lives

- `packages/shared`: Zod schemas and types both sides use. **Build it after changing it.**
- `packages/api/src/modules/<subject>`: routes, services and SQL. `context.ts` connects services.
- `packages/api/src/services/scanner`: Grype, Trivy, OSV, Xray, and merging their answers.
- `packages/web/src/pages`, `components/ui.tsx`, `lib/queries.ts`: the web app.

## Words

A **project** exists once and, since 0.9.0, in every **environment**. A **project instance** is that
project in one environment, and owns builds, scan history and findings. Everything else belongs to the
project and is the same in every environment: name, status, attributes, aliases, access, groups,
accepted risks. There is no default environment: uploads and API reads name one. Up to 0.7.6 an
instance was called an *application*; that word survives only in old migrations and in what CI uploads
send and receive (`app_name`, `applicationId`), which must not change.

## Rules

- Never add numbers up across environments.
- "Not checked" is never shown as zero.
- Application dependencies and base image are counted apart; rankings never use the sum.
- Show the CVE first (`preferCve`, `<AdvisoryId>`); links and exports use the stored id.
- Never merge findings that may be different flaws.
- No invented risk score.
- Every query over project data takes a `ReadScope` and uses `instanceInScope`.
- The screen, PDF and export of one thing come from one service call.
- Account emails are only user names; never send mail to them.
- Title Case for page titles, headings, popup titles and the side menu. Sentence case elsewhere.
- Write help texts in plain, short English.
- American spelling in visible text ("organization"). Stored ids keep their old spelling (`organisation`).
- Tables size their own columns (content width up to 200px, `MAX_COLUMN_PX`; spare room shared evenly). Do not give a `<Th>`
  a large `width`; mark a name column `wide` instead, and a row-number column `fit`. A column with no
  heading holds the row buttons and is never cut.

## Commands

```bash
npm run build --workspace=@sbom/shared   # after changing packages/shared
npm run typecheck
npm test
bash scripts/demo-api.sh --build         # demo API from this checkout, http://127.0.0.1:3310
cd packages/web && npx vite --config vite.envdemo.config.ts   # demo web, http://localhost:5190
```

Demo login: `admin@demo.local` / `Demo-Password-2026!`. Before calling a screen change done, look at it
in the demo. `scripts/smoke-test.ps1` (API) and `scripts/ui-drive.mjs` (browser) cover the rest.

## Be careful

- `http://localhost:8088` and the database on port 5432 (containers `sbom-platform-*`) are the
  owner's **real local installation**. Do not change, restart or test on it. Use the demo.
- Do not stop other Docker containers on this PC; they belong to other work.
- Commit, push and release only when asked. Work on a branch, not on `main`.
- Never put passwords or tokens in files that are in git. `var/` and `.env` are ignored.
- Database changes must keep existing data: servers upgrade in place.
- No backticks in comments inside `` sql`...` ``. `.ps1` files with non-ASCII text need a UTF-8 BOM.

## Keep this current

When a change affects how something works, update the matching document and `CHANGELOG.md` in the same
commit.
