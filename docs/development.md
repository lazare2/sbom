# Working on the platform

Needs Node 24 or newer, and either Docker or PostgreSQL 14+.

## The parts and their ports

| What | Address |
|---|---|
| API, run from the code (`npm run dev`) | http://127.0.0.1:3000 |
| Web app, run from the code (`npm run dev:web`) | http://localhost:5173 |
| Everything in Docker (`docker compose up`) | http://localhost:8080, or `SBOM_PORT` from `.env` |
| Demo web app | http://localhost:5190 |
| Demo API | http://127.0.0.1:3310 |

On this project's main PC, `http://localhost:8088` is the **real local installation** (containers
`sbom-platform-*`, database on port 5432). Do not test on it; use the demo.

The Vite server passes `/api/` on to the API, so the browser sees one address, as it does behind
nginx in production. Session cookies therefore behave the same in both.

## The demo

A separate copy with made-up data and real scanners, for trying changes.

```bash
bash scripts/demo-api.sh --build       # build the API from this checkout and start it
cd packages/web && npx vite --config vite.envdemo.config.ts     # the web app, updates as you edit
```

Sign in as `admin@demo.local` with `Demo-Password-2026!`. Without `--build` the script only restarts
the last image. After changing the API, run it with `--build`; wait until a sign-in answers before
running tests, or the first ones fail. Start the database first with `docker start sbom-envdev-db`,
and stop everything with `bash scripts/demo-stop.sh`, which touches nothing but the demo.

| Piece | Where |
|---|---|
| Database | container `sbom-envdev-db`, `postgres://sbom:sbom@127.0.0.1:5434/sbom` |
| API | container `sbom-demo-api`, image `sbom-demo/api:dev` |
| Scanner databases | volumes `sbom-demo_grype-db`, `sbom-demo_trivy-db`, `sbom-demo_osv-db` |
| Its secrets | `var/demo-api.env`, not in git: `SESSION_SECRET` and `SECRETS_KEY`, any long random values |

To build it from nothing: start a `postgres:19-alpine` container on port 5434 with user, password and
database `sbom`, then run `npm run db:migrate`, `npm run db:seed` and
`npm run db:seed:environments --workspace=@sbom/api` with `DATABASE_URL` pointing at it.

## PostgreSQL 19

Since 0.15.0. `docker-compose.yml` here refuses to start its database while an old PostgreSQL 16 volume
has not been copied. To copy it, as `deploy/start.sh` does on a server:

```bash
docker compose stop api web db
docker compose --profile move-database up -d --wait db16
docker compose --profile move-database run --rm --no-deps db-move move
docker compose --profile move-database rm -sf db16
docker compose --profile move-database run --rm --no-deps db-move finish
```

`deploy/move-database.sh` explains each step. The old volume is never written to by the platform again.

## Checking a change

| Command | Needs | What it checks |
|---|---|---|
| `npm run typecheck` | nothing | Types in all three packages |
| `npm test` | nothing | Over 1,300 unit tests, no database |
| `npm run test:integration --workspace=@sbom/api` | `TEST_DATABASE_URL`, a PostgreSQL server | Against a real database: automatic emails (access, no duplicates, retries, moving old settings), and each package's own severity on every page, export and email, with the migration that corrected them; and source packages (`source-*.test.ts`) against a made-up GitLab: reading, comparing builds, figures, emails and exports. Makes and drops its own databases |
| `npm run smoke` | a running API | About 300 checks of the whole API; cleans up after itself |
| `npm run ui:drive` | API and web running | Opens every page in a real browser and fails on any error; pictures go to `var/ui-shots` |
| `scripts/upgrade-rehearsal.ps1` | Docker, an earlier bundle | Upgrades a throwaway installation and proves no data is lost |
| `scripts/test-directory-ad.ps1` | Docker | Starts a throwaway Samba AD domain controller and tests the Active Directory connector against it |

Run the first two after every change, and the next two before a release. Point them elsewhere with:

```powershell
.\scripts\smoke-test.ps1 -BaseUrl http://127.0.0.1:3310 -EnvFile <file>
```

The env file needs `INGEST_TOKENS`, `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`; for the
demo, keep it in `var/` and add the same `INGEST_TOKENS` line to `var/demo-api.env`. Uploads and reads
go to the first environment listed, or to `-Environment <name>`.

`ui-drive.mjs` reads `UI_DRIVE_BASE`, `UI_DRIVE_EMAIL` and `UI_DRIVE_PASSWORD`. Both scripts take the
administrator's login from `.env` unless told otherwise; neither contains a password.

`fake-xray.mjs` stands in for JFrog Xray: it answers slowly, reports made-up flaws, and goes down and
up on request. The top of the file says how to connect the demo to it.

The smoke test creates and changes data, so never run it against an installation people use.

On this PC, against the demo:

```powershell
$env:NO_PROXY='*'; .\scripts\smoke-test.ps1 -BaseUrl http://127.0.0.1:3310 -EnvFile var\smoke-demo.env
```

```bash
UI_DRIVE_BASE=http://localhost:5190 UI_DRIVE_EMAIL=admin@demo.local UI_DRIVE_PASSWORD='Demo-Password-2026!' NO_PROXY='*' node scripts/ui-drive.mjs
```

Run the smoke test from PowerShell itself: started through `powershell -Command` from Git Bash,
script policy refuses it. Run the two one after the other, never together, and do not edit files
while `ui-drive` runs: the web server reloads and the run reports errors that are not there.

**Known noise in the results** (none a fault):
- `ui-drive`: missing "2.14.1" and "3.2.2" (the demo data has moved on since the checks were
  written), and "High" on the Overview has no sort button (the narrow severity headings).
- `ui-drive`, now and then: a sort on Projects or Vulnerabilities "did not reverse", and
  `net::ERR_ABORTED` requests in the dark-scheme pass. They come and go between runs.
- Smoke test, now and then: one request ends "connection dropped (curl exit 56)", expected 200, got 0.
  Traced at 0.14.0 in the upgrade rehearsal: the request never reached the web container; Docker Desktop
  held it for 30 s and cut it off. Seen with a port published on every address, so the rehearsal now
  publishes on 127.0.0.1 only.
- Smoke test: "sweeps the component set" fails when a new vulnerability database arrived during the
  run: rechecking all 2,464 demo packages takes about 8 minutes on this PC and the test waits 6.

`packages/api/test/bench/upload-during-recheck.ts` times an upload during a large re-check; its header
says how to run it. It empties the database it is given, whose name must end in `_bench`.

GitHub runs the types, unit tests, build and a package audit on every push
(`.github/workflows/ci.yml`).

## Other commands

| Command | What it does |
|---|---|
| `npm run build --workspace=@sbom/shared` | Needed after changing `packages/shared` |
| `npm run build` | Build everything |
| `npm run db:generate` | Write a migration after editing `db/schema.ts`; read the SQL before keeping it |
| `npm run db:migrate` | Apply migrations |
| `npm run db:seed` | First administrator and the standard attributes |
| `npm run db:seed:demo`, `npm run db:seed:drift` | Demo data |
| `npm run docs:api` | Rewrite the list of addresses in `docs/api.md`, after adding or changing one |
| `npm run db:studio` | Look at the database in a browser (its page comes from the internet, the data stays local) |
| `npm run db:backfill:platform` | Fill in operating system and runtime for very old scans |
| `npm run grype:install`, `npm run scanners:install` | Download the scanners into `var/bin`, checksums verified |
| `npm run bundle:offline` | Build the offline installation bundle |

## Running the code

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

The API container migrates and seeds on every start (`src/start.ts`). Migrations are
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

## Configuration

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

Mail is not set here but in the app, under **Admin → Reports & Email → Mail Server**, and is optional. To
try it, point it at a local mail catcher; never send test mail through a real mail server.

## Things that have cost time before

- **SQL comments inside `` sql`...` `` must not contain backticks.** One ends the text early and the
  error (`TS1005`) points somewhere else.
- **PowerShell scripts need a UTF-8 BOM** when they contain anything but plain ASCII. Without it,
  PowerShell 5.1 fails with an error far from the cause.
- **Files in the working copy have Windows line endings**; `.sh` and `.mjs` files do not. Git handles
  this; scripts that edit files must expect it.
- **A company proxy can catch calls to localhost.** The connection closes with no answer and looks
  like a server fault. Set `NO_PROXY=localhost,127.0.0.1`, and prefer `127.0.0.1` in scripts.
- **Scanner programs may be blocked on a managed Windows PC.** The local API then freezes for up to a
  minute at a time. Use the demo API in Docker for anything that scans.
- **The PC going to sleep breaks long test runs** with network errors that look like bugs.
- **Docker runs out of memory** when the demo, a bundle build and a rehearsal run together; the
  bundle dies preparing the VM disk (`qemu-img ... Cannot allocate memory`). Stop the demo first and
  free the cache: `wsl -d docker-desktop sh -c "sync; echo 3 > /proc/sys/vm/drop_caches"`.
- **The development server is slow to load a page's code**, and React Router keeps the previous page
  on screen until it arrives. A browser check right after a click can read the old page: wait for
  the new page's heading.
- **Token-shaped text in the code is refused by GitHub.** Push protection blocked 0.10.0 over a
  made-up `glpat-` token in a unit test. Tests build fake tokens at run time
  (`["glpat", "..."].join("-")`), and `scripts/fake-gitlab/make-repos.sh` writes placeholders that it
  fills in only in the generated repositories. Never ask GitHub to let a "secret" through.
- **gitleaks reads a repository's own `.gitleaksignore` even with `--config` and an empty
  `--gitleaks-ignore-path`.** Only deleting the file from the download stops it (`git-scan.ts` does).
  A repository's `.gitleaks.toml` is overridden by `--config`.
- **Rewriting a migration that never shipped**: delete the old SQL, its snapshot and its journal entry,
  run `npx drizzle-kit generate --name ...` in `packages/api`, put the header comment back and keep
  Windows line endings. The demo database then still holds the old tables and the old migration
  record: drop the tables and delete that row from `drizzle.__drizzle_migrations` (its `created_at`
  is the old `when`) before restarting the demo API.
- **Playwright's own browser may be missing after an update** ("Executable doesn't exist ...
  chrome-headless-shell"). Use the installed Edge instead: `chromium.launch({ channel: "msedge" })`.
- **Large Active Directory domains**: AD's in-chain rule (1.2.840.113556.1.4.1941) over every
  account under the base timed out the sync on the owner's domain. Group members are read from the
  group's member list instead; keep it that way.

## Trying secret scanning

The demo has no real GitLab, so `scripts/fake-gitlab` plays one: a GitLab API (search, projects,
token test) and git downloads, on port 18929.

```bash
bash scripts/fake-gitlab/make-repos.sh       # builds the test repositories (repos/, not in git)
node scripts/fake-gitlab/server.mjs          # runs the fake GitLab; leave it running
```

In the demo, Admin → Integrations → GitLab needs a server at `http://host.docker.internal:18929`
with the token `glpat-demo-readonly` (the demo database already has it, named "GitLab", and seven
projects linked to the test repositories). Then Admin → Security → Secret Scanning → Switch on, and
Scan all now: the seven repositories scan in under half a minute.

**Source packages** need no `make-repos.sh`: the fake GitLab also serves the lock files in
`source-repos.mjs`. With it and the demo API running, `node scripts/fake-gitlab/source-demo.mjs` switches the feature on in the
demo and uploads one project per state: `web-shop` (read), `partner-site` (needs a choice), `field-app`
(could not be read), `members-portal` (old, new, old), `news-feed` (different repository), `price-list` (not
linked), `mail-worker` (nothing to read), `stock-count` (no lock file), `admin-console` (old builds only).

**Repositories nobody checks** need no `make-repos.sh` either: `look-repos.mjs` holds a PHP site without an image, a mobile app,
several Dockerfiles, one repository that is too large and one that may not be read, and lock files with old packages (npm and
Composer), without a lock file, and one that is broken. Switch it on under Admin → Integrations →
GitLab → Repositories; a round over all 180 takes about ten minutes. `http://127.0.0.1:18929/_mood?answer=429` (or 401, 500)
makes the fake GitLab refuse everything, `/_mood` alone ends it.

**Build packages**: `web-shop`, `news-feed` and `sites/museum` list the made-up `demo-evil-bundler` for building only. It is malicious once the
demo database has a report for it: insert a row into `malicious_package` (ecosystem `npm`, match mode `all_versions`).

What the repositories hold, all made up: an AWS key only in history, a key silenced with
`gitleaks:allow` by a later commit, the same GitLab token in two repositories, a private key, a test
JWT, a Slack webhook, an npm token, and in `identity/orders-db` a token listed in the repository's own
`.gitleaksignore` next to a `.gitleaks.toml` that tries to turn every rule off, a key in a test folder,
one in `node_modules` and a "dummy" placeholder. Expect 14 findings with the starter rules. To try an
incremental scan, clone a repository from `repos/`, commit and push back to it, and scan again.

The fake GitLab needs Git for Windows' `git-http-backend` (the path is at the top of `server.mjs`).
Stop it when done; it is not part of `demo-stop.sh`.

## Seeing the drift tracking work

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

## Trying the ingest endpoint by hand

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

## A database on another server

`bash scripts/database-lab.sh up` makes a throwaway machine (one container with its own Docker) with the platform from the
image `sbom-demo/api:dev` on http://localhost:3320 and three PostgreSQL servers with TLS; `down` deletes it. The copy itself is
tested by `test/integration/database-move.test.ts`. `npm run dev` runs without `start.ts`, so there the page only says that the
database cannot be moved.

- Which database is in use is in `/data/platform/database.json` (`db/connection-file.ts`). No file means `DATABASE_URL`.
- After a move the local database is called `sbom_old_<time>`. A lost file, or an older version of the platform, then fails
  instead of going on with old data.
- The moved database carries an id (`setting`, key `platform.database_id`). `start.ts` refuses a database without it.
- The three kinds of connection are in `sslOptions` (the platform) and `toolSettings` (`pg_dump` and the like, which cannot
  accept exactly one certificate that a CA signed: there channel binding does the same job). Never add "accept any certificate".
- The user on another server is no administrator. **A migration may not need more than the owner of a database may do**: no new
  extension that is not trusted, no server setting.
