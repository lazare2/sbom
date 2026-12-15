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
the last image. After changing the API, run it with `--build`.

| Piece | Where |
|---|---|
| Database | container `sbom-envdev-db`, `postgres://sbom:sbom@127.0.0.1:5434/sbom` |
| API | container `sbom-demo-api`, image `sbom-demo/api:dev` |
| Scanner databases | volumes `sbom-demo_grype-db`, `sbom-demo_trivy-db`, `sbom-demo_osv-db` |
| Its secrets | `var/demo-api.env`, not in git: `SESSION_SECRET` and `SECRETS_KEY`, any long random values |

To build it from nothing: start a `postgres:16-alpine` container on port 5434 with user, password and
database `sbom`, then run `npm run db:migrate`, `npm run db:seed` and
`npm run db:seed:environments --workspace=@sbom/api` with `DATABASE_URL` pointing at it.

## Checking a change

| Command | Needs | What it checks |
|---|---|---|
| `npm run typecheck` | nothing | Types in all three packages |
| `npm test` | nothing | Over 1,000 unit tests, no database |
| `npm run smoke` | a running API | About 300 checks of the whole API; cleans up after itself |
| `npm run ui:drive` | API and web running | Opens every page in a real browser and fails on any error; pictures go to `var/ui-shots` |
| `scripts/upgrade-rehearsal.ps1` | Docker, an earlier bundle | Upgrades a throwaway installation and proves no data is lost |

Run the first two after every change, and the next two before a release. Point them elsewhere with:

```powershell
.\scripts\smoke-test.ps1 -BaseUrl http://127.0.0.1:3310 -EnvFile <file>
```

The env file needs `INGEST_TOKENS`, `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`; for the
demo, keep it in `var/` and add the same `INGEST_TOKENS` line to `var/demo-api.env`. Uploads and reads
go to the first environment listed, or to `-Environment <name>`.

`ui-drive.mjs` reads `UI_DRIVE_BASE`, `UI_DRIVE_EMAIL` and `UI_DRIVE_PASSWORD`. Both scripts take the
administrator's login from `.env` unless told otherwise; neither contains a password.

The smoke test creates and changes data, so never run it against an installation people use.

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

There is no mail configuration, and none is needed. See
[Accounts and passwords](access.md#accounts-and-passwords).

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
