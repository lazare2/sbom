# Why it is built this way

**A project and its instances are separate.** A project exists once; an instance is that project in
one environment. Access, groups and accepted risks belong to the project, so they are decided once.
Builds and findings belong to the instance, because Test and Production run different builds. Before
this, the same service was two unrelated applications and every grant had to be repeated.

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
passwords. Adding one means writing a class and registering it in
`context.ts`; no route, session, or permission code changes. (Active Directory is connected
differently: people sign in through single sign-on, and the Directory module only reads which groups
they are in.)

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
  admin-driven; see [Accounts and passwords](access.md#accounts-and-passwords). The only
  outbound mail is the monthly report and the malicious-package alert, each to a
  recipient list configured on purpose, and a deployment that leaves mail
  unconfigured never connects to a relay.
- **Self-service signup with access.** Password accounts are created by an admin
  only. Single sign-on can create an account on first sign-in, but that account
  reaches nothing until an admin grants it something or adds it to a squad.
