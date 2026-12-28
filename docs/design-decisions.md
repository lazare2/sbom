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

## Secret scanning

**No copy of any code is kept.** A scan asks `git ls-remote` for the newest commit and downloads
nothing when it has not moved; otherwise it clones into a temporary folder (only the commits since
the last scan, after the first time), runs gitleaks and deletes the folder. Keeping mirrors would make
scans faster but would turn the platform into a second store of every repository's code, with
everything that implies for access and backups. With thousands of repositories, most have no new
commit on a given night, so the check costs one small request each.

**The secret is never stored.** A SHA-256 of it recognizes the same value in other repositories (and
lets one decision cover them all); a masked hint lets a person recognize which key it is: 16
characters or more show the first and last four (`glpa••••••••N2pQ`), 8 to 15 the first two,
shorter ones nothing; always eight dots, so the hint does not tell the length (0.12.0; before, a
sixth from the start and two at the end). The full value is only seen in GitLab, through the link
to the line. The Excel export carries the same, never the
value.

**Nothing in a repository can hide a secret.** gitleaks honors `gitleaks:allow` comments, a
`.gitleaksignore` and a `.gitleaks.toml` in the repository. All three are under the control of
whoever committed the secret, so the platform reports such findings anyway, marked, with who added
the allow and in which commit, and never lets the repository's files change the rules. The rules are
set in one place, by administrators.

**False positives are hidden, not dropped.** Rules turned off, skipped paths and test folders set
`hidden_by` on findings that are kept: loosening the rules brings them back at once, without a scan,
and the Overview says how many are hidden. Only placeholder words go to gitleaks itself (it is the
only one that sees the secret), so they affect later scans only. Skipping test folders is offered but
off by default: real keys end up in tests too, and marking them Test data with a reason keeps a
record.

**One finding per repository, rule, file and secret**, however many commits touch it, with the
oldest commit as "introduced by". A secret moved to another file is a new finding; the same value is
linked by its hash.

**Who sees findings is a setting**, because secrets are more sensitive than vulnerabilities: by
default administrators and the chosen roles on the projects they can open; or administrators only.
A repository linked to no project is for administrators. Decisions are for administrators and the
leads of the project's squads; deciding "for every repository with this value" is for
administrators only, because it reaches projects a lead cannot see.

**Scans run inside the API process**, a few at a time from a queue in the database (survives a
restart), rather than in a container of their own as first planned: git and gitleaks are separate
processes already, the limits (size, time, how many at once) keep the load bounded, and one fewer
container keeps the offline install simple. Worth revisiting if scanning ever slows the pages.

**A fix is never guessed.** A version that is too low looks fixed and is not, so a version named for a sister package is a
"possible fix" and no upgrade target. Between two answers the platform gives the weaker one.

**NVD is not used for fixes.** It adds product data late or never, names products and not packages, and for Spring Framework it named
versions that are not public. Grype's own use of NVD data stays as it is.

## Repositories nobody checks

- **Never "fully checked".** A link and a build say that a project checks the repository, not that every folder in it is checked.
- **"No sign of a check" needs a look for missing links first.** Otherwise a repository that only lacks its link would look forgotten.
- **Read from the default branch, so shown apart from builds.** What an image really has is under "Runs on".
- **The end of support is worked out when a page is opened**, from the list in the release. A new list needs no new round.
- **Packages of repositories go into `component`, marked.** The scanners need them there. A table of their own would mean a second
  copy of every scanner's work. The mark (`repository_component`) keeps them out of everything about projects.
- **A package nobody has any more keeps its row, not its findings.** Deleting the row could make an upload fail that is using it.
- **No "Accept risk" for a repository.** An accepted risk belongs to a project, and changes its figures.
- **Build packages are read apart from the build.** A failed second read would otherwise take away packages that are known. They have
  tables of their own, as in `component` every scanner and figure would find them.
- **Only malicious or not for build packages.** Their vulnerabilities do not reach the product, and there would be thousands.
- **Nothing is cloned and only two kinds of files are downloaded**, so `read_api` is enough and no other secret passes through.

## CVE records

- **A table for the load, then one transaction**, instead of a load number on every row: readers need no rule, and no second copy
  of the records stays behind.
- **A record alone is never a confirmed fix.** `lessThan` is the first version outside the range, not a promise that it was released.
- **A minimum for the first load.** Half an archive looks like a whole one when there is nothing to compare it with.

## Published versions

- **"Missing" needs proof, "not checked" does not.** It takes a fix away, so both lists must have been read, and the public one must know the installed version.
- **Every registry's own order**, beside the older one for all kinds. "The next version" must be a real release: of 123,000 releases the older rule named a
  pre-release after 3,472.
- **`api.deps.dev` for most, the registry itself for Python, PHP and Go.** One address for five kinds is easier to allow on a firewall. For Python it lists old files
  that are no versions, for Go it lacks versions of one module in three.
- **Both packages published in the same versions** was tried as one more condition for a confirmed fix, because of Vaadin. It would have taken away 36 of 968 and
  none was wrong, so it was not built. The condition that the vendor's record names the version already keeps Vaadin out.

## Automatic emails

**One message per recipient.** Each is built from what that recipient may see at the moment it is sent,
so a change of access counts at once, and nobody learns who else is on the list.

**The database decides what was sent.** One row per email, recipient and period, with a unique index:
a restart or a second process cannot send twice. A message that was being sent when the process
stopped is marked *May have been sent* and left alone: a missing email can be sent by hand, a repeated
alert teaches people to ignore alerts.

**Alerts fire once per problem and project.** A fixed problem that comes back is not sent again. Findings
come and go with database updates, and each return would be an email.

**A notification email of its own**, set by administrators or the directory and never copied from the
login name, because login names need not be mailboxes and may belong to somebody else.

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
- **General alerting.** No webhooks, and no messages about each ordinary vulnerability. The
  platform is a place to look, not a thing that interrupts you. Two things cannot wait for
  somebody to look and have an alert: a malicious package, and a vulnerability known to be used
  in real attacks. The rest is at most a daily summary, which people can turn off.
- **Elasticsearch or a search service.** Postgres with a trigram index is the
  right size for this.
- **Email to login addresses.** No invites, notifications, or password-reset links, so an
  account identifier never has to be a deliverable address. Recovery is admin-driven; see
  [Accounts and passwords](access.md#accounts-and-passwords). Automatic emails go to a separate
  notification email, and a deployment that leaves mail unconfigured never connects to a relay.
- **Custom HTML in emails.** Administrators write plain text and choose blocks. HTML would let one
  template break in some mail programs, load pictures that track the reader, or carry a script.
- **Checking whether a found key still works, or revoking it.** Checking a key means using it against
  its service, which this platform should not do on its own.
- **Self-service signup with access.** Password accounts are created by an admin
  only. Single sign-on can create an account on first sign-in, but that account
  reaches nothing until an admin grants it something or adds it to a squad.
