# Vulnerability, malicious-package and secret checks

Three separate features, each with its own switch under **Admin → Security**, all off at first.

## Vulnerability scanning

Built in, using [Grype](https://github.com/anchore/grype), Trivy and OSV.dev together, and
**off by default**.
Enable it under **Admin → Security → Vulnerability Scanning**; the update interval is on the
same page.

Grype ships inside the container image, built there from its source at a fixed version (0.124.0) with
a current Go, so that fixes in Go and its libraries do not have to wait for a Grype release. Pinned so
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
ticks it. The switches are under **Admin → Security → Vulnerability Scanning**.

No single database is complete. CVE-2026-47892 against spring-webflux 6.2.0 shows why:

- **Grype** reported it with no fix. That is not a gap in Grype. GitHub's advisory records
  the 6.2 line as "last affected 6.2.19" because the 6.2.20 fix is an *Enterprise
  support only* Spring release that never reached Maven Central.
- **Trivy and OSV** both report the open-source fix on the next release line, **7.0.9**.
- The merged finding says "fixed in 7.0.9" with a **Major upgrade** badge, and its hover text shows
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
- **What it says.** Severity is the highest any scanner gave for that package, with the CVSS that goes
  with it (see [One vulnerability in several packages](#one-vulnerability-in-several-packages)). Fix versions are every fix any
  of them named that is newer than the installed version, lowest first. Descriptions,
  aliases, CWEs and references are combined. `component_vulnerability.found_by` records
  which scanners reported it, and `source_details` records what each one said: its own
  id, severity, fix state and versions, and the version range it matched.
- **Only fixes for the installed version** (`fix-versions.ts`). Each scanner's fix versions that are not
  newer than the installed one are dropped before merging; when none is left the finding says "no fix
  yet". When no scanner names a fix, the version after "upgrade to" in the description is used if it is
  newer and of the same major version, and shown as "from the description"; never for "won't fix" or
  sentences about paid releases, and never when the advisory gives that version to another package
  only (see [Fixes named for other packages](#fixes-named-for-other-packages)). Operating system packages are left out of both: the distribution
  states the one fix for its release.
- **"No fix yet", "fix unknown" and "won't fix" are three different answers** and are shown
  as such. They used to render identically. See [What to do about a finding](#what-to-do-about-a-finding).
- **Run the ones that work.** A scanner that is switched on but cannot run (binary missing,
  database not downloaded, address not yet allowed through the firewall) is left out of
  the sweep, and the admin screen says why. The sweep's watermark is the moment the set of
  usable local scanners or any of their databases last changed, so a database update, a scanner
  switched on or off, or one that comes back all re-queue the estate. A local scanner that fails
  mid-match sits out for 30 minutes rather than blocking everything. Xray counts only as switched
  on or off: it works apart from the sweep (see "Xray's own pace").
- **Only the scanner that changed runs again.** Each scanner's own answer per package is stored
  (`component_scan_result`) with the database build and scanner version it came from. When the
  estate is re-queued, a scanner runs only for packages whose stored answer is from another build
  or version; the other scanners' stored answers are merged with it as they are. A new package, or
  one reset because what is sent for it changed, is asked of every scanner. A version checked on
  the side (a recommended upgrade, `transient`) has an id that means nothing outside its call: no
  stored answer is read or written for it.
- **Everything matches locally.** Each scanner downloads its database through the service's
  proxy settings and matches offline. Nothing about the estate leaves the network except,
  for OSV, the names of the ecosystems in use. Firewall openings needed:

| Scanner | Downloads from | Volume |
|---|---|---|
| Grype | `grype.anchore.io` | `/data/grype-db`, ~4 GB |
| Trivy | `mirror.gcr.io` (an OCI registry; set `TRIVY_DB_REPOSITORY` to use an internal mirror) | `/data/trivy-db`, ~2 GB |
| OSV.dev | `osv-vulnerabilities.storage.googleapis.com` (one archive per ecosystem; not the malicious-package feed's address, which is GitHub) | `/data/osv-db`, ~1 GB |
| JFrog Xray | your Xray server | none |

**Programs compiled into an image** (the official PHP, Node, Python and httpd images build them
from source) have no package manager entry. Syft finds them as files and records them as
`pkg:generic/php-cli@8.3.35` with a CPE (`cpe:2.3:a:php:php:8.3.35:...`). Grype matches such a
program only by its CPE, so the CPE is sent for these and only these (`cpeForGrype` in
`grype-output.ts`): packages with a real ecosystem match exactly by package address, and a
guessed CPE there brings false matches. Trivy and OSV cannot match them at all; Xray can for the
names it knows. CPE matching uses NVD's data inside Grype's own database (no extra download), and
waits for NVD: a new flaw appears once NVD has recorded which versions it affects, days to weeks
after it is published. PHP installed from Debian or Alpine packages is matched by the
distribution's advisories at once. These programs count with the runtime image.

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

### What JFrog Xray can check

Xray is asked with its dependency scan (`POST /xray/api/v1/scan/graph`), at most 1,000 packages
per request, one request after another (5,000 took 22 seconds on Xray 3.150 in a probe, but real
batches report far more findings). Each request may take 5 minutes; one that does not finish is split
in half and retried, down to 125 packages, before Xray is left alone for a while.
The error then names the number of packages, the wait and Xray's last status. Each package is
sent under Xray's own name for it, and a name Xray does not know comes back with nothing found,
so only forms proven against a live Xray (3.150, December 2026) are sent. Packages that cannot be
named stay **not checked** by Xray.

| Packages | Sent as | Notes |
|---|---|---|
| Debian | `deb://debian:bookworm:openssl:3.0.11-1~deb12u2` | code name and *source* package (Syft's `upstream`); release number for a release newer than the table |
| Ubuntu | `deb://ubuntu:jammy:curl:7.81.0-1ubuntu1` | code name and source package; an Ubuntu release with no known code name is not sent |
| RHEL, CentOS, Rocky, Alma, Oracle, Amazon Linux, SUSE | `rpm://8:openssl:1:1.1.1k-4.el8` | major release (`2` and `2023` for Amazon Linux), epoch kept |
| Alpine | `alpine://3.18:libssl3:3.1.4-r5` | release to two parts, or `edge` |
| Maven, npm, Go, NuGet, Cargo | `gav://g:a:v`, `npm://@scope/name:v`, `go://module:v`, ... | |
| PHP (Composer) | `composer://vendor/package:v` | |
| Python, Ruby | `pypi://flask-cors:v`, `rubygems://rack:v` | underscores become dashes |
| Go standard library | `go://github.com/golang/go:1.20.0` | |
| Conan, Dart, Swift | `conan://name:v`, `pub://name:v`, `swift://github.com/owner/name:v` | |
| Programs found as files | `cpp://nodejs:16.13.0`, `cpp://php:8.3.35` | Node, Java (OpenJDK), Python, PHP (`php-cli`, `php-fpm`, `libphp`), Apache httpd, HAProxy, memcached, Ruby, Erlang, curl, nginx, busybox, redis, PostgreSQL, SQLite, zlib, OpenSSL |

**Not checked by Xray:** Fedora, Photon and Mariner packages, Conda, CocoaPods, Hex, CRAN and
Bower, .NET, and other programs found as files; they matched nothing in any form. The epoch matters:
without it Xray compares against epoch 0 and reports fixed versions as affected.

`scripts/xray-probe.py` repeats the test against any Xray: it sends only public, known-vulnerable
packages, and prints neither the address nor the token. When the forms change, raise
`XRAY_NAMING` in `xray-coordinates.ts`: every package is then matched again with Xray.

**Connecting.** An Xray whose certificate comes from the organization's own CA is trusted once
that root CA is in the installation's `ca` folder (PEM or DER), as for Active Directory; **Accept
a private certificate authority** switches the check off instead, for when no CA can be had.
`HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` apply to Xray as to everything else.

**Xray's own pace** (`xray-lane.ts`, since 0.13.0). Xray publishes no database date, so nothing says
when its answers change. It has a queue of its own, and the local scanners, uploads and database
updates never wait for it:

- packages Xray has never seen (a new upload, or Xray just switched on) are sent at once;
- every package is asked about again once per round, 24 hours unless changed (**Check every package
  once in**, 6 to 168 hours), the longest unchecked first, about 250 packages per request, spread
  evenly: 40,000 packages are about 160 requests a day, one every 9 minutes;
- its stored answer is merged with the local scanners' and stays until the next one, whatever its
  age. Until its first answer a build says "Xray is still checking N packages";
- when it does not answer, it is tried again after 5 minutes, doubling up to an hour, then runs up to
  4 times faster until it has caught up. A request it accepts but cannot finish is set aside for 6
  hours, so one difficult package cannot stop the round;
- saving the connection asks about everything again, since it may be another server.

**Is Xray's data up to date?** (since 0.14.1) An outdated Xray answers "nothing found", which looks like
clean. The page compares stored answers, without asking Xray anything: the 10 newest CVEs of this year
and last that at least two other scanners report, one per package, known here for a week, on packages
Xray has answered for. If Xray misses all of the newest 5, it says **Xray data may be outdated**. With
fewer than 5 to compare it says so. **Test connection** also asks about one recent CVE
(`XRAY_RECENT_CONTROL` in `xray-coordinates.ts`); replace it with a newer one now and then.

Trivy (0.77.0) and osv-scanner (2.8.1) are built into the API image from source in the same way. On a native install, `npm run scanners:install` fetches both into
`var/bin/`, checksum-verified. **Import from file** accepts Grype's `.tar.zst` or Trivy's
`db.tar.gz`. OSV's databases can only be downloaded.

gitleaks (8.30.1, also built from source) ships in the API image too, at `/usr/local/bin/gitleaks`, with git (from Alpine), for secret scanning. Upgrading
it is an edit of the `gitleaks` stage in `packages/api/Dockerfile` and of
`GITLEAKS_PINNED_VERSION` in `packages/shared/src/schemas/secrets.ts` (a test checks that they
agree).

## Source packages

A JavaScript project is often bundled: its packages end up inside one file, and a scan of the image does
not see them. The project's lock file does list them. The platform can read that file from GitLab, at the
build's exact commit, and add its packages to the same build. **Off by default**: Admin → Integrations →
GitLab → **Source Packages** (Off, chosen projects, all projects).

**What a pipeline has to send:** `commit_sha`, and best also `repository_url` or `repository_id`
([api.md](api.md)). The current CI templates do. Older pipelines keep working and their builds say "Source: not checked".

**How it works**

1. The upload is stored and answered first. Reading happens afterwards, two builds at a time. A slow or
   missing GitLab never slows or fails an upload. Temporary errors are tried again after 1, 5, 15, 60, 180, 360 and
   540 minutes, then the build says "could not be read". "Not found" and "no permission" are not tried again.
2. Only a repository **linked to the project** is read, and only on a connected GitLab server. When a build
   names a repository that is not linked, nothing is read; the link is proposed and an administrator approves it.
3. Only the exact commit is read, never a branch instead. The answer's commit id is compared with the one asked for.
4. The files of that commit are listed (up to 10,000 files and six folders deep; past that the build says so).
   Downloaded and built folders (`node_modules`, `vendor`, `dist` and others), folders starting with a dot and links are skipped.
5. Only the lock file (up to 30 MB) and the `package.json` beside it are downloaded. Nothing is cloned, no
   package manager runs, and no code of the project runs. The files are read in a thread with limits on time
   (60 seconds), memory (1 GB) and packages (50,000).
6. The lock file is not kept, only the list of names and versions, without download addresses. The same
   file at the same commit is read once, for every build and environment.

| Found | Result |
|---|---|
| One lock file (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) | Read |
| Several, in different folders | "Choose a lock file": an administrator, the squad's lead or the tribe's manager chooses once, for every environment and later build. One, several, or none (image only) |
| Two kinds in one folder | `packageManager` in `package.json` decides; otherwise somebody chooses |
| `package.json` without a lock file | "No lock file": the exact versions cannot be known |
| Neither | "Nothing to read". A good answer, not a warning |
| Damaged, empty, or a format the platform does not know | "Could not be read", with the reason. Never a partial list, never "0 packages" |

**What is left out, and counted:** packages only for development, the project's own packages, links and
local folders, and entries without an exact version. Where the lock file cannot tell development packages
apart (Yarn workspaces, Yarn format 4), they stay in and the build says "may include development packages".

**In the build.** A package in both the image and the lock file is stored and counted once. One only in
the lock file has the label **From source** and counts under Application. It may be bundled into the code, or not shipped at all.
Everything else treats it like any package: vulnerabilities, malicious packages, search, exports, recommendations.

**Comparing builds.** A build whose source was not checked can follow one whose source was. Then
nothing is called removed, fixed or new because of that:

| Before | Now | A package only in the lock file is |
|---|---|---|
| Not checked | Checked | **Newly visible**, not introduced |
| Checked | Not checked | **Not checked**, neither removed nor fixed |
| Checked | Checked, same lock files | Compared as always |
| Checked | Checked, other lock files | Newly visible, or not checked |

A package that moved from the image to the lock file, or back, stays the same package. Findings that pause
keep their first-seen and target dates, and are not announced again when they come back. In Trends and the monthly
report the open count drops while a source is not checked; a hollow mark and a note say for how many projects.
Totals over several projects say for how many the source was checked.

**KEV Alerts.** What the first round of reading finds is sent as one email per person: alerts for findings
only in a lock file wait while other projects are still being read for the first time, for 24 hours at most. Alerts about the image never wait.

**Checked against the package managers.** The reader was compared on public projects with each package
manager's own listing, and with Syft:

| Lock file | Package manager's own list | Syft |
|---|---|---|
| npm 1 | Same 834 in total. 397 kept against npm's 391: npm calls six packages unneeded that the file does not mark | Reads nothing |
| npm 2 and 3 | Same, apart from the repository's own packages (left out here) | Same, apart from the own packages |
| pnpm 5, 6, 9 | Same, with and without development packages | Same for 5 and 6; for 9 it keeps development packages |
| Yarn classic, one package | Same 76 as a real production install | 127: 52 too many, 1 missing |
| Yarn classic, workspaces | Same 2,285 apart from one link; development packages included | 944 |
| Yarn 4, one package | Same 190 as Yarn's own pruning | 254: 67 too many, 3 missing |
| Yarn 4, workspaces | 1,504, plus 178 own and 3 local left out | 432 |
| Composer (only for repositories without a project) | Same 69, one public project | Same 69 in its image; from the file alone it adds the development packages |

Yarn formats 4, 6, 8, 9 and 10 were tried; 5 and 7 were not, and format 10 was not compared for its newest Yarn (4.19).
Adding a type of file: one entry in `LOCK_FILES` (`modules/source/lockfiles.ts`) and a test.

## Repositories nobody checks

The platform can look at the repositories in GitLab and say which ones no project checks, and what their Dockerfiles
start from. **Off by default**: Admin → Integrations → GitLab → **Repositories** (none; linked repositories and chosen
groups; every one the token can read). The list is under Admin → Integrations → **Repositories**. It changes no figure of
any project, report or email.

**What is read.** Once a day, one request at a time per server with a pause of half a second, behind every other use of
GitLab. A new build's lock file always goes first. A repository whose last activity did not change is not asked about, but
each one is looked at every 30 days. When the newest commit is the one already read, nothing more is asked.

- The names of the files on the default branch. They say which languages it uses. GitLab's own languages are shown beside them.
- The text of Dockerfiles (10 at most) and `composer.json` (5 at most), up to 200 KB each. **No other file is downloaded.**
- Only facts are stored: image names, versions, file paths. Never the text of a file. A name that is not a valid image name
  or version is dropped and shown as "could not be read", so a password in an `ARG` cannot end up in the database.
- Folders `vendor`, `node_modules` and `bower_components` are not looked into. Links and submodules are not followed.
- At most 60 requests per repository. Past that it says **Incomplete**, never "none".

**Who checks it**

| State | Meaning |
|---|---|
| Checked | Linked to a project with a current build. "No recent build": the newest one is older than the limit for stale projects |
| Linked, no build | Linked, but the project has no build |
| Probably checked | A build names it, or its name matches a project. Link it, or say "Not this project" |
| No sign of a check | No link, and the look for missing links found none |
| Not known yet | No link, and that look is switched off, failed or did not run since the repository appeared |

**Base images.** The last stage of a Dockerfile ships; the others are build stages. `ARG` defaults are filled in; without one
it is "set by the build". The end of support comes from the list shipped with the release. "Version unknown" is a tag without
a version (`latest`); "end of support not known" is an image that is not on the list. Neither means it is fine.

**PHP version.** From the Dockerfile. Without one, what `composer.json` asks for, as written ("asks for PHP ^8.1"). That is a
wish, not the version that runs, so it is never called supported or not.

**When something goes wrong.** After "too many requests" (429) that server is left alone until the pause GitLab names is over.
A refused token stops the round and shows in **Needs You**. A repository that disappears is asked about once: archived, marked
for deletion, or "deleted or not visible" (GitLab gives the same answer for both). When half or more vanish at once, none is
marked. The last result stays. A round goes on after a restart where it was.

**How long a first round takes.** An ordinary repository takes 4 to 7 requests, each about 0.7 seconds with the pause: roughly
1 to 1.5 hours for 1,000 repositories and 5 to 7 hours for 5,000. This is worked out, not measured on a large GitLab. Later
rounds ask only about repositories that changed.

### Packages of these repositories

For repositories without an image: which npm and PHP packages they use, and which are vulnerable or malicious. **A switch of
its own, off by default**, under the same page: **Packages of Repositories**. It needs the look above, because both are read
in one round. Administrators only.

**Whose packages.** Only repositories with "no sign of a check". Choose them in the list (**Choose repositories**), or let the
setting take every one of them. "Probably checked" is left out until someone says the suggestion is wrong. **Stop reading** on
a repository's page also keeps the setting from taking it again.

**What is read.** `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` and `composer.lock` with the manifest
beside them, on the newest commit of the default branch: 20 lock files and 40 more requests at most. Every lock file is kept apart. The text is
never stored. Development packages are left out (`packages-dev` in `composer.lock`), and so are versions that are only a branch,
such as `dev-main`. For builds, `composer.lock` is still not read: there the packages come from the image.

| State | Meaning |
|---|---|
| Read | Every lock file was read |
| Incomplete | A lock file could not be read, or a limit was reached. More may be missing |
| No lock file | Only `package.json` or `composer.json`: exact versions are not known, so nothing is checked |
| Could not be read | Nothing is known. This is never shown as "none" |

**No project's figure changes.** The packages are checked by the same scanners, but every page, report, email and search of
projects leaves out packages that only repositories have. When a build later brings such a package, what was found out about it
is dropped and it is checked like any new package.

**Scanners.** Packages of builds always go first, for Xray too. The settings say how many packages came only from repositories.

**Malicious packages** show on the repository's page and in **Needs You**, not in emails, until someone presses **Seen** or the
package is gone from the lock file. **Lock files that could not be read** have a line there too.

**Packages used for building only** are checked for malware when [Build packages](#build-packages) is on. The page marks them
**Build only**, and they are not in its package count.

**When a result goes.** Once the repository is linked to a project, stopped, or gone, it is not read any more, and its last
result is removed after 30 days. Switching reading off keeps the results, and they are still checked for new vulnerabilities.

## Secret scanning

Code: `packages/api/src/modules/secrets` (`git-scan.ts` one scan, `secrets.service.ts` settings,
scope, queue and storing, `secrets-read.service.ts` what the pages show). Off by default.

**Which repositories.** `secret_repository` holds one row per GitLab repository in scope: every
repository linked to a project; with the "chosen groups" setting also every repository of the
GitLab groups in `secrets.config` (`groups`, subgroups included, repositories only shared with a
group left out); with "every repository" everything each server lists. Archived ones are left out.
Linked repositories are brought in once a minute; the lists from GitLab when the setting is saved
and at each scheduled round (`group-scope.ts`). When a chosen group cannot be listed, no repository
of that server is taken out of scope. A repository that falls out of scope keeps its findings and is
not scanned.

**One-off scans** (`one-off.service.ts`; Secrets -> One-Off Scan, administrators only). One
repository of a connected server, named by its GitLab id and never by an address, on its default
branch or one other, with its whole history. They go first in the queue and share its places,
limits and detection rules, but have tables of their own (`secret_one_off_scan`,
`secret_one_off_finding`), so nothing of them is counted in the Secrets area. Findings cannot be
decided on. Deleted 30 days after the scan (`ONE_OFF_KEPT_DAYS`), also while secret scanning is
switched off, or by hand. Audited as `secret_one_off.request` and `secret_one_off.delete`.

**The queue.** `secret_scan_run` rows: waiting, running, then done, unchanged, failed or too_large.
"Scan now" (a repository, a project, a finding) and "Scan all now" go first; scheduled rounds start
only in the time window, if one is set. 1 to 4 at once. A server restart puts running scans back
to waiting.

**Which branches.** The default branch, plus each branch listed for an environment (Administration
-> Security -> Secret Scanning, Branches per environment; exact names, stored in `secrets.config`
as `environmentBranches`) that the repository has. Not every branch. Names are checked
(`secretBranchNameSchema`: letters, digits and `. _ / -`, no leading `-` or `.`, no `..`), and
reach git only behind `refs/heads/` or `refs/remotes/origin/`. `secret_repository_branch` keeps
where each branch's last scan stopped (`last_commit`), and whether the last scan still covered it
(`scanned`).

**One scan** (`scanRepository`):

1. GitLab's API gives the repository's current path, default branch and size; past the size limit
   it is skipped as too large.
2. `git ls-remote --symref` gives every branch's newest commit. The branches to scan whose commit
   is the one read last time are skipped; none changed: done, nothing downloaded. If GitLab names
   a default branch the repository does not have, the branch HEAD points to is used.
3. `git init` and `git fetch` of the changed branches into a fresh temporary folder: the whole
   history the first time, then `--shallow-since` the oldest of their last scanned commits' dates
   (less a day). Then, branch by branch (checked out in turn), steps 4 to 6.
4. The repository's own `.gitleaks.toml` and `.gitleaksignore` are noted (shown on the
   repository and in each finding's popup), the ignore list is kept for step 5, and both are
   deleted from the download. gitleaks gets the platform's rules file (`--config`) and an empty
   ignore folder (`--gitleaks-ignore-path`); `GITLEAKS_CONFIG` is removed from its environment.
   Without this, a developer could hide every finding by committing either file (tested: a
   `.gitleaksignore` still works against `--config`, only deleting it stops it).
5. `gitleaks git --ignore-gitleaks-allow` reads the branch's commits since its last scan
   (`--log-opts last..refs/remotes/origin/<branch>`), or all of them. `gitleaks dir` reads its
   current files.
6. In memory, each secret becomes a SHA-256 and a masked hint (16 characters or more: first and
   last four; 8 to 15: first two; shorter: none). A later scan updates a stored hint. `git cat-file --batch` reads each
   finding's lines at its commit to see `gitleaks:allow`; `git log -G` finds who added an allow to
   a current file. A finding the `.gitleaksignore` lists (`commit:file:rule:line` or
   `file:rule:line`) is marked allowed the same way, with who listed it (`git log -S`).
   Committers come from `git log`.
7. The folder is deleted, whatever happened.

**Detection rules** (Administration -> Security -> Secret Scanning, setting `secrets.rules`,
audited as `secret_scanning.rules`). gitleaks' built-in rules (about 220; they already skip
`node_modules` and many placeholders) plus:

| Setting | Applied by | Effect |
|---|---|---|
| Rules turned off | the platform (`hidden_by = 'rule'`) | Hidden, reversible without a scan |
| Skipped paths (regular expressions, case-insensitive, checked by PostgreSQL on save) | the platform (`'path'`) | Same |
| Skip test folders (`SECRET_TEST_PATH_PATTERN`; off by default) | the platform (`'test_folder'`) | Same |
| Placeholder words | gitleaks (stopwords in the rules file) | Not reported by later scans; found ones stay |

`hidden_by` is recomputed for every finding when the rules are saved and for a repository after
each scan. Hidden findings count nowhere; Findings lists them under "Hidden by detection rules",
and the Overview's Open tile says how many there are. The preview
(`POST /admin/secrets/rules/preview`) counts what a change would hide before saving it. The starter
set skips vendored folders, minified files, source maps and lock files, with five placeholder
words.

The token reaches git in its environment as an `Authorization` header (`GIT_CONFIG_*`), never on
the command line or in an address; git's prompts, system and user settings and credential helpers
are off. The server's CA certificate (Integrations > GitLab) is written to the temporary folder for
`http.sslCAInfo`. `HTTPS_PROXY` and `NO_PROXY` apply as for every other call.

**Findings.** `secret_finding` keeps one row per repository, rule, file and secret hash, however
many commits touch it. The commit is the oldest one seen (the one that added it); a gitleaks:allow
seen once stays recorded, with who added it. `secret_finding_branch` records each branch a
finding was seen on, with `in_current` for that branch (true: in its current files at its last
scan). A finding's own `in_current` is true when a branch still scanned has it in its current
files, false when it is only in history. A branch dropped from the lists (or deleted) keeps its
findings, shown as no longer scanned; they stop counting as current code. A finding's environments
are those whose lists hold one of its branches (worked out when read, so changing the lists needs
no scan); Findings filters by branch and by environment (`environmentId`). 0.12.0 put every
existing finding and repository on its default branch. Decisions (`status`: open, revoked,
false_positive, test_data) need a reason and are audited as `secret_finding.decision`. An
administrator can decide **for every repository with this value** (`status_everywhere`): every
copy with the same hash gets the decision, and so do copies found later that were never decided
(a reopened one stays open). Reopening everywhere reopens those copies and stops the copying.

**Who sees what.** Administrators see every repository. With the "roles" setting, the chosen roles
(every account counts as a member) see repositories linked to projects they can open
(`visibleProjects`); a repository linked to no project is for administrators only. Decisions:
administrators and the leads of a linked project's squads, or managers of its tribe.

**The token** needs `read_api` and `read_repository`, and the Reporter role.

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

**New packages first.** Packages nothing has checked (`vuln_scanned_at IS NULL`) have a pass of
their own, started by every upload. It runs beside a re-check and goes first at each scanner, so an
upload waits only for the one scanner run already going. A re-check takes the packages of current
builds first, the longest unchecked first, and reads which databases are installed before every
batch: one that arrives half-way is used from there on and does not start the re-check again. Until
its turn a package keeps its previous result, and a new build's figures appear as soon as all its
packages have been checked, against whichever database.

### One vulnerability in several packages

Scanners can rate the same CVE differently for two packages, so **severity and CVSS belong to the
finding**: `component_vulnerability` holds them for each package. A scan of one project therefore changes no
figure of another.

- Anything about a package or a project shows that package's own severity.
- One row for a vulnerability over several packages (the Vulnerabilities page, Package Search, groups) shows
  the highest of those it covers and counts once. The vulnerability's page shows each package's own.
- What is true of the vulnerability itself is worked out from all its current findings by fixed rules, so
  the order in which packages are checked never matters: **KEV** while any scanner's current answer says so,
  the highest **EPSS**, the longest description. A scanner that does not report something (only Grype gives
  KEV and EPSS) never clears it.
- When KEV starts or stops applying, every build holding the vulnerability is recounted.
- An accepted risk for one package shows that package's severity; one for all packages shows the highest.

Migration 0060 filled this from the scanners' stored answers. It leaves the setting row
`vulnerabilities.recount`, and the API recounts every build until that is done.

### Application dependencies vs runtime image

Every count is reported in two groups. Measured on a realistic container SBOM: **2,845
findings, 2,817 of them (99%) from runtime-image OS packages.**

The dashboards show a combined total *and* the split, with the split given the visual
weight - the combined figure is the one that gets quoted in a meeting, and on a typical
estate it is mostly a statement about runtime-image age. **No ranking is ever computed on the
combined figure**: **Vulnerable Projects** ranks on application dependencies (or on
runtime image alone, if the filter excludes dependencies), because ranking on the sum would
order projects by runtime-image age and bury the handful of findings a team actually chose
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
labelled *Runtime image (OS package)* instead. That also removes nearly all the storage cost,
since OS packages are the overwhelming majority of components in a container image.

#### The four origins

| Origin | How it is decided |
|---|---|
| **Runtime image (OS package)** | The ecosystem is a distro package manager. Certain, not inferred. |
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
**Admin → System → Maintenance** page under *Package Provenance*. It runs in batches and reports what is
left; each batch commits as it goes, so an interrupted run loses nothing. The card is not
shown at all once nothing is pending. A build whose raw SBOM has since been pruned is
reported as unreadable and left unmarked rather than being stamped as looked-at.

### CVE first

The same flaw can have a CVE, a GitHub id (GHSA) and distribution ids. Every list, report and
comparison shows the **CVE**, with the others behind a "+N". An advisory shows its own id only when no
CVE is known for it.

This is display only. Links, accepted risks and files meant for other tools keep the id the platform
stores. The rule is one function, `preferCve` in `packages/shared/src/advisory-id.ts`; the web app
shows it with `<AdvisoryId>`.

### One row per advisory

The estate advisory table on the vulnerabilities tab answers the other direction: not "how
bad is this project" but "how far does this CVE reach". One row per advisory, with the
packages it affects and the projects running them now. Choose **Also older builds** to add advisories
from older builds.

The package cell is a **count that expands to the packages behind it**, and the reason it is
a count at all is that one advisory affects many packages - there is no single name to put in
the cell. The list travels on the row rather than being fetched when opened, which is a
correctness constraint rather than an optimisation: the app/runtime-image split is a shared SQL
predicate rather than a column, so a list fetched from the per-advisory endpoint could not be
narrowed to the same scope, and a scoped count of 3 above an unscoped list of 8 is a
contradiction the reader cannot resolve. One query, one WHERE clause, no disagreement
possible. Entries are keyed on name **and** version to match what the count counts - eight
vulnerable versions of `openssl` is one name and eight rows, and the difference is the whole
finding.

The project count opens the same way.

Both halves report the same figures, including fix availability and KEV counts.
That symmetry is why `scan_vuln_summary` carries `os_fixable` and `os_known_exploited`: "is
a rebuild going to fix this" is the first question a reader has when they select runtime image
as a scope, and it cannot be answered from a severity breakdown.

The split is by **ecosystem**, not by `component.kind`, and that distinction is subtle
enough to be worth stating: only the distro *marker* (`alpine 3.20`) is stored as
`kind = 'os'`. The ~1,500 individual `pkg:deb/debian/...` entries in a real Syft SBOM are
ordinary CycloneDX `library` components. Splitting on `kind` looks right on synthetic data
and silently files the entire runtime image under "application dependencies" on real data.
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

### Speed of a sweep

Grype, Trivy and OSV run one at a time (`local-gate.ts`), because each holds its whole database in
memory. The most urgent goes next: new packages, then recommended versions, then the re-check. A
re-check's batches are sized to take about two minutes on this server, up to `GRYPE_BATCH_SIZE`
(default 5,000), so an upload never waits long for its turn. **Requests at the same time** under the
Xray connection, 1 to 8, default 2, is for new packages; the daily round sends one at a time. The
Scanners card shows, per scanner, the seconds per 1,000 packages over its recent batches.

`packages/api/test/bench/upload-during-recheck.ts` measures how long an upload waits during a
re-check of 40,000 packages, with stand-in scanners and a slow Xray: 112 minutes in
0.12.1, 2 minutes in 0.13.0 (the whole re-check: 121 and 63 minutes).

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

**Updates never block matching.** Each scanner downloads into a `staging` folder beside its live
database, and the finished one is swapped in between two scanner runs, which takes a moment. A
download that fails or is cut off leaves the installed database untouched. This needs free space for
a second copy while it runs. A switched-on scanner that has never had a database is tried at once,
then after 5, 15 and 60 minutes, then hourly.

Installing by hand, for a host with no route to the listing at all: fetch
`latest.json`, take its **`path`** field - a filename, not a link - prepend the base URL,
and upload the `.tar.zst` under **Admin → Security → Vulnerability Scanning**. The upload ceiling is
`GRYPE_DB_MAX_UPLOAD_BYTES` (1 GiB), deliberately separate from `INGEST_MAX_SBOM_BYTES`:
they differ by more than an order of magnitude, and sharing one limit meant tightening the
ingest limit silently broke the only install path an air-gapped deployment has.

Anchore rebuilds roughly daily, so a 3-hour check is a small listing request that usually
transfers nothing, not eight 141 MB downloads a day.

For an air-gapped machine, **Import from file** takes the `.tar.zst` archive through
`grype db import`, with no network involved.

### The status the pages show

Every page asks whether scanning works. Starting the scanner programs takes seconds, so the server
remembers the last answer and refreshes it in the background once it is a minute old. It is dropped
when a database, the scanners or the switch changes. The admin page always asks for real.

### What the admin panel shows

Scanner and database are reported **separately**, because they fail independently and need
different fixes. When the binary is missing, every resolution rule that was tried is listed
with the reason it failed - "not found" alone tells nobody where to put it.

There is deliberately **no field for the binary path.** A web form that sets an executable
the server then runs is a remote-code-execution primitive, and this project is meant to be
published; a default-on field like that becomes every deployer's vulnerability. The path is
`GRYPE_PATH` in the environment, where changing it needs deployment access.

### Accepted risks

An administrator can accept a finding as a risk, with a required reason, for one package
version, one project, or everything. Squad leads and tribe managers can accept one on a single
project of theirs, with a reason and an end date. On a project it covers every environment. Accepted findings are **excluded from every
count and ranking but never deleted** - a dashboard that only grows is one people stop
reading, and a silently dropped finding is one nobody can audit later. They stay listed
under Accepted risks with who accepted them and why.

### What to do about a finding

`packages/shared/src/next-step.ts` decides it once. The table by package, the flat list, the action plan,
exports and emails all use it. Every finding is in exactly one of three groups:

| Group | When |
|---|---|
| Can be fixed now | A fixed version exists. Major upgrades are included |
| Needs a decision | It will not be fixed here, the distribution's support has ended, it is a KEV without a known fix, or a fix is named only for another package (off until switched on) |
| Waiting | No fix yet, or the scanners do not say |

- **"Won't fix" is the distribution's answer, not the original project's.** NVD can name a fixed version that
  the distribution never ships. How sure the words are depends on who said it: for Ubuntu, Grype is enough
  ("Ubuntu will not fix"). For Debian only Trivy's `will_not_fix` is a refusal; otherwise the page says "Debian
  plans no separate security update", because a fix may still come with a regular update.
- The scanner's reason (`will_not_fix`, `end_of_life`, `fix_deferred`, `under_investigation`) is kept in
  `source_details` as `fixReason`. Answers stored before 0.16.0 have none and get the softer words until the next check.
- **End of support** comes from the list in `shared/support.ts`. A release that is not listed is never called ended.
- **The version** is the nearest one that clears everything with a fix on that installed version, checked by the scanner
  (`fix-target.ts`). It is worked out for each installed version: with 5.7.1 and 7.3.7 in one build, one goes to
  5.7.3 and the other to 7.8.6. The table, the action plan and Recommendations always name the same one. The
  package page speaks about the whole environment, so its version can be higher.
- **Major upgrade** means the first number changes. It is not said below 1.0, where any update can break things.
- Packages inside a tool the image brings (npm's own `tar`) are told by their folder, only when every place
  they were found is in it. They are fixed by a newer image, or by removing the tool.
- `needsDecision` in `scope.ts` is the same rule in SQL, for counts and searches over many projects. A test
  compares the two.

### Fix recommendations

Each finding carries its own *fixed in*, so a package with five advisories offers five
versions. The **Recommendations** view on a project's Vulnerabilities tab turns
those into one row per package (grouped by ecosystem and name), with a target for each
installed version:

1. **Minimum** - the lowest version that clears every advisory with a fix against that
   installed version. Three advisories fixed in 1.2, 2.3 and 1.8 give *at least 2.3*.
2. **Checked** - that version is put to the scanner as if it were a package (its purl
   with the version substituted, qualifiers such as `distro=` kept). If it is itself
   affected and a later fix exists, the next version is checked, up to five rounds. The
   row then reads *2.8 - no known vulnerabilities*, with *not 2.3 - it is affected too*
   beneath it, and **Why** shows the chain.

**Every recommended version clears every finding of that package that has a fix**, on every page, in emails, exports and
PDFs, also after the scanner check. Next to it stands how many **stay open** because no version fixes them ("7 stay open");
what the scanners no longer report in the new version is not counted. The Analytics PDF and the management report
also name a **smaller step** when an earlier version already clears every critical, high and KEV finding with a fix. All fixed versions an advisory names count as limits (`fix_boundaries`), not only those that may
be offered: with fixes in 4.0.10 and 4.1.3, 4.1.0 is no fix. When the advisory gives the package no fixed version of its
own, the version must also be known to be outside every affected range (`fix_ranges`). After a "last affected" version
nothing is known on that release line. If no version passes, none is recommended: "No common version".

Statuses: *no version clears all*, *no known vulnerabilities*, *N unfixed remain* (what the scanners report against the recommended version itself: it still carries
advisories with no fix), *not checked*, and *no fix published*. Packages with no fix are
hidden behind a toggle, since on a runtime image they are usually most of the list. The
scope filter (show all / application dependencies / runtime image) is shared with the
Findings view, and accepted risks are excluded as everywhere else.

The table is drawn first from stored findings, then the checked answer replaces it.
Checks are cached in `fix_candidate_check`, keyed on the purl and the database
watermark, so a new database re-checks and an unchanged one answers instantly. The first
check of a large runtime image costs a scanner run per round (about 45 s for 76 Debian
packages here); at most 400 packages are checked per request.

Version ordering is a cross-ecosystem heuristic (numeric runs, pre-release words, Debian
`~` and epochs); the scanner check is what catches its mistakes. These are
recommendations about vulnerabilities, not about compatibility.

### Fixes from other sources

**Admin → Vulnerability Scanning → Fixes From Other Sources** has four switches, all off after an upgrade: fixes the same
advisory names for other packages, the vendors' own CVE records, and two lists of [published versions](#published-versions): your own
package repository's and the public registries'.

### Fixes named for other packages

One advisory often names several packages. The scanners read only the installed one, so "no fix" can stand beside a
fixed version of a sister package. This switch uses what the same advisory says about the others. It sends nothing anywhere: OSV's
local database has it all.

| Answer | When | Group |
|---|---|---|
| Named by a scanner | A scanner names a newer version for this package. Always wins | Can be fixed now |
| From the description | As before | Can be fixed now |
| Confirmed from the advisory | A package of the same owner has the fix, it is the only version of its release line in the advisory, the vendor's CVE record names it for this package, and a list of [published versions](#published-versions) has it for this package. Only Maven, npm with a scope and NuGet | Can be fixed now |
| Fixed in another package | The same Go module under another `/vN`, or a package of the same name from another owner, while this one only has "last affected" | Needs a decision |
| Possible fix | A package of the same owner (Maven group, npm scope, first two parts of a NuGet name) has the fix, or the vendor's CVE record names a version (next section) | Needs a decision |
| No answer | Any other package: only a line in the finding's details | As before |

- **A possible fix is never an upgrade target.** It has no version in `fix_versions`.
- **How often it is right.** `scripts/measure-fixes.ts` takes public advisories whose fix is known, hides it, asks `decideFix` and compares. On
  December 28, 2026: of 968 confirmed fixes none was too low, 91% were right and 9% higher than needed. Of 4,697 possible ones 4% were too low,
  most of them `flow-server`, which numbers its versions apart from the `vaadin` of the same advisory.
- One function decides, `decideFix` in `services/scanner/decide-fix.ts`: no database, no network. In doubt it gives the weaker answer.
  When every version of this package is affected, a fix for the same owner's other package is only a line in the details.
- Operating system packages, "won't fix", pre-releases, withdrawn advisories and packages on the malicious list are left out.
- **The description's version.** `org.lz4:lz4-java` was shown as fixed in 1.10.1, which only `at.yawk.lz4:lz4-java` has. Such a version is
  no longer offered, also with the switch off; the details say which package the advisory gives it to.

How it is kept:

- `advisory_affected` has one row per OSV advisory that names an application package, written **before** the answers that rely on it.
  An advisory is used for a package when it is not older than OSV's answer **for that package**. While OSV sits out after an
  error it still counts; with OSV switched off it does not.
- `component_vulnerability` keeps the scanners' answer (`base_fix_state`, `base_fix_versions`, `text_fix_version`, `advisory_ids`) beside the
  final one (`fix_state`, `fix_versions`, `fix_answer`, `fix_details`). Everything that counts or filters reads the final one.
- **Deciding happens in the turn that stores** (`exclusively` in `sweep.service.ts`), and the switch is read there. Changing the switch sets the
  mark `vulnerabilities.fixes` with it; `workOutFixes` then goes through the findings in batches of 2,000 in the same turn, so a
  running scan cannot store answers for the old position.
- After an upgrade the new columns are empty until OSV has checked a package again. Empty means today's answer is the base answer, and the
  switch does not change such a finding. The page shows how many packages are done.

### The vendors' CVE records

A vendor's own record in the [CVE List](https://github.com/CVEProject/cvelistV5) can name a fixed version that the advisory leaves out. Example:
the advisory of CVE-2026-59414 gives `spring-boot-autoconfigure` no fix, and the vendor's record names 3.5.18. The switch **Use the
vendors' CVE records** reads them.

- **Alone a record gives a "Possible fix"**: the version its range around the installed one ends at, with the record's date. Compared with
  3,619 cases where the right version is known, 1.9% would be too low. So it is never offered as an upgrade.
- **Its ranges are a safety check.** Where the advisory names no fix for this package, a version that the record calls affected is not
  recommended, unless a scanner names it. Where the advisory does name one, the record's ranges are not used. Records are wrong too: in
  187 of 8,256 public cases the record names a later end than the advisory.
- **It needs OSV.** A record is read only for an advisory about this package with exactly one CVE. It is about the package only when it names
  the package with its registry, or its product is called exactly like the package, or it has one product and names every version the
  advisory gives to the others (`rangesFor` in `services/scanner/cve-records.ts`). A version the advisory gives only to packages of another owner
  is never taken from it.
- Only the vendor's part (`cna`) of published records is read. Pre-releases, commit ids and words such as "unspecified" are no versions.
  GitHub's form (`>= 2.0, < 2.3.1`), `changes` and `defaultStatus` are understood. `2.*` as an end means the rest of the 2.X versions,
  with `lessThan` as with `lessThanOrEqual`. An end that cannot be read is no end for affected versions; of unaffected ones only the first is taken.

Loading (`modules/cve-records`): the whole archive (about 230 MB) from `CVE_RECORDS_URL`, every night or once a week, between 1 and 5 in the
reports' time zone. The first load starts when it is switched on. **Load now** and **Import a file** do it at once; a file is
the `.tar.gz` that the address in [Network access](../deploy/README.md#network-access) gives. Nothing is downloaded while the switch is off.

- A thread of its own reads the archive as a stream (`archive.ts`). It is never unpacked to disk. About 80 MB stay in the database.
- The records are read into `cve_record_new`. Then **one transaction** brings `cve_record` up to date and writes the changed ones into
  `cve_record_change`: new, different, rejected or no longer in the archive. A scan sees all old or all new records.
- `workOutFixes` then works out the findings about changed records, also after a restart.
- An archive that ends early, or has less than 80% of the last one's records, is refused and the earlier records stay. The first
  one needs 300,000 published records, also from a file. The page shows files that could not be read or were too large.
- **An archive older than the records in use is refused**, also from a file or a copy behind `CVE_RECORDS_URL`. Its age is the date of its
  newest record (dates in the future are ignored). The page shows that date, in orange when it is more than 15 days ago.
- After a daily load, only the findings about changed records are worked out. Switching goes through all of them: 200,000 findings
  take about 20 seconds, in batches of half a second at most. With the lists of published versions on, 50,000 findings take about 15 seconds.
- A load that a stopped server left behind is ended at the next start, and its rows are removed.
- **Switching off** brings the earlier answers back at once. The stored records stay, but are neither used nor refreshed.
- Raise `CVE_READER` when records are read differently: they are then loaded again.

CVE List. Copyright © 1999-2026, The MITRE Corporation. The [terms of use](https://www.cve.org/legal/termsofuse) ask for this notice and the license in every
copy; the page shows both (`CVE_LICENSE` in `packages/shared`):

> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to
> reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and
> Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this
> license in any such copy.

### Published versions

A version named as fixed is sometimes not released yet, never was, or is only sold. Two switches, each with a list of what exists:

- **Your own package repository** (Artifactory, Nexus and others): an address for each kind of package, a user and a token if needed, and the CA
  certificate of your own authority. Nothing leaves your network. It also knows versions you have bought.
- **The public registries**: `api.deps.dev` for Maven, npm, NuGet, RubyGems and Rust, and the registries themselves for Python (`pypi.org`), PHP
  (`repo.packagist.org`) and Go (`proxy.golang.org`). `api.deps.dev` lacked versions of 228 of 709 Go modules, so it is not asked about them.
  Of the others it had all 939 releases of the last 30 days of 90 well-known packages, also those of the same day.
  **This tells the public source which packages you use.** Only names are sent, never versions, projects or environments.

Only both together give the full answer: the first does not know what is public, the second not what you have bought.

What happens to a finding whose named version is **known to be missing**, from the top; the first that fits counts:

| | When | Answer | Group |
|---|---|---|---|
| 1 | The version is published in another spelling (1.0 and 1.0.0, 5.2 and 5.2.RELEASE) | That spelling | As before |
| 2 | Later releases are published that are known to be outside **every** affected range | "32.1.1 is not published. 32.2.0 is the next version with the fix." The lowest one, and the lowest of each later release line with an affected range | As before |
| 3 | It is newer than everything published, and was named less than 30 days ago (`RELEASE_PATIENCE_DAYS`) | Not released yet | Waiting |
| 4 | It is newer than everything published, and was named earlier | No public release found | Needs a decision |
| 5 | Anything else | Fix not public | Needs a decision |

- A KEV in rows 3 to 5 needs a decision: limit access. A possible fix stays a possible fix in row 2.
- **"Missing" is said only** when the public list was read less than two weeks ago, for this version, and has the installed version too, and when your own
  repository, if one is connected, answered and lacks it as well. Everything else is "Availability not checked" and changes nothing: an error, a package
  that is not known there, no list yet. Withdrawn versions (PyPI, Rust) count as missing. Deprecated ones (npm) and unlisted ones (NuGet)
  can be downloaded; unlisted ones are never suggested.
  **Withdrawn (retracted) Go versions are not recognized**: Go's list does not mark them, so one could be named as the next version.
- **"No public release found" does not say that none exists.** `api.deps.dev` does not know every public Maven repository: some projects publish
  later versions in a repository of their own (Liferay, OpenSAML). The finding says so for Maven packages.
- **No version of the installed major version is offered.** "No fix exists in 3.x" is said only when none is named there. When one is named and known
  to be not public, it is "No public fix exists in 3.x"; when that could not be checked, "No fix is confirmed in 3.x". When your own repository
  has it, the sentence is left out, as the details name it.
- **Releases and their order have rules for each kind of package** (`ecosystem-versions.ts`): for npm, Go, NuGet and Rust everything with "-" after the number is
  a pre-release, for Python only valid PEP 440 versions count, Composer's `-pl` and `-p3` are releases, Maven has its own order. They
  are used for the lists only. Matching stays the scanners'.
- A state of the source code (Go's `v0.0.0-2026...-abcdef123456`) can be downloaded and is never missing. A later release with the fix is named instead.
- GitHub's advisories cut the versions of Jenkins plugins at the first underscore: `183.va` stands for `183.va_de8f1dd5a_2b_`. The full one is named when only
  one published version begins like that.
- With OSV off the ranges are not known, so row 2 names nothing.

How it is asked (`modules/package-versions`):

- **An in-house name never leaves.** The public registries are asked only about a package that Trivy or OSV names, Grype by more than a product's name (CPE), or
  a public advisory. What only Xray names is not enough. Your own repository is asked about all of them.
- Only packages with a finding that names a version are asked about. New ones are looked for every ten minutes; one request after the other, about two hours
  for the first 5,000 packages. Then again after a week, or after a day while a version is missing.
- **An answer with status 200 that is not a list is an error**, never an empty list: the content type, the form and the package's name are checked. (NuGet's own
  format and Go's name no package; there only the form can be checked.) Redirects to another server are not followed. After three errors in a row
  a server is left alone for 15 minutes, after "slow down" (429) at once, for as long as it asks.
- The token is stored encrypted, is never shown or logged, and goes to its own server only. When the address moves to another server it has to be typed again.
- An upload never waits for this: a new build uses the lists that are stored. When a list changes, only the findings of its package are worked out again.
- `package_versions` has one row per package and source. Switching off brings the earlier answers back at once. The stored lists stay, but are neither used nor refreshed.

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
comes back as `null` rather than as zeros, the runtime-image exposure section is dropped rather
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
| `PUBLIC_VERSIONS_URL`, `PUBLIC_VERSIONS_PYPI_URL`, `PUBLIC_VERSIONS_PACKAGIST_URL`, `PUBLIC_VERSIONS_GO_URL` | `api.deps.dev`, `pypi.org`, `repo.packagist.org`, `proxy.golang.org` | The public lists of versions, or mirrors of them in your network. Asked only while their switch is on. |
| `CVE_RECORDS_URL` | the CVE List on `codeload.github.com` | The archive of the vendors' CVE records, or a copy of it in your network. |
| `TRIVY_DB_REPOSITORY` | `mirror.gcr.io/aquasec/trivy-db:2` | Where Trivy pulls its database. Point at an internal registry mirror if needed. |
| `OSV_SCANNER_PATH` | unset | Explicit osv-scanner binary path. |
| `GITLEAKS_PATH` | unset | Explicit gitleaks binary path; otherwise `var/bin`, then `PATH`. |
| `GIT_PATH` | unset | Explicit git binary path for secret scanning; otherwise `var/bin`, then `PATH`. |
| `OSV_DB_DIR` | `./var/osv-db` | The per-ecosystem OSV archives. **A volume in a container.** |
| `OSV_SKIP_DISTROS` | `ubuntu` | Distributions not sent to OSV (or downloaded for it). See above. |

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

### Malware the vulnerability scanners report

Grype, Trivy and OSV report malware as well, as advisories. A finding counts as malware only on a
marker, never on words (508 real vulnerabilities mention "malicious"):

- a `MAL-` id or alias (OpenSSF's own records, which OSV serves);
- a link to an OpenSSF report file (`github.com/ossf/malicious-packages/.../osv/malicious/...`);
- weakness CWE-506 to CWE-512 (embedded malicious code and its kinds). Grype leaves the weakness
  out of GitHub's advisories, so keep Trivy or OSV on as well.

After every sweep batch these findings are filed under the OpenSSF report the advisory names (by id,
alias or link), or under a report of the advisory's own (origin `scanner`) when it names none. A
finding remembers the advisories it came from (`component_malicious.vulnerability_ids`), and those
advisories on that package are left out of every vulnerability list, count and upgrade line: one
flaw, one place. Disabling detection removes the rows and the findings are vulnerabilities again.

The Malicious Packages page shows one row per package, with every report of it and **Found by**
(OpenSSF, Grype, Trivy, OSV, JFrog Xray). An acknowledgement covers all reports of the package.

### JFrog Xray as a second source

When JFrog Xray is switched on under Vulnerability Scanning, enabling Malicious Package Detection
uses it too: there is no separate switch. Xray already checks every package for vulnerabilities, and a malicious package
comes back like any other issue: an `XRAY-` id, no marker. JFrog's documented marker is the
`malicious_package` field of the full issue record (`GET /xray/api/v2/events/{id}`), so:

- every Xray issue id stored (the scanner's own id, and `XRAY-` aliases of an advisory
  with a CVE) is looked up **once**, a few at a time (the parallel-requests setting), and again
  after 7 days because JFrog can re-classify an issue. Nothing is asked per package;
- only `malicious_package == "True"` counts. The words in a summary never do;
- a flagged issue becomes a report (id `XRAY-...`, reported by `jfrog-xray`) and a finding on each
  package Xray reported it for. An issue reached through an alias must also name the package;
- the issue moves from the vulnerability list to Malicious Packages, like the scanners' malware.

Each source keeps only its own rows (`malicious_package.origin`, `component_malicious.source`): the
feed matcher never touches Xray's, and the reverse. Xray findings show, and alert, even when the
OpenSSF feed has never been downloaded; the page then says only Xray looked. When Xray cannot be
reached nothing is removed. Disabling detection, or switching Xray off as a scanner, withdraws
Xray's reports and removes its findings; the looked-up verdicts are kept, so turning it on again
needs no new lookups. The connection test also
reads JFrog's own example, XRAY-189057 (the hijacked `coa`), and says whether it comes back flagged.

### Acknowledging a finding

Findings are never hidden. An admin records a decision - *investigating*, *remediated*, *not
affected*, *false positive* - with a **mandatory note**, and the finding stays on the list carrying
that label. There is deliberately no "accept the risk": that is a reasonable thing to say about a
medium CVE in a library nobody calls, and not about a package whose purpose is to exfiltrate
credentials.

### Alerts

Sent by a *Malicious Package* [automatic email](features.md#automatic-emails), once per package,
project and recipient: a package reaching a *second* project is news, the same pair found again is
not. *KEV Alert* does the same for vulnerabilities on the KEV list (used in real attacks).
Alerts wait for a running check to finish (at most half an hour), so what it finds is one email.

### Build packages

Packages that a lock file lists for developing and building only (`devDependencies`, `packages-dev`). They are not in the
product, so their vulnerabilities, licenses and versions are not looked at: thousands of findings would hide the real ones.
But a malicious one may have run in the pipeline. **They are checked for that one thing.**

**Off by default**: Admin → Integrations → GitLab → Source Packages → **Build Packages**. It needs source packages and the
malicious check to be on; for repositories nobody checks also **Packages of Repositories**. Switched off, nothing new is read, and
what was found stays.

**Reading.** From the lock files the platform reads anyway, so a new build costs no request more. For builds from before, the
lock file and its package.json are downloaded once more: one at a time with half a second between, behind new builds, in the time
window of Repositories. Two requests per lock file: about 25 minutes for 1,000 of them, 2 hours for 5,000. After "too many requests"
the server is left alone until its pause is over. **When it fails, nothing else about the build changes**: its packages, counts and
vulnerabilities stay, and the build packages say "not checked" or "could not be read". A former answer stays too.

| State | Meaning |
|---|---|
| Checked | Read, and every one compared with the installed feed |
| Checked as normal packages | The lock file does not say which are for building only, so all of them are in the build already |
| Nothing to read | No package.json |
| Not checked | Not read yet, or its source was not read. Never shown as zero |
| Could not be read | GitLab or the file gave no answer; **Try again** reads it now. When the GitLab server was removed: connect it and link the repository again |

The **first round** counts the current builds that can be read: with a lock file, and of a project that is chosen in Source Packages.

**Matching** follows the same rules as for other packages, again after every update of the feed. **Only the OpenSSF feed**:
Grype, Trivy, OSV and JFrog Xray do not check these packages, and the pages say so.

**Showing.** Marked **Build only** on the project's page, in Malicious Packages, in reports and in emails. It counts as a malicious
package wherever these are counted, never as a vulnerability, and it is not in the package count, the package search or the SBOM
export. A package that is in the product too is shown once, as a normal one. **Acknowledge** works the same.

**Emails.** The *Malicious Package* alert covers them. What the first round finds is held until the round is over, a day at
most, and sent as one email per person. A repository without a project sends none: it has a line in **Needs You**.

**Storing.** Tables of their own, for current builds only. The same list of packages is kept once, however many lock files have it:
expect 0.4 to 1 million rows for 1,000 lock files, 2 to 5 million for 5,000. When a newer build comes, the old list goes, but a malicious
package stays noted with the build that had it.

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
