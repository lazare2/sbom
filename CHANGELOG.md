# Changes

Newest first. Releases up to 0.7.6 are described in the GitHub release notes.

## 0.18.0 - 2026-12-28

**Some recommended versions change after the upgrade, also with the new switches off.** Two reasons:

- **Analytics, the management report, their PDFs, a CVE's page and the KEV email name the same version as the project's own table.**
  Up to now Analytics listed every version some advisory named, and the management report looked only at the critical and high
  findings. The version named now clears every finding that has a fix, so it is often higher. Where a smaller step already clears
  the critical, high and KEV findings, Analytics and the management report name it too ("Smaller step: 2.17.0 clears 3 of 8").
- **A version that belongs to another package is no longer offered**, see "Corrected" below.

**Every place that names a version also says how many findings stay open**, because no version fixes them: "1.8.1, 7 stay open".

**Fixes named for other packages of the same advisory** (Admin → Vulnerability Scanning → Fixes From Other Sources, off until switched
on). Many findings say "no fix" although the advisory names a fixed version for a sister package. See
[Fixes named for other packages](docs/scanning.md#fixes-named-for-other-packages).

- Switching it on moves such findings from **Waiting** to **Needs a decision**, as "Possible fix" or "Fixed in another package".
  Neither is ever recommended as an upgrade. Switching it off brings the earlier answers back at once.
- The finding's details, the Excel and CycloneDX exports and the API say which package has the fix, and in which version.
- Nothing is sent anywhere: the advisories come with OSV's database, which is needed for this.

**The vendors' CVE records** (same card, a switch of its own, off until switched on). The vendor's own record can name a fixed version that
the advisory leaves out. See [The vendors' CVE records](docs/scanning.md#the-vendors-cve-records).

- Switching it on moves some findings from **Waiting** to **Needs a decision** as "Possible fix". Nothing is confirmed by it.
- Where the advisory names no fix for this package, a version that the record calls affected is not recommended, unless a scanner names
  it. So a few recommendations can change.
- The page shows how old the records are. An archive older than the records in use is refused.
- The records are downloaded every night or once a week (about 230 MB, from `codeload.github.com`, which a firewall may have to allow
  for the path `/CVEProject/cvelistV5/`), or imported from a file. They take about 80 MB in the database. Nothing about your packages is sent.
- It needs the OSV scanner. Switching it off brings the earlier answers back at once.

**Whether a fixed version can be downloaded** (same card, two more switches, off until switched on): your own package repository, and the
public registries. See [Published versions](docs/scanning.md#published-versions).

- A version known to be missing is no longer recommended. The next published version with the fix is named instead, or the finding becomes
  **Not released yet** (Waiting), **No public release found** or **Fix not public** (Needs a decision). An error or an unknown
  package changes nothing.
- With all sources on, some fixes named for a sister package become **Confirmed from the advisory** and count as "Can be fixed now".
- **The public registries learn which packages you use**: names only, one by one, and only of packages a public advisory is about. In-house
  packages are never sent. New addresses for the firewall: `api.deps.dev`, `pypi.org`, `repo.packagist.org`, `proxy.golang.org`.
- Your own repository needs an address for each kind of package. Its token is stored encrypted and sent to that server only.
- The details of a finding, the exports and the API say for each version whether it is public, in your repository, or not checked.
- "No public release found" does not say that none exists: some Maven projects publish later versions in a repository of their own.
- Withdrawn (retracted) Go versions are not recognized, so one could be named as the next version.

Corrected, also with the switches off:

- **A version from the description is no longer offered when the advisory gives it to another package only.** `org.lz4:lz4-java` was
  shown as fixed in 1.10.1, a version that exists only as `at.yawk.lz4:lz4-java`. The details say so now.
- **Every recommended version clears every finding of the package that has a fix**, on every page, in emails, exports and PDFs.
  Where no version is known to clear them all, none is named: "No common version".
- A fixable critical finding without a CVSS vector was missing from the counts behind a project's status. It is counted now.

- **Build packages: the first round ends.** "First round: x of y current builds" also counted builds of projects that are not chosen in
  Source Packages, which are never read.
- **Build packages of a GitLab server that was removed** no longer wait without a word: the project says that the server was removed. Once the
  repository is linked again, they are read.

**For a while after the upgrade a recommended version can be too low.** The scanners check every recommended version again, in the
background: a version that they still report is replaced by the next one. Until then the lowest version named as a fix is shown, for example
4.18.0 of a package where 4.18.1 is needed.

- Everything that names a version can show the lower one during this time: projects, Analytics, reports and their PDFs, emails and exports.
  The findings themselves and all counts are right. If you can, send reports only after this.
- It takes minutes, longer with many packages: about 18 minutes for 2,800 packages on a busy PC.
- **Where to see it.** A project's page says "The versions to upgrade to are still being checked by the scanners and can still change" until its own
  versions are checked. There is no page for all projects together. The check starts after **Match Coverage** (Admin → Vulnerability Scanning)
  says "Everything is up to date".
- OSV also checks every application package once more. Until then a finding keeps today's answer about whether a fix exists. Admin →
  Vulnerability Scanning → Fixes From Other Sources shows how many packages are done.

## 0.17.0 - 2026-12-26

**Repositories nobody checks** (Admin → Integrations → Repositories): which GitLab repositories no project checks, which only
miss their link, and what their Dockerfiles start from, with images and PHP versions out of support. Off until switched on under
GitLab → Repositories. See [Repositories nobody checks](docs/scanning.md#repositories-nobody-checks).

- Choose GitLab groups or everything the token can read, and a time window. Linked repositories are always included.
- A project's page has a new line **Dockerfile**: what its linked repositories start from.
- **Needs You** has a line from 30 days before a GitLab token expires, and when GitLab refuses it.
- No figure of any project, report or email changes, and uploads never wait for it.
- **Packages of repositories without a project**: a second switch reads the npm and PHP lock files (`composer.lock`) of the
  repositories you choose, or of every one with no sign of a check. Each has a page with its packages, vulnerabilities, malicious packages and
  lock files, for administrators only. A malicious package has a line in **Needs You**. See
  [Packages of these repositories](docs/scanning.md#packages-of-these-repositories).
- **Build packages: malicious or not** (GitLab → Source Packages → Build Packages, off until switched on): packages that a lock file
  lists for developing and building only are checked against the OpenSSF feed. A malicious one is marked **Build only**, counts as a malicious
  package and is in the malicious package alert, never as a vulnerability and not in the package count. Builds from before are read once more,
  slowly and behind new builds. See [Build packages](docs/scanning.md#build-packages).
- An access check was added to the details of a malicious package.
- After the upgrade the list of repositories behind link suggestions is fetched from GitLab once more.

## 0.16.2 - 2026-12-25

**The platform's data can be kept on another server**: a PostgreSQL 16 to 19 of your organization, instead of the one
installed with the platform. Nothing changes until you ask for it. See
[A database on another server](deploy/README.md#a-database-on-another-server).

- **Admin > System > Database** shows where the data is, tests another server without changing anything, and says what to
  ask the database team for.
- It moves the data there, and back. The platform is paused, everything is copied and every row compared, and only then it
  switches. The database it had is only read and stays. A move that fails or is stopped leaves the new database empty.
- **Three kinds of connection**: encrypted with the certificate checked against a CA (the default); encrypted, trusting the one
  certificate you confirm by its fingerprint; or not encrypted, after accepting what that means. It can be changed later
  without moving the data. The password is stored encrypted, outside the database.
- Backup, restore, updates and the way back from a failed update work the same for both places.
- `database.sh` on the server says what is wrong with the connection, and corrects it, when nobody can sign in.
- **While the database cannot be reached**, wherever it is, people see what is going on instead of an error, and pipelines get
  the answer 503 with `Retry-After`. The platform comes back by itself.

- **An opened row of the vulnerabilities table names every package it covers**: "Covers busybox, busybox-binsh and
  ssl_client, all built from busybox". Such packages come from one source and get the same fix.
- **Two Java packages with the same name and version but another Maven group are no longer one row**, one step of the
  action plan or one recommendation. The number of findings does not change.

## 0.16.1 - 2026-12-25

**A calmer vulnerabilities table** on the project and build pages. No figure changed.

- One line per package, 40 pixels high instead of about 85, and two short lines on a phone.
- What to do in words, and one line per vulnerability, open under the row. Accepting a risk is in the menu at its end.
- What each scanner said is only in the popup of a finding, under "Scanner details". A row says "scanners differ" when they
  name another nearest fix.
- One list replaces the five filter buttons. The choice of Application or Runtime image is under Filters.

**Updates through a registry of your own** (Artifactory, Nexus, Harbor), for servers that may not reach `ghcr.io`. See
[From a registry of your own](deploy/README.md#from-a-registry-of-your-own).

- `update-windows -Registry <host>/<path>` and `update.sh --registry <host>/<path>` set it once, for all later updates. The
  address is tried first; if it does not work, everything stays as it was.
- When the machine does not trust the registry's certificate and Windows does, `update-windows` shows the CA and saves it
  after a yes. On Linux, `--registry-ca <file>`. The file is checked before it replaces another.
- A login is asked for when the registry wants one. The password is in no command, log or `.env`.
- A failed download now says what is wrong: name not found, not reachable, certificate not trusted, login needed, or path
  not found, with the other form of the address (repository name in the path or in front of the host).
- The first update of a 0.15.0 installation on Windows Server now uses `SBOM_REGISTRY` too. It always went to `ghcr.io`.
- The blocks to paste have no backticks any more, which copying can lose. The build refuses them.

## 0.16.0 - 2026-12-25

**After upgrading, the number of Critical vulnerabilities may rise.** Nothing new was found: some findings
were shown lower than their scanners rated them, and now show their real severity. In other projects it may
fall, where findings were shown higher than rated. See the first point.

- **A scan of one project no longer changes the severities of another.** Severity was kept once per
  vulnerability, so when two packages had the same one at different severities, the package checked last
  decided for both. Each package now keeps its own severity and CVSS, everywhere: lists, filters, counts,
  dashboards, reports, PDFs, exports and emails. Where one vulnerability is shown once for several
  packages, it has the highest of them, and its page shows each package's own.
- **KEV marks no longer disappear.** An answer from a scanner that does not report KEV (Trivy, OSV, Xray)
  could remove the mark, and with it the KEV Alert email. The mark now goes only when no scanner's current
  answer has it. A missing EPSS, CVSS or text no longer replaces a known one.
- The upgrade corrects what is stored from the scanners' saved answers; nothing is scanned again. The
  platform is off while it does (about a minute and a half for 200,000 findings on a PC). Every build's figures are then
  recounted in the background, and the platform can be used meanwhile.
- What to expect after it: Trends show a step on the day of the upgrade; the action plan may show corrected
  findings as overdue at once; a KEV Alert may arrive for marks that were missing, one email per person for
  all of them, not repeated. A corrected severity does not count as a new vulnerability. Figures already
  saved stay as they were: counts saved when a build was replaced, past days in Trends, sent reports.
- After an upload, the platform says "23 packages stored, 703 files ignored (not packages)" instead of
  "Entries skipped: 703". Entries with a real problem are shown apart, as a warning. The answer to a pipeline
  has a new field, `skippedByReason`; `skippedComponents` stays.
- Scan History says under each date which moment its counts are from: **Today** or **When replaced**.
- An access check was added for one build's vulnerabilities.

**Source packages.** Packages that are bundled into an application's code cannot be seen in its image. The
platform can now read them from the project's lock file in GitLab (npm, Yarn, pnpm), at the build's exact commit, and add
them to the same build. Off after the upgrade; switch it on in Admin → Integrations → GitLab → Source Packages.

- Old pipelines keep working, with the same answer. Reading happens after the upload, so a slow GitLab never holds it up.
- Only repositories linked to a project are read. Proposed links can be approved together, and projects without a link are listed.
- Packages found only in the lock file have the label **From source** and count under Application.
- Vulnerabilities will go up for projects whose source is read for the first time. They are shown as **newly visible**, not as
  introduced. A later build without source is marked **not checked**; nothing is called fixed or removed.
- When a repository has several lock files, a lead or an administrator chooses once.
- Uploads accept three new optional fields: `image_digest`, `version_tag` and `build_url`. The CI templates send them.
  `git@` and `ssh://` repository addresses are understood.
- Two uploads for the same project at the same moment no longer fail now and then with an error 500.

**Vulnerabilities say what to do.** A project's vulnerabilities are now shown by package, with one row for each thing
to decide. The list with every finding is one click away. No count or severity changes.

- "Won't fix" now says who: "Ubuntu will not fix". It is the decision of the image's distribution, also when NVD names a fixed
  version of the original project. Each row says what can be done instead.
- A version in another major version has the badge **Major upgrade**, in the project's lists, Recommendations, the
  management report and its PDF, and emails. It replaces "newer release line".
- The table, the action plan and Recommendations name the same version: the nearest one for this project and each installed
  version. Before, the action plan named one version for the whole environment, which could be higher. The package page still does, and says so.
- The action plan parts "No fix yet" into KEVs without a fix, **Needs a decision** and waiting for a fix. Packages inside the image's
  own npm are a step of their own.
- **New project status "KEV without a fix"**, after "Fix now". Some projects move to it from "Fix soon", "No recent build" or "Nothing to do".
- A risk can be accepted for a whole row at once, for that project and those versions only.
- The Vulnerabilities page has a ready-made view **Needs a decision**. "No fix yet" shows only what can still get a fix by waiting.
- Exports of findings have two new columns at the end, "Major upgrade" and "What to do".
- API: only additions. New status value `kev-without-fix`, new action plan kinds `kev-no-fix` and `decision`, new filter `nextStep`
  on `GET /vulnerabilities`, and new addresses for the table by package and for accepting several risks at once.

**Updates without the offline bundle.** A server that may reach `ghcr.io` can update itself on command: `update.sh` on Linux,
`update-windows` on Windows Server. It downloads only what changed, often a few MB instead of 1 GB, and makes the same backup and
goes back by itself in the same way. Nothing updates by itself, and the bundle stays for servers without internet. See
[Updating from the registry](deploy/README.md#updating-from-the-registry).

- The API image no longer carries build tools: 890 MB instead of 1.3 GB on disk.

## 0.15.0 - 2026-12-23

**Before upgrading.** The database moves from PostgreSQL 16 to 19. The upgrade scripts do it by themselves:

1. The data is copied into a new, empty database. The old one is only read.
2. Every table, row by row, is compared between the two, and so are sequences, indexes and constraints.
   Only an identical copy is used.
3. If anything fails, the previous version starts again on the old database.
4. If the upgrade is cut off (power, a restart), run it again: it starts over from the old database.

The platform is off during the copy. It needs free disk space of about twice the database, plus 7 GB; the
Windows upgrade checks this first and changes nothing when there is too little. Use the start or upgrade
script, not a plain `docker compose up`: with an old database that was not copied, the new one refuses to
start instead of showing an empty platform. The old database stays until you delete it
([The old database](deploy/README.md#the-old-database)). Going back to an earlier version later means going
back to the data of the day of the upgrade.

- PostgreSQL 19.
- **Debian updates for the Windows Server installation:** `update-debian.cmd` installs the updates carried
  by the bundle in the virtual machine, without internet. It copies the system disk first and puts it back
  if the platform does not come up. A separate step after the upgrade.
- The Windows upgrade checks the free disk space before it changes anything.
- Docker waits up to two minutes for the database to write everything down when it stops (was 10 seconds).
- Documents brought up to date with 0.14.1: automatic emails, notification emails, One-Off Scan, Trends,
  chosen GitLab groups, setting up the mail server. `docs/api.md` lists every address, kept complete by a
  test.
- The GitLab and Jenkins templates can name the environment (`SBOM_ENVIRONMENT`), needed with a token for
  any environment.
- Squad, tribe and user forms no longer say that no email is sent.
- **One Vulnerabilities box** in the row popup of the Overview, Projects, My Teams, Groups and Scan History:
  Application and Runtime image side by side, with packages, the severities the administrator shows, and
  KEV. The Overview and Groups showed them as loose, unnamed tiles. Tests now protect the layout.
- **KEV** (Known Exploited Vulnerabilities) replaces "Expl", "Exploited" and "Used in real attacks" in
  the app, PDFs, Excel exports and the standard emails. Export columns are renamed; API fields are not.
  Email templates you edited keep your wording.
- Critical, high, medium and low each have their own color, the same everywhere. Critical and high
  were the same red.
- The built-in email template "Exploited Vulnerability" is now called "KEV Alert" (migration 0059).
- Package popups (Inventory, Package Search, Recommendations) use the same box and follow the severity setting.
- The two sides of a build are called **Application** and **Runtime image** everywhere. "App", "App deps",
  "Application libraries", "Base image" and "Image" are gone. The Excel columns match: `Application: Critical`,
  `Runtime Image: KEV`. A script that reads these files by column name needs the new names.
- A project without a squad or tribe shows "No squad" or "No tribe" everywhere, the last seen build shows its
  number and date everywhere, and all number tiles look the same.
- A replaced build also keeps its KEV count from that moment.
- The form for a new account said it sees every project. It sees only what is granted, as before; the
  text now says so.

## 0.14.1 (2026-12-22)

### Added

- **Automatic Emails** (Admin, Reports & Email): monthly reports, daily summaries, and alerts about
  malicious packages and vulnerabilities used in real attacks, sent to users, squads, tribes and other
  addresses. Everybody gets a message of their own with only the projects they can see. Templates are
  built from blocks with a live preview, and every message is in the history with its result. See
  [automatic emails](docs/features.md#automatic-emails).
- **Notification email** on users, set by an administrator or filled from the directory's `mail`
  attribute. The login email still never receives mail.
- **My Profile:** your login name and notification email, and a switch for the Daily Summary.
- **Package Search, Check a version:** ask the scanners about any version of any package, used here or
  not, such as the one you are about to upgrade to. Says which scanners answered, and warns when the
  version is reported as malicious.
- **Xray data may be outdated:** Vulnerability Scanning warns when Xray misses the newest
  vulnerabilities the other scanners found here. **Test connection** also asks about a recent one.

### Changed

- The monthly report's recipients, time and text, and the malicious package alert, are now automatic
  emails, one per environment. The upgrade makes them from the settings you had, and nothing that was
  sent is sent again. An environment added later gets a Monthly Report only when you create one.
- **Monthly Report** and **Email** in the Admin menu are now **Reports** and **Mail Server**. A report
  can no longer be sent by hand from the list; use Retry in the email history.
- Columns under one heading (App, Runtime image, Last Scan) are resized together, by the edge of the
  last one or of the heading.
- No column can be dragged out of sight. At its minimum, dragging on shrinks the column before it, and
  numbers are never cut. Columns saved narrower than that open at the minimum.

### Fixed

- Checking a version nobody uses could switch a scanner off for everybody for 30 minutes, when it had
  no data for that kind of package. It is now only left out of that answer.
- The version check no longer recommends a version older than the one asked about.

- **Fixed In** never names a version older than the installed one. An advisory lists one fix per release
  line, and for tomcat-embed-core 11.0.29 the page showed "9.0.125" instead of 11.0.30.
- A finding no scanner states a fix for, but whose description says "upgrade to version ...", shows that
  version, marked "from the description". It used to say "fix unknown". New advisories are often like
  this for some days.
- Fix versions over several packages are sorted as versions, not as text.

### Upgrading

- Two migrations. 0056: every package's findings are put together again from the stored scanner answers,
  in the background. Nothing is scanned again and nothing is removed. 0057 adds one column.

## 0.14.0 (2026-12-22)

### Added

- **Secrets, Trends:** how many findings were open at the end of each month, how many were new and
  closed, and the same for each squad and tribe, over 3, 6 or 12 months. Secrets already there when a
  repository was first scanned are shown apart from new ones.
- **Secret scanning of chosen GitLab groups** (Admin, Security, Secret Scanning): linked repositories,
  and every repository of the groups you pick, with their subgroups and repositories added later.
- **Secrets, One-Off Scan** (administrators only): scans one repository of a connected GitLab server
  once, on its default branch or another. The results are counted nowhere else and deleted after 30
  days.

### Changed

- On a phone, names and other text in a table that scrolls sideways stay readable.

### Upgrading

- One migration (0055): two new tables for one-off scans. Nothing existing is changed.

### Packages

- nodemailer 10.6.11, Vite 8.4.5 and @vitejs/plugin-react 6.4.0.

## 0.13.0 (2026-12-22)

### Changed

- **New uploads are checked first, at once.** A new package no longer waits behind a re-check of
  everything after a database update, nor for Xray, nor for a download.
  In a timing test with 40,000 packages and a slow Xray, an upload during a re-check had its findings
  after 2 minutes instead of 112.
- **Xray works at its own pace.** Every package is asked about once in 24 hours (Vulnerability
  Scanning, "Check every package once in"), in small requests spread over the day, and new packages at
  once. The other scanners never wait for it, and when it is down its last answers stay in use.
  Before, every package went to Xray again after each update interval, in bursts.
- **Database updates run beside scanning.** The new database is downloaded next to the old one and
  swapped in; an update no longer waits for a re-check to end, and no longer starts it again.
- **The Vulnerability Scanning page opens at once** with the scanners' last known state and refreshes
  it, instead of waiting for their programs to start.
- **GitLab Suggestions** are grouped by project, and accepting one repository closes the project's
  other suggestions. A repository that carries exactly the name of one project is no longer offered to
  another; open suggestions like that are withdrawn at the next look.
- A build says when some of its packages are not checked yet, or are still being checked by Xray.

### Fixed

- Two checks started by uploads could run at the same time over the same packages.
- A package Xray has no name for was stored as checked by Xray with nothing found.
- **The malicious-packages feed failed as a whole when one report held a zero byte** (seen
  2026-12-22). PostgreSQL refuses that character; it is now left out.
- **The service stopped and restarted when that download broke off**, or was given up after such a
  failure. It is now recorded as a failed refresh, and the packages already stored stay.
- A damaged Grype database was taken for the current one and never downloaded again.
- Grype's database (over 4 GB) was read in full several times for each batch and each look at the
  page, and filing malware the scanners report compared every such advisory with every OpenSSF
  report. Both are now quick.
- A Grype download that was cut off left several gigabytes in its database folder for good.
- A scanner whose first database download keeps failing was tried again every minute.

### Upgrading

- One migration (0054): it adds a column and an index. Nothing is removed.
- A database update now needs room for a second copy of the database while it runs, about 4 GB for
  Grype's.
- Every package is matched once more after the upgrade, in the background; new uploads go first.

### Packages

- osv-scanner 2.8.1, nodemailer 10.6.10 and @fastify/rate-limit 11.3.1.

## 0.12.1 (2026-12-22)

### Fixed

- **Email through an internal relay with a self-signed certificate.** Encryption "None (plain SMTP)"
  still switched to TLS when the relay offered STARTTLS, and then refused its certificate. It is now
  called **Automatic (encrypt if offered)**: encrypted when offered, without checking the
  certificate; plain text when not. Saved settings keep working. If your relay has a trusted
  certificate, choose STARTTLS to have it checked.
- **STARTTLS and TLS for email trust the installation's `ca` folder**, as Active Directory, GitLab
  and Xray do. Before, a relay certificate from the organization's own CA was always refused.
- **Test connection** names an untrusted, expired or wrong-name certificate, a relay with only old
  TLS versions, and a relay that offers STARTTLS but refuses it, each separately from a wrong
  Encryption setting.

## 0.12.0 (2026-12-21)

### Changed

- **Admin keeps the area it was opened from.** Opened from Secrets, Admin (and API Tokens, Change
  password) keeps the Secrets switch and menu; remembered per browser tab. Admin shows the
  environment picker from either area; Secrets shows a fixed "All environments".
- **Admin menu groups start folded** the first time (except the open page's group), then remembered.
- **Scan and build times.** Tables show the time (hh:mm:ss) under the date; elsewhere it follows the
  date ("21-12-2026 14:03:22").
- **Secrets projects** show Squad and Tribe. The Scan column is gone: a failed or skipped scan is a
  red badge under Last Scan, with the reason on hover. A project's repositories are cards
  ("Repositories and Last Scans") with the full path.
- **The Secrets Repositories page is removed** (its links open Projects). While every repository is
  in scope, Projects lists the repositories linked to no project.
- **Scanning on demand in Secrets is for administrators only** (the API refuses others).
- **Secret scanning reads branches per environment.** Administration > Secret Scanning lists exact
  branch names per environment (Production: main, master). Each repository is scanned on its
  default branch and on each listed branch it has, each branch's history and current files, and
  each from where its last scan stopped. Findings show their branches and environments, with a
  Branch column and Branch and Environment filters. Existing findings are put on their
  repository's default branch; nothing is read twice.
- **A recommended upgrade's popup** shows the vulnerabilities and their severities in one tile (top
  right), and the version to take with what its check found in one tile, under Installed.
- **Secret hints show more of a long secret**: the first and last four characters of a secret of
  16 or more (`glpa••••••••Y9pL`), the first two of one of 8 to 15, nothing of a shorter one. The
  secret is still never stored. The upgrade queues every repository for one full scan (all its
  history and current files, on each scanned branch) so existing findings get the new hint;
  scheduled scans keep to the time window. Findings, decisions and branches are kept.
- **GitLab suggestions compare names locally.** Every repository a server lists is fetched at most
  once a day; each project without a repository gets up to three candidates with their full paths:
  the same name, then a name that contains the other, then one a letter or two apart, aliases
  included. A build's commit, when sent, still rules out repositories without it. Nothing is
  linked until an administrator accepts. Fewer requests to GitLab than one search per project.

### Added

- **One Project, Two Repositories** (Administration > GitLab): projects whose builds named more
  than one repository in the last 90 days, usually two pipelines uploading under one name. Hidden
  until pipelines send `repository_url` or `repository_id`.

## 0.11.1 (2026-12-21)

### Fixed

- **Checking recommended upgrade versions (0.11.0) could borrow or overwrite another package's
  answer.** The versions checked on the side used ids that only meant something in that check,
  and 0.11.0 read and wrote the stored per-scanner answers by them: a candidate could be judged by
  an unrelated package's answer (a wrong "upgrade to"), and that package's stored answer replaced
  by the candidate's, or the whole check failed ("could not check candidate fix versions"). They
  no longer touch stored answers. The upgrade clears the stored answers and checked candidates
  once (caches only) and re-checks every package with every scanner; findings stay on screen
  until the sweep replaces them.

## 0.11.0 (2026-12-21)

### Changed

- **Programs compiled into images are checked for vulnerabilities.** PHP, Node.js, Python, Java,
  nginx, Apache httpd and other programs that the official images build from source (rather than
  install as packages) reached Grype without their CPE, so Grype found nothing: PHP 8.3.35 in
  `php:8.3-cli` showed 0 vulnerabilities instead of 15. Grype now gets the CPE Syft recorded, for
  programs found as files only (packages with a real ecosystem still match by package address).
- **Xray checks more programs found as files**: PHP (sent as `php`, whether Syft found the CLI,
  FPM or the Apache module), Apache httpd, HAProxy, memcached, Ruby and Erlang, as a probe of a
  live Xray 3.150 proved. `scripts/xray-probe.py --round 3` repeats that test.
- **PHP is a runtime**: under the names Syft gives it in the official images (`php-cli`,
  `php-fpm`, `libphp`). It shows in Inventory, Language Runtimes, and in "Runs on".
- **Programs found as files count with the runtime image**, not with the application's
  dependencies: they come with the image, they are not in a dependency file. Their fix advice is
  the runtime image line, which now names the version needed ("the new image must have PHP 8.3.37
  (now 8.3.35) or newer").
- **The support list** has PHP, Java (Eclipse Temurin's dates), Ruby, Go and .NET, and newer
  Alpine, Ubuntu, RHEL, Node.js and Python releases. PHP 8.1 is out of support; 8.2 ends on
  2026-12-31.

- **Malware is no longer counted as vulnerabilities.** Grype, Trivy and OSV report malware too:
  an advisory with a MAL- id, a link to an OpenSSF report, or weakness CWE-506 to 512 (never words
  in a summary: 508 real vulnerabilities say "malicious"). Those findings now show only under
  **Malicious Packages**; every vulnerability list, count, figure and upgrade line leaves them out,
  so vulnerability totals drop where malware was found. In a test with 15 npm packages reported in
  December 2026, the scanners and the feed found 13; two published days before were in no database.
- **JFrog Xray finds malicious packages too**: issues JFrog flags as a malicious package
  (`malicious_package`) move the same way. Each issue is looked up once and again after a week.
  Works without the OpenSSF feed (a closed network). The Xray connection test also checks that
  issue records can be read.
- **One switch**: enabling Malicious Package Detection turns on the feed, the scanners' malware and
  Xray (when Xray is a scanner) together. The separate Xray checkbox is gone; disabling detection
  returns the findings to Vulnerabilities without a new sweep.
- **One row per package** on Malicious Packages, listing every report of it and which checks found
  it (**Found by**). Counts, email alerts and acknowledgements are per package.
- **Malicious packages tab on each project**, its count red from 1, green at 0, "not checked" when
  detection is off; the Vulnerabilities tab shows its count. The **action plan** puts "Remove X: it
  is malware" first, and such a project is **Fix now**. The Vulnerabilities page says how many
  malicious packages are in current builds and links there.
- **Only the scanner whose database changed runs again.** Each scanner's own answer per package
  is now stored, with the database build and scanner version it came from. A new Trivy database
  runs Trivy over the estate and merges its answer with Grype's, OSV's and Xray's stored ones,
  instead of running all four again. Switching a scanner off or on, or a change in how findings are
  merged, only merges again. A newer scanner version runs that scanner again.
- **The image has no critical or high finding left** (0.10.0 had about 60, all inside the scanner
  programs). Grype 0.124.0, Trivy 0.77.0, osv-scanner 2.8.0 and gitleaks 8.30.1, each its newest
  release, are now built from their release source with Go 1.27.5 and with the Go libraries the
  advisories named raised to fixed versions (golang.org/x/net, x/crypto, klauspost/compress).
  Their own releases were built with Go 1.24 to 1.27.4. nodemailer 10.6.8 and vite 8.4.4.
- **OSV findings on some Debian packages were dropped**: OSV echoes a few package addresses
  rewritten (a version epoch written `1:`, `debian-11` for `debian-11.3`), so its findings could
  not be tied back and were left out (zlib in the demo). They are now matched by package.
- **Malicious Packages on a phone**: the filters wrap and the table sizes its columns.
- **Faster sweeps with Xray**: Xray runs alongside Grype, Trivy and OSV instead of after them, and
  sends 2 graph scans at a time (**Requests at the same time**, 1 to 8). Packages in current builds
  are matched first. The Scanners card shows how long each scanner takes per 1,000 packages.
- **Loading spinners** where the Overview's vulnerability figures arrive after the page.
- **Admin is at the top of the left menu**, above Your Work (administrators only).
- The sweep's warning about unmatched findings names the scanner instead of always saying Grype.

### Upgrading

- **One full sweep after the upgrade.** Migration 0049 adds the table of each scanner's answers
  (`component_scan_result`, and `scanner_advisory_text` for each advisory's text once), empty;
  the first sweep fills them, which takes as long as a full sweep did in 0.10.0. Findings stay
  visible meanwhile. From then on, a database update runs only its scanner. In the demo (2,660
  packages, 24,657 findings) they took 14 MB, and a Trivy-only re-check took under a third of the
  time of a full sweep.

- Migration 0048 adds the advisories a malware finding came under (`component_malicious.vulnerability_ids`)
  and makes the source part of its key. Existing rows are kept. The scanners' malware is filed after
  the first sweep batch, or within a minute when detection is enabled.

- Migration 0047 adds only: the `xray_issue` table, and a source column on `malicious_package` and
  `component_malicious` (existing rows are the OpenSSF feed's).
- Migration 0046 changes data only: PHP components become runtimes, builds that hold PHP list it
  among their runtimes, and programs found as files are queued to be checked again (only those,
  not the whole estate).

## 0.10.0 (2026-12-18)

### Changed

- **Admin has its own menu on the left**, and the main menu folds to icons while you are in Admin
  (open it again there if you like; that choice is kept apart from the rest of the platform). The
  admin menu groups the pages (Projects, People, Sign-in & Directory, Security, Reports & Email,
  Integrations, System); a group folds with a click and, folded, shows the sum of its counts in the
  color of the most urgent one. **Needs You** at the top shows the total. **Find a setting** finds a
  setting by name ("smtp", "target dates") and opens its page. Admin pages no longer show a title or
  the row of tabs: the highlighted menu entry says where you are.
- **The Configuration page is split by subject**: **Fix Rules** (target dates, needs attention,
  severities shown in tables), **Email** (the mail server and its tests), **Maintenance** (package
  provenance). The stale-project setting is on admin Projects, the database update interval on
  Vulnerability Scanning, and the report's recipients, hour and message on Monthly Report.
  **Accepted Risks** has its own page. Directory is now **Active Directory**, Repositories **GitLab**,
  Sign-in **Sign-in Methods**. Old addresses still work (`/admin/configuration` opens Fix Rules).
- **Needs You also lists** AD groups waiting for approval, accepted risks past their review date and
  GitLab repository problems.
- **Last scan dates are exact**, as dd-mm-yyyy (the time on hover), instead of "3d ago": the Last
  Scan column on Projects and My Teams, the project page, the Overview, Envs Overview, a group's
  projects, builds and comparisons, Awaiting Confirmation, admin Projects and Environments. Other
  times (database and feed updates, sign-ins, "last seen") stay relative. Tables keep a column of
  dates whole, like numbers.
- **Row-number columns ("#") are as narrow as their numbers**, right-aligned and close to the name after them, no wider (Projects, My Teams, the
  Overview's vulnerable projects, Package Search lists).
- **The Vulnerabilities page searches everything by default**: application libraries and runtime
  image libraries together, instead of application libraries only. "Everything" is listed first
  under Packages. Links that name a scope (`?scope=app`, `?scope=os`) still open with it.
- **A narrower side menu** (160 px instead of 192 px), with a line between it and the page and
  slightly taller entries, so pages get more room. Two entries have shorter names so that each
  fits on one line: **Envs Overview** and **Malicious Pkgs**. The pages keep their full titles.
- **Directory page: list on the left, part on the right.** Search, Connection, Use The Directory,
  Sign In With AD Password, Squad Groups, Waiting For Approval and Sync are listed with their
  status; clicking one opens it on the right instead of unfolding it. Parts that need the
  directory on stay listed, greyed. The address remembers the open part (`?part=`).
- **Directory search shows every match, 20 per page**, instead of stopping at 25. People and
  groups page on their own; up to 5,000 matches are listed. `GET /admin/directory/search` takes
  `peoplePage` and `groupsPage`, and each list now comes as `{ items, page, pageSize, total, more }`.

### Added

- **Secret scanning: passwords, keys and tokens committed to GitLab repositories**, found with
  gitleaks 8.30.1, which comes with the server (and git, to read repositories). Off until an
  administrator switches it on in **Administration -> Security -> Secret Scanning** (or Modules).
  - **Secrets** has its own area: **SBOM | Secrets** at the top switches between the two. Its menu:
    **My Teams** (your teams' secrets), **Overview** (open findings, new and closed per month, scan coverage, and
    the projects ranked 10 per page), **Findings**, **Projects**, **Repositories**. The environment
    picker is hidden there: repositories are the same in every environment.
  - **Findings** can be filtered (state, current code or history only, kind, rule, allowed in code,
    my teams, search) and exported to Excel: every row matching the filters, with the file path and
    a link to the line in GitLab. A finding opens a popup: where in the code (repository, folder,
    file, full path, line and columns, commit), who introduced it (author, commit, date, message,
    whether the committer differs and whether the author has a platform account), the same secret
    in other repositories, and the decision.
  - **The secret itself is never stored or shown**: a SHA-256 of it (to recognize it elsewhere) and
    a masked hint. **No copy of any code is kept**: each scan downloads the repository into a
    temporary folder, reads it and deletes it.
  - **Fast on many repositories**: a repository with no new commit is not downloaded again; a changed
    one downloads and reads only the commits since its last scan. A few at a time (1 to 4), with a
    size limit and a time limit per repository.
  - **Nothing in a repository can hide a secret.** `gitleaks:allow` findings are reported, marked
    **Allowed in code**, with who added the allow and in which commit. A repository's own
    `.gitleaks.toml` (which could replace the rules) and `.gitleaksignore` (which could silence
    findings) are never used: findings it lists are reported marked **In .gitleaksignore**, with
    who listed them, and the repository is flagged.
  - **Detection rules against false positives**: turn off a rule, skip paths (vendored code,
    minified files and lock files to start with), placeholder words (dummy, changeme, ...), and
    optionally skip test folders. A preview counts what a change would hide before saving. Hidden
    findings are kept, counted nowhere, and listed under **Hidden by detection rules**; loosening
    the rules brings them back without a scan.
  - **Decisions**: Revoked, False positive or Test data, each with a reason, or Reopen; by
    administrators and the leads of the project's squads, in the audit log. Administrators can
    decide **for every repository with this same value**, which also covers copies found later.
  - **Scan now** on a repository, a project or a finding; **Scan all now** in Administration.
  - **Settings**: who sees findings (administrators only, or also chosen roles on the projects they
    can open), which repositories (those linked to a project, or every repository the token can
    read), the schedule (every 6 hours to every week, optionally only in a time window), and the
    limits.
  - The GitLab token needs `read_repository` too, and the Reporter role; the GitLab page says so
    after a connection test.


- **GitLab: Admin → Integrations → Repositories.** Connect one or more GitLab servers with a
  read-only token (`read_api`), stored encrypted with SECRETS_KEY and never shown again. **Test
  connection** reports the version, the account, the token's scopes and expiry and how many
  repositories it can read, or names what is wrong. **Search** finds repositories by name, 20 per
  page, or one by its pasted address. Kept light for GitLab: three letters and a pause in typing
  before asking, pages kept two minutes, at most 4 requests to a server at once, a pause after
  "too many requests". Goes through `HTTPS_PROXY` unless the host is in `NO_PROXY`. A new table,
  `repository_server`; nothing that exists changes.
- **Projects linked to GitLab repositories.** Administrators link a project to one or more
  repositories (and a repository to several projects) from the project page or from the GitLab
  search; the link is the project's, the same in every environment. The project page, the page
  across environments and every table of projects shows it, in grey under each project's name (Projects, My Teams, the Overview's vulnerable projects, a group's projects, Admin → Projects) (the address without the server, linking to the full address; the row popup lists every repository by its full address, and its Vulnerabilities tile now also has the Exploited and Packages rows for the app and the base image, instead of four unlabeled tiles; My Teams gets the same tile), with a warning when the
  repository is archived, being deleted or gone, and a filter for linked, not linked and problems.
  The search shows which projects a repository (or a pasted address) is linked to. Links are
  audited (`project_repository.link`, `.unlink`).
- **Link suggestions.** Admin → Integrations → Repositories → Suggestions looks, one request at a
  time, for the repository each unlinked project is built from: the one its pipeline sends, a
  same-name repository holding the last built commit, or the only repository with that name.
  Link or Dismiss; a dismissed suggestion is not made again.
- **Scheduled check of linked repositories.** Every night by default (6, 12, 48 hours or weekly, or
  off; **Check Now** at any time), one GitLab request per repository: a moved or renamed repository
  is followed (`project_repository.moved` in the audit log), an archived, deleted or missing one is
  marked (`project_repository.state`) and listed under **Repository Problems**. Then it looks for
  suggestions, unless switched off. When GitLab no longer finds half or more of a server's
  repositories, nothing is marked and the run says the token has probably lost access.
- **Uploads accept `repository_id` and `repository_url`** (optional). The GitLab template sends
  `CI_PROJECT_ID` and `CI_PROJECT_URL`, the Jenkins step `GIT_URL` without any user name or token in
  it. Pipelines that do not send them work as before. Migration 0044 adds two tables and two empty
  columns on `scan`; nothing that exists changes.

### Fixed

- **Xray no longer times out on large batches** ("The scan did not finish within 5 minutes"). It
  was sent up to 5,000 packages in one scan; it now gets at most 1,000 per scan, and a scan that
  runs out of time is split in half and retried before Xray is made to sit out. The error now says
  how many packages were asked, how long it waited and Xray's last status.
- **Table columns that cut numbers and short names.** On a busy table (Projects at 1440 px, say)
  counts like "1,047" ended in "…" and squads read "Paymen…" while the project column kept its full
  width: hidden group buttons in the name cells made it count as a buttons column that never
  shrinks. Now text columns give way first, the widest first; numbers and headings stay whole; and
  only a column of nothing but buttons is kept at full width. This applies to every table.

### Updated

- Grype 0.124.0 (same database format; fixes a high-severity flaw in Grype itself), TypeScript
  7.1.2, Playwright 1.66.1, TanStack Query 5.108.9. Trivy, osv-scanner, Docker, Compose, the base
  images and the other packages were already the newest. PostgreSQL stays on 16.

### Database

- Additions only, nothing changed or removed: the tables for GitLab servers, linked repositories
  and link suggestions, two optional columns on builds (`repository_id`, `repository_url`), and
  three tables for secret scanning (`secret_repository`, `secret_scan_run`, `secret_finding`).
  Existing data is untouched; upgrading from 0.9.x needs nothing by hand.

### Known

- **Findings inside the scanner programs**, none in the platform's own code or the web image. An
  image scan of the API image lists critical or high Go advisories in gitleaks 8.30.1 (44: it is
  the newest release, built in March with Go 1.24), Trivy 0.77.0 (8), osv-scanner 2.8.0 (6) and
  Grype 0.124.0 (2), all fixed only by newer builds from their makers. None of them takes network
  connections from outside; gitleaks reads only repositories downloaded from the configured GitLab
  servers.

## 0.9.2 (2026-12-17)

### Fixed

- **Directory sync timed out on a large domain** (*searchRequest: operation timed out*) while the
  connection test and searches worked. A group's members were found by asking AD for everyone in
  the group's chain, which AD checks against every account under the base. They are now read
  from the group's own member list, nested groups and lists past 1,500 names included: a few
  quick lookups instead of one slow one.
- **A sync waiting for approval no longer holds back people joining their squads.** Only what
  takes something away waits: removals, deactivations and changed addresses. Before, one squad
  that would lose too many people kept everybody else from being added.
- **Linking an existing squad to an AD group** (its **Members & access**) adds the group's people at
  once, as approving a waiting group already did, instead of at the next sync.

### Changed

- **One API Tokens page.** Under **Your Work** in the side menu, with **My Tokens** (your own, for
  scripts) and, for administrators, **Pipeline Tokens** (what CI uploads builds with), each with a
  line saying when to use it and an example. The **API** link in the top bar and **Admin →
  Integrations → CI tokens** are gone; the old address opens the Pipeline Tokens section.
- **Pipeline tokens can be renamed** (**Edit**). The secret stays the same, so CI needs no change;
  builds already uploaded keep the name they came with, and the rename is in the audit log.
- **Platform-wide calls name no environment.** New addresses: `POST /admin/projects`,
  `PATCH/DELETE /admin/projects/:id` (the patch now also takes status and attributes),
  `POST /admin/projects/:id/confirm`, `/merge` and `/aliases`. Groups are made and listed without
  one (their figures appear only when an environment is named, never added up). The older
  addresses with `/environments/:environment` keep working, so existing scripts need no change.
- **Making a pipeline token through the API chooses its environment in the body**
  (`environmentId`, or `unrestricted: true` for any), never from the request. Neither is refused
  with a message saying so, rather than quietly making the broader token. The page always asked.
- **A misspelled environment in an upload** now says *There is no environment named "prod".
  Environments: test, preprod, Production.* A token tied to one environment is told only its own.
- **Directory page: the search is at the top**, a plain field instead of a section to unfold.
- **Scan History popup** (click a row): the image at the top, one **Vulnerabilities** tile with
  the application and the runtime image side by side, each with its packages and the severities
  the tables show, and the SBOM size at the end. Before, it repeated the table's cells without
  saying which side they belonged to. The build page is unchanged.

### Updated

- osv-scanner 2.8.0; react-router 8.5.5. For Linux servers, Docker 29.10.2 and Compose 5.8.1 in
  the offline bundle; for new Windows Server installs, the Debian 13 image of 09-12-2026. Grype,
  Trivy, the base images and the other packages were already the newest. PostgreSQL stays on 16:
  a new major version needs a data migration of its own.

### Known

- **Findings inside the scanners.** Grype 0.122.1, Trivy 0.77.0 and osv-scanner 2.8.0, the newest
  releases, are built with Go 1.27.3 and 1.27.4, and Go advisories published since (fixed in Go
  1.27.5, 8 December) appear in an image scan of the API image: 22 critical or high, all in those
  three programs, none in the platform's own code. They run only on the server, on package lists,
  and take no connections. The next update takes the scanners' releases built with the fixed Go.

## 0.9.1 (2026-12-16)

### Fixed

- **JFrog Xray found nothing.** Xray passed its connection test but was left out of every match:
  it reports no database date, and the platform read that as "no database installed" (the
  Scanners card said so). It now dates its data by when it was last asked to assess everything,
  shown as "assessed ...", and takes part in every sweep. On upgrading, the next sweep sends
  every package to Xray.
- **Filter lists near the bottom of the window** (such as **Found by** at the end of the
  Vulnerabilities filter panel) open upward when there is more room above and never run off
  the screen, so the last option is no longer cut in half.

### Changed

- **Project page: "Last updated" moved to the Attributes card** and now means only when the
  attributes (squad and tribe included) last changed, the same in every environment. Builds,
  confirmations and other edits no longer move it. The Record card drops **Updated** and writes
  **Created** as "11-12-2026 by ...", as the Admin projects table and the Edit project window do. Migration 0042 adds the date; for existing projects it is
  the last audited attribute edit, or the creation date when there was none.
- **JFrog Xray trusts the installation's `ca` folder and the proxy settings.** An Xray with a
  certificate from the organization's own CA works with that root CA in the `ca` folder, as
  Active Directory does, and certificate checking can stay on. `HTTP_PROXY`, `HTTPS_PROXY` and
  `NO_PROXY` now apply to Xray; before, it always connected directly.

### Updated

- @fastify/cookie 11.1.6. Scanners (Grype 0.122.1, Trivy 0.77.0, osv-scanner 2.7.1) and base
  images were already the newest.

### Before upgrading a server to this version

- Nothing to do by hand. Migration 0042 adds one column (when a project's attributes last
  changed) and fills it; no existing data changes.
- **With JFrog Xray switched on**, the first sweep after the upgrade sends every package to Xray,
  for the first time in practice (see Fixed). Expect Xray findings to appear over the next hour.
- Optional: put the organization's root CA in the installation's `ca` folder and untick **Accept a
  private certificate authority**, so Xray's certificate is checked.

## 0.9.0 (2026-12-16)

### Changed

- **Users, squads and tribes: one Manage window each.** Their table rows no longer open a popup;
  the **Manage** button at the end of the row opens tabs, with **Delete** at the right of the tab
  row. Users: Access (Sees: Only what is granted or All projects; Squads, Projects, Groups, Has
  Access To), Role, Details (name, sign-in method, reset password, deactivate). Squads: Access
  (Members, Projects, Tribe, AD Group) and Details. Tribes: Access (Squads, Projects, Tribe
  managers) and Details. The separate Roles side panel and the row menus are gone.
- **Users table**: no Access column; the Roles column shows the role only.
- **A squad belongs to one tribe.** New squads have none until an administrator sets one. Adding a
  squad on a tribe's Squads tab moves it from its old tribe. Squads in several tribes today keep
  them until one is picked; nothing changes on upgrade.
- **Accounts an administrator creates see only what is granted**, like accounts made at first
  sign-in. Existing accounts keep what they have.
- **My Projects is gone.** Members start on Projects, which lists only what they may see; old
  `/my-projects` links open Projects.
- **Package search popups**: a package's popup lists every vulnerable project ("Vulnerable
  Projects – X of Y", scrolling, with a filter box) and every version in use ("Versions In Use – N",
  one per line), with Vulnerabilities above the versions. The projects table under an opened
  package drops Usage and shows Squad and Tribe after the project, severity headings in full, and a
  grey **dropped** tag; its popup shows squad · tribe under the project name. The export has Squad,
  Tribe and Dropped It columns instead of Usage.
- **Package search, A list: the results are the one-package search's table.** One row per package,
  ecosystem and environment, with the same dropdowns and popups, led by #, Asked and Result merged
  over each line's rows. Lines that matched nothing keep one row. The Projects Dropped column is
  gone. The Excel Packages sheet has the same rows.
- **Package search, A list: an Environments row**, the same as the one-package search's. Projects
  affected shows one figure per environment when several are searched.
- **Package search**: the One package / A list switch stays in the same place in both modes.
- **Projects are platform-wide.** A project is in every environment, whichever way it was created
  (an upload, Register project, or a new environment). Its name, status, attributes, squads,
  tribes, aliases and accepted risks are the same everywhere, and editing, confirming, merging or
  deleting it applies in every environment. Only scans and their findings belong to one
  environment. Where a project has no scan in an environment yet, it is listed with "never" as its last scan
  and left out of that environment's counts, rankings and stale lists.
- **No default environment.** Tokens from `INGEST_TOKENS` must send `environment=` (400 without it),
  and API calls about project data must name the environment (`?environment=` or
  `/environments/<name>/`), or get a 400. The web app's starting environment is unchanged.
- **Admin → Projects**: an Environments picker next to the search, and a **Last Scan** column per
  chosen environment instead of one Last Scan and a Scans total.

### New

- **Directory: Detect** next to Base DN asks the AD server for its domain and fills it in
  (`POST /api/v1/admin/directory/detect-base-dn`).
- **CI tokens: descriptions, and changing a token's environment.** Each token can have a
  description, shown in a column after its name and given when it is created. **Edit** changes the
  description, and ties the token to one environment or lets it upload to any
  (`PATCH /api/v1/admin/ingest-tokens/:id`). The token stays the same; an environment change
  applies from its next upload. Migration 0041 adds the description; existing tokens have none.
- `GET /api/v1/admin/projects/scans`: each project's last scan in every environment.

### Fixed

- **JFrog Xray checked far fewer packages than it could.** Debian, Ubuntu, Red Hat-family and
  Amazon Linux packages, Python and Ruby packages, and PHP packages were sent under names Xray
  does not know, and came back with nothing found. They are now sent in the forms a live Xray
  answered for (see [docs/scanning.md](docs/scanning.md#what-jfrog-xray-can-check)). Xray now also
  checks the Go standard library, Conan, Dart and Swift packages, and Node, Java, Python and other
  programs found as files in an image. After the upgrade every package is matched with Xray once
  more, so expect more Xray findings on Debian, Ubuntu and Amazon images: they were missing, not new.
  `scripts/xray-probe.py` tests which forms an Xray server knows.
- **Environments**: an environment's project count (Admin → Environments, and the confirmation
  when deleting one) counts as the Overview does: projects with a build there, plus those not
  built anywhere yet. It used to count every project in every environment.
- **Audit log**: project merges, deletions and alias changes recorded since projects became
  platform-wide show their names and details again, and CI token edits are labeled.
- **Package search**: from a saved list (`/search/list/…`), **One package** did nothing; it now
  switches. The list's Excel download now follows the exact-name setting shown on screen.
- **Project page, Attributes card**: values show in full, wrapping onto more lines instead of ending
  in "…". Squad and Tribe list every squad and tribe the project is assigned to, as the Projects list
  does, even where the stored attribute text had fallen behind.
- **Directory: "certificate not trusted" with the root CA in place.** The `ca` folder now reads
  binary DER `.cer` files (Windows' default export) and files saved as Unicode, which were skipped
  without a word. When a certificate is still refused, Test connection names the CA that issued
  it (usually an issuing CA under the root, which the domain controller does not send), lists what
  was read from the `ca` folder and which files were not certificates, and says when a certificate
  has expired instead of calling it untrusted. The scanners' database downloads through a TLS-inspecting proxy read
  the `ca` folder the same way.
- **Directory: saving or testing a connection gave "Internal server error"** when AD's reply held
  a null character (its `RefErr` referral does). The result is now saved, and a referral reads
  "The base DN is not in this domain", with how to write it.

### Updated

- fastify 5.12.10, vite 8.4.4; the API image's download stage uses Alpine 3.25. Grype 0.122.1,
  Trivy 0.77.0 and osv-scanner 2.7.1 are still the newest releases.

### Before upgrading a server to this version

- **Make a backup.** Migration 0040 makes every project platform-wide: it adds the project to every
  environment it was missing from, and where its environments disagreed it keeps one value:
  status is Active if it was active anywhere, else Inactive, and Unconfirmed only if it was
  unconfirmed everywhere; attributes come from the environment with the newest scan, gaps filled
  from the others; aliases are kept from all environments. Each change is in the audit log
  (`project.unify`).
- **Pipelines using an `INGEST_TOKENS` token must add `-F environment=<name>`**, or tie the work to
  a database token made for one environment. Without it their uploads get 400.
- **Scripts that read the API must name the environment** (`?environment=<name>`), or get 400.
- **With JFrog Xray switched on**, the first sweep after the upgrade matches every package with
  Xray again (5,000 per request; about 22 seconds each on Xray 3.150). Nothing to do by hand.

## 0.8.0 (2026-12-14)

Upgrades from 0.7.6 (and earlier 0.7.x). The database changes; see *Before upgrading a server* below.

### New

- **Sign in with the AD password** (Directory → Sign In With AD Password, off by default). The login
  form takes `alice`, `CORP\alice` or the email with the AD password, and reaches the same account as
  single sign-on. Squad members with no account get one; others wait for approval. Plain 389 needs
  an explicit tick. Five wrong passwords pause a person for 15 minutes. Accounts with a platform
  password keep it.

- **Accounts for AD squad members at first sign-in.** Someone AD puts in a linked squad gets an
  account when they first sign in by single sign-on, already on that squad and seeing its projects,
  without waiting for approval and whatever the general account-creation setting says.
- **Admin → Users → Sign-ins**: every sign-in attempt of the last 90 days (when, who, how, result,
  account created, squads added, IP address), with filters and export.

- **Directory: squads found by a rule.** A regular expression on AD group names (`^adm`), and
  optionally an OU, finds the team groups. Matching groups wait for an administrator, who makes
  each a squad, hands it to an existing squad, or dismisses it. A pattern starting with fixed
  letters reads only groups starting with them. A squad keeps showing its AD group's name when
  renamed.
- **Directory: Search The Directory.** Administrators find AD people and groups: a person's AD
  groups and squads here, whether they have an account and when they last signed in; a group's
  members and squad.
- **Directory: people in a squad's AD group who are not on it yet** are listed in the squad, marked
  *never signed in*, *joins at next sync* or *email taken*. Members who never signed in are marked.
- **Directory: a squad whose group is gone can take a waiting group** instead, keeping the people
  added to it by hand.
- **Projects table: severity columns** (after Components): C and H, plus M and L when shown under
  Admin → Scanning → Vulnerabilities; sortable, with the current build's
  findings per severity. The row popup splits each into application dependencies and base image.
- **More filters holds every filter**, the search and main filters included, kept in step with
  those above the list.
- **Directory page in collapsible sections**, each showing its state in one line (connection,
  rule, how many groups wait, last sync). Linking, changing and unlinking a squad's AD group moved
  to the squad's own window: **Members & access** → **AD Group**.
- **Columns can be dragged to any width, down to 5px, and keep it** after a reload; the other
  columns size themselves around them.
- **Directory: members added by hand on linked squads.** They are marked and never removed by the
  sync. Members the AD group brought can only leave through AD.
- **Directory: a squad whose group is deleted, or no longer matches the rule, is marked** (*Group
  gone*, *No longer matches the rule*) and left as it is for an administrator to decide.
- **Directory: StartTLS and plain LDAP on port 389**, besides LDAPS on 636. StartTLS is as safe as
  LDAPS. Plain LDAP is not encrypted, and the Directory page asks the administrator to accept that
  before saving it. A connection saved by 0.7.6 stays LDAPS.
- **Directory: Test connection checks the form as it is**, before saving. Only the saved
  connection's result is kept.
- **Projects replace applications.** A project exists once and has an instance in each environment
  it runs in. Before, the same service in Test and in Production was two unrelated applications.
- **Project page across environments**: the build in each one, and every open finding listed once
  with where it stands. Findings already fixed in an earlier environment come first, as waiting to
  be deployed.
- **Deploy comparison**: what deploying the build of one environment to another would fix,
  introduce and change.
- **Environments Overview**: every project with one column per environment, showing which are
  behind, missing or stale.
- **Environments have an order**, and one can be marked as production.

### Changed

- **Directory sync runs every hour** instead of nightly; the interval can be set from 1 to 24 hours.
  A server upgraded from 0.7.6 syncs within a minute of starting, then every hour.
- **Access is given per project and covers every environment it runs in.** There is no list of
  environments per person any more. Groups are shared by all environments.
- **CVE first.** Every list, report and comparison shows the CVE. An advisory shows its own id only
  when no CVE is known for it.
- **API addresses** are `/projects/:id/environments/:environment/...`. The old `/applications/...`
  addresses and the `applicationId` / `applicationName` fields are gone. **CI uploads are not
  affected**: `POST /scans` takes and answers the same as before. Old web bookmarks still work.
- The New account form no longer shows environment checkboxes. The server ignored them.
- **Table columns size to their content, up to 200px each.** Longer text ends in "…". No column
  (such as a long project name) takes the room the others need any more. Spare room is shared out
  evenly, also past 200px on a wide screen, so the last column (Production on the Environments
  Overview, for example) no longer becomes one wide empty strip. The buttons column always shows its
  buttons in full.
- **Admin → Environments** shows the Environments table first, the side-by-side comparison under it.
- **"Organization"** with a z everywhere it is shown (the Modules page, sign-in, help texts). The
  module's stored id stays `organisation`, so saved module switches keep working.
- **Package Search popups.** A project row's popup shows the package and its version ("openssl
  1.1.1f-1ubuntu2.8") on the right, above Vulnerabilities. A package row's popup has Environment ·
  Ecosystem on the left above Advisories; the right side holds only Versions In Use and Vulnerabilities.

- **Projects table.** Laid out like the overview's vulnerable-projects table: squad, tribe, then
  the project's own dependencies (App) and its runtime image apart, each with packages, the shown
  severities and exploited findings, and the last scan at the end. Every column sorts; the
  filters stay. The download has the same columns and no longer adds the two halves together.
- **My Teams.** A search box finds squads by name. An open squad starts with cards for its
  projects and its findings (App and Runtime image on separate lines, never added together), then
  the same table as the projects list for that squad's projects. Late actions are no longer listed
  there; each project's action plan still shows them. The My Teams PDF has the same cards and
  table (without the squad and tribe columns, for room), and opening a squad is faster: it no
  longer reads every late project's action plan.
- **Updated** Trivy 0.77.0 and the npm packages (fastify, nodemailer, argon2, vite, react-router and others) to their newest patch releases. `unzipper` (used by the Excel export) moves to 0.12.5 for CVE-2026-59972.

### Fixed

- **Opening on an empty environment.** With nothing chosen yet, the platform opened on whichever
  environment sorted first, even an empty test one. It now opens on production when it has
  projects, else the first environment that has any.
- **Links lost their environment.** The address now names the environment (`?environment=`), so a
  shared link opens in the same one, also after signing in.

- **A password sign-in to an account made by single sign-on** gave a server error; it now gets the
  usual "Invalid email or password" (or goes to AD when AD password sign-in is on).

- **My Teams for administrators** no longer errors: it lists every squad (those they lead first) and
  loads each squad's report when it is opened, instead of building every squad's report at once.

- **Directory: Test connection could show nothing at all.** When the test request itself failed,
  the page dropped the error. It now shows it, and a test gives up after 45 seconds with a result
  instead of waiting.
- Pages waited up to about 10 seconds for the scanners' status while scanning was on. The last
  answer is now remembered and refreshed in the background.
- Update History stayed on "running" after an update had finished.
- `/health/ready` returned the web page instead of the health status.
- Help texts named menus that no longer exist.
- On Admin → Projects (and other tables with buttons in the last column) Edit and Delete could
  sit partly outside the table, so you had to scroll sideways.
- Dragging a column edge: the edge now stays under the pointer, and the table no longer grows past
  the screen when a column is widened.

### Before upgrading a server to this version

- **Make a backup.** Migrations 0033 to 0035 reorganise projects, access and accepted risks. Going
  back means restoring the backup.
- Someone who was limited to some environments keeps the projects they could see there, and now
  sees those projects in every environment. Check accounts where that matters.
- Groups with the same name in different environments become one. Accepted risks now cover the
  project in every environment.
- Scripts that call `/applications/...` must be changed.
- If outgoing traffic is filtered, allow the scanners' addresses: see *Network access* in
  [deploy/README.md](deploy/README.md#network-access).
