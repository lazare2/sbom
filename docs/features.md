# What every page does

For administrators the menu on the left starts with **Admin**; then come **Your Work**, **Estate**
and **Reports**. The environment is chosen at the top and applies to every page
except the two that compare environments. The search box beside it finds a project, a package or a
CVE.

Every filter, sort order and page number is kept in the address bar, so a link you send opens the
same view. So is the environment (`?environment=Production`, by name or id): a link opens in the
environment it was copied from, also when the reader has to sign in first. With no link and no
earlier choice, the platform opens on the production environment if it has projects, else the first
environment that has any.

## Projects and environments

The platform stores the SBOM of every build, makes its packages searchable, checks them for
vulnerabilities (Grype, Trivy and OSV.dev, merged; JFrog Xray optional) and malicious packages, and
shows who owns what across environments, squads and tribes.

Since 0.9.0 a **project is platform-wide**: it exists in every environment. Its name, status,
attributes (squad and tribe included), aliases, confirmation, merges, deletion, access, groups and
accepted risks are the project's and the same everywhere. **Builds, scan history and findings stay
in the environment they were uploaded to.** A project with no build in an environment is listed
there as "never" and left out of that environment's counts. Numbers are never added up across
environments.

There is **no default environment**: every CI upload and every API read names one
(`environment=<name>`), except uploads with a CI token made for one environment. The web app always
has one chosen, at the top.

Lists with many filters show a search and a few main filters above the list and the rest behind
**More filters**. That panel holds every filter, the search and main filters included: they are the
same controls, so a value set in either place shows in both.

## Your Work

**My Profile** shows your login name and your notification email, where automatic emails go (only an
administrator can change it), and turns the Daily Summary sent to you on or off.

Members start on **Projects**, which lists only the projects they may see. (My Projects was folded
into it after 0.8.0; old `/my-projects` links open Projects.)

**API Tokens** has both kinds of token, each with a line saying when to use it:
- **My Tokens**, for everyone: tokens for your own scripts. One acts as you, reaches what your
  account reaches and stops when your access does; it reads only, or reads and writes, and expires
  (90 days unless you choose). The API address and a request that works are above the list.
- **Pipeline Tokens**, for administrators: what CI uploads builds with. A pipeline token can only
  upload, belongs to no person, and is tied to one environment or works for any (each upload then
  names one with `environment=`). **New token**, **Edit** (name, description, environment; the
  secret stays the same, so CI needs no change, and builds already uploaded keep the name they came
  with), **Revoke**, **Delete**. Tokens set in the server's `INGEST_TOKENS` are listed too, always
  as *Any environment*, and cannot be edited.

Before 0.9.2 personal tokens were under **API** in the top bar and pipeline tokens under
**Admin → Integrations → CI tokens**; that address now opens the Pipeline Tokens section.

**My Teams** is for squad leads, tribe managers and administrators. A search box finds squads by
name. Each squad opens on cards for its projects, its findings (App and Runtime image on separate
lines, with the severities an administrator chose), then the same table as **Projects** for that
squad's projects. Below are accepted risks (those ending soon first) and the
last four weeks. Leads see the squads they lead; administrators see every squad, the ones they lead
first. Each squad is a section that loads when opened, so the page stays quick with many squads.
It downloads as a PDF with the same cards and table (without the squad and tribe columns, for
room; with Medium and Low shown, App and Runtime image are two tables). Target dates are set under **Admin → Security →
Fix Rules**.

## Environments

**Environments Overview** shows every project on one row with a column per environment: which build
runs there, and whether it is behind, missing or stale. Numbers are never added up across
environments.

The **project page** (`/projects/:id`) shows one project in all its environments, and every open
finding once with where it stands. Findings already fixed in an earlier environment are listed
first: deploying that build is the cheapest fix.

**Deploy** compares the build of one environment with another: what deploying it would fix, what it
would bring in, and which packages change.

Environments, their order and which one is production are set under **Admin → Projects →
Environments**. That page shows the Environments table first and, under it, **Side By Side**: each
environment's figures in its own column, never totalled. An environment's project count is
the projects with a build there, plus those not built anywhere yet, as on the Overview.

## The main pages

**Overview** is the first page after signing in. It shows tiles (projects, packages in use, stale,
never scanned, and awaiting confirmation for administrators), the vulnerability figures, every
project ranked by its findings, the projects that need attention, and recent scans.

**Projects** lists the projects of the chosen environment with filters for name, squad, tribe, owner,
operating system, runtime, status and staleness. Unconfirmed projects are shown to everyone with a
badge; inactive ones are hidden until asked for. The table is laid out like the Overview's
**Vulnerable Projects**: squad and tribe, then **Application** (the project's own dependencies) and **Runtime
image** apart, each with packages, the severity columns (**C, H**, plus **M, L** when an
administrator shows Medium and Low) and **KEV** findings, and the last scan at the end. The two
halves are never added together. Every column sorts; "–" means not checked. Under each project's
name, in grey, is its GitLab repository: the address without the server (`storefront/checkout-web`),
linking to the full address and ending in "…" at the column's edge, "+N" for more, with a warning
when it is archived, being deleted or gone (the same line is under the names in the Overview's
vulnerable projects, a group's projects and Admin → Projects). The row popup lists every one by
its full address; **More filters → Repository** shows linked, not linked, or those with a problem.

A project's page opens with two cards. **Attributes** shows its attributes, squad and tribe
included, with **Last updated** in the corner: when they last changed. It is the same in every
environment, and builds and other edits do not move it. **Record** shows what it runs on, when and
by whom it was created, its CI aliases, and its **Repositories** in GitLab. Administrators link and
unlink them there (**Link** or **Manage**), see suggestions, and search GitLab. A link belongs to the
project, so it is the same in every environment; the page across environments shows it under the
title. A project can have several repositories, and a repository several projects.
**Source** says whether the project's lock file was read for the current build ("37 packages from
package-lock.json"), or why not, with **Choose**, **Try again** or **Check source now**. See
[Source packages](scanning.md#source-packages). Packages only the lock file lists have the label **From source**.

**Package search** has three modes behind one toggle. *One package* answers who
ships X - one row per package, opening into where it is used - now or at any point
in history. *A list* checks a whole pasted list at
once and reports a verdict per package - see
[Searching a list of packages](#searching-a-list-of-packages). *Check a version* asks the scanners
about one version, whether a build has it or not. It names the scanners that answered and those that
did not, and cannot tell a clean version from one that does not exist. A package's own page has the
same check.

**Inventory** answers *what is the estate made of?* The application dependencies in
the most projects and the ones with the most critical and high advisories against
the versions in use (distinct advisories, accepted risks left out), the runtime images by
how many projects run them with those projects' runtime-image findings and the
average per project, language runtimes, the ecosystem mix, version fragmentation,
and the largest projects by package count (a size ranking, not a risk one).
Runtime-image packages appear only in the runtime-image table: ranked beside
dependencies they would take every row. Everything describes current builds of the
projects the reader can see in the selected environment, and can be narrowed to
some squads, tribes or groups (`?squad=…&tribe=…&group=…`, by name).

### The vulnerabilities table

On a project's Vulnerabilities tab and on a build's page. **By package** (the default) shows one row for each package
and next step: fourteen findings can be four things to do. **Every finding** is the list with one row per
package and vulnerability. The choice is remembered on that computer.

- Application and Runtime image are two sections with their own totals, never added together. System packages built from
  one source (libmount1 and mount from util-linux) are one row, and the opened row names them. Java packages are told apart
  by their Maven group too.
- A row is one line: the highest severity, the package, its findings and the fix. A package with a fix for only a part of
  its findings has two rows.
- **Fix** names the nearest version that clears the whole row and how many findings of the package stay open without a fix, with **Major upgrade** when it is another major
  version, or says why there is none: "Ubuntu will not fix". **Scanners differ** means two scanners name another nearest fix.
- A click on the row shows what to do in words and one line per vulnerability. A click on a vulnerability shows
  everything about it; what each scanner said is under **Scanner details** there.
- The first list above the table chooses **Can be fixed now, Major upgrade, Needs a decision** or **Waiting**, with the
  number of findings for each side. **Filters** has the rest: one side only, severity, KEV, accepted risks.
- **Source not checked** beside Application: vulnerabilities in packages that only the lock file lists are missing.
- **Accept risk**, in the menu at the end of a row, takes one reason, one assessment and one end date for the vulnerabilities you leave ticked. It covers only
  this project and these exact versions. What is found later is not covered.

### Project status

| Status | When |
|---|---|
| Fix now | A KEV with a fix, or a critical one that can be attacked remotely, with a fix. Or malware |
| KEV without a fix | A KEV without a known fix. Accepting the risk clears it |
| Fix soon | Another critical or high one with a fix |
| No recent build | Nothing urgent, and the build is old |
| Nothing to do | None of these. The reason still says how many need a decision |

A vulnerability without a fix gets no target date.

**Analytics** answers *how is it moving?* Its **Report** tab is the management report:
where vulnerabilities stand at the end of a period, what was added and fixed, new and
removed projects, the top projects, packages, CVEs, squads and tribes, against a few earlier
periods - downloadable as a PDF, which is also what the monthly email carries. Its **Team
detail** tab shows which projects are fixing more than they introduce, how often each one
builds, which need attention and why, what each build did to the findings of the build
before it, and which packages to upgrade first. See
[Analytics and the PDF report](#analytics-and-the-pdf-report).

The overview and analytics split along *who acts on it*. The overview ranks
**projects**, because that is who gets chased; analytics ranks **packages and
advisories**, because that is what gets fixed - usually once, centrally, clearing
several projects at a stroke.

**A project in one environment** (`/projects/:id/environments/:environment`) has these tabs:

| Tab | What it shows |
|---|---|
| Action plan | What to do now, one line per action, most urgent first. "Upgrade the runtime image" is one action even when it clears forty findings. Below the upgrades: KEVs without a fix, what needs a decision, and what waits for a fix, each with a link to its list. Malicious packages in the current build come first ("Remove X: it is malware") and make the project **Fix now** |
| Current components | The latest build's dependencies |
| Build packages | On the Record card, once [Build packages](scanning.md#build-packages) is on: how many are checked and how many are malicious, or why nothing is known, with **Check now** for leads and administrators |
| Latest build changes | Removed / version-changed / added against the previous build |
| Vulnerabilities | *Findings*, [by package or one by one](#the-vulnerabilities-table), and *Recommendations* - one upgrade target per package, see [Fix recommendations](scanning.md#fix-recommendations). Shown only while scanning is on. The tab shows the number of findings |
| Malicious packages | Malicious packages in the current build, then those only in older builds, with who found them. The count is red from 1, green at 0, "not checked" while detection is off. **Build only** marks a package used while building and not found in the product; while build packages are not checked, the tab says so beside the count |
| No longer used | Everything ever shipped that the current build does not contain, each with the build it was last seen in |
| Scan history | Every build that submitted an SBOM, with its application and image vulnerabilities as Critical / High / Medium / Low (see below), plus **Upload SBOM** and, for admins, per-build **Delete**. Clicking a row opens its popup: the image, the version, build job and digest when known, the source, the [Vulnerabilities box](#the-vulnerabilities-box), and the SBOM size, which downloads it. The date opens the full build page |

Any historical build opens its own page with that build's component list and
provenance - commit, branch, image, Syft version, and the SBOM SHA-256, so a
downloaded SBOM can be verified against what was uploaded. The version, image digest, CI job and source are shown when known. "Compare with previous"
opens a diff of any two builds, with the pair in the URL.

**Vulnerabilities per build.** Each row of the Scan history tab shows the build's own
dependencies (**Application**) and its runtime image (**Runtime image**) separately, each as
Critical / High, with Medium / Low when the administrator shows them. A small label under the
date says which moment the counts are from. **Today** is on the current build: counted against
the current vulnerability database and moving with every update. **When replaced** is on every
older build: the count saved when a newer build became current, never changed afterwards.
Hovering a count of an older build shows today's figure too, so "this build got worse because new
CVEs were published" can be told from "it was already this bad when it shipped". Builds replaced
before this was recorded show "-"; deleting the current build makes the one before it current
again and clears its saved figure.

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
[`POST /api/v1/projects/:id/environments/:environment/scans`](api.md#post-apiv1projectsidenvironmentsenvironmentscans).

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

Clicking a row opens its popup (see [Clicking a row](#clicking-a-row)):

| Row | Left | Right |
|---|---|---|
| A package | Environment · Ecosystem, Advisories – N, Vulnerable Projects – X of Y (every one, scrolling, with a filter box from 12) | Vulnerabilities, then Versions In Use – N (every version, one per line) |
| A project under an opened package (squad · tribe under its name) | Advisories, Last Seen In | Package (name and the version this project uses, e.g. `openssl 1.1.1f-1ubuntu2.8`), Vulnerabilities |

The projects table under an opened package shows Project, Squad and Tribe first, then the severity
columns spelled out (Critical, High …). Squads that do not fit end in "…" and show in full on hover.
A project that dropped the package carries a grey **dropped** tag.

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

## Secrets

Shown once an administrator switches secret scanning on, to the people its settings allow.
**SBOM | Secrets** at the top switches between the two areas; in Secrets the environment picker is
replaced by a fixed **All environments** (repositories are the same in every environment). Admin,
API Tokens and Change password keep the area they were opened from (its switch and its folded
menu), remembered per browser tab; Admin shows the environment picker from either area. Pages show no title; the menu names them.
How scans work: [scanning.md](scanning.md#secret-scanning).

| Page | What it shows |
|---|---|
| My Teams | The Overview for the projects of your own squads and tribes |
| Overview | Open findings, in current code, known formats, projects affected, allowed in code (each opens the findings behind it); New and Closed per month and in the last 30 days; Scan Coverage (in scope, scanned, waiting, failed, too large: not scanned is never counted as clean); the projects ranked by open findings in the current code, numbered, 10 per page, with Last Scan. A project opens its own page |
| Findings | One row per secret, file and rule: rule (known format or generic match, allowed in code), project and repository, branch (and its environments), folder and file with the masked hint, line, current code or history only, who introduced it and when, state. Filters, search, and **Export N rows** (Excel, every row matching the filters, with the full file path and a link to the line in GitLab; never the secret). The filters live in the address |
| Projects | Every project with scanned repositories, with Squad and Tribe, searchable, 25 per page, exportable. Last Scan holds the date and time, and a red badge when the scan failed or was skipped (the reason on hover). While more than linked repositories are in scope, **Repositories Without a Project** lists those linked to no project |
| A project | **Repositories and Last Scans**: one card per repository (full path, the branches scanned, open and closed findings, last scan, what went wrong), and its findings |
| One-Off Scan | Administrators only. Pick a repository on a connected GitLab server (by name, path or address) and, if wanted, a branch; it is scanned once with its whole history. **Scans** lists those of the last 30 days (a failed or too large one says "Not scanned", never 0) with **Delete**; a click shows the results, exportable. Says when the repository is already scanned regularly. The results are in no other page and are deleted after 30 days |
| Trends | Over 3, 6 or 12 months, for all or one squad and tribe: open findings at the end of each month; new, found on first scan (already there when the repository was first scanned) and closed; how fast half of the closed ones were closed; and the same per squad or tribe with the change since the start of the period, exportable. A repository of two squads counts for both, never twice in the totals. Squads are the current ones, and a finding closed and opened again counts as open all along. The filters live in the address |

**Scan now** (a project, a repository) is for administrators only.

**A finding's popup**: *Where in the Code* (repository, folder, file, full path, line and columns,
commit, each branch it is on with its environments and whether it is in that branch's current code, links to the line at that commit and in the default branch, the masked hint); *Introduced
By* (author and email, commit, date and message; "Platform account" when the email belongs to an
account; a note when someone else committed it); *Allowed in Code* (who added the gitleaks:allow,
in which commit); *Same Secret Elsewhere*; *Decision*. Administrators and the leads of the
project's squads mark it **Revoked**, **False positive** or **Test data** with a reason, or
**Reopen** it. An administrator can tick **For every repository with this same value**: the
decision then covers every copy, and copies found later. A finding listed in the repository's own
`.gitleaksignore` is reported anyway, marked **In .gitleaksignore** with who listed it; a
repository with its own `.gitleaks.toml` or `.gitleaksignore` says so (the platform never uses
them). **Scan this repository now** puts it at the front of the queue.

Findings hidden by the **detection rules** (see Admin) are not counted anywhere; Findings lists them
under the state **Hidden by detection rules**, and the Overview's Open tile says how many.

## Admin

Visible only to administrators, at `/admin`. Opening Admin folds the main menu to icons (it can be
opened again there; that choice is remembered apart from the rest of the platform), with a darker line
before the admin menu. The admin menu lists the pages by group; a group folds with a click, and a
folded group shows the sum of its pages' counts in the color of the most urgent one (red broken,
amber waiting on a decision, blue information). The first time, every group is folded except the one
holding the page on screen; after that the folded groups are remembered.
**Find a setting** at the top searches settings by name ("smtp", "target dates") and opens the page
that has them. Admin pages show no title: the highlighted menu entry says where you are.

**Needs You** (the first entry, `/admin`) lists what is waiting on an administrator, most urgent
first, each line opening the page that handles it. Its count is the sum of the counts in the menu:
projects never scanned, projects awaiting confirmation, people waiting for an account, AD groups
waiting for approval, accepted risks past their review date, GitLab repository problems and server
errors. A GitLab token that was refused, or expires within 30 days, has a line there too, without a count. Stale projects and the state of the vulnerability database and malicious feed are listed on
the page but not counted, as they are handled outside Admin or are not a queue.

| Group | Page | What it is for |
|---|---|---|
| **Projects** | Projects | Register, edit, delete. A project is in every environment: registering, editing, status, aliases, merging and deleting apply to all of them. Deleting destroys the scan history; set a project to *inactive* when it is only no longer built. An **Environments** picker next to the search chooses which environments' last scans are shown, one column each under **Last Scan** ("never" where nothing was uploaded, as on the Projects page); scan counts are never added up across environments. Below the table, **No Recent Build (Stale Projects)** sets after how many days without a scan a project is stale |
| | Awaiting Confirmation | Projects a build created because its name matched nothing, created in every environment. Confirm, merge once, merge always (records an alias, so future builds land in the right place) or delete; each applies in every environment |
| | Attributes | The fields a project has, and which are required. See [Squad and tribe attributes](access.md#squad-and-tribe-attributes) |
| | Environments | Create, order, mark as production. Under the table, Side By Side compares the environments |
| **People** | Users (with a Sign-ins tab: 90 days of attempts), Squads, Tribes, Groups, Roles | Users, squads and tribes each open a **Manage** window; their rows do not open a popup. See [Accounts, roles and access](access.md#the-manage-window) |
| **Sign-in & Directory** | Sign-in Methods | Local passwords and single sign-on (OpenID Connect) |
| | Active Directory | Connects Active Directory (LDAPS, StartTLS or plain; **Detect** reads the base DN from the server; **Test connection** names a missing CA); its parts are listed on the left with their status and the chosen one opens on the right; once a connection is saved, **Search** finds people and groups in AD, 20 per page |
| **Security** | Vulnerability Scanning | Switch on, choose scanners (Grype, Trivy, OSV.dev, and JFrog Xray with its connection, which trusts the `ca` folder and the proxy settings, how many requests go to Xray at the same time and in how many hours it goes once through every package), update the databases and set how often they are checked. Each scanner shows its time per 1,000 packages, and Xray how many packages it has checked in its round. **Fixes From Other Sources** has the switch "Use fixes named for other packages of the same advisory", with how many packages it covers, and "Use the vendors' CVE records", with the age of the records, Load now and Import a file. Two more switches check whether a named version can be downloaded: "Check versions in your own package repository" (addresses, user, token, CA certificate, Test the connection) and "Check versions in the public registries", which sends them the names of packages. Both show how many packages were read, errors and the next round. See [scanning](scanning.md) |
| | Malicious Packages | One switch for the feed, the malware Grype, Trivy and OSV report, and JFrog Xray; the feed's refresh. Alerts are set under Automatic Emails |
| | Secret Scanning | Switches secret scanning on or off (off by default). Who sees findings (administrators only, or also chosen roles on the projects they can open), which repositories (linked to a project; those and every repository of chosen GitLab groups, with how many that makes; or every one the token can read), the schedule and time window, how many at once, size and time limits, **Scan all now**, **Detection Rules** (rules turned off, skipped paths, placeholder words, skip test folders, with a count of what a change would hide before saving and a Starter set button), what the GitLab token needs, and the gitleaks and git versions |
| | Accepted Risks | Findings assessed and excluded from every count, with their review dates |
| | Fix Rules | Target dates (days to fix), the "needs attention" rules, and which severities tables show |
| **Reports & Email** | Automatic Emails | Monthly reports, daily summaries and alerts: who receives which template about which environment, the templates, and the history of every message. See [automatic emails](#automatic-emails) |
| | Reports | Generate a report now, and see and download the monthly ones |
| | Mail Server | The mail server and time zone automatic emails use, with **Test connection** and **Send test** |
| **Integrations** | GitLab | GitLab servers, each with its address, a read-only token (stored encrypted, never shown again) and an optional CA certificate; **Test connection** names what is wrong. **Search** finds a server's repositories by name from three letters, 20 per page, or one repository by its pasted address. Each result shows the projects it is linked to and a **Link…** button. **Suggestions** proposes links for projects without one: the repository the pipeline sends (`repository_url`); otherwise up to three repositories whose name matches the project's name or an alias (the same name, then one name containing the other, then a letter or two apart), each with its full path, scored locally against every repository GitLab lists (the list is fetched at most once a day). A repository that carries exactly another project's name or alias is not offered. The list is grouped by project, and linking one repository removes the project's other suggestions. When a build sent a commit, only repositories holding it are kept. Nothing is linked until an administrator says so; a dismissed suggestion is not made again. **Source Packages** switches reading of lock files on (off by default, for chosen or all projects), tests whether each token may list and download files, counts the current builds in each state per environment, lists those that need somebody, and lists the projects without a linked repository, whose proposed links can be approved together. **One Project, Two Repositories** appears when builds of one project named different repositories in the last 90 days (usually two pipelines uploading under one name): each repository's path, server, environments and last build. It stays hidden while pipelines send no `repository_url` or `repository_id`. **Scheduled Check** asks GitLab about every linked repository (every night unless set to 6, 12, 48 hours or weekly; **Check Now** at any time): a moved or renamed repository is followed, and an archived, deleted or missing one is marked and listed under **Repository Problems**. When GitLab suddenly no longer finds half or more of a server's repositories, none is marked: the token has more likely lost access. Laid out like Active Directory. See [Connecting GitLab](../deploy/README.md#connecting-gitlab). Pipeline tokens are on **API Tokens** (Your Work) |
| | Repositories | Every repository of the settings under GitLab, with who checks it, its languages, what its Dockerfile starts from, the PHP version and the last activity. Filters by group, language, state and **End of support**; the number tiles filter too. **Link probable ones** links several at once. A click on a row says why something is incomplete or could not be read. Off until switched on under GitLab → Repositories. **Choose repositories** (a second switch, **Packages of Repositories**) reads the npm and PHP lock files of repositories without a project: the column **Packages** and a page per repository show their packages, vulnerabilities, malicious packages and lock files. See [Repositories nobody checks](scanning.md#repositories-nobody-checks) |
| **System** | Modules | Switch whole parts of the platform on or off (Vulnerabilities, Malicious Packages, Reports, Organization, Directory, Secret Scanning). Their data is kept |
| | Database | Where the data is kept: on this server or in a PostgreSQL of your own. Test, move there and back, change the connection, delete the previous database. See [the installation guide](../deploy/README.md#a-database-on-another-server) |
| | Maintenance | One-off repairs: package provenance for builds uploaded before 0.8 ("Nothing to repair" once done) |
| | Audit Log | Every administrative change, kept forever. It explains, for example, why a project has another one's builds after a merge |
| | Error Log | Requests that failed |

The last active administrator cannot be demoted, deactivated or deleted, and nobody can do that to
their own account. Old admin addresses redirect to the new ones (`/admin/configuration` opens Fix
Rules).

On/off switches stay beside the information needed to decide: scanning on its own page, each
automatic email in its row beside its last result. Each settings card saves on its own.

## Runtime platform

Every SBOM already says what the image is built on, and the platform reads it out:
the OS distribution from the `operating-system` component's `syft:distro:*`
properties, and language runtimes from Syft's binary classifier. It surfaces as
`Alpine 3.20.3 · Node.js 22.11.0` in these places:

| Where | What |
|---|---|
| **Inventory → Runtime Images / Language Runtimes** | Project counts per OS and per runtime; every row links to the filtered list |
| **Projects list → "Runs on"** | Per-project chips, plus **Operating system** and **Runtime** filters |
| **Project detail → Runs on** | The current build's platform; chips link to "what else runs this" |
| **Scan detail → Build provenance** | That build's platform, so a runtime-image bump is visible between two scans |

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
- **PHP is found under several names.** The official images hold `php-cli`, `php-fpm` and the
  Apache module `libphp`; all three are the PHP runtime.
- **Programs found as files count with the runtime image** (curl, openssl or a PHP extension
  compiled into the image), never with the application's dependencies.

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

## Exact or substring name matching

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

## Counts that open

Any table cell showing a project count expands to name the projects: widely deployed
packages, ecosystem mix, operating systems, language runtimes, vulnerable packages, and both
counts on an advisory row. One cell component, so "click the number to see who" is learned
once instead of per table.

Every one of those lists is produced by the **same aggregate, under the same WHERE clause and
the same FILTER, as the number it opens from**. That is a correctness constraint rather than a
convenience. The app/runtime-image split is a shared SQL predicate rather than a column, so a
list fetched from a separate endpoint could not be narrowed to the count's scope, and a
scoped count of 3 above an unscoped list of 8 is a contradiction the reader cannot resolve.
Entries are keyed to match what the count counts - name *and* version for packages, because
eight vulnerable versions of `openssl` is one name and eight rows, and the difference is the
whole finding.

Lists are capped at `EXPANDABLE_LIST_CAP` and a row says so when it stops. Truncation is
derived as `count > list.length` rather than carried as a flag, so it cannot drift out of step
with the list. A count of **zero renders as a plain number**, not an expandable one: a control
that opens onto an empty box is worse than the number it replaced.

## Sorting any table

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

A ranking that holds only the worst N rows says so in its title or subtitle, because sorting it
reorders those N and nothing else. Read upwards it shows the least vulnerable *of the worst N*, not
the safest projects. **Vulnerable Projects** on the Overview holds every project, ten per page.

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

## Column widths and resizing

Every table sizes its columns the same way (`measureLayout` in `components/ui.tsx`):

- A column is as wide as its content needs, up to **200px** (`MAX_COLUMN_PX`). Only spare room on a
  wide screen (below) takes it past that.
  Longer text ends in "…"; the full text shows on hover and in the row popup.
- A column with no heading holds the row's buttons (Edit, Delete). It always gets its full
  width, so buttons are never cut or pushed off the table.
- A heading given a `width` starts at it (up to 200px) and then grows and shrinks like the rest.
  A column of numbers (right-aligned) or of dates (dd-mm-yyyy) is never narrower than its content,
  whatever `width` says.
- A heading marked `fit` (a row-number column) is exactly as wide as its widest number and its
  heading need, never more, and takes no spare room.
- A heading marked `wide` (a project name) may grow to **360px** (`WIDE_COLUMN_PX`) to show its
  longest name.
- Spare room is shared evenly by the text columns: first up to 200px each, then, on a wide screen
  where every column is already at 200px, evenly past it. No single column (the last one, say)
  becomes one wide empty strip. The buttons column keeps the width its buttons need, at the right edge.
- When the table does not fit, text columns give way first, the widest first (a `wide` name column
  keeps half as much again as the others): down to 90px, then to their heading's width, then to 48px.
  Columns of numbers only give back room beyond what their numbers need: a number is never cut. Only
  then does the table scroll.
- A column counts as a buttons column only when its cells hold nothing but buttons or a dropdown. A
  name with small filter buttons beside it (group chips) is a text column and can be cut like one.

Drag the right edge of a heading to resize a column. The edge follows the pointer; the room comes
from the columns to its right that have more than they need, so the table keeps fitting its box where
it can. A column stops at its minimum (60px for text; numbers are never cut), and dragging on shrinks
the one before it. Columns under one heading (App, Runtime image) are resized together. A dragged column keeps its width: it is remembered in the
browser, keyed by the table's column headings (so the same list keeps its layout across projects),
and after a reload or a window resize the other columns size themselves around it. Double-click
an edge to go back to the default layout.

The table measures its content once and then uses fixed layout. Under automatic layout the
browser hands spare room to whichever column has the longest text (a long project name took half
the table and pushed the buttons out), and widening one column made it reshuffle all the others.

## Clicking a row

Table rows stay one line high, so clicking a row opens a popup with every column in full. Links
and buttons in the popup do what they do in the table. Most popups list the columns in pairs;
a table can instead place each cell on the left (lists, long text) or the right (short facts) with
`detail="left" | "right" | "skip"` on `<Td>`, and add popup-only tiles with
`data-detail-part="left|right"` and `data-detail-label`. With as many tiles on each side they
line up in pairs; `data-detail-columns` on any element of the row makes each side stack on its
own instead, so a long list on the left does not push the right side down. The code is
`readRowDetails` and `SidedDetails` in `components/ui.tsx`.

### The Vulnerabilities box

Every table with **Application** and **Runtime image** columns (Overview, Projects, My Teams, Groups,
Scan History) shows the same box in its row popup:

| | Application | Runtime image |
|---|---|---|
| PKGs | n | n |
| Critical, High (and Medium, Low when an administrator shows them) | n | n |
| KEV | n | n |

Each severity has its own color, the same as in tables, badges and charts. "-" means not known, never
zero. A build replaced before KEV was saved shows "-" there.

The layout is settled: change it only when the owner asks. The headings, cells and box are one set of
components, `components/VulnerabilitySides.tsx`; `vulnerabilitySides.test.tsx` fails when a table draws
its own, and `scripts/ui-drive.mjs` compares each box with its row, with two and with four severities.

The popups of packages (Inventory, Package Search, Recommendations) use the same box with one column of
figures, **Advisories** or **Findings**: all, the shown severities, KEV, and what is fixable where that is
known. "All" counts every severity, also those the administrator does not show.

### One shared view for each thing

| What | How it looks everywhere | Component |
|---|---|---|
| The two sides of a build | **Application** and **Runtime image**; in Excel `Application: Critical` | `VulnerabilitySides.tsx` |
| Squad or tribe | The names, or "No squad" / "No tribe" | `TeamCell.tsx` |
| Last seen build | `build 42` and its date; how long ago on hover | `LastSeen.tsx` |
| Number tiles | Label, number, a line under it | `StatTile.tsx` |

`vulnerabilitySides.test.tsx` fails when a page makes its own copy.

**KEV** stands for Known Exploited Vulnerabilities, CISA's list of vulnerabilities used in real attacks.
The app, PDFs, exports and emails all use this word. API fields keep their names (`knownExploited`,
`exploited`).

## Exporting a table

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

## Searching a list of packages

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

**The results table is the one-package search's table**, with the same columns, dropdowns and
popups: one row per package, ecosystem and environment. Three columns lead it: **#** (the line),
**Asked** (the name; the line as typed shows on hover) and **Result** (the verdict). They are one
merged cell per line, centered over all of that line's rows, opened dropdowns included. A line
that matches several packages (contains mode) has a row for each. A line with no rows keeps one,
saying it was never seen, or that nothing is in the environments and usage chosen. A pinned
version narrows the line to that version; on "other version" the rows show the versions in use.
Sorting a column sorts within each line; the lines stay in the order they were pasted.

The **Environments** row above the list is the one-package search's: every environment you can see
by default, or the ones you tick. **Projects affected** shows one figure per environment when more
than one is searched, never a sum. The **One package** / **A list** switch stays in the same place
in both modes, and keeps the environments chosen.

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
  and totals, the results table as on screen (a row per line, package and environment,
  with the verdict), the flat package × project matrix, and the lines that could not be parsed. Headers are frozen and filtered, because the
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

## Analytics and the PDF report

**Analytics** in the main nav has two tabs: **Report** (the default), the management report,
and **Team detail**, the project-level view squads work from. Each has a **Download PDF**.

### Report

Where vulnerabilities stand at the end of a period, what changed during it, and how it
compares with the periods before - written to be sent to management, and short enough to be
read: four PDF pages.

| Page | Contents |
|---|---|
| **Overview** | Projects scanned, new projects, open critical / high / medium / low with the change over the period, KEV findings; the **what changed** table; open, added and fixed per severity for each period |
| **Projects** | Top 10 projects by critical + high (with squad, tribe and KEV count); projects with KEV findings and their CVEs |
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

### The vulnerability history

A background job records, once a night just after midnight in the report time zone, each
project's open findings at the end of the day (`vuln_snapshot_day`) and when each finding
appeared and left (`vuln_finding_span`, written only when something changes). A missed night
is caught up at the next start; a day with no record reads as the one before it.

The first time it runs - a couple of minutes after the first start of a version that has it -
it rebuilds the past from each project's build history, judged by today's vulnerability
database and today's accepted risks. Those days are marked as rebuilt, and the report says so
for any period that reaches into them. Deleting a project does not change the history: past
reports keep it.

### Team detail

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
| **Projects that need attention** | Projects with at least one flag, each with the sentence that explains it: an open KEV advisory; a critical finding with a fix open longer than the configured days; a build overdue against the project's own pace (or a fixed limit); builds in the window that introduced more findings than they fixed |
| **Progress** | Per project, squad or tribe (a toggle): findings fixed and introduced by builds in the window, the net, open critical / high now and the change since the start of the window, builds in the window, the average days between builds, and the mean days a critical or high finding stayed before a build removed it |
| **Build to build** | What each build did to the findings of the build before it - fixed, introduced and unchanged, with critical and high apart - averaged per build over the window and for the latest build, application dependencies and runtime image separately |
| **Packages to upgrade first** | Application dependencies with critical or KEV advisories that have a fix, by how many projects one upgrade clears, with what stays open and a smaller step that clears the critical and high ones |
| **Fragmentation getting worse** | Dependencies now run in more versions than at the start of the window |
| **Dependency churn**, **New to the estate**, **Coverage gaps** | As before: package churn against each project's last build before the window, the supply-chain review queue, and the longest-silent projects |

Three rules decide what the vulnerability figures mean:

- **Today's knowledge.** Every build is compared using today's database, so "introduced"
  means a change to a project's dependencies or runtime image brought a finding in. An
  advisory published between two builds appears in both and counts as unchanged.
- **Finding identity** is a package name within its ecosystem plus an advisory, so an
  upgrade from one affected version to another is unchanged rather than one fixed and one
  introduced.
- **Identical rebuilds** - an SBOM byte-identical to the build before - are skipped in the
  comparisons, since they changed nothing. They still count as builds for the build pace.

Accepted risks are excluded everywhere. With scanning switched off the page shows build
activity only, never zeros.

The flag thresholds live under **Admin → Security → Fix Rules → Needs Attention**. Build
overdue has two modes: a **fixed** number of days for every project, or each project's
**average** days between builds over a recent window (90 days by default), with an optional
multiplier for slack (1.5× by default) and a floor (7 days) so a project that builds several
times a day is not flagged after a quiet afternoon. A project with too few builds in that
window (fewer than 3 by default) falls back to the fixed limit, and its flag says so. The
critical-fix age (30 days by default) is set in the same place.

The window (7 / 30 / 90 / 365 days) and the filter are URL state, and the PDF link carries
both, so what you print is what you were looking at.

## The monthly management report

Listed under **Admin → Reports & Email → Reports** and sent by an [automatic
email](#automatic-emails). The monthly report *is* the management report: the same payload and the same four-page PDF as **Analytics → Report → Download PDF**, generated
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

A recipient who may not see every project gets a report, and a PDF, of their own projects only. Those
are sent but not listed on the Reports page, and are removed with the message history after 180 days.

## Automatic emails

**Admin → Reports & Email → Automatic Emails**, for administrators only. An automatic email is a
template, exactly one environment, its recipients and, for scheduled ones, a time.

| Template | Sent | Says |
|---|---|---|
| Monthly Report | First working day of the month, for the month before | The headline figures, with the PDF attached |
| Daily Summary | Every day, or weekdays only (Monday then covers Friday to Sunday) | Malicious packages, totals, and the projects with changes, critical findings or malicious packages |
| KEV Alert | After a check | Vulnerabilities on the KEV list (used in real attacks), the projects and versions they affect, and the version to upgrade to |
| Malicious Package | After a check | The package, the projects that have it, and what to do |

**Recipients** are users, squads, tribes and other addresses. *All* includes those added later, with
exceptions; *Selected* is a fixed list. Each recipient gets a message of their own. Users, squads and
tribes get only the projects they can see in the platform, worked out when the message is sent, not
when it was set up. Other addresses get the whole environment, and the form says so. The form shows how
many will receive it now, and who is skipped and why: a deactivated account, no address, no projects in
the environment, the Daily Summary turned off, or an address that already gets the same content.

A user's address is the **notification email** an administrator sets, or the directory's `mail`
attribute fills in. See [Accounts and passwords](access.md#accounts-and-passwords). Under **My Profile**
everyone sees theirs and can turn off the Daily Summary sent to them personally.

**Alerts** are sent once per automatic email, recipient, problem and project. What one check finds
arrives in one email. When an alert is switched on, the problems that are there already arrive in one
first email, or are left out. A problem that was fixed and comes back is not sent again.

**Templates** are a subject and a list of blocks to add, move, switch off or remove, with placeholders
such as `{{environment}}` inserted by a click and a live preview (example data, or what one recipient
would get). A change applies to every automatic email that uses the template. Built-in templates can go
back to their default; copies can be deleted once unused. Text is plain text: there is no custom HTML,
and nothing in an email is loaded from outside. The line naming the environment always comes first.

**Sending.** Two messages at a time. A failed one is tried six times over about 17 hours, then marked
Failed with the mail server's answer and a **Retry** button; it never holds up the others. A daily
email is not sent after its day, so an outage leaves no backlog. The database, not the process, makes
sure nothing is sent twice. A message that was being sent when the platform stopped is marked *May have
been sent* and is not repeated by itself. Changing, switching off or deleting an automatic email cancels
its messages that are still waiting. **History** keeps every message for 180 days.

An environment that is renamed is named by its new name. When it is deleted, its automatic emails are
paused and say so. A new environment has no Monthly Report until one is created; the page offers it.

### The mail server

**Admin → Reports & Email → Mail Server** holds the server, port, encryption, sender and time zone.
They are edited in the panel rather than the environment: a relay address is not a credential, and
correcting it should not need a redeploy.

**There is no password field**, and the host is
validated as a bare hostname - `smtp://user:pass@host:25/` pasted into that box is rejected
rather than interpreted. If your relay needs authenticating, that belongs in the
environment with everything else secret.

**Encryption** has three settings:

| Setting | Encrypted | Relay's certificate |
|---|---|---|
| Automatic (encrypt if offered) | When the relay offers STARTTLS; otherwise plain text | Not checked, so a self-signed one works |
| STARTTLS | Always; fails if the relay does not offer it | Must be trusted and match the relay's name |
| TLS (implicit) | Always, from the first byte | Must be trusted and match the relay's name |

Trusted means issued by a public CA or by one in the installation's `ca` folder. When the
certificate is the problem, **Test connection** says so. It does not try the sender or a
recipient: send a test email for that.

Placeholders in a template's subject and text are replaced literally: no expressions, no property
access. An unknown one is pointed out when the template is saved and stays visible in the email, so
a typo is seen rather than sent as a blank.

### Filtering the vulnerability figures

The overview has one filter: **scope** (application dependencies
/ runtime image / both) and **severity** (Critical, High, Medium, Low, Other). It is URL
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
  `null`, the runtime-image exposure section is dropped rather than shown empty, and the page
  says "nothing here was counted, so this is not a statement that there are none". Same
  rule as the feature flag, one level down.
- **Rankings never use the combined total.** Application dependencies unless the filter
  asks for runtime image alone. See [Application dependencies vs runtime image](scanning.md#application-dependencies-vs-runtime-image).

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
