# Changes

Newest first. Releases up to 0.7.6 are described in the GitHub release notes.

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
