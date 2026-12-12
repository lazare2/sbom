# Changes

Newest first. Releases up to 0.7.6 are described in the GitHub release notes.

## Not released yet (after 0.7.6)

On the branch `feature/projects-and-cve-first`. `package.json` still says 0.7.6.

### New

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

- **Access is given per project and covers every environment it runs in.** There is no list of
  environments per person any more. Groups are shared by all environments.
- **CVE first.** Every list, report and comparison shows the CVE. An advisory shows its own id only
  when no CVE is known for it.
- **API addresses** are `/projects/:id/environments/:environment/...`. The old `/applications/...`
  addresses and the `applicationId` / `applicationName` fields are gone. **CI uploads are not
  affected**: `POST /scans` takes and answers the same as before. Old web bookmarks still work.
- The New account form no longer shows environment checkboxes. The server ignored them.

### Fixed

- Pages waited up to about 10 seconds for the scanners' status while scanning was on. The last
  answer is now remembered and refreshed in the background.
- Update History stayed on "running" after an update had finished.
- `/health/ready` returned the web page instead of the health status.
- Help texts named menus that no longer exist.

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

### Still to do before a release

- Run the upgrade rehearsal (`scripts/upgrade-rehearsal.ps1`) with the updated smoke test.
- Try the upgrade on a copy of real data.
