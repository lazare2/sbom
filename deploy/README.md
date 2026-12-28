# SBOM Platform - install

**Requirement: Docker.** Nothing else. No Node, no npm, no PostgreSQL install, no
compiler.

Two ways in, same compose file:

| | You need on the target | Use when |
|---|---|---|
| [**Pull from a registry**](#option-1---pull-from-a-registry) | `docker-compose.yml` + `.env` | The machine can reach your registry |
| [**Offline bundle**](#option-2---offline-bundle) | This whole folder, including `images.tar` | No internet, or no registry |

---

## Option 1 - pull from a registry

Copy just **two files** to the target - `docker-compose.yml` and a `.env` - then:

```bash
docker compose up -d
```

(From a version before 0.15.0, also copy `move-database.sh`, `remove-old-database.sh` and `start.sh`, and run
`start.sh` once instead: it moves the database to PostgreSQL 19.)

That pulls PostgreSQL, the API and the web image, creates the database, applies
migrations, and creates the admin account. Nothing else is needed on the machine.

Build `.env` from `.env.example`. These values are required:

```
SBOM_IMAGE_API=<registry>/sbom-api:<version>
SBOM_IMAGE_WEB=<registry>/sbom-web:<version>
POSTGRES_PASSWORD=<a generated password>
SESSION_SECRET=<32+ random chars>
BOOTSTRAP_ADMIN_EMAIL=admin@sbom.local
BOOTSTRAP_ADMIN_PASSWORD=<a real password>
```

The compose file has no default images and no default database password: name the images
you published and pin their version, and generate the password like the secret below.

Generate the secret rather than inventing one:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
# or: openssl rand -hex 32
```

Then open <http://localhost:8080> and sign in with the bootstrap credentials.

**Generate a separate `SESSION_SECRET` per deployment.** Two machines sharing one can
forge each other's sessions.

**Pin the version, don't use `latest`.** `latest` is what a machine gets when nobody
chose, and having it move under a running deployment is an upgrade nobody triggered.

If the repositories are private, run `docker login` on the target once first.

To publish new images from a checkout of the source:

```powershell
.\scripts\publish-images.ps1 -User youruser
```

---

## Option 2 - offline bundle

Everything needed on a machine with no internet connection. PostgreSQL ships inside the
bundle as a container image.

### Install

1. Copy this **entire folder** to the offline machine. It must stay together -
   `images.tar` is the application.

2. Run the start script from inside the folder:

   **Windows (PowerShell)**
   ```powershell
   .\start.ps1
   ```

   **Linux / macOS**
   ```sh
   chmod +x start.sh
   ./start.sh
   ```

3. Open <http://localhost:8080> and sign in with the credentials in
   `CREDENTIALS.txt`, which the start script writes on the first run.

The first run takes a few minutes: it loads the container images, creates the
database, applies migrations, and creates the admin account. Later runs start in
seconds.

To use a different port: `.\start.ps1 -Port 9000` or `SBOM_PORT=9000 ./start.sh`.

---

## Option 3 - Linux server, as a service

For a server that runs the platform permanently. From the unpacked bundle:

```sh
sudo sh ./linux/install.sh            # or: --port 9000
```

- Works on any 64-bit Linux with systemd: Ubuntu, Debian, RHEL and their relatives.
- Uses the server's Docker if it has one. Otherwise it installs the Docker Engine that ships
  in the bundle; nothing is downloaded. Docker needs `nftables` or `iptables`, which every
  normal server installation has.
- Installs to `/opt/sbom-platform`, starts at boot (`systemctl status sbom-platform`), and
  backs up every night at 02:30 to `/var/backups/sbom-platform` (the last 7 are kept).

| Task | Command |
|---|---|
| Upgrade (from the new bundle) | `sudo sh ./linux/upgrade.sh` - backs up first, rolls back by itself if the new version does not start |
| Update without a bundle | `sudo /opt/sbom-platform/update.sh` - see [Updating from the registry](#updating-from-the-registry) |
| Back up now | `sudo /opt/sbom-platform/backup.sh` |
| Restore a backup | `sudo sh /opt/sbom-platform/restore.sh /var/backups/sbom-platform/<folder>` |
| Delete the old database after the move to 0.15.0 | `sudo sh /opt/sbom-platform/remove-old-database.sh` - see [The old database](#the-old-database) |
| The database on another server: what is wrong, correct it | `sudo sh /opt/sbom-platform/database.sh status` - see [A database on another server](#a-database-on-another-server) |
| Remove the service | `sudo sh ./linux/uninstall.sh` - keeps all data |

## Option 4 - Windows Server, in Hyper-V

The platform runs in a small Linux virtual machine that ships in the bundle (`windows/`),
so the server needs neither Docker Desktop nor a signed-in user. The machine starts with
the server. Requires the Hyper-V role; on a virtual server, the host must allow nested
virtualization.

### Before you start

Each of these stopped a real installation once; checking them first saves a second attempt.

1. **Hyper-V can start machines.** On a server that is itself a virtual machine, "Hyper-V
   installed" is not enough. Test, as Administrator:
   ```powershell
   New-VM -Name nested-test -Generation 2 -MemoryStartupBytes 512MB -NoVHD | Out-Null
   Start-VM nested-test; (Get-VM nested-test).State     # Running = fine
   Stop-VM nested-test -TurnOff -Force; Remove-VM nested-test -Force
   ```
   An error instead means the host must expose virtualization to this server (VMware: *Expose
   hardware assisted virtualization*; Hyper-V host: `Set-VMProcessor -ExposeVirtualizationExtensions $true`).
2. **Memory.** The machine needs its whole memory free when it starts: 8 GB by default
   (`-MemoryGB`; a real installation runs on 6). Docker Desktop holds several GB of its own. On a
   move it must run during the data copy, but can be quit as soon as the copy is done. If the
   start fails for lack of memory, nothing has to be redone: free memory, then
   `.\install-windows.cmd -Resume -MemoryGB 6`.
3. **Script signing.** If the scripts are refused as "not digitally signed" even from the
   `.cmd` files, Group Policy requires signed scripts. `Unblock-File` does not help against
   that. Either IT signs `windows\*.ps1`, or you paste the same scripts as commands, which the
   policy allows: open `windows\install-windows-paste.txt` (or `upgrade-` / `uninstall-`) in
   Notepad, set the values at the top (`$BundleFolder`, `$MigrateFrom` ...), and paste all of it
   into PowerShell opened as Administrator. They are generated from the scripts, not a variant
   of them. If PowerShell reports *ConstrainedLanguage*, application control blocks pasting too:
   only signing helps.
4. **Moving a Docker Desktop installation:** Docker Desktop must answer (`docker ps`). If
   `docker` reports *500 Internal Server Error ... check if the server supports the requested API
   version*, its engine is stuck: restart Docker Desktop, or the server. Then stop the old web
   front end and API so no upload is lost and its ports are free; the database stays up for the
   copy: `docker compose stop web api` in its folder.

### Install

In **PowerShell as Administrator**, from the unpacked bundle:

```powershell
.\install-windows.cmd                         # new installation
.\install-windows.cmd -MigrateFrom C:\sbom    # take over the Docker Desktop installation in C:\sbom
```

- Creates the machine `SBOM-Platform` (4 CPUs, 8 GB memory, 200 GB data disk; change with
  `-Cpu`, `-MemoryGB`, `-DataDiskGB`) in `C:\SBOM-Platform` (`-InstallRoot`).
- Gives it a private network and forwards port 8080 of the server to it (`-Port`). Other
  machines use `http://<server>:8080`. **On the server itself** use
  `http://192.168.250.10:8080`: Windows does not apply the forward to the server's own traffic,
  so `localhost:8080` does not reach the machine. A reverse proxy such as IIS on the same server
  must point at `http://192.168.250.10:8080` too.
- More ports forwarded to the same port in the machine: `-ExtraPorts 443`.
- Behind a proxy: `-Proxy http://proxy:3128`.
- `-MigrateFrom` copies the database, the stored SBOMs and `.env` (so pipeline tokens, sign-ins and
  the Xray connection keep working), and keeps the old `PUBLIC_URL`. It also brings what that
  installation added itself, so HTTPS keeps working:
  - its `docker-compose.override.yml`, with the host files it mounts (certificate, key, proxy
    configuration), also from outside its folder, such as `C:\sbom-tls`. In the machine they
    are in `/opt/sbom-platform/migrated`, and the override points there;
  - the ports it published, such as 443: forwarded and allowed in the firewall
    (rules `SBOM-Platform-TCP-<port>`). Ports bound to `127.0.0.1` only stay closed;
  - images it uses that are not in the bundle, such as a separate proxy, copied from Docker
    Desktop, because the machine may not be allowed to download them;
  - its own certificates in `ca\`.

  The Docker Desktop installation is only read: it keeps running until you stop it with
  `docker compose stop` in its folder. Keep its data until you have checked the new installation.

**Renewing an HTTPS certificate** carried over this way: replace the files in
`/opt/sbom-platform/migrated` inside the machine, then `sudo systemctl restart sbom-platform`.

**Upgrade:** from the new bundle, `.\upgrade-windows.cmd`, or `windows\upgrade-windows-paste.txt`
(see *Before you start*, step 3). It backs up first and rolls back by itself if the new
version does not start. Forwarded ports, the override and its files are kept. It first checks that the
drive has enough free space, and changes nothing if not. If it was cut off (power, a closed window), run
it again: it starts over from the previous version and its database.

**Update without a bundle:** `.\update-windows.cmd`, or `windows\update-windows-paste.txt`. See
[Updating from the registry](#updating-from-the-registry).

**Debian updates** for the machine itself are a separate step, after the upgrade or on another day:
`.\update-debian.cmd`, or `windows\update-debian-paste.txt`. It shuts the machine down, copies its system
disk, installs the updates carried by the bundle (no internet), restarts the machine, and puts the copied
disk back by itself if the platform does not answer. The data disk is not touched. The platform is off for a
few minutes. It refuses while the machine has Hyper-V checkpoints: delete them first.

**Inside the machine** it is the Linux service of Option 3: backups at 02:30 to
`/var/backups/sbom-platform`. A shell:
`ssh -i C:\SBOM-Platform\state\vm-ssh-key sbomadmin@192.168.250.10`.
Everything that matters is on the data disk (`sbom-data.vhdx`).

---

## What the start script does

1. Checks Docker is installed **and running** - the most common failure is a
   stopped daemon, and the check turns that into a clear message.
2. `docker load` the bundled images, skipping it if they are already present.
3. On the first run only, generates a session secret, a CI ingest token, a
   database password, and an admin password, into `.env` and `CREDENTIALS.txt`.
4. From a version before 0.15.0: copies the database from PostgreSQL 16 to 19 and compares
   every row. The old database is not changed.
5. `docker compose up -d`.
6. Waits until the application actually answers, not merely until the containers
   are created - the API migrates and seeds the database on first boot.

**Secrets are generated on the target, not shipped in this bundle.** Copying the
bundle to two machines gives two independent deployments rather than two
machines sharing a session-signing key.

> **If you test-run the bundle before copying it**, delete the `.env` and
> `CREDENTIALS.txt` it creates before copying the folder onward. Otherwise every
> machine you deploy to inherits the same session-signing key and the same admin
> password - exactly what generating them per machine is meant to avoid. A
> freshly built bundle never contains them.

---

## Running it

| Task | Command |
|---|---|
| Start / restart | `.\start.ps1` or `./start.sh` |
| Stop, keep data | `docker compose down` |
| Follow the logs | `docker compose logs -f` |
| Just the API's logs | `docker compose logs -f api` |
| Status | `docker compose ps` |
| Back up | see [Backups](#backups) |

Never add `-v` to `docker compose down`: it deletes the volumes, that is every scan,
every project and every stored SBOM, with no undo. Upgrades never need it.

---

## Sending SBOMs from CI

The ingest token is in `CREDENTIALS.txt`. A pipeline step looks like this:

```sh
syft "$IMAGE" -o cyclonedx-json > sbom.json

curl -f -X POST http://<this-machine>:8080/api/v1/scans \
  -H "Authorization: Bearer $SBOM_TOKEN" \
  -F "sbom=@sbom.json" \
  -F "app_name=$CI_PROJECT_NAME" \
  -F "commit_sha=$CI_COMMIT_SHA" \
  -F "build_number=$CI_PIPELINE_IID" \
  -F "branch=$CI_COMMIT_REF_NAME" \
  -F "image_ref=$IMAGE"
```

`curl -f` fails the build on any non-2xx, which is what the API's status codes
are designed around. Only `sbom` and `app_name` are required.

An `app_name` the platform has never seen is **not** an error: it creates the
project as *awaiting confirmation* and stores the scan. An admin resolves it
later under **Admin → Projects → Awaiting Confirmation**. Losing a build's SBOM because
nobody pre-registered the repo would be the worse outcome.

---

## Vulnerability scanning

**Off by default.** With it off this is a dependency inventory and nothing below applies.

Grype itself is inside the bundle, so nothing needs installing. Its **database is not**:
1.9 GB expanded, rebuilt daily, so shipping it would multiply this folder's size and hand
you something already stale. Install it once, under **Admin → Security → Vulnerability Scanning**:

| Machine | How |
|---|---|
| Has internet (even via proxy) | **Update now**. Takes a few minutes for ~141 MB. |
| Internal Grype mirror | Set `GRYPE_DB_UPDATE_URL` in `.env`, restart, then **Update now** |
| No network at all | Download the archive on a connected machine and **upload** it in the panel |

For the last case, fetch the listing on a connected machine, download the archive it names,
and upload that file through the admin panel - no host paths or container shells involved:

```sh
curl -s https://grype.anchore.io/databases/v6/latest.json
# {"status":"active","schemaVersion":"v6.1.9","built":"...",
#  "path":"vulnerability-db_v6.1.9_2026-08-17T00-15-33Z_1786947573.tar.zst","checksum":"sha256:..."}
```

The field is **`path`**, and it is a filename rather than a link - prepend the base URL
yourself:

```sh
curl -LO "https://grype.anchore.io/databases/v6/$(curl -s https://grype.anchore.io/databases/v6/latest.json | jq -r .path)"
```

Upload the `.tar.zst` exactly as downloaded - do not decompress it, and do not worry if
the browser rewrites the colons in the filename, which Windows requires. The archive is
~145 MB; `GRYPE_DB_MAX_UPLOAD_BYTES` caps the upload at 1 GiB by default, which is
separate from the SBOM ingest limit so tightening one cannot break the other.

**If "Update now" reports no internet connection on a machine whose browser reaches
`grype.anchore.io` fine, the container has not been told about your proxy.** The browser and
the API are two different clients, and a container inherits nothing from the host's browser or
system proxy settings. Set `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` in `.env` - both compose
files pass them through - and add `GRYPE_DB_CA_CERT` if the proxy inspects TLS.

With a proxy configured, the check before a download goes through the proxy too. Uploading the
archive by hand stays a fully supported path either way; it is what the offline install exists
for, not a workaround.

**If you put your own reverse proxy in front, raise its request body limit too.** The
bundled nginx allows 1 GiB to match the API. This is the failure worth knowing about
because of how it presents: a proxy that rejects the body closes the connection, and the
browser reports "failed to fetch" rather than a status, so the size-specific error the API
raises for exactly this case never reaches you. nginx's own default is 1 MB and this
config shipped with 128 MB - both below the archive, both silent. Whichever limit is
lowest is the one that decides, and it should not be the one that cannot explain itself.
Allow at least 30 minutes of read timeout as well: the import expands ~1.9 GB and
validates it before swapping, and a proxy timing out mid-import kills a *working* install.

Then tick **Enable vulnerability scanning**. Every package already in the platform is
matched in the background - historical builds included - and the dashboards gain the
findings. Expect a couple of minutes for a few thousand packages.

An offline machine with no database installed is **not** a failure state. Automatic checks
report `No internet connection to <url>`, return HTTP 200, leave the previous database
untouched, and affect nothing else: ingestion, search, the dashboards and the report all
continue exactly as normal.

The database lives on the `sbom-platform_grype-db` volume and is **not worth backing up**
- it is reproducible from upstream and stale within a day. Allow it ~4 GB of disk.

---

## Reaching it from other machines

By default the UI is bound to port 8080 on all interfaces, so
`http://<machine-ip>:8080` works from elsewhere on the network once the host
firewall allows it.

If people will reach it by hostname or IP rather than `localhost`, set that
address in `.env` and restart:

```
PUBLIC_URL=http://sbom.internal.example.com:8080
```

This only affects the session cookie's `Secure` flag and the allowed CORS
origin. The UI and API are same-origin behind nginx, so the app works either way
- but keeping it accurate matters if you later put HTTPS in front.

---

## Network access

The bundle carries everything the installation needs: the container images, and on Linux
the Docker Engine too. Installing, starting, upgrading and restoring download nothing.

Once running, the platform needs outbound HTTPS (port 443) to these addresses **only**,
and only for the features you switch on. Allow them on the firewall or proxy and block
everything else:

| Address | What for | Needed when |
|---|---|---|
| `grype.anchore.io` | Grype vulnerability database | vulnerability scanning is on |
| `mirror.gcr.io` | Trivy vulnerability database | the Trivy scanner is on (`TRIVY_DB_REPOSITORY` can name an internal mirror instead) |
| `osv-vulnerabilities.storage.googleapis.com` | OSV vulnerability database | the OSV scanner is on |
| `github.com`, `codeload.github.com` | malicious-package list (OpenSSF) | malicious-package checks are on |
| `codeload.github.com` | the vendors' CVE records, about 230 MB each time (`CVE_RECORDS_URL` can name a copy in your network instead) | "Use the vendors' CVE records" is on |
| `api.deps.dev`, `pypi.org`, `repo.packagist.org`, `proxy.golang.org` | which versions of a package are published (Maven, npm, NuGet, RubyGems and Rust; Python; PHP; Go). The names of packages with a vulnerability are sent (`PUBLIC_VERSIONS_URL` and three more can name mirrors) | "Check versions in the public registries" is on |
| `ghcr.io`, `pkg-containers.githubusercontent.com` | new versions of the platform | you [update from the registry](#updating-from-the-registry) instead of a bundle |

A firewall that allows only certain paths must let `codeload.github.com/CVEProject/cvelistV5/` through for the CVE records.

Your own systems, if you connect them: single sign-on (for Microsoft Entra ID,
`login.microsoftonline.com` and `graph.microsoft.com`), the mail relay, JFrog Xray, and your
Active Directory domain controllers (**TCP 636** for LDAPS, or **TCP 389** for StartTLS and plain
LDAP; Admin → Sign-in & Directory → Active Directory), and GitLab (its HTTPS port, usually 443; Admin →
Integrations → GitLab), and your own package repository (its HTTPS port; Admin → Vulnerability Scanning → Fixes From Other Sources). LDAP is not web traffic: it does not go through
`HTTPS_PROXY`, so the firewall must let the platform reach the domain controllers directly. On Windows Server that is the platform's virtual machine.

Nothing else: no Docker Hub, no telemetry, and no package registry unless "Check versions in the
public registries" is on. With none of these addresses open the platform still works fully; the databases are then installed by
uploading them under **Admin → Security** (see [Vulnerability scanning](#vulnerability-scanning)).

Inbound, people need only the web port (`SBOM_PORT`, 8080 by default) and CI servers the
same port for `POST /api/v1/scans`.

Behind a proxy, set `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` in `.env` and restart. Every
outbound call then goes through the proxy, except the hosts in `NO_PROXY`: keep
`localhost,127.0.0.1,db,api,web` there and add internal systems reached directly, such as an
internal JFrog Xray or mail relay.

---

## Connecting Active Directory

Squads can take their members from Active Directory groups, so access follows people's real
teams: someone added to a team's AD group gets that squad's projects, someone who moves gets
the new team's, and someone who leaves or is disabled loses them. People still sign in with
single sign-on; AD only decides which squads they are in. The platform only reads AD, and
changes nothing there.

It is the **Directory** module, off until you switch it on (Admin → Sign-in & Directory → Active Directory).

### What to ask IT for

- The **domain controllers' host names**, as written on their certificates.
- **How to connect**, best first. LDAP does not go through `HTTPS_PROXY`, and the firewall must let
  the platform reach the domain controllers. On Windows Server that is the platform's virtual
  machine, which leaves through the server's address.
  - **LDAPS, TCP 636.** Encrypted from the start.
  - **StartTLS, TCP 389.** Equally safe: the connection is encrypted before anything is sent, and
    the same certificate is checked.
  - **Plain LDAP, TCP 389.** Not encrypted: the service account's password and everything read
    cross the network readable. Use it only if the domain controllers offer neither of the others,
    and ask IT to give them a certificate. The Directory page asks you to accept this before it
    saves a plain connection. Some domains refuse to sign in over plain LDAP; the test then says
    so.
- The **base DN**: the whole domain, one `DC=` per part (`corp.example.com` is
  `DC=corp,DC=example,DC=com`), or the OU that holds people and groups. **Detect**, next to the
  field, asks the server and fills it in. A base DN missing a part gives "The base DN is not in
  this domain" (AD's `RefErr`).
- A **read-only service account** (`svc-sbom@corp.example`) and its password, ideally one that
  does not expire: when it does, the sync stops until the new one is entered.
- For LDAPS and StartTLS, the organization's **root CA certificate**, put in the installation's `ca`
  folder (on Windows Server: inside the machine, `/opt/sbom-platform/ca`), or pasted on the
  Directory page. Any Windows PC in the domain has it: `certmgr.msc` → Trusted Root Certification
  Authorities → the company's CA → Export. Base-64 (PEM) and binary DER `.cer` files both work.
  If the domain controllers' certificates come from an **issuing CA** under the root (Intermediate
  Certification Authorities in `certmgr.msc`), add that one too: a domain controller often sends
  only its own certificate.
- **Which AD groups are the development teams**, and what their names have in common (they all
  start with `adm`, say), or the OU they are in.
- Whether **single sign-on gives the same address as AD's `mail`**. If SSO uses the sign-in name
  instead, choose `userPrincipalName` on the Directory page.

### Setting it up

1. **Admin → Sign-in & Directory → Active Directory**: choose how to connect, fill in the connection and
   **Test connection**. The test runs on what is on the form, saved or not, and a failure names
   the step: server unreachable, certificate not trusted, StartTLS refused, encryption required,
   wrong password, wrong base DN. Then **Save connection**.
2. Switch **Directory module on**.
3. Under **Squad Groups**, write a pattern for the team groups' names, a regular expression such
   as `^adm` (names starting with adm), and optionally the OU they are in. **Show matching
   groups** tries it on AD before you save. Matching ignores upper and lower case unless you untick
   it, as AD does. **Save rule**.
4. **Sync now**. The groups the rule matches appear under **Waiting For Approval**; none becomes a
   squad on its own. For each: **Make a squad** (named after the group; you can change the name),
   **Use a squad I have** (an existing squad then takes the group's members), or **Dismiss**.
   A squad made here starts in no tribe: add it to one under Squads. You can still link a squad to
   any group by hand: **Squads** → **Manage** → **Access** → **AD Group**.
5. The first sync always waits: check its plan (who joins and leaves which squad, which accounts
   are deactivated, who is not in the platform yet) and **Approve and apply**. Approving a group
   fills its new squad at once.

### How it behaves

- **Matching**: by email the first time, then by the person's permanent AD id. A changed address
  in AD is followed; an address that now belongs to a different AD person is refused and shown.
- **Sign-in**: every single sign-on reads the person's AD groups at once. Someone with no account
  who is in a linked squad's group gets one at once, on those squads, even with *Create an account
  the first time somebody signs in* off. Anyone else follows that setting. Each attempt shows under
  Users → **Sign-ins**. If AD does not answer within five
  seconds, the person signs in with their squads as they were.
- **Sync every hour**, adjustable from 1 to 24 hours under *How Often, and Safety Limits*, and
  **Sync now** at any time. Each run also refreshes the waiting list and follows renamed groups.
- **Members added by hand**: a linked squad can have extras who are not in the AD group, such as a
  contractor. They are marked *added by hand* and the sync never removes them. People the group
  brought are marked *from AD* and can only leave through AD. **Unlink** keeps everybody, as
  added by hand. Linking an existing squad adds the group's people at once and hands its present
  members to the group: the next sync removes those who are not in it, within the safety limits.
- **Renamed squads**: a squad can have its own name. The AD group's name stays visible next to it,
  and the link follows the group's permanent id, so renaming either side never breaks it.
- **Group gone, or no longer matching**: when a squad's group is deleted in AD (*Group gone*), or a
  group approved from the rule is renamed so it no longer matches (*No longer matches the rule*),
  the squad is left as it is, members and projects included, and marked. Decide yourself: link it
  to another group, unlink it, or delete it.
- **Disabled in AD**: removed from linked squads; an account that came from single sign-on is
  deactivated and signed out. Local accounts and administrators never are.
- **Safety**: a sync waits for approval when it is the first one, would remove more than 10
  people or more than 25 % of a squad, or would leave a squad empty (limits adjustable). Only what
  takes something away waits: removals, deactivations and changed addresses. People joining their
  squads are added straight away. A sync that cannot read AD completely changes nothing.
- **Who is in the group but not on the squad**: a squad's **Manage** window lists them after its
  members, as *In AD only*: *never signed in* (they get an account at their first sign-in),
  *joins at next sync*, or *email taken* (an account here has their email but belongs to another AD
  person; the sync plan shows it). Members who have an account but never signed in are marked too.
- **The Directory page** lists its parts on the left (Search, Connection, Use The Directory, Sign In
  With AD Password, Squad Groups, Waiting For Approval, Sync), each with its status, and shows the
  chosen one on the right. The address remembers it (`?part=sync`).
- **Search** (once a connection is saved) finds people (by name, email or sign-in name) and groups
  in AD. Each list shows 20 at a time with pages; up to 5,000 matches are listed, past that the
  screen asks for a narrower search. Turning pages does not ask AD again. A person shows whether they have an account
  here and when they last signed in, their AD groups (nested ones included) and their squads here.
  A group shows its squad or its place on the waiting list, and everybody in it. Administrators
  only.
- Every change is in the audit log.

### Signing in with the AD password

Optional, off by default: **Directory → Sign In With AD Password**. People then type their Windows
user name (`alice`, `CORP\alice` or their email) and AD password on the login form. It needs the
module on and a saved connection. Use StartTLS or LDAPS: on plain 389 the passwords cross the network
readable, and it switches on only after you tick that you accept this. It checks the AD password
only, without single sign-on's second step. Five wrong passwords for one person in 15 minutes pause
that person for 15 minutes. Details: [AD passwords](../docs/access.md#ad-passwords).

### First check on a new installation

With one colleague who agrees to help:

1. Approve their team's group (or link their squad) and **Sync now**: they appear in it.
2. They sign in with single sign-on in a private window and see their team's projects.
3. IT moves them to another team's AD group (one that is linked too); they sign in again and
   now see the new team's projects.
4. IT moves them back.

---

## Connecting GitLab

**Admin → Integrations → GitLab** connects one or more GitLab servers, so their repositories
can be found by name. The platform only reads; it never changes anything in GitLab.

What you need:

- **A token with the `read_api` scope**, plus `read_repository` for secret scanning, and at least
  the Reporter role. A group access token for the groups to be searched is best (it belongs to no
  person); a personal access token of a service account also works. The platform sees exactly the repositories this token
  sees. Give it a long expiry date: searches stop when it expires. The test warns when a token
  could also write (`api` scope); a read-only one is safer.
- **The address** you open GitLab at in the browser, such as `https://gitlab.example.com`.
- **The VM may reach GitLab** on its HTTPS port. Behind a proxy, put an internal GitLab's host in
  `NO_PROXY`.
- **The certificate.** If GitLab's certificate is signed by your organization's own authority, put
  that CA in the installation's `ca` folder or paste it in the server's CA certificate box.

**Test connection** says what is wrong in plain words: not reachable, certificate not trusted,
not a GitLab address, token refused, expired or without read rights. Saving tests the server once
more, so the list shows whether it works.

Searching is kept light for GitLab: it starts at three letters and after a pause in typing, asks
for one page of 20 at a time, keeps each page two minutes, sends at most 4 requests to a server at
once and at most 60 searches a minute, and pauses when GitLab answers "too many requests". A pasted
repository address is looked up directly.

**Linking projects.** Once a server works, **Suggestions → Look for Suggestions** proposes a
repository for each project that has none. It sends one request at a time with a pause, so a few
hundred projects take a few minutes. Pipelines built from the templates in `ci-templates` also send their
repository (`repository_id`, `repository_url`), which gives the surest suggestions; older pipelines
keep working unchanged and are matched by name and commit instead.

**The scheduled check.** Every night (or as set under **Scheduled Check**) the platform asks GitLab
about each linked repository, one request each, one at a time. A moved repository is followed; an
archived, deleted or missing one is listed under **Repository Problems** and flagged on the project.
If the token loses access, GitLab answers as if the repositories were gone: when that happens to half
or more of a server's repositories, the check marks nothing and says to test the connection.

## Secret scanning

Finds passwords, keys and tokens committed to GitLab repositories, with gitleaks (it and git come in
the API image). **Off after install and after an upgrade.** To switch it on:

1. Connect GitLab (above) with a token that has `read_repository` as well as `read_api`, and the
   Reporter role. **Test connection** says when `read_repository` is missing.
2. Link repositories to projects. By default only linked repositories are scanned; a setting adds
   every repository of chosen GitLab groups, or scans every one the token can read.
3. **Admin → Security → Secret Scanning**: choose who sees findings, the schedule (optionally only in
   a time window, for the long first round), then **Switch on**. **Scan all now** starts at once.

What the server needs:

- **The VM reaches GitLab over HTTPS**, the same way as for searching: the same proxy settings and the
  same CA certificate. git downloads use GitLab's normal address (`https://gitlab.../group/repo.git`).
- **Temporary disk space inside the machine** while a repository is scanned: about its size, times
  the number scanned at once (2 by default). Repositories over the size limit (2,000 MB by default)
  are skipped and listed as too large. Nothing stays on disk after a scan.
- **Time**: the first scan of a repository reads its whole history (seconds to minutes); later ones
  read only new commits, and a repository with no new commit is not downloaded.

The secret itself is never stored, only a hash and a masked hint. Findings, decisions and settings are
in the database and in the normal backup. Switching off stops scanning and hides the Secrets area;
findings are kept. How it works: [docs/scanning.md](../docs/scanning.md#secret-scanning).

---

## Email

Optional. The platform can send monthly reports, daily summaries and alerts. It needs a mail server
(relay) that accepts mail from this server **without a user name and password**; it has no field for them.

1. Ask IT to let this server send through the relay (on Windows Server the mail leaves through the
   server's address), and for a sender address the relay accepts.
2. **Admin → Reports & Email → Mail Server**: server, port (25 for most internal relays), encryption,
   sender address and time zone. *Automatic* encrypts when the relay offers it and accepts a self-signed
   certificate. **Test connection**, then **Send test**: only the second shows whether the relay accepts
   the sender and the recipient.
3. Give people a **notification email**: Users → Manage → Details. With Active Directory connected it is
   filled from `mail` at the next sync. Squads and tribes have an email address in their own Details.
   Login names never receive mail.
4. **Admin → Reports & Email → Automatic Emails** → **Create Automatic Email**. The form shows how many
   people will receive it, and who will not and why. **Send test to me** first.

The **History** tab shows every message and, for a failed one, what the mail server answered. How it works:
[docs/features.md](../docs/features.md#automatic-emails).

---

## A database on another server

The platform comes with its own PostgreSQL, and needs nothing else. An organization with a database team can keep the data
on its own PostgreSQL server instead: **Admin > System > Database > On another server**. For installations as a service
(Options 3 and 4). SBOM files and the scanners' databases stay on the platform's machine.

**What to ask the database team for** (the page has this as text to copy):

- An empty PostgreSQL database, version 16 to 19, encoding UTF8, for example `sbom`
- A user that owns it, without administrator rights
- The extensions `pg_trgm` and `pgcrypto`. They are part of PostgreSQL's "contrib" package; when it is installed, the move
  adds them itself
- Encrypted connections (TLS), and the CA certificate that signed the server's certificate. Without a CA: the SHA-256
  fingerprint of the server's certificate. See [Encryption](#encryption-of-the-connection)
- Sign-in with SCRAM (`scram-sha-256`), PostgreSQL's default
- Access from the platform's machine to port 5432. On Windows Server the connection comes from the virtual machine; through
  Hyper-V's NAT, the database server sees the address of the Windows server
- At least 10 connections for this user, more while a backup runs
- Regular backups

A server close by on the network matters: a page asks the database many things, so 20 ms per question becomes seconds.

#### Encryption of the connection

| Choice on the page | Use it when | What is accepted |
|---|---|---|
| **Encrypted, certificate checked** | Always, if you can | A certificate from a public CA, from the pasted CA or from the [`ca` folder](ca/README.md), with the server's name on it |
| **Encrypted, trust this server's certificate** | There is no CA certificate, or another name is on it | Only the one certificate you confirmed |
| **Not encrypted** | The server offers no encryption | Anything. Who can listen on the network between the two servers can read the data, and change it on the way |

To trust one certificate, click **Get the server's certificate** and compare its SHA-256 fingerprint with the one the database
team gives you by another way, such as the phone. They get it on their server with:

```sh
openssl x509 -in server.crt -noout -fingerprint -sha256
```

When they renew that certificate, the platform stops connecting until the new one is confirmed with
`database.sh change`; nobody can sign in to the page then, so agree on a time. With this choice and a certificate that a CA
signed, the user has to sign in with SCRAM; the test says so when that is missing.

The choice can be changed at any time under **Change the connection**, without moving the data.

#### Moving, and when something is wrong

**Moving.** Fill in the form, **Test connection**, then **Move the data**. Plan it: nobody can use the platform meanwhile, and
uploads are refused with "try again". In a test, 350 MB took about half a minute between two databases on one machine; a
network between them makes it slower. The machine that is left behind keeps its database until you delete it on the same page. To go back,
choose **On this server**: everything is copied back, including what was added since.

**When the platform cannot reach the database**, every page says so and it keeps trying. On the platform's machine:

```sh
sudo sh /opt/sbom-platform/database.sh status         # what is wrong
sudo sh /opt/sbom-platform/database.sh change         # another address, password, certificate or encryption
sudo sh /opt/sbom-platform/database.sh use-previous   # the other server is lost for good: go on with the old
                                                      # database here, WITHOUT what was added since the move
```

A new password: save it on the page before the old one stops working, or use `database.sh change` afterwards.

**Backups.** The database team makes the backups of its server. `backup.sh` still saves its own copy every night and before
every update, and `restore.sh` restores to the database in use. A restore on another server is one step: it gets all of the backup or stays
as it was.

**An older version of the platform** (before this feature) does not know about the other server. It refuses to start, because the old
database here has another name after a move. Move the data back before installing one.

---

## Backups

`backup.sh` (Options 3 and 4) does all of this every night, also when the database is on another server. By hand, two Docker
volumes hold everything:

| Volume | Contents | Back up |
|---|---|---|
| `sbom-platform_db19-data` | Projects, scans, components, users, audit trail | **yes** |
| `sbom-platform_db-data` | The PostgreSQL 16 database of versions before 0.15.0, no longer used | no |
| `sbom-platform_sbom-blobs` | The original CycloneDX files, gzipped | **yes** |
| `sbom-platform_platform-config` | Which database is in use, when it is [on another server](#a-database-on-another-server) | with `.env` |
| `sbom-platform_grype-db` | Grype's vulnerability database | no - reproducible, and stale within a day |
| `sbom-platform_trivy-db` | Trivy's vulnerability database | no - re-downloaded from `mirror.gcr.io` |
| `sbom-platform_osv-db` | OSV.dev's per-ecosystem databases | no - re-downloaded from `osv-vulnerabilities.storage.googleapis.com` |

Back up the **two** marked yes. Scan rows reference blobs by key and cannot regenerate them, so
a database restored without its blobs loses every raw SBOM download.

```sh
# Database - a plain SQL dump
docker compose exec -T db pg_dump -U sbom sbom > sbom-backup.sql

# Raw SBOM blobs
docker run --rm -v sbom-platform_sbom-blobs:/data -v "$PWD":/backup alpine \
  tar czf /backup/sbom-blobs.tar.gz -C /data .
```

Also keep `.env`. Losing `SESSION_SECRET` signs everyone out; losing
`INGEST_TOKENS` breaks every pipeline until they are reissued.

---

## Upgrading

Two ways, with the same result, the same backup and the same automatic way back:

| | Downloads or copies | Use when |
|---|---|---|
| **[From the registry](#updating-from-the-registry)** | Only what changed, often a few MB | The machine may reach the registry |
| **From a bundle** | The whole bundle, about 1 GB | No internet; the version installed is older than 0.15.0; the release notes ask for it (a new PostgreSQL major version, Debian updates of the Windows Server machine) |

### Updating from the registry

For an installation as a service (Options 3 and 4), version 0.15.0 or later. Images are published at
`ghcr.io/lazare2/sbom`. They are public, so no account or password is needed. They hold only the
platform's code: no data, no settings.

**The firewall must allow** HTTPS (443) from the platform's machine to `ghcr.io` and
`pkg-containers.githubusercontent.com`. On Windows Server that is the virtual machine; Windows itself
downloads nothing. Nothing is sent, and updates never start by themselves. Or use
[a registry of your own](#from-a-registry-of-your-own); then the machine needs only that one.

| | Linux | Windows Server, as Administrator |
|---|---|---|
| Is there a newer version? | `sudo /opt/sbom-platform/update.sh --check` | `.\update-windows.cmd -CheckOnly` |
| Update to the newest | `sudo /opt/sbom-platform/update.sh` | `.\update-windows.cmd` |
| Update to one version | `sudo /opt/sbom-platform/update.sh 0.17.0` | `.\update-windows.cmd -Version 0.17.0` |
| Use a registry of your own | `--registry <host>/<path>` | `-Registry <host>/<path>` - see [below](#from-a-registry-of-your-own) |

Where scripts must be signed, paste `windows\update-windows-paste.txt` instead. It needs no bundle, so
one copy can be kept and used for every update.

The new version is downloaded while the old one still runs. Then the platform stops, a backup is made,
and the new version starts. If it does not start within about ten minutes, the previous version and its
data are put back.

**The first time, on Linux.** Version 0.15.0 does not have `update.sh` yet. The release brings it
(on Windows Server `update-windows` does this by itself):

```sh
sudo sh -c 'set -e; r=ghcr.io/lazare2/sbom/release:latest; docker pull $r; d=$(mktemp -d)
  c=$(docker create $r none); docker cp $c:/ $d/release; docker rm $c
  SBOM_HOME=/opt/sbom-platform sh $d/release/linux/update.sh'
```

**Behind a proxy.** Docker does the downloading, and it does not read the proxy in `.env`. Give it its own, in
`/etc/systemd/system/docker.service.d/proxy.conf`, then
`sudo systemctl daemon-reload && sudo systemctl restart docker` (the platform restarts with it):

```
[Service]
Environment="HTTPS_PROXY=http://proxy.example.com:3128" "NO_PROXY=localhost,127.0.0.1"
```

If the proxy opens HTTPS traffic, the machine must also trust its certificate: put it in
`/usr/local/share/ca-certificates/` as a `.crt` file, run `sudo update-ca-certificates`, and restart Docker.

#### From a registry of your own

Where the platform may not reach the internet, it can update from a registry inside your network, such as
Artifactory, Nexus or Harbor. There are two kinds:

| | A registry that passes `ghcr.io` on (remote or proxy repository) | A real copy |
|---|---|---|
| Who brings a new version in | The registry itself, when the platform first asks for it | You copy `release`, `api`, `web` and `postgres` for each version |
| What must reach `ghcr.io` and `pkg-containers.githubusercontent.com` | The registry | The computer you copy from |
| "Newest" | Can be some hours late: the registry remembers `release:latest`. Name the version, or clear its cache | What you copied as `release:latest` |
| Set up as | Docker repository, URL `https://ghcr.io`, token authentication on | Docker repository, local |

In both cases every image comes from that registry, and each is checked by its SHA-256.

**1. The address** is `<host>/<path>`, without `https://` and without `/artifactory`. The repository's name (here
`ghcr-io`) is in one of two places, and the registry decides which:

| Form | Address |
|---|---|
| In the path | `registry.example.com/ghcr-io/lazare2/sbom` |
| In front of the host | `ghcr-io.registry.example.com/lazare2/sbom` |

The wrong form gives "not found". In Artifactory, *Set Me Up* on the repository shows the right one.

**2. Set it once.** The address is tried first, and kept only when a download from it works. If not, everything stays as
it was, and the message says why: name not found, not reachable, certificate not trusted, login needed or path not
found.

| | |
|---|---|
| Windows Server, as Administrator | `.\update-windows.cmd -CheckOnly -Registry registry.example.com/ghcr-io/lazare2/sbom` |
| The same, pasted | set `$Registry` and `$CheckOnly = $true` at the top of `update-windows-paste.txt` |
| Linux | `sudo /opt/sbom-platform/update.sh --check --registry registry.example.com/ghcr-io/lazare2/sbom` |

It is saved as `SBOM_REGISTRY` in `.env`, and later updates use it by themselves. To go back, set
`ghcr.io/lazare2/sbom` the same way.

Versions 0.15.0 and 0.16.0 do not have `--registry` yet. On Windows Server, the paste block of a later version works for
them. On Linux, use the command under *The first time, on Linux*: put your address in `r=<address>/release:latest`, and
`--registry <address>` at the end, after `update.sh`. If the server does not know the registry's CA, first save it by
hand as in step 3.

**3. The certificate.** A registry inside a company often has a certificate from the company's own CA. Windows
usually knows that CA, the platform's machine does not: "x509: certificate signed by unknown authority".

- **Windows Server:** when the machine does not trust the registry and Windows does, `update-windows -Registry` shows the
  CA's name, end date and SHA-256 fingerprint, and saves it in the machine after you type `yes`.
- **Linux:** get the CA certificate from IT as a PEM file and add `--registry-ca <file>`. It shows the same and asks.
- It is saved as `/etc/docker/certs.d/<host>/ca.crt`, and Docker uses it for that host only, at once, without a restart.
  **Docker needs the file once for each host name:** `registry.example.com` and `ghcr-io.registry.example.com` are two.
  With a port, the folder's name has it too (`registry.example.com:8443`).
- When the CA is replaced one day, run the same command again.
- An expired certificate, or one made for another name, cannot be solved here: the registry needs a new one. Never use
  Docker's `insecure-registries`: it switches the check off.

**4. A login**, if the registry wants one. Use an account or token that may only read.

- **Windows Server:** `update-windows -Registry` asks for the name and password.
- **Linux:** `update.sh --registry` lets Docker ask in the terminal, or run `sudo docker login <host>` yourself.

The password is not part of any command, log or `.env`. Docker keeps it in the machine in `/root/.docker/config.json`,
which only root can read but which is **not encrypted**.

### Upgrading from a bundle

Build a new bundle on a connected machine, copy it across, and run its start
script **in the new folder**. Keep the old `.env`:

```powershell
copy old-bundle\.env new-bundle\.env
cd new-bundle
.\start.ps1
```

The compose project name is the same, so the new containers attach to the
existing volumes and your data carries over. Migrations run automatically on
startup and are transactional - a failed migration rolls back rather than
leaving a half-applied schema.

**The first upgrade to 0.15.0 or later** moves the database from PostgreSQL 16 to 19: a copy into a new
database, compared row by row, before the new version starts. If it fails, the old database is
unchanged and the previous version can be started again. The platform is off during the copy. It needs
the image `postgres:16-alpine` once more, which every earlier installation already has.

### The old database

The PostgreSQL 16 database stays on the disk, unused, until you delete it. When everything has worked for
a while:

```sh
sudo sh /opt/sbom-platform/remove-old-database.sh          # shows its size, deletes nothing
sudo sh /opt/sbom-platform/remove-old-database.sh --yes    # deletes it
```

On Windows Server, run it in the machine:

```powershell
ssh -i C:\SBOM-Platform\state\vm-ssh-key sbomadmin@192.168.250.10 "sudo sh /opt/sbom-platform/remove-old-database.sh --yes"
```

The space is then free inside the machine. The file `sbom-data.vhdx` itself does not get smaller, but
does not have to grow for what comes next.

**Going back to a version before 0.15.0 later** starts it on the old database: everything added since the
upgrade is missing there. If you do go back and then upgrade again, the upgrade script copies the
old database again and keeps the other one aside.

**The first upgrade to 0.14.1 or later** turns the monthly report's recipients, time and text, and the
malicious-package alert, into automatic emails, one per environment. Check them under **Admin → Reports &
Email → Automatic Emails**. Nothing already sent is sent again. Users have no notification email until an
administrator or a directory sync fills it.

**The first upgrade to 0.9.0 or later** (platform-wide projects) puts every
project in every environment and makes their status and attributes agree; see *Before
upgrading* in CHANGELOG.md for which value is kept. There is no default environment any more:
pipelines that use an `INGEST_TOKENS` token must send `-F environment=<name>`, and scripts that
read the API must add `?environment=<name>`. Either gets a 400 otherwise.

**The first upgrade to a version with the management report** (Analytics → Report) also
starts its vulnerability history. About two minutes after the platform starts, it rebuilds
the past from every project's builds; on a large installation that takes a few minutes and
runs in the background. Until it has finished, the Report tab shows no history. From then on
a record is added every night just after midnight in the report time zone. Nothing needs to
be done by hand.

---

## Troubleshooting

**"Docker is installed but the daemon is not running"** - start Docker Desktop,
or `sudo systemctl start docker`. On Linux, if Docker needs root, run
`sudo ./start.sh`.

**Port 8080 is already in use** - `.\start.ps1 -Port 9000`.

**Directory: somebody is not put in their squad** - the sync's plan lists why: *not in the
platform yet* (they get an account at first sign-in), *no email in AD* (IT fills in `mail`), or
a conflict (their address belongs to a different AD person than before - an address reused for
a new colleague). If many people are "not in the platform" although they have accounts, single
sign-on and AD give different addresses: switch the Directory page to `userPrincipalName`.

**Directory: the sync failed or says "certificate not trusted"** - nothing was changed. Run
**Test connection** on the Directory page; it names the step and what to do. For an untrusted
certificate it lists the certificates the server sent and who issued them, the certificates read
from the `ca` folder, and files there that are not certificates. The issuer it names is the CA
to add.

**It started but the page will not load** - `docker compose logs api --tail=50`.
The API waits for PostgreSQL to report healthy, so a few seconds of connection
errors at startup are normal.

**"exec format error"** - the images were built for a different CPU
architecture. Rebuild the bundle with `--platform linux/amd64` (the builder does
this by default).

**Forgotten admin password** - there is no self-service reset; user emails are
login identifiers, not mailboxes. Another admin can reset it under
**Admin → People → Users**. If no admin is reachable at all, the account can be given a
fresh password directly:

```sh
docker compose exec db psql -U sbom -d sbom \
  -c "UPDATE \"user\" SET password_hash = NULL WHERE email = 'admin@sbom.local';"
```

That leaves the account unable to sign in, so follow it by deleting the row and
letting the seed recreate it from `BOOTSTRAP_ADMIN_PASSWORD` in `.env` on the
next restart. The platform refuses to let you demote or deactivate the last
active admin precisely so this situation is hard to reach by accident.
