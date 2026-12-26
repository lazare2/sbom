# Accounts, roles and access

## In short

- Access is given **by project**, and covers every environment the project runs in.
- **Administrators** see and change everything.
- Everyone else sees the projects they were given: directly, through a group, through a squad they
  are on, or through a tribe above one of their squads.
- An account an administrator creates **sees only what is granted**, like one made at first
  sign-in. To change that, open **Admin → People → Users**, press **Manage** on the person,
  and under **Access** switch *Sees* to **All projects**. (Up to 0.8.0, new accounts
  saw every project; existing accounts keep what they have.)
- An account created by single sign-on sees **nothing** until it is given a project or a squad.
  Someone AD puts in a linked squad gets an account at their first sign-in, already on that squad.

## Secrets

Who sees the Secrets area is a setting (**Admin → Security → Secret Scanning**):
administrators only, or administrators and chosen roles. Those roles see the secrets of
repositories linked to projects they can open, nothing else; a repository linked to no project is
for administrators only. Administrators and the leads of a project's squads (or managers of its
tribe) can mark its findings Revoked, False positive or Test data. **One-Off Scan** and its
results are for administrators only.

## Repositories

The list of repositories is for administrators only, and so are its search and export, the packages of a repository and their
vulnerabilities. A vulnerability that only a repository has answers "not found" to everyone on the project pages. Everyone who can open a project sees, on
its page, what the Dockerfiles of the repositories **linked to that project** start from. When one could not be read, only
administrators see why.

The details of a malicious package count and date only the projects a person may see, and show notes about those and about all projects.
Malicious build packages follow the project: whoever may open the project sees them. The settings are for administrators; **Check now** on a
project's page is also for leads of its squad or tribe.

## Automatic emails

Only administrators open or change them. A user, squad or tribe on the list gets only the projects it
can see in the platform, checked again each time an email is sent. Other addresses get the whole
environment, so add them with care. Nobody sees who else received an email.

## The four roles

| Role | Sees | Can also |
|---|---|---|
| Administrator | Everything | Change every setting, person and team; accept risks anywhere; automatic emails, one-off secret scans |
| Tribe manager | Every project of the tribes they manage | Use My Teams for every squad in them; accept risks on those projects |
| Squad lead | The projects of the squads they lead | Use My Teams for those squads; accept risks on those projects |
| Member | The projects of the squads they are on | Use Projects and each project's action plan |

**Admin → People → Roles** can rename a role and change its description. What a role may
do is fixed. In the database the account is only `admin` or `user`; *squad lead* is a mark on a
squad membership and *tribe manager* a mark on a tribe.

Signing in works with a password, or with single sign-on (OpenID Connect, such as Microsoft Entra),
set up under **Admin → Sign-in & Directory → Sign-in Methods**. When switched on under **Directory → Sign In With
AD Password**, the password form also takes an AD user name and AD password; see
[AD passwords](#ad-passwords).

Squad members can also come from **Active Directory**. A rule (a pattern on group names, such as
`^adm`) finds the team groups, and an administrator approves each into a squad under
**Admin → Sign-in & Directory → Active Directory**. A linked squad is updated every hour (adjustable) and at
each sign-in. People can still be added to it by hand; those the group brought can only leave
through AD. Setting it up is described in
[deploy/README.md](../deploy/README.md#connecting-active-directory).

For scripts, every person can create a personal token on the **API Tokens** page (**My Tokens**). It can do what its
owner can, or only read.

## Accounts and passwords

User "emails" are **login identifiers, not mailboxes**. Nothing is ever sent to them - no
invites, no notifications, no reset links - so `admin@localhost` is a perfectly valid account.

[Automatic emails](features.md#automatic-emails) go to a separate, optional **notification
email**. An administrator sets it under **Manage, Details**; people see their own in My Profile
but cannot change it, because it decides where data about their projects is sent. It is never
copied from the login email. With Active Directory connected, an empty one is filled from the
person's `mail` attribute and follows it; an address an administrator typed, or cleared, is
never touched. Squads and tribes have their own email address, in their Details.

That makes password recovery entirely admin-driven:

1. An admin creates the account, or resets an existing one, in the admin panel.
2. The password is generated (or typed) and shown **once**. Only its argon2 hash
   is stored; it cannot be retrieved again. If it is lost, reset again.
3. The account is flagged `must_change_password`. The user can sign in and read
   their own identity, but every other route returns
   `403 password_change_required` until they choose their own password.

Step 3 is enforced server-side, not just by the client redirect: an admin-issued
password has by construction been seen by someone other than its owner, often via
a chat message. Re-entering the issued password as the "new" one is rejected for
the same reason. Resetting a password also revokes every live session for that
account immediately - which is why sessions are Postgres-backed rather than JWTs.

## Accounts created by single sign-on

With **Create an account the first time somebody signs in** ticked on the
**Admin → Sign-in & Directory → Sign-in Methods** page (the default), a person your identity provider authenticates who
has no account here gets one on the spot: a read-only `user` that
reaches no project. They can sign in and are told they have no access yet; nothing is
visible until an admin grants projects or adds them to a squad. First and last
name come from the `given_name`/`family_name` claims, or are split from `name` when
the provider sends only that (Entra's default), and are filled only while empty, so a
correction typed by an admin is never overwritten. The creation is audited as
`user.provision` with no actor.

An optional domain list limits which addresses get an account; anything outside it,
or a token with no address, goes to the access-request queue as before. An address
already held by a *password* account is refused (`local_account`) rather than taken
over - converting it is an admin decision. With the box unticked, the old
pre-provisioning behaviour applies unchanged.

**Squad members from AD** get an account at their first sign-in whatever that setting says, and
whatever the allowed domains: an administrator approved their squad's AD group, and that is the
decision. The account is a Member on its AD squads, sees their projects and nothing else, and is
tied to the AD person at once. Someone in no linked squad is handled by the setting above: an
account that sees nothing, or a place on the waiting list under Users.

## AD passwords

Off by default; switched on under **Admin → Sign-in & Directory → Active Directory → Sign In With AD Password**.

- **User name**: the Windows sign-in name (`alice`), `CORP\alice`, the user principal name or the
  email. All reach the same person.
- **Accounts**: found by the AD person, then by email, so single sign-on and the AD password reach
  the same account. Someone in a linked squad with no account gets one at once; anyone else waits
  for approval under Users. Accounts with a platform password keep it (so an administrator's local
  account works when AD is down), and an AD person whose email such an account holds is refused.
- **Only the AD password is checked.** The second step single sign-on may ask for (a code, an app
  prompt) does not apply.
- **Plain LDAP (port 389)**: passwords would cross the network readable, so it can only be switched
  on after ticking *I accept that passwords cross the network unencrypted*. If the connection is
  later changed to plain without that tick, AD sign-in stops until it is ticked.
- **Attempt limit**: after 5 wrong passwords for one AD person (whatever name was typed) in 15
  minutes, the form refuses that person for 15 minutes without asking AD, so the attempts do not
  run down AD's own lockout. A locked or expired AD password, and an account switched off in AD,
  are each refused with their own message.

## Sign-ins

**Admin → People → Users → Sign-ins** lists every sign-in attempt of the last 90 days,
newest first: when, the user name, how (password, single sign-on, AD password), the result,
whether it created the account, the squads it added, and the IP address. Filter by user name,
method or result (signed in, refused, account created). On a refused attempt the user name is
whatever was typed, so it proves nothing about who tried. Passwords are never kept. Older rows are
removed as new ones arrive.

## Squads

A squad is a team of people with a name, an optional team email and a set of granted
groups and projects. Every member reaches what the squad is granted **in addition
to** their own grants, in every environment those projects run in.
Adding or removing a member is the whole change; no project has to be
re-ticked. Group grants follow the group, so a project added to it later is
visible to every member.

Squads are managed under **Admin → People → Squads**, or from the person's side in
their **Manage** window. [Automatic emails](features.md#automatic-emails) sent to the squad go to
its team email and cover the squad's projects only.

A squad belongs to **one tribe**. A new squad has none until an administrator sets it (Squads →
Manage → Access → Tribe, or by adding the squad on a tribe's Squads tab, which moves it from the
tribe it was in). Squads that sat under several tribes before keep them until one is picked. The
*Every squad must belong to a tribe* switch on the Squads tab (off by default) makes choosing one
mandatory when a squad is created or its tribe is changed.

### The Manage window

Users, squads and tribes are each changed in one **Manage** window, opened from the button at the
end of their row. Their table rows do not open a popup. The window has two or three tabs, with
**Delete** at the right of the tab row, and one Save for the tab in view.

| Window | Tabs |
|---|---|
| User | **Access**: *Sees* (Only what is granted, or All projects), then Squads, Projects, Groups and Has Access To (a plain list of every project the person will see). **Role**: the role, with the squads they lead or tribes they manage when the role needs them. **Details**: name, notification email, sign-in method (and reset password for local accounts), deactivate or reactivate |
| Squad | **Access**: Members, Projects (groups and projects granted), Tribe (one, or none), AD Group when a directory is set up. **Details**: name, email, description |
| Tribe | **Access**: Squads, Projects, Tribe managers. **Details**: name, email, description |

The Users table shows each account's role without its squads or tribes; the **Squad** filter
lists the members of one squad, or the accounts on no squad at all
(`GET /admin/users?squad=<id>|none`).

## Tribes

Tribe → squad → user. A tribe has a name, an optional email and description, the
squads under it, and projects assigned to it directly. It has no members of its own:
its people are the members of its squads, and the tribe managers set on it. Every member of every squad in a tribe sees
the tribe's projects, in every environment they run in, on top of what their own squads
reach. Managed under
**Admin → People → Tribes**.

## Squad and tribe attributes

A project's **Squad** and **Tribe** attributes are the squads and tribes it is assigned
to directly, kept in step with those assignments in both directions:

- Granting a squad a project (Squads → Manage → Access → Projects), or assigning a project to
  a tribe, writes the name into the project's attribute. Removing the grant, renaming
  the squad or tribe, or deleting it updates every attribute that named it.
- Typing names into the attribute - on the edit form, through the API, or with
  `scripts/set_project_attribute.py` - assigns the project to exactly those squads or
  tribes, comma-separated (`payments, storefront`). A name that does not exist is
  refused (`400`, naming each unknown one); the edit form flags it and offers
  **Create squad** / **Create tribe** with the name filled in.
- Only direct assignments are listed. A squad that reaches a project through a group
  grant still has access but does not appear in the attribute.

Filtering the Projects list by squad or tribe matches on the assignments, so a
project on two squads appears under both. On upgrade, migration `0023` turns every
value already in a `squad` (or `tribe`) attribute into a squad (or tribe) with no
members and assigns the project to it - nobody gains access from that until members
are added. Names differing only in case become one squad, spelled the way most
projects spelled it. Squad and tribe names cannot contain commas.

## Required attributes

Any attribute can be marked **Required** on the Attributes tab. A required attribute
must have a value when an administrator creates or confirms a project, and cannot be
cleared on an edit; the forms say which ones are missing before saving. CI uploads are
never refused over one - losing a build's SBOM over a missing label would lose the one
thing that cannot be recovered later.
