import {
  approveDirectoryGroupSchema,
  directoryConnectionInputSchema,
  directoryPasswordSignInSchema,
  directoryRulePreviewSchema,
  directoryTestRequestSchema,
  directoryDetectRequestSchema,
  directorySyncRequestSchema,
  directorySyncSettingsSchema,
  linkSquadToDirectorySchema,
} from "@sbom/shared";
import type { PlatformModule } from "../platform/module.js";
import { directoryAdminRoutes } from "./directory-admin.routes.js";

/**
 * Directory: squad membership read from the organization's directory (Active Directory first).
 *
 * Off on a fresh install, unlike most modules: it reaches another system with a service account,
 * which nobody should get without deciding to. Switching it on needs a saved connection. Off,
 * nothing reads the directory; squads and every grant stay exactly as they are.
 */
export const directoryModule: PlatformModule = {
  id: "directory",
  name: "Directory",
  description:
    "Reads squad membership from your organization's directory (Active Directory), so access follows people's teams.",

  toggle: {
    enabled: (ctx) => ctx.directory.enabled(),
    setEnabled: (ctx, enabled, actor) => ctx.directory.setEnabled(enabled, actor),
    settingsPath: "/admin/directory",
  },

  routes: [{ prefix: "/admin/directory", access: "admin", plugin: directoryAdminRoutes }],

  jobs: [
    {
      name: "directory nightly sync",
      // Checks once a minute whether tonight's run is due; does nothing while the module is off.
      start: (ctx) => ctx.directorySync.start(),
      stop: (ctx) => ctx.directorySync.stop(),
    },
  ],

  routeDocs: {
    "GET /api/v1/admin/directory": {
      summary: "The directory connection and whether the module is on. Never the password, only whether one is stored.",
      tag: "Directory",
      auth: "admin",
      notes: "Includes the result of the last connection test, which any change to the connection clears.",
    },
    "PUT /api/v1/admin/directory/password-sign-in": {
      summary: "Switches signing in with the AD user name and password on the login form.",
      tag: "Directory",
      auth: "admin",
      body: directoryPasswordSignInSchema,
      notes:
        "On a plain (unencrypted) connection it needs plainConfirmed: true, else 400. It checks the AD password " +
        "only, so single sign-on's two-step check does not apply. Accounts with a platform password keep it.",
    },
    "PUT /api/v1/admin/directory": {
      summary: "Saves the directory connection (Active Directory over LDAPS, StartTLS or plain LDAP).",
      tag: "Directory",
      auth: "admin",
      body: directoryConnectionInputSchema,
      notes:
        "An omitted bindPassword keeps the stored one. The password is sealed with SECRETS_KEY and never " +
        "returned. security plain is refused unless allowUnencrypted is true. Saving does not switch the " +
        "module on. Audited as directory.connection_update.",
    },
    "POST /api/v1/admin/directory/test": {
      summary: "Connects, signs in with the service account, checks the base DN and runs one sample group search.",
      tag: "Directory",
      auth: "admin",
      body: directoryTestRequestSchema,
      notes:
        "Always 200: the result's code says which step failed (unreachable, tls_untrusted, tls_failed, " +
        "encryption_required, bind_rejected, base_dn_not_found ...) with a hint. With no body, tests the saved " +
        "connection and keeps the result for the admin screen. With { connection }, tests that one without " +
        "saving it (an omitted password means the saved one) and keeps nothing. Gives up after 45 seconds.",
    },
    "POST /api/v1/admin/directory/detect-base-dn": {
      summary: "Asks the directory server for its domain (defaultNamingContext), to fill in the base DN.",
      tag: "Directory",
      auth: "admin",
      body: directoryDetectRequestSchema,
      notes:
        "Always 200: { ok, baseDn, server, message, hint }. With no body, asks through the saved connection; " +
        "with { connection }, through that one (base DN may be empty; an omitted password means the saved one). " +
        "Saves nothing. Gives up after 45 seconds.",
    },
    "GET /api/v1/admin/directory/groups": {
      summary: "Searches the directory's groups by name (q, at least two characters), for linking squads.",
      tag: "Directory",
      auth: "admin",
      notes: "Each group has its permanent id (AD objectGUID). 502 with code directory_<step> when the directory cannot answer.",
    },
    "GET /api/v1/admin/directory/search": {
      summary: "Searches the directory's people (name, email, sign-in name) and groups (name), q at least two characters.",
      tag: "Directory",
      auth: "admin",
      notes:
        "Up to 25 of each. A person comes with the account here it matches (by directory id, else email) and " +
        "when that account last signed in; a group with the squad it feeds and whether it waits for approval. " +
        "502 with code directory_<step> when the directory cannot answer.",
    },
    "GET /api/v1/admin/directory/people/:id": {
      summary: "One directory person: every group they are in (nested included), and their squads here and how they got there.",
      tag: "Directory",
      auth: "admin",
      notes: "The path takes the person's directory id. 404 when the directory no longer has them.",
    },
    "GET /api/v1/admin/directory/groups/:id": {
      summary: "One directory group: everybody in it (nested groups included), each with their account here, and its squad.",
      tag: "Directory",
      auth: "admin",
      notes: "404 when the directory no longer has it.",
    },
    "GET /api/v1/admin/directory/squad-links": {
      summary: "Every squad that takes its members from a directory group, with the group as last seen.",
      tag: "Directory",
      auth: "admin",
    },
    "PUT /api/v1/admin/directory/squad-links/:id": {
      summary: "Links a squad to a directory group (or moves its link): its members then come from the group.",
      tag: "Directory",
      auth: "admin",
      body: linkSquadToDirectorySchema,
      notes:
        "The group is checked in the directory now. One group feeds one squad (409 otherwise). Needs the " +
        "module on (409 module_disabled). The squad's present members are handed to the group: the next sync " +
        "keeps those in it and removes the others, within the limits. People can still be added by hand; " +
        "those the group brought can only be removed in the directory. Audited as squad.directory_link.",
    },
    "DELETE /api/v1/admin/directory/squad-links/:id": {
      summary: "Unlinks a squad. Its members stay, as hand-added members.",
      tag: "Directory",
      auth: "admin",
      notes: "Allowed while the module is off. Audited as squad.directory_unlink.",
    },
    "GET /api/v1/admin/directory/sync": {
      summary: "The sync's settings (hours between runs, squad-group rule, removal limits), the server's time zone, and the last run with its plan.",
      tag: "Directory",
      auth: "admin",
    },
    "PUT /api/v1/admin/directory/sync/settings": {
      summary: "Sets the hours between syncs, the squad-group rule and the limits above which a sync waits for approval.",
      tag: "Directory",
      auth: "admin",
      body: directorySyncSettingsSchema,
      notes:
        "groupPattern is a regular expression on group names (^adm); matching groups with no squad wait for " +
        "approval. A pattern starting with fixed letters reads only groups starting with them. Audited as " +
        "directory.sync_settings.",
    },
    "POST /api/v1/admin/directory/rule/preview": {
      summary: "Tries a squad-group rule on the directory now: the groups it matches, with any squad already linked. Changes nothing.",
      tag: "Directory",
      auth: "admin",
      body: directoryRulePreviewSchema,
      notes: "Lists up to 500 groups by name; matched and scanned are complete counts. 502 with code directory_<step> when the directory cannot answer.",
    },
    "GET /api/v1/admin/directory/candidates": {
      summary: "Groups the squad-group rule found that no squad is linked to, waiting for approval. ?dismissed=true lists the dismissed ones.",
      tag: "Directory",
      auth: "admin",
      notes: "Refreshed by every sync.",
    },
    "POST /api/v1/admin/directory/candidates/:groupId/approve": {
      summary: "Makes a waiting group a squad and fills it from the group at once.",
      tag: "Directory",
      auth: "admin",
      body: approveDirectoryGroupSchema,
      notes:
        "A new squad named name (the group's name when omitted, 409 when taken), starting in no tribe; or, with " +
        "squadId, an existing squad that then follows the group. Only additions happen now; removals wait for " +
        "the next sync. Needs the module on. Audited as directory.group_approved.",
    },
    "POST /api/v1/admin/directory/candidates/:groupId/dismiss": {
      summary: "Hides a waiting group. It stays hidden on later syncs until restored.",
      tag: "Directory",
      auth: "admin",
      notes: "Audited as directory.group_dismissed.",
    },
    "POST /api/v1/admin/directory/candidates/:groupId/restore": {
      summary: "Puts a dismissed group back on the waiting list.",
      tag: "Directory",
      auth: "admin",
      notes: "Audited as directory.group_restored.",
    },
    "POST /api/v1/admin/directory/sync/preview": {
      summary: "What a sync would do now - per squad who joins and who leaves, accounts deactivated, people not matched. Changes nothing.",
      tag: "Directory",
      auth: "admin",
      notes: "502 with code directory_<step> when the directory cannot be read.",
    },
    "POST /api/v1/admin/directory/sync": {
      summary: "Sync now: linked squads' members made equal to their directory groups, and the waiting list refreshed.",
      tag: "Directory",
      auth: "admin",
      body: directorySyncRequestSchema,
      notes:
        "Returns the run: applied, nothing_to_do, held (the first sync, or one removing more than the limits " +
        "allow, waits; send approve: true after checking the plan) or failed (nothing changed). People are " +
        "matched by their directory id, else by email; a disabled person leaves linked squads and, if their " +
        "account came from single sign-on, is deactivated. People added by hand are left alone. A squad whose " +
        "group is gone, or no longer matches the rule it was approved from, is left as it is and marked. " +
        "409 module_disabled or sync_running. Audited.",
    },
  },
};
