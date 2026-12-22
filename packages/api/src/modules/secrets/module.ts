import { secretDecisionSchema, secretRulesSchema, secretScanningConfigSchema, setSecretScanningSchema } from "@sbom/shared";
import type { AppContext } from "../../context.js";
import type { PlatformModule } from "../platform/module.js";
import type { RepositoryServersService } from "../repositories/repositories.service.js";
import { SecretsReadService } from "./secrets-read.service.js";
import { secretScanningAdminRoutes, secretsAccessRoutes, secretsRoutes } from "./secrets.routes.js";
import { SecretScanningService } from "./secrets.service.js";

let built: SecretScanningService | null = null;
let readBuilt: SecretsReadService | null = null;

function service(): SecretScanningService {
  if (!built) throw new Error("secret scanning services are not built yet");
  return built;
}

function read(): SecretsReadService {
  if (!readBuilt) throw new Error("secret scanning services are not built yet");
  return readBuilt;
}

/**
 * Secret scanning: finds passwords, keys and tokens committed to GitLab repositories, with
 * gitleaks. Off by default. Scans linked repositories (or every one) on a schedule and on
 * "Scan now", and keeps findings without the secrets themselves.
 */
export const secretsModule: PlatformModule = {
  id: "secrets",
  name: "Secret Scanning",
  description: "Finds passwords, keys and tokens committed to GitLab repositories, with gitleaks. Adds the Secrets area.",

  toggle: {
    enabled: () => service().enabled(),
    setEnabled: (_ctx, enabled, actor) => service().setEnabled(enabled, actor),
    settingsPath: "/admin/scanners/secrets",
  },

  services: (ctx: AppContext) => {
    built = new SecretScanningService({
      db: ctx.db,
      config: ctx.config,
      audit: ctx.audit,
      servers: () => ctx.modules.services("repositories") as RepositoryServersService,
      logger: ctx.logger,
    });
    readBuilt = new SecretsReadService({ db: ctx.db, audit: ctx.audit, scanning: built });
    return built;
  },

  routes: [
    { prefix: "/admin/secrets", access: "admin", plugin: secretScanningAdminRoutes(service) },
    { prefix: "/secrets-access", access: "user", plugin: secretsAccessRoutes(service) },
    { prefix: "/secrets", access: "user", gated: true, plugin: secretsRoutes(service, read) },
  ],

  jobs: [
    {
      name: "secret scanning",
      reconcile: () => service().reconcile(),
      // Looks for work every 15 seconds; does nothing while switched off.
      start: () => service().start(),
      stop: () => service().stop(),
    },
  ],

  routeDocs: {
    "GET /api/v1/admin/secrets": {
      summary: "Secret scanning: on or off, its settings, gitleaks and git on the server, coverage and the queue.",
      tag: "Secret scanning",
      auth: "admin",
      notes: "gitleaks is looked for as the scanners are: GITLEAKS_PATH, then var/bin, then PATH. Versions are kept a minute.",
    },
    "PUT /api/v1/admin/secrets/enabled": {
      summary: "Switches secret scanning on or off.",
      tag: "Secret scanning",
      auth: "admin",
      body: setSecretScanningSchema,
      notes: "The same switch as Administration > Modules. Audited as module.switch.",
    },
    "PUT /api/v1/admin/secrets/config": {
      summary: "Who sees findings, which repositories are scanned, the schedule and the limits.",
      tag: "Secret scanning",
      auth: "admin",
      body: secretScanningConfigSchema,
      notes: "Audited as secret_scanning.settings with what changed.",
    },
    "GET /api/v1/admin/secrets/rules": {
      summary: "The detection rules, how many open findings they hide, and the rules seen among findings.",
      tag: "Secret scanning",
      auth: "admin",
    },
    "PUT /api/v1/admin/secrets/rules": {
      summary: "Rules turned off, skipped paths, placeholder words, skip test folders.",
      tag: "Secret scanning",
      auth: "admin",
      body: secretRulesSchema,
      notes: "Patterns are checked first. Hidden findings are recomputed at once. Audited as secret_scanning.rules.",
    },
    "POST /api/v1/admin/secrets/rules/preview": {
      summary: "What a set of rules would hide among the findings stored now. Changes nothing.",
      tag: "Secret scanning",
      auth: "admin",
      body: secretRulesSchema,
    },
    "POST /api/v1/admin/secrets/scan-all": {
      summary: "Puts every repository in scope in the queue now. 202 with how many.",
      tag: "Secret scanning",
      auth: "admin",
    },
    "GET /api/v1/secrets-access": {
      summary: "Whether secret scanning is on and whether this person may see the Secrets area.",
      tag: "Secret scanning",
      auth: "session",
    },
    "GET /api/v1/secrets/overview": {
      summary: "Open findings, new and closed per month, scan coverage. ?mine=1 for the person's own squads.",
      tag: "Secret scanning",
      auth: "session",
      notes: "403 when findings are not shown to the person's role; 409 module_disabled when switched off.",
    },
    "GET /api/v1/secrets/trends": {
      summary: "New, closed and open findings by month, in all and by squad and tribe. ?months=3, 6 or 12, ?squad=, ?tribe=.",
      tag: "Secret scanning",
      auth: "session",
      notes: "A repository of two squads counts for both rows and once in the totals.",
    },
    "GET /api/v1/secrets/findings": {
      summary: "Findings, 50 a page, filtered: status, q, rule, kind, where, allowed, project, repository, mine.",
      tag: "Secret scanning",
      auth: "session",
      notes: "Never the secret: a masked hint only. Administrators see every repository; others only repositories linked to projects they can open.",
    },
    "GET /api/v1/secrets/findings/:id": {
      summary: "One finding: where in the code, who introduced it, gitleaks:allow, the same secret elsewhere, the decision.",
      tag: "Secret scanning",
      auth: "session",
    },
    "PUT /api/v1/secrets/findings/:id/decision": {
      summary: "Marks a finding open, revoked, false_positive or test_data. A reason is needed except for open.",
      tag: "Secret scanning",
      auth: "session",
      body: secretDecisionSchema,
      notes: "Administrators, and leads of the project's squads (or managers of its tribe). Audited as secret_finding.decision.",
    },
    "GET /api/v1/secrets/projects": {
      summary: "Projects with scanned repositories, most open findings in the current code first. 10 a page.",
      tag: "Secret scanning",
      auth: "session",
    },
    "GET /api/v1/secrets/projects/:id": {
      summary: "A project's repositories and how their scans went.",
      tag: "Secret scanning",
      auth: "session",
    },
    "POST /api/v1/secrets/projects/:id/scan": {
      summary: "Scans every repository of the project now (to the front of the queue). 202.",
      tag: "Secret scanning",
      auth: "session",
      notes: "Administrators only. Audited as secret_scan.request.",
    },
    "GET /api/v1/admin/secrets/groups": {
      summary: "GitLab groups whose name contains ?q= on ?server=, for the chosen-groups setting. 20 at most.",
      tag: "Secret scanning",
      auth: "admin",
    },
    "POST /api/v1/admin/secrets/groups/preview": {
      summary: "How many repositories chosen groups hold and would add. Changes nothing.",
      tag: "Secret scanning",
      auth: "admin",
    },
    "GET /api/v1/secrets/one-off": {
      summary: "One-off scans of the last 30 days, newest first.",
      tag: "Secret scanning",
      auth: "session",
      notes: "Administrators only, like every one-off address. Their results are counted nowhere else.",
    },
    "GET /api/v1/secrets/one-off/regular": {
      summary: "Whether the regular scans already cover a repository: ?server= and ?repository= (GitLab's id).",
      tag: "Secret scanning",
      auth: "session",
    },
    "POST /api/v1/secrets/one-off": {
      summary: "Scans one repository of a connected GitLab server once: serverId, repoId, and a branch (default: its default branch). 202.",
      tag: "Secret scanning",
      auth: "session",
      notes: "Administrators only. Audited as secret_one_off.request.",
    },
    "GET /api/v1/secrets/one-off/:id/findings": {
      summary: "What a one-off scan found, 50 a page.",
      tag: "Secret scanning",
      auth: "session",
      notes: "Never the secret: a masked hint only.",
    },
    "DELETE /api/v1/secrets/one-off/:id": {
      summary: "Deletes a one-off scan and its results. 204.",
      tag: "Secret scanning",
      auth: "session",
      notes: "Administrators only. Audited as secret_one_off.delete. Results are deleted by themselves after 30 days.",
    },
    "GET /api/v1/secrets/repositories": {
      summary: "Repositories in scope with their findings and last scan. ?unlinked=1: only those linked to no project, while every repository is in scope.",
      tag: "Secret scanning",
      auth: "session",
    },
    "POST /api/v1/secrets/repositories/:id/scan": {
      summary: "Scans one repository now (to the front of the queue). 202.",
      tag: "Secret scanning",
      auth: "session",
      notes: "Administrators only. Audited as secret_scan.request.",
    },
  },
};
