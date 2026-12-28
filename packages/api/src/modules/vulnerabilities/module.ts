import { acceptRiskSchema, acceptRisksSchema } from "@sbom/shared";
import type { PlatformModule } from "../platform/module.js";
import { acceptRiskRoutes } from "./accept-risk.routes.js";
import { packageRoutes } from "./package.routes.js";
import { buildActionPlan } from "./action-plan.js";
import { planInputFor, urgencyCountsFor } from "./project-urgency.js";
import { recommendedVersions } from "./recommend.js";
import { updateVulnSettings, vulnAdminRoutes } from "./vuln-admin.routes.js";
import { vulnerabilityRoutes, vulnStatusRoutes } from "./vulnerability.routes.js";

/**
 * Vulnerability scanning: Grype, Trivy, OSV and JFrog Xray matched against every stored SBOM.
 *
 * The switch is the existing `vuln.enabled` setting, so turning the module off and on here is
 * the same as doing it on its own settings page, and an installation upgraded from a version
 * without modules keeps its state.
 */
export const vulnerabilitiesModule: PlatformModule = {
  id: "vulnerabilities",
  name: "Vulnerabilities",
  description:
    "Checks every package against the vulnerability databases, keeps the results up to date and shows what to fix.",

  toggle: {
    enabled: (ctx) => ctx.settings.vulnScanningEnabled(),
    setEnabled: (ctx, enabled, actor) => updateVulnSettings(ctx, { enabled }, actor),
    settingsPath: "/admin/scanners/vulnerabilities",
  },

  routes: [
    /*
      Two scopes on purpose. `vulnerabilityRoutes` refuses with 409 `vuln_scanning_disabled`
      when the feature is off, so an unscanned estate can never be rendered as one with zero
      vulnerabilities. `vulnStatusRoutes` stays readable in that state, because the web
      interface has to tell "disabled" from "broken" to decide what to show.
    */
    { prefix: "", access: "user", plugin: vulnerabilityRoutes },
    { prefix: "/vuln-status", access: "user", plugin: vulnStatusRoutes },
    { prefix: "/admin/vuln", access: "admin", plugin: vulnAdminRoutes },
    // Team leads (and administrators) accepting a risk on one project. Checks the lead itself.
    { prefix: "", access: "user", plugin: acceptRiskRoutes },
    // The package page: its recommended version, and "is this version safe to add?".
    { prefix: "", access: "user", plugin: packageRoutes },
  ],

  routeDocs: {
    "GET /api/v1/packages/recommendation": {
      summary: "The recommended version of a package in the selected environment - the same one every action plan names.",
      tag: "Vulnerabilities",
      auth: "user",
      notes:
        "The lowest version that clears every advisory with a fix reported against the package in a " +
        "current build in this environment, never below the newest version in use.",
    },
    "GET /api/v1/packages/check": {
      summary: "Is this version safe to add? Puts one package version to the scanner.",
      tag: "Vulnerabilities",
      auth: "user",
      notes:
        "no_known means the scanner knows nothing against it in its current database - not a " +
        "guarantee. not_assessed when the scanner cannot judge that kind of package. Rate limited.",
    },
    "POST /api/v1/projects/:id/accepted-risks": {
      summary: "Accept a risk on one project, in every environment: for its squad leads, its tribe managers and administrators.",
      tag: "Vulnerabilities",
      auth: "user",
      body: acceptRiskSchema,
      notes:
        "Reason and end date are required; the risk applies again once the end date passes. 403 " +
        "for anybody who is neither an administrator nor a squad lead or tribe manager over the " +
        "project; 404 for a project outside the caller's access.",
    },
    "POST /api/v1/projects/:id/accepted-risks/batch": {
      summary: "Accept several findings of one project at once: all of them, or none.",
      tag: "Vulnerabilities",
      auth: "user",
      body: acceptRisksSchema,
      notes:
        "One reason, end date and VEX status; one accepted risk is stored for each finding, for its exact " +
        "package version in this project. 409 when one of them is no longer reported here, and nothing is " +
        "stored. The same people may use it as for one accepted risk.",
    },
  },

  jobs: [
    {
      name: "vulnerability updates and sweeps",
      /*
        A killed process leaves an update row with no finish time, which otherwise blocks the
        admin panel's Update button for an hour while reporting an update that is not running.
      */
      reconcile: (ctx) => ctx.vulnDb.reconcileInterruptedUpdates(),
      /*
        Started whether or not scanning is on. The worker's first action on each heartbeat is
        to check the switch, so a deployment that never turns it on pays one settings read a
        minute - and an administrator turning it on does not have to restart anything.
      */
      start: (ctx) => ctx.vulnWorker.start(),
      // Stops new sweeps from starting. An in-flight one is left to finish: its writes are
      // idempotent upserts, and killing a scanner mid-batch only means the next start redoes it.
      stop: (ctx) => ctx.vulnWorker.stop(),
    },
    {
      name: "loads of the CVE records",
      // Its half-read rows go; the records in use were not touched. Changed ones are worked off by the worker above.
      reconcile: (ctx) => ctx.cveRecords.recover(),
      // Loads nothing while its switch is off.
      start: (ctx) => ctx.cveRecords.start(),
      stop: (ctx) => ctx.cveRecords.stop(),
    },
    {
      name: "lists of published versions",
      // Asks nobody while both its switches are off.
      start: (ctx) => ctx.packageVersions.start(),
      stop: (ctx) => ctx.packageVersions.stop(),
    },
  ],

  /** One line per package to upgrade, one for the base image, and what has no fix apart. */
  actionPlan: {
    async actions(ctx, request) {
      const { findings, context, checking } = await planInputFor(ctx.db, request.instanceId, (scanId) =>
        ctx.packageRows.stepsOf(scanId, request.instanceId, request.cachedOnly),
      );
      if (checking) request.onChecking?.();
      const targets = await ctx.settings.getTargetDates();
      return buildActionPlan(findings, context, { targets, since: request.since, now: new Date() });
    },
  },

  projectUrgency: {
    counts: async (ctx, instanceIds, visits) =>
      urgencyCountsFor(ctx.db, instanceIds, await ctx.settings.getTargetDates(), visits),
  },

  async startupCheck(ctx) {
    if (!(await ctx.settings.vulnScanningEnabled())) {
      ctx.logger.info("vulnerability scanning is disabled (enable it under Admin -> Modules)");
      return;
    }
    const availability = await ctx.scanner.availability();
    if (!availability.available) {
      // Reported, not fatal. Everything except vulnerability data still works.
      ctx.logger.warn(
        { attempts: availability.attempts },
        "vulnerability scanning is enabled but the grype binary was not found - scanning is unavailable",
      );
    } else {
      ctx.logger.info(
        { version: availability.version, resolvedBy: availability.resolvedBy, path: availability.path },
        "vulnerability scanner ready",
      );
    }
  },
};
