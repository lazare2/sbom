import {
  updateProfileSchema,
  setTribeManagersSchema,
  setUserRolesSchema,
  updateRoleLabelsSchema,
  acknowledgeMaliciousRequestSchema,
  attributeDefinitionSchema,
  bulkSearchBodySchema,
  changePasswordRequestSchema,
  confirmProjectRequestSchema,
  createApiTokenSchema,
  renameApiTokenSchema,
  createProjectRequestSchema,
  createGroupRequestSchema,
  createIngestTokenRequestSchema,
  updateIngestTokenRequestSchema,
  createSquadSchema,
  createSuppressionSchema,
  createUserRequestSchema,
  databaseCertificateSchema,
  databaseConnectionSchema,
  databaseMoveSchema,
  databaseTestSchema,
  loginRequestSchema,
  mergeProjectRequestSchema,
  oidcConnectionInputSchema,
  previewUserProjectAccessSchema,
  resetUserPasswordRequestSchema,
  resolveAccessRequestSchema,
  setGroupMembersRequestSchema,
  setModuleEnabledSchema,
  setSignInMethodSchema,
  setSquadAccessSchema,
  squadSettingsSchema,
  createTribeSchema,
  updateTribeSchema,
  setTribeSquadsSchema,
  setTribeProjectsSchema,
  setSquadMembersSchema,
  setSquadLeadSchema,
  setUserProjectAccessSchema,
  setUserSquadsSchema,
  testOidcConnectionSchema,
  updateProjectInstanceRequestSchema,
  updateProjectRequestSchema,
  updateAttributeDefinitionSchema,
  updateGroupRequestSchema,
  updateSquadSchema,
  updateMaliciousSettingsSchema,
  updatePlatformSettingsSchema,
  updateUserRequestSchema,
  verifySmtpSchema,
  xrayConnectionInputSchema,
  setXrayParallelSchema,
  updateFixSourcesSchema,
  updatePackageRepositorySchema,
  testPackageSourceSchema,
  setXrayRoundSchema,
} from "@sbom/shared";
import type { ZodTypeAny } from "zod";

/**
 * What each endpoint is, in one line, plus who may call it.
 *
 * This is the only hand-maintained half of the OpenAPI document; the route list itself comes
 * from Fastify's own table. The split is deliberate, and it is what keeps the document honest:
 * coverage cannot drift, because the collector sees whatever was registered, and a route with
 * no entry here fails `openapi-coverage.test.ts`. So an endpoint can be neither undocumented
 * nor documented-but-absent.
 *
 * ## What `auth` means
 *
 * - `public`   - no credential. The sign-in endpoints and the health probes.
 * - `session`  - a signed-in account, but *not* gated on the forced-password-change flag.
 *                Exactly three routes need this, and they are the three that let somebody
 *                clear that flag.
 * - `user`     - any signed-in account, by session cookie or personal API token.
 * - `admin`    - an account whose role is `admin`.
 * - `ingest`   - a CI ingest token, which is a different credential from a personal one: it
 *                belongs to an environment rather than a person and may only submit scans.
 *
 * ## What is deliberately not here
 *
 * Response schemas. The responses are TypeScript interfaces rather than Zod, so there is
 * nothing to convert - hand-writing a hundred of them would produce a second description of
 * the same shapes, free to drift from the first, which is the problem this file exists to
 * avoid. Status codes and their meanings are documented per operation; the response bodies are
 * described by the types in `@sbom/shared`, which the UI is built against.
 */

export type RouteAuth = "public" | "session" | "user" | "admin" | "ingest";

export interface RouteMeta {
  summary: string;
  tag: string;
  auth: RouteAuth;
  /** Request body, as the Zod schema the server actually validates with. */
  body?: ZodTypeAny;
  /** Longer note, where one line cannot carry the thing a caller will get wrong. */
  notes?: string;
}

/**
 * Keyed `METHOD /full/path`, with `:param` placeholders exactly as Fastify holds them.
 *
 * Grouped by tag rather than sorted, because the groups are how a reader navigates and a
 * single alphabetical list of a hundred and forty-six lines is not readable by anybody.
 */
export const ROUTE_CATALOG: Record<string, RouteMeta> = {
  // --- health ---------------------------------------------------------------
  "GET /health": {
    summary: "Liveness probe. Answers 200 as soon as the process is serving.",
    tag: "Health",
    auth: "public",
  },
  "GET /health/ready": {
    summary: "Readiness probe. Answers 200 only once the database is reachable.",
    tag: "Health",
    auth: "public",
    notes:
      "Distinct from /health on purpose: a container that is up but cannot reach Postgres is " +
      "live and not ready, and conflating the two makes a rolling deploy send traffic to it.",
  },

  // --- the document itself ---------------------------------------------------
  "GET /api/v1/openapi.json": {
    summary: "This document, as OpenAPI 3.0 JSON.",
    tag: "Reference",
    auth: "public",
    notes:
      "Public deliberately: it describes the API's shape, not its contents, and a developer " +
      "who cannot read it before authenticating cannot work out how to authenticate. Generated " +
      "from the server's own route table, so it cannot omit an endpoint or invent one.",
  },
  "GET /api/v1/docs": {
    summary: "A browsable reference, rendered from this document.",
    tag: "Reference",
    auth: "public",
    notes:
      "Self-contained HTML with no external request, because the deployment this is built for " +
      "is air-gapped and a CDN-loaded viewer renders a blank page there.",
  },

  // --- sign-in --------------------------------------------------------------
  "POST /api/v1/auth/login": {
    summary: "Exchange an email and password for a session cookie.",
    tag: "Authentication",
    auth: "public",
    body: loginRequestSchema,
    notes:
      "For scripts, prefer a personal API token: this sets a cookie, and a wrong password and " +
      "an unknown account deliberately return the same 401 so the form cannot be used to " +
      "enumerate who works here.",
  },
  "POST /api/v1/auth/logout": {
    summary: "End the calling session. Idempotent - 204 whether or not one existed.",
    tag: "Authentication",
    auth: "public",
  },
  "POST /api/v1/auth/logout-all": {
    summary: "End every session for the calling account, including this one.",
    tag: "Authentication",
    auth: "session",
  },
  "GET /api/v1/auth/me": {
    summary: "The calling account: id, email, role and whether a password change is pending.",
    tag: "Authentication",
    auth: "session",
  },
  "GET /api/v1/auth/role-labels": {
    summary: "The roles' names and descriptions as configured, for labelling screens.",
    tag: "Authentication",
    auth: "session",
  },
  "GET /api/v1/auth/profile": {
    summary: "Your own notification email and whether you get the Daily Summary.",
    tag: "Authentication",
    auth: "session",
  },
  "PATCH /api/v1/auth/profile": {
    summary: "Turn your own Daily Summary on or off.",
    tag: "Authentication",
    auth: "session",
    body: updateProfileSchema,
  },
  "POST /api/v1/auth/change-password": {
    summary: "Change your own password, which also ends your other sessions.",
    tag: "Authentication",
    auth: "session",
    body: changePasswordRequestSchema,
  },
  "GET /api/v1/auth/oidc/enabled": {
    summary: "Whether single sign-on is offered, and whether the password form takes AD passwords. Two booleans and nothing else.",
    tag: "Authentication",
    auth: "public",
    notes:
      "Anonymous by necessity - the sign-in page renders before anybody is authenticated - so " +
      "it never reveals the issuer, the client id or anything else about the directory.",
  },
  "GET /api/v1/auth/oidc/start": {
    summary: "Begin a directory sign-in. Redirects the browser to the provider.",
    tag: "Authentication",
    auth: "public",
    notes: "A browser navigation, not an API call: an XHR here is blocked by the provider.",
  },
  "GET /api/v1/auth/oidc/callback": {
    summary: "Where the provider returns. Verifies the token and issues a session.",
    tag: "Authentication",
    auth: "public",
  },

  // --- API access -----------------------------------------------------------
  "GET /api/v1/auth/api-access": {
    summary: "The API's base URL, the spec's address, and how many live tokens you hold.",
    tag: "API tokens",
    auth: "user",
  },
  "GET /api/v1/auth/api-tokens": {
    summary: "Your own API tokens. Never the secrets - only hashes are stored.",
    tag: "API tokens",
    auth: "user",
  },
  "POST /api/v1/auth/api-tokens": {
    summary: "Mint a token for yourself. The secret is returned exactly once.",
    tag: "API tokens",
    auth: "user",
    body: createApiTokenSchema,
    notes:
      "A token acts as its owner, resolved per request, so it can never exceed what the " +
      "account may already do. `scope: read` is the default and refuses every write.",
  },
  "PATCH /api/v1/auth/api-tokens/:id": {
    summary: "Rename one of your own tokens. The secret, scope and expiry stay the same.",
    tag: "API tokens",
    auth: "user",
    body: renameApiTokenSchema,
    notes: "409 when you already have a token with that name (revoked ones count). Recorded in the audit log.",
  },
  "DELETE /api/v1/auth/api-tokens/:id": {
    summary: "Revoke one of your own tokens, or delete it. Takes effect on the next request.",
    tag: "API tokens",
    auth: "user",
    notes:
      "`?permanent=true` deletes the row instead, which frees the name for reuse. Revoking " +
      "is the default because it keeps the row as a record.",
  },
  "GET /api/v1/admin/api-tokens": {
    summary: "Every API token on the platform, with its owner, scope and last use.",
    tag: "API tokens",
    auth: "admin",
  },
  "DELETE /api/v1/admin/api-tokens/:id": {
    summary: "Revoke anybody's API token, or delete it.",
    tag: "API tokens",
    auth: "admin",
    notes:
      "`?permanent=true` deletes the row instead, which frees the name for reuse. Revoking " +
      "is the default because it keeps the row as a record.",
  },

  // --- projects in an environment ---------------------------------------------------------
  "GET /api/v1/environments/:environment/projects": {
    summary: "Projects in one environment, paginated, filterable and sortable.",
    tag: "Projects",
    auth: "user",
    notes:
      "Scoped to what the caller may see. `search` matches the name " +
      "case-insensitively; `status` may be repeated to include inactive and unconfirmed ones.",
  },
  "GET /api/v1/projects/:id/environments/:environment": {
    summary: "One project in one environment, with its current build, platform and attributes.",
    tag: "Projects",
    auth: "user",
  },
  "GET /api/v1/projects/:id/environments/:environment/components": {
    summary: "Packages in the project's current build there.",
    tag: "Projects",
    auth: "user",
  },
  "GET /api/v1/projects/:id/environments/:environment/ecosystems": {
    summary: "Package counts per ecosystem for the current build.",
    tag: "Projects",
    auth: "user",
  },
  "GET /api/v1/projects/:id/environments/:environment/scans": {
    summary: "Build history, newest first, badged by source.",
    tag: "Projects",
    auth: "user",
  },
  "GET /api/v1/projects/:id/environments/:environment/removed-components": {
    summary: "Packages the current build dropped relative to the previous one.",
    tag: "Projects",
    auth: "user",
  },
  "GET /api/v1/projects/:id/environments/:environment/diff": {
    summary: "Added, removed and changed packages between two builds.",
    tag: "Projects",
    auth: "user",
  },
  "GET /api/v1/projects/:id/environments/:environment/vulnerabilities/recommendations": {
    summary: "Which version to upgrade each vulnerable package to, for the current build.",
    tag: "Vulnerabilities",
    auth: "user",
    notes:
      "One row per package: the lowest version clearing every advisory reported against it, " +
      "then -- with `verify=true`, the default -- that version checked against the scanner and " +
      "walked forward while it is still affected. `scope=all|app|os`. 409 while scanning is off.",
  },
  "GET /api/v1/projects/:id/environments/:environment/vulnerabilities/by-package": {
    summary: "The current build's findings by package, with the version that clears them and what to do.",
    tag: "Vulnerabilities",
    auth: "user",
    notes:
      "One row per package and next step, the application and the runtime image apart, each with its own pages " +
      "(`page` and `imagePage`). `show=fixable|major|decision|waiting` narrows both views to what can be done; `shows` counts " +
      "findings, never rows. The findings of a row: the findings address with `row=` and the row's `key`.",
  },
  "GET /api/v1/projects/:id/environments/:environment/vulnerabilities": {
    summary: "Findings for one project in one environment, split into its own dependencies and the runtime image.",
    tag: "Vulnerabilities",
    auth: "user",
    notes:
      "Refused with 409 `vuln_scanning_disabled` while scanning is off, rather than returning " +
      "an empty list - an empty list would read as a clean bill of health.",
  },
  "GET /api/v1/environments/:environment/attribute-values/:key": {
    summary: "Distinct values in use for one attribute, for building a filter.",
    tag: "Projects",
    auth: "user",
  },
  "GET /api/v1/project-instances/:id": {
    summary: "The project and environment an instance id stands for.",
    tag: "Projects",
    auth: "user",
    notes: "Rows about one project in one environment carry its `instanceId`. Up to 0.7.6 this was the `applicationId`.",
  },
  "POST /api/v1/projects/:id/environments/:environment/scans": {
    summary: "Upload an SBOM for this project, in this environment, by hand.",
    tag: "Scans",
    auth: "user",
    notes:
      "multipart/form-data with an `sbom` file part. A byte-identical re-upload is refused " +
      "with 409 unless `allow_duplicate=true`; the CI endpoint accepts duplicates instead.",
  },

  // --- scans ----------------------------------------------------------------
  "POST /api/v1/scans": {
    summary: "The CI ingest endpoint. Submit a CycloneDX SBOM for a build.",
    tag: "Scans",
    auth: "ingest",
    notes:
      "Authenticated by a CI ingest token, not a personal one. multipart/form-data with an " +
      "`sbom` file part and `app_name`; an unknown name auto-creates an unconfirmed " +
      "project rather than dropping the upload. 201 means durably stored. Optional build details: " +
      "`commit_sha`, `build_number`, `pipeline_id`, `branch`, `image_ref`, `image_digest`, `version_tag`, " +
      "`build_url`, `repository_id`, `repository_url`. One that cannot be used is ignored, never refused.",
  },
  "GET /api/v1/scans/recent": {
    summary: "The most recent builds across the estate.",
    tag: "Scans",
    auth: "user",
  },
  "GET /api/v1/scans/:id": {
    summary: "One build, with its provenance, platform and tooling.",
    tag: "Scans",
    auth: "user",
  },
  "GET /api/v1/scans/:id/components": {
    summary: "Packages in one build.",
    tag: "Scans",
    auth: "user",
  },
  "GET /api/v1/scans/:id/ecosystems": {
    summary: "Package counts per ecosystem for one build.",
    tag: "Scans",
    auth: "user",
  },
  "GET /api/v1/scans/:id/raw": {
    summary: "The original SBOM as submitted, decompressed.",
    tag: "Scans",
    auth: "user",
    notes: "The stored bytes, not a re-rendering - so it round-trips to what the tool produced.",
  },
  "GET /api/v1/scans/:id/vulnerabilities/by-package": {
    summary: "One build's findings by package, with the version that clears them and what to do.",
    tag: "Vulnerabilities",
    auth: "user",
  },
  "GET /api/v1/scans/:id/vulnerabilities": {
    summary: "Findings for one build.",
    tag: "Vulnerabilities",
    auth: "user",
  },

  // --- components -----------------------------------------------------------
  "GET /api/v1/components/search": {
    summary: "Find a package across the estate, by exact name or substring.",
    tag: "Components",
    auth: "user",
    notes:
      "`match=exact` is the default; `match=substring` is the one that finds `react` inside " +
      "`react-dom`. `scope=current` searches current builds, `historical` searches every build.",
  },
  "GET /api/v1/components/packages": {
    summary: "Find packages by name: one row per package per environment, with where each is used.",
    tag: "Components",
    auth: "user",
    notes:
      "Counts projects currently shipping any version and projects that dropped it, the " +
      "versions in use, and - with scanning on - distinct advisories over current builds, accepted " +
      "risks excluded. `scope` picks which packages are listed; both counts are always returned.",
  },
  "GET /api/v1/components/packages/detail": {
    summary: "One package in one environment: its versions and every project that uses or used it.",
    tag: "Components",
    auth: "user",
  },
  "GET /api/v1/components/suggest": {
    summary: "Name completions for a partial package name.",
    tag: "Components",
    auth: "user",
  },
  "GET /api/v1/components/ecosystems": {
    summary: "Ecosystems present in the estate, for filter options.",
    tag: "Components",
    auth: "user",
  },
  "GET /api/v1/components/versions": {
    summary: "Versions of one package, and which projects ship each.",
    tag: "Components",
    auth: "user",
  },
  "POST /api/v1/components/bulk-search": {
    summary: "Look up many packages at once from a pasted list or purl set.",
    tag: "Components",
    auth: "user",
    body: bulkSearchBodySchema,
    notes:
      "Allowed to read-only tokens, unlike other POSTs: it is a search, and this is the " +
      "endpoint most API callers actually want. It stores the query so the result has a " +
      "shareable address, which is why the method is POST.",
  },
  "GET /api/v1/components/bulk-search": {
    summary: "Recently submitted bulk searches, so one can be reopened.",
    tag: "Components",
    auth: "user",
  },
  "GET /api/v1/components/bulk-search/:id": {
    summary: "The results of a previously submitted bulk search.",
    tag: "Components",
    auth: "user",
  },
  "GET /api/v1/components/bulk-search/:id/export.xlsx": {
    summary: "A bulk search's results as an Excel workbook.",
    tag: "Components",
    auth: "user",
  },

  // --- groups ---------------------------------------------------------------
  "GET /api/v1/groups": {
    summary: "Project groups. Platform-wide; `?environment=` adds that environment's figures.",
    tag: "Groups",
    auth: "user",
    notes: "Without an environment the advisory figures are null: they belong to one environment each and are never added up.",
  },
  "GET /api/v1/groups/:id": {
    summary: "One group and its member projects. `?environment=` adds that environment's figures.",
    tag: "Groups",
    auth: "user",
  },
  "GET /api/v1/groups/:id/advisories": {
    summary: "Distinct advisories affecting a group's members.",
    tag: "Groups",
    auth: "user",
  },

  // --- environments ---------------------------------------------------------
  "GET /api/v1/environments": {
    summary: "Environments this account may read.",
    tag: "Environments",
    auth: "user",
    notes:
      "Each environment holds its own builds and findings. The same name in two environments " +
      "is one project with an instance in each, and access is granted per project.",
  },
  "GET /api/v1/environments/overview": {
    summary: "Every visible project across every environment, in stage order.",
    tag: "Environments",
    auth: "user",
    notes:
      "One row per project and one cell per environment: the build there, its age, its findings, " +
      "and whether it is the same build as the stage before it.",
  },
  "GET /api/v1/projects": {
    summary: "Projects this account can see, with the environments each is deployed to.",
    tag: "Environments",
    auth: "user",
  },
  "GET /api/v1/projects/:id": {
    summary: "One project across its environments: each build, and every open finding listed once.",
    tag: "Environments",
    auth: "user",
    notes:
      "Each finding carries the environments whose current build has it and a state: " +
      "everywhere, fixed-not-deployed (an earlier stage fixed it, the last stage still has it: waiting to deploy), " +
      "or not-yet-downstream. Findings are null when vulnerability scanning is off.",
  },
  "GET /api/v1/projects/:id/deploy-diff": {
    summary: "What deploying one environment's build to another would change.",
    tag: "Environments",
    auth: "user",
    notes:
      "Query: from and to, two environment ids. Compares the target environment's current build (to) with the incoming one (from): " +
      "packages added, removed and upgraded, and findings fixed and introduced by the deployment.",
  },
  "GET /api/v1/environments/:id": {
    summary: "One environment, by id or by name.",
    tag: "Environments",
    auth: "user",
  },
  "GET /api/v1/admin/environments/comparison": {
    summary: "Every estate's figures side by side. Never summed.",
    tag: "Environments",
    auth: "admin",
  },
  "POST /api/v1/admin/environments": {
    summary: "Create an environment.",
    tag: "Environments",
    auth: "admin",
  },
  "PATCH /api/v1/admin/environments/:id": {
    summary: "Rename an environment or change its description.",
    tag: "Environments",
    auth: "admin",
  },
  "DELETE /api/v1/admin/environments/:id": {
    summary: "Delete an empty environment.",
    tag: "Environments",
    auth: "admin",
  },

  // --- dashboard & analytics ------------------------------------------------
  "GET /api/v1/dashboard/stats": {
    summary: "Estate totals: projects, scans, packages and staleness.",
    tag: "Dashboard",
    auth: "user",
  },
  "GET /api/v1/dashboard/ecosystems": {
    summary: "Package counts per ecosystem across the estate.",
    tag: "Dashboard",
    auth: "user",
  },
  "GET /api/v1/dashboard/platforms": {
    summary: "Which OS and language runtime each project currently ships.",
    tag: "Dashboard",
    auth: "user",
    notes:
      "Detected at ingest from Syft's distro markers and binary classifier, so it is " +
      "independent of which vulnerability scanner is selected.",
  },
  "GET /api/v1/dashboard/top-components": {
    summary: "The most widely deployed packages.",
    tag: "Dashboard",
    auth: "user",
  },
  "GET /api/v1/dashboard/vulnerabilities": {
    summary: "Estate vulnerability figures, split application versus runtime image.",
    tag: "Dashboard",
    auth: "user",
    notes:
      "Returns `vulnerabilities: null` when scanning is off, and the runtime-image half is null " +
      "when the active scanner holds no data for OS ecosystems. Never zeros.",
  },
  "GET /api/v1/dashboard/malicious": {
    summary: "Malicious-package exposure across the estate.",
    tag: "Dashboard",
    auth: "user",
  },
  "GET /api/v1/inventory/report": {
    summary: "What the estate is made of: most-used and most-vulnerable packages, distributions, runtimes.",
    tag: "Analytics",
    auth: "user",
    notes:
      "Current builds of projects the caller can see, in one environment. `squad`, `tribe` and " +
      "`group` (names, repeatable) narrow it further. Package tables count application dependencies; " +
      "runtime-image packages are reported through the distribution table.",
  },
  "GET /api/v1/analytics/report": {
    summary: "The analytics report: progress per project, squad and tribe, projects and packages needing attention, and build-to-build movement.",
    tag: "Analytics",
    auth: "user",
    notes:
      "`periodDays` sets the window; `squad`, `tribe` and `group` (names, repeatable) narrow it. Findings are judged by " +
      "today's vulnerability database and exclude accepted risks; vulnerability sections are null with scanning off.",
  },
  "GET /api/v1/analytics/management": {
    summary: "The management report: open vulnerabilities at the end of a period, what was added and fixed, new and removed projects, the top projects, packages, CVEs, squads and tribes, and the same movement for earlier periods.",
    tag: "Analytics",
    auth: "user",
    notes:
      "`period` is `last_month` (default), `last_2_weeks`, `last_90_days` or `custom` with `from` and `to` (YYYY-MM-DD, inclusive). " +
      "`history` sets how many periods to show, the report's own included (default 4). `squad`, `tribe` and `group` narrow it. " +
      "Read from the nightly vulnerability history: each figure is the state at the end of a day, in the report time zone. " +
      "Critical, high, medium and low only; accepted risks excluded.",
  },
  "GET /api/v1/analytics/management.pdf": {
    summary: "The management report as a four-page PDF: overview, projects, packages and CVEs, teams.",
    tag: "Analytics",
    auth: "user",
    notes: "Takes the same query as `GET /api/v1/analytics/management`.",
  },
  "GET /api/v1/analytics/report.pdf": {
    summary: "The same report, rendered as a PDF.",
    tag: "Analytics",
    auth: "user",
  },
  "GET /api/v1/analytics/coverage": {
    summary: "Scan coverage on its own: which projects are current, stale or unscanned.",
    tag: "Analytics",
    auth: "user",
  },

  // --- exports --------------------------------------------------------------
  "GET /api/v1/exports/projects/:id/environments/:environment": {
    summary: "A project's current inventory in one environment, as CycloneDX JSON.",
    tag: "Exports",
    auth: "user",
    notes:
      "The inventory flavour carries no `vulnerabilities` array at all, rather than an empty " +
      "one - an empty array would claim the document had been checked.",
  },
  "GET /api/v1/exports/scans/:id": {
    summary: "One build's inventory as CycloneDX JSON.",
    tag: "Exports",
    auth: "user",
  },
  "GET /api/v1/exports/groups/:id": {
    summary: "A group's combined inventory as CycloneDX JSON.",
    tag: "Exports",
    auth: "user",
  },
  "GET /api/v1/exports/projects/:id/environments/:environment/vex": {
    summary: "A project's findings in one environment, as a CycloneDX VEX document.",
    tag: "Exports",
    auth: "user",
  },
  "GET /api/v1/exports/scans/:id/vex": {
    summary: "One build's findings as a CycloneDX VEX document.",
    tag: "Exports",
    auth: "user",
  },
  "GET /api/v1/exports/groups/:id/vex": {
    summary: "A group's findings as a CycloneDX VEX document.",
    tag: "Exports",
    auth: "user",
  },

  // --- vulnerabilities ------------------------------------------------------
  "GET /api/v1/vulnerabilities": {
    summary: "Advisories affecting the estate, filterable by severity and scope.",
    tag: "Vulnerabilities",
    auth: "user",
  },
  "GET /api/v1/vulnerabilities/affected-projects": {
    summary: "The advisory search as one row per advisory and project - every project that has a given CVE.",
    tag: "Vulnerabilities",
    auth: "user",
    notes:
      "Takes the same filters as GET /vulnerabilities and applies the same access. Paginated. " +
      "Lists are never cut here; elsewhere, send X-List-Detail: full to get lists inside rows whole.",
  },
  "GET /api/v1/vulnerabilities/:vulnerabilityId": {
    summary: "One advisory, and everywhere it lands.",
    tag: "Vulnerabilities",
    auth: "user",
  },
  "GET /api/v1/modules": {
    summary: "The platform's modules and which of them are switched on.",
    tag: "Modules",
    auth: "user",
    notes:
      "A switched-off module keeps its data and its addresses; its reads answer that the " +
      "feature is not enabled.",
  },
  "PATCH /api/v1/admin/modules/:id": {
    summary: "Switch a module on or off. Its data is kept either way.",
    tag: "Modules",
    auth: "admin",
    body: setModuleEnabledSchema,
    notes:
      "The same switch as on the module's own settings page, with the same audit entry and " +
      "the same first update when it is switched on. 400 for a module that cannot be switched off.",
  },
  "GET /api/v1/vuln-status": {
    summary: "Whether scanning is on, which provider is active, how fresh its data is, and which severities tables show.",
    tag: "Vulnerabilities",
    auth: "user",
    notes:
      "Stays readable at 200 whatever the state, so a client can tell 'switched off' from " +
      "'broken' rather than inferring it from a refusal.",
  },
  "GET /api/v1/malicious": {
    summary: "Known-malicious packages matched against the estate.",
    tag: "Malicious packages",
    auth: "user",
  },
  "GET /api/v1/malicious/build-packages": {
    summary: "Over the current builds you may see: how many have a lock file, and for how many of those the build packages are not checked yet. Null while they are not checked at all.",
    tag: "Malicious packages",
    auth: "user",
  },
  "GET /api/v1/malicious/:id": {
    summary: "One malicious package, its corroboration and where it was found.",
    tag: "Malicious packages",
    auth: "user",
  },
  "GET /api/v1/malicious-status": {
    summary: "Whether malicious-package matching is on, and how fresh the feed is.",
    tag: "Malicious packages",
    auth: "user",
  },

  // --- attributes -----------------------------------------------------------
  "GET /api/v1/attribute-definitions": {
    summary: "The attribute keys projects can carry, and their types.",
    tag: "Attributes",
    auth: "user",
  },
  "POST /api/v1/admin/attribute-definitions": {
    summary: "Define a new project attribute.",
    tag: "Attributes",
    auth: "admin",
    body: attributeDefinitionSchema,
  },
  "PATCH /api/v1/admin/attribute-definitions/:id": {
    summary: "Change an attribute's label, type or select options.",
    tag: "Attributes",
    auth: "admin",
    body: updateAttributeDefinitionSchema,
  },
  "DELETE /api/v1/admin/attribute-definitions/:id": {
    summary: "Remove an attribute definition.",
    tag: "Attributes",
    auth: "admin",
  },

  // --- admin: projects -------------------------------------------------------
  "POST /api/v1/admin/projects": {
    summary: "Register a project before any scan arrives. It is created in every environment.",
    tag: "Admin: projects",
    auth: "admin",
    body: createProjectRequestSchema,
    notes: "Names no environment: a project is platform-wide. Answers with what is the same everywhere.",
  },
  "PATCH /api/v1/admin/projects/:id": {
    summary: "Change a project's name, status, attributes, squads or tribes, in every environment.",
    tag: "Admin: projects",
    auth: "admin",
    body: updateProjectRequestSchema,
    notes:
      "Names no environment. `squads` and `tribes` are complete lists of names, not additions; a name " +
      "that does not exist is refused (400) rather than created. `attributes` are merged; an explicit " +
      "null clears one. Clearing a required attribute is refused.",
  },
  "DELETE /api/v1/admin/projects/:id": {
    summary: "Delete a project and its scan history, in every environment.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "POST /api/v1/admin/projects/:id/confirm": {
    summary: "Accept an auto-created project, in every environment, optionally renaming it.",
    tag: "Admin: projects",
    auth: "admin",
    body: confirmProjectRequestSchema,
  },
  "POST /api/v1/admin/projects/:id/merge": {
    summary: "Merge an auto-created project into another, moving its scans in every environment.",
    tag: "Admin: projects",
    auth: "admin",
    body: mergeProjectRequestSchema,
    notes: "`always: true` also records the source name as an alias, so later builds under it land on the target.",
  },
  "POST /api/v1/admin/projects/:id/aliases": {
    summary: "Add an alias, so a differently-named CI job lands on this project. Applies in every environment.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "DELETE /api/v1/admin/projects/:id/aliases/:aliasName": {
    summary: "Remove an alias, in every environment.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "GET /api/v1/admin/projects/scans": {
    summary: "Each project's last scan in every environment, for Admin -> Projects.",
    tag: "Admin: projects",
    auth: "admin",
    notes:
      "`?project=<id>` repeated, up to 200. One entry per environment, in stage order, never a " +
      "total: scans belong to their environment.",
  },

  // --- admin: projects, older addresses that name an environment -------------------------
  // Kept so existing scripts keep working; each applies in every environment all the same.
  "POST /api/v1/admin/environments/:environment/projects": {
    summary: "Register a project before any scan arrives. It is created in every environment.",
    tag: "Admin: projects",
    auth: "admin",
    body: createProjectRequestSchema,
  },
  "PATCH /api/v1/admin/projects/:id/environments/:environment": {
    summary: "Change a project's status or attributes. Applies in every environment.",
    tag: "Admin: projects",
    auth: "admin",
    body: updateProjectInstanceRequestSchema,
    notes:
      "Projects are platform-wide: status, attributes, name, squad and tribe apply to the project in " +
      "every environment, whichever environment the address names. Clearing a required attribute is refused.",
  },
  "DELETE /api/v1/admin/projects/:id/environments/:environment": {
    summary: "Delete a project and its scan history, in every environment.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "POST /api/v1/admin/projects/:id/environments/:environment/confirm": {
    summary: "Accept an auto-created project, in every environment, optionally renaming it.",
    tag: "Admin: projects",
    auth: "admin",
    body: confirmProjectRequestSchema,
  },
  "POST /api/v1/admin/projects/:id/environments/:environment/merge": {
    summary: "Merge this project into another, moving its scans in every environment.",
    tag: "Admin: projects",
    auth: "admin",
    body: mergeProjectRequestSchema,
    notes:
      "The motivating case for the audit trail: scans move and the source is deleted, so " +
      "without a record 'where did this app go' is unanswerable.",
  },
  "POST /api/v1/admin/projects/:id/environments/:environment/aliases": {
    summary: "Add an alias, so a differently-named CI job lands on this project. Applies in every environment.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "DELETE /api/v1/admin/projects/:id/environments/:environment/aliases/:aliasName": {
    summary: "Remove an alias, in every environment.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "POST /api/v1/admin/scans/backfill-sbom": {
    summary: "Re-extract stored SBOMs to fill in data added after they were ingested.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "GET /api/v1/admin/scans/backfill-sbom": {
    summary: "How much of the estate still needs that backfill.",
    tag: "Admin: projects",
    auth: "admin",
  },
  "DELETE /api/v1/admin/scans/:id": {
    summary: "Delete one build and its stored SBOM.",
    tag: "Admin: projects",
    auth: "admin",
  },

  // --- admin: groups --------------------------------------------------------
  "POST /api/v1/admin/groups": {
    summary: "Create a project group.",
    tag: "Admin: groups",
    auth: "admin",
    body: createGroupRequestSchema,
  },
  "PATCH /api/v1/admin/groups/:id": {
    summary: "Rename a group or change its description.",
    tag: "Admin: groups",
    auth: "admin",
    body: updateGroupRequestSchema,
  },
  "PUT /api/v1/admin/groups/:id/members": {
    summary: "Replace a group's membership wholesale.",
    tag: "Admin: groups",
    auth: "admin",
    body: setGroupMembersRequestSchema,
  },
  "DELETE /api/v1/admin/groups/:id": {
    summary: "Delete a group. Its members are untouched.",
    tag: "Admin: groups",
    auth: "admin",
  },

  // --- admin: users and access ----------------------------------------------
  "GET /api/v1/admin/users": {
    summary: "Accounts, paginated, with role, status and live session count.",
    tag: "Admin: users",
    auth: "admin",
  },
  "GET /api/v1/admin/users/:id": {
    summary: "One account.",
    tag: "Admin: users",
    auth: "admin",
  },
  "POST /api/v1/admin/users": {
    summary: "Create an account. Returns a one-time password unless it is directory-backed.",
    tag: "Admin: users",
    auth: "admin",
    body: createUserRequestSchema,
  },
  "PATCH /api/v1/admin/users/:id": {
    summary: "Change an account's role or active status.",
    tag: "Admin: users",
    auth: "admin",
    body: updateUserRequestSchema,
  },
  "DELETE /api/v1/admin/users/:id": {
    summary: "Delete an account and end its sessions. Audit entries are kept.",
    tag: "Admin: users",
    auth: "admin",
  },
  "POST /api/v1/admin/users/:id/reset-password": {
    summary: "Issue a new password and end every session for that account.",
    tag: "Admin: users",
    auth: "admin",
    body: resetUserPasswordRequestSchema,
  },
  "POST /api/v1/admin/users/:id/sign-in-method": {
    summary: "Convert an account between a local password and the directory.",
    tag: "Admin: users",
    auth: "admin",
    body: setSignInMethodSchema,
    notes:
      "Refused for the last administrator who can sign in with a password: an outage at the " +
      "directory would otherwise lock everybody out of the page that explains the outage.",
  },
  "GET /api/v1/admin/users/:id/project-access": {
    summary: "Which groups and projects an account is narrowed to.",
    tag: "Admin: users",
    auth: "admin",
  },
  "PUT /api/v1/admin/users/:id/project-access": {
    summary: "Replace an account's group and project grants.",
    tag: "Admin: users",
    auth: "admin",
    body: setUserProjectAccessSchema,
    notes:
      "The two axes compose by intersection: a project is visible where its environment is " +
      "granted AND a group or direct grant names it.",
  },
  "POST /api/v1/admin/users/:id/project-access/preview": {
    summary: "Score a candidate grant set without saving it.",
    tag: "Admin: users",
    auth: "admin",
    body: previewUserProjectAccessSchema,
    notes:
      "Allowed to read-only tokens: it stores nothing. Returns the reachable projects with " +
      "the reason each is reachable, plus any held back by the environment axis.",
  },
  "GET /api/v1/admin/users/:id/squads": {
    summary: "The squads an account is on.",
    tag: "Admin: users",
    auth: "admin",
  },
  "PUT /api/v1/admin/users/:id/squads": {
    summary: "Replace the squads an account is on.",
    tag: "Admin: users",
    auth: "admin",
    body: setUserSquadsSchema,
  },
  "GET /api/v1/admin/squads": {
    summary: "Every squad, with member, grant and reach counts.",
    tag: "Admin: squads",
    auth: "admin",
  },
  "GET /api/v1/admin/squads/:id": {
    summary: "One squad, with its members and what it is granted.",
    tag: "Admin: squads",
    auth: "admin",
  },
  "POST /api/v1/admin/squads": {
    summary: "Create a squad.",
    tag: "Admin: squads",
    auth: "admin",
    body: createSquadSchema,
  },
  "PATCH /api/v1/admin/squads/:id": {
    summary: "Rename a squad, or change its address or description.",
    tag: "Admin: squads",
    auth: "admin",
    body: updateSquadSchema,
  },
  "DELETE /api/v1/admin/squads/:id": {
    summary: "Delete a squad. Members keep their accounts and lose only what it granted.",
    tag: "Admin: squads",
    auth: "admin",
  },
  "PUT /api/v1/admin/squads/:id/members": {
    summary: "Replace a squad's members.",
    tag: "Admin: squads",
    auth: "admin",
    body: setSquadMembersSchema,
    notes:
      "Membership is access: every member reaches what the squad is granted, in addition to " +
      "their own grants, and the environments those projects live in come with it.",
  },
  "PUT /api/v1/admin/squads/:id/members/:userId/lead": {
    summary: "Mark a squad member as squad lead, or not.",
    tag: "Admin: squads",
    auth: "admin",
    body: setSquadLeadSchema,
    notes:
      "A squad lead may accept a risk on the squad's projects, with a reason and an end date. " +
      "404 when the account is not a member of the squad.",
  },
  "PUT /api/v1/admin/squads/:id/access": {
    summary: "Replace the groups and projects a squad is granted.",
    tag: "Admin: squads",
    auth: "admin",
    body: setSquadAccessSchema,
    notes:
      "The projects granted directly are what each project's `squad` attribute lists, " +
      "so this rewrites those attributes too. Group grants give access but are not listed there.",
  },
  "GET /api/v1/admin/squads/settings": {
    summary: "Squad-wide rules: whether every squad must belong to a tribe.",
    tag: "Admin: squads",
    auth: "admin",
  },
  "PUT /api/v1/admin/squads/settings": {
    summary: "Change the squad-wide rules.",
    tag: "Admin: squads",
    auth: "admin",
    body: squadSettingsSchema,
    notes:
      "With `requireTribe` on, creating a squad or saving its tribes needs at least one tribe. " +
      "Squads that already have none are left alone until their tribes are edited.",
  },
  "GET /api/v1/admin/tribes": {
    summary: "Every tribe, with squad, project and member counts.",
    tag: "Admin: tribes",
    auth: "admin",
  },
  "GET /api/v1/admin/tribes/:id": {
    summary: "One tribe, with its squads and the projects assigned to it.",
    tag: "Admin: tribes",
    auth: "admin",
  },
  "POST /api/v1/admin/tribes": {
    summary: "Create a tribe.",
    tag: "Admin: tribes",
    auth: "admin",
    body: createTribeSchema,
  },
  "PATCH /api/v1/admin/tribes/:id": {
    summary: "Rename a tribe, or change its address or description.",
    tag: "Admin: tribes",
    auth: "admin",
    body: updateTribeSchema,
  },
  "DELETE /api/v1/admin/tribes/:id": {
    summary: "Delete a tribe. Its squads stay; their members lose only the tribe's projects.",
    tag: "Admin: tribes",
    auth: "admin",
  },
  "PUT /api/v1/admin/tribes/:id/managers": {
    summary: "Replace a tribe's managers.",
    tag: "Admin: tribes",
    auth: "admin",
    body: setTribeManagersSchema,
    notes: "A tribe manager counts as lead of every squad under the tribe: reads its projects and may accept risks on them.",
  },
  "GET /api/v1/admin/roles": {
    summary: "The four roles: names, descriptions, what each may do and how many people hold it.",
    tag: "Admin: users",
    auth: "admin",
  },
  "PUT /api/v1/admin/roles": {
    summary: "Rename roles and change their descriptions. What a role may do does not change.",
    tag: "Admin: users",
    auth: "admin",
    body: updateRoleLabelsSchema,
  },
  "GET /api/v1/admin/users/:id/roles": {
    summary: "One person's roles: account role, squads (and which they lead) and managed tribes.",
    tag: "Admin: users",
    auth: "admin",
  },
  "PUT /api/v1/admin/users/:id/roles": {
    summary: "Set one person's roles together: account role, squads, squads led and tribes managed.",
    tag: "Admin: users",
    auth: "admin",
    body: setUserRolesSchema,
    notes: "409 when a squad takes its members from a directory group.",
  },
  "PUT /api/v1/admin/tribes/:id/squads": {
    summary: "Replace the squads under a tribe.",
    tag: "Admin: tribes",
    auth: "admin",
    body: setTribeSquadsSchema,
    notes:
      "A squad belongs to one tribe: a squad added here leaves any other tribe it was in. Squads already " +
      "listed keep other tribes they had from before. Members of every squad listed see the tribe's projects.",
  },
  "PUT /api/v1/admin/tribes/:id/projects": {
    summary: "Replace the projects assigned to a tribe directly.",
    tag: "Admin: tribes",
    auth: "admin",
    body: setTribeProjectsSchema,
    notes:
      "Every member of every squad in the tribe sees these projects, in every environment. " +
      "The `tribe` attribute of each project is rewritten in every environment to match.",
  },
  "GET /api/v1/admin/sign-ins": {
    summary: "Every sign-in attempt of the last 90 days, newest first.",
    tag: "Admin: users",
    auth: "admin",
    notes:
      "Filters: `search` (user name or account), `method` (password, sso, ad), `result` (ok, refused, " +
      "created). On a refusal `login` is what was typed, not proof of who it was. Passwords are never stored.",
  },
  "GET /api/v1/admin/access-requests": {
    summary: "People the directory authenticated who have no account here.",
    tag: "Admin: users",
    auth: "admin",
    notes:
      "Carries `signOnEnabled`, because an empty queue means 'nobody was refused' only when " +
      "sign-on is on - with it off, nothing can ever arrive.",
  },
  "POST /api/v1/admin/access-requests/:id/resolve": {
    summary: "Mark a request dealt with, naming the account created for it.",
    tag: "Admin: users",
    auth: "admin",
    body: resolveAccessRequestSchema,
  },
  "POST /api/v1/admin/access-requests/:id/dismiss": {
    summary: "Set a request aside without creating anything.",
    tag: "Admin: users",
    auth: "admin",
  },

  // --- admin: platform ------------------------------------------------------
  "GET /api/v1/admin/settings/attention": {
    summary: "When Analytics flags a project as needing attention: build-overdue mode and thresholds.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "PUT /api/v1/admin/settings/attention": {
    summary: "Replace the needs-attention thresholds. Audited.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "PUT /api/v1/admin/settings/severities": {
    summary: "Choose which severities tables show as columns for everyone: critical-high (default) or all. Audited.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "GET /api/v1/admin/settings": {
    summary: "Platform settings: the staleness threshold and related values.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "PATCH /api/v1/admin/settings": {
    summary: "Change platform settings.",
    tag: "Admin: platform",
    auth: "admin",
    body: updatePlatformSettingsSchema,
  },
  "GET /api/v1/admin/database": {
    summary: "Where the platform keeps its data, how the last move ended, and previous databases on this server. Never the password.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "POST /api/v1/admin/database/test": {
    summary: "Tests a PostgreSQL database on another server. Changes nothing.",
    tag: "Admin: platform",
    auth: "admin",
    body: databaseTestSchema,
    notes: "Without a connection, tests the one in use. The answer is 200 also when a check fails: see `ok` and `checks`.",
  },
  "POST /api/v1/admin/database/certificate": {
    summary: "The certificate a PostgreSQL server shows, to compare its fingerprint before trusting it.",
    tag: "Admin: platform",
    auth: "admin",
    body: databaseCertificateSchema,
    notes: "Sends no user and no password, and trusts nothing by itself.",
  },
  "PUT /api/v1/admin/database/connection": {
    summary: "Another address, password or certificate for the database in use, when it is on another server.",
    tag: "Admin: platform",
    auth: "admin",
    body: databaseConnectionSchema,
    notes: "Tested first, and saved only when every check passes. Then the platform restarts, which takes some seconds.",
  },
  "POST /api/v1/admin/database/move": {
    summary: "Moves all data to a database on another server, or back.",
    tag: "Admin: platform",
    auth: "admin",
    body: databaseMoveSchema,
    notes:
      "Answers 202 and starts at once. Until it ends every address answers 503 with the code database_moving and the " +
      "progress. `stopToken` stops it: POST /api/v1/database-move/stop with { token }.",
  },
  "DELETE /api/v1/admin/database/previous/:name": {
    summary: "Deletes a previous database that a move left on this server.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "GET /api/v1/admin/audit-log": {
    summary: "The append-only record of admin writes, filterable by actor, action and target.",
    tag: "Admin: platform",
    auth: "admin",
    notes:
      "A write made with a personal API token records the token's name, so it is " +
      "distinguishable from one its owner made in the browser.",
  },
  "GET /api/v1/admin/errors": {
    summary: "Recent API failures, with the request shape but never its body.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "GET /api/v1/admin/errors/summary": {
    summary: "Failure counts grouped by route and status.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "DELETE /api/v1/admin/errors": {
    summary: "Clear the error log.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "GET /api/v1/admin/ingest-tokens": {
    summary: "CI ingest tokens, with their estate and last use.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "POST /api/v1/admin/ingest-tokens": {
    summary: "Make a pipeline token. The secret is returned once.",
    tag: "Admin: platform",
    auth: "admin",
    body: createIngestTokenRequestSchema,
    notes:
      "Names no environment in the address. The body chooses the token's own: `environmentId` (its uploads " +
      "always go there, and naming another is refused) or `unrestricted: true` (each upload must name one). " +
      "Neither, or both, is refused (400). Names are unique (409).",
  },
  "PATCH /api/v1/admin/ingest-tokens/:id": {
    summary: "Rename a pipeline token, or change its description or which environment it uploads to.",
    tag: "Admin: platform",
    auth: "admin",
    body: updateIngestTokenRequestSchema,
    notes:
      "Send `name`, `description`, `environmentId`, or any of them; what is left out is kept. A new name " +
      "must be unique (409); builds already uploaded keep the name they came with. " +
      "`environmentId: null` unties it: every upload must then name its environment. The secret " +
      "stays the same and the change applies from the next upload. Tokens from INGEST_TOKENS have no " +
      "row and cannot be changed here.",
  },
  "DELETE /api/v1/admin/ingest-tokens/:id": {
    summary: "Revoke a CI ingest token, or delete it.",
    tag: "Admin: platform",
    auth: "admin",
    notes:
      "`?permanent=true` deletes the row instead, which frees the name for reuse. Revoking " +
      "is the default because it keeps the row as a record." +
      " Scans record the token's name as text, so deleting it leaves their provenance intact.",
  },
  "GET /api/v1/admin/auth/oidc": {
    summary: "The single sign-on connection. Never the client secret.",
    tag: "Admin: platform",
    auth: "admin",
  },
  "PUT /api/v1/admin/auth/oidc": {
    summary: "Save the single sign-on connection.",
    tag: "Admin: platform",
    auth: "admin",
    body: oidcConnectionInputSchema,
    notes: "Omit `clientSecret` to keep the stored one; it is never returned by any endpoint.",
  },
  "POST /api/v1/admin/auth/oidc/test": {
    summary: "Probe the provider and report which of the failures happened.",
    tag: "Admin: platform",
    auth: "admin",
    body: testOidcConnectionSchema,
  },

  // --- admin: scanning ------------------------------------------------------
  "GET /api/v1/admin/vuln/status": {
    summary: "Scanner state, database age, sweep progress and ecosystem coverage.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "GET /api/v1/admin/vuln/storage": {
    summary: "How much disk the vulnerability database occupies.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "GET /api/v1/admin/vuln/history": {
    summary: "Past database updates and their outcomes.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "PATCH /api/v1/admin/vuln/settings": {
    summary: "Turn scanning on or off, and set the update interval.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/vuln/update": {
    summary: "Fetch the vulnerability database now.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/vuln/import": {
    summary: "Install a vulnerability database from an uploaded archive, for an air-gapped host.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/vuln/sweep": {
    summary: "Re-match every current build against the database now.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "GET /api/v1/admin/vuln/suppressions": {
    summary: "Accepted risks, and what each one covers.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/vuln/suppressions": {
    summary: "Accept a risk, estate-wide or for one project or package version.",
    tag: "Admin: scanning",
    auth: "admin",
    body: createSuppressionSchema,
  },
  "PATCH /api/v1/admin/vuln/suppressions/:id": {
    summary: "Change a suppression's reason or expiry.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "DELETE /api/v1/admin/vuln/suppressions/:id": {
    summary: "Withdraw a suppression, so its findings count again.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "GET /api/v1/admin/vuln/fix-sources": {
    summary: "Where fixes come from besides the scanners, and for how many packages the advisories are read.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "PUT /api/v1/admin/vuln/fix-sources": {
    summary: "Switch the sources of fixes on or off. The stored findings are worked out again in the background.",
    tag: "Admin: scanning",
    auth: "admin",
    body: updateFixSourcesSchema,
    notes: "Only what is sent changes.",
  },
  "PUT /api/v1/admin/vuln/package-repository": {
    summary: "The organization's package repository: an address and an optional token per kind of package.",
    tag: "Admin: scanning",
    auth: "admin",
    body: updatePackageRepositorySchema,
    notes: "Only what is sent changes. A token is never returned, and has to be sent again when the address moves to another server.",
  },
  "POST /api/v1/admin/vuln/package-versions/test": {
    summary: "Read one well-known package's versions, from the public registries or from the package repository.",
    tag: "Admin: scanning",
    auth: "admin",
    body: testPackageSourceSchema,
  },
  "POST /api/v1/admin/vuln/cve-records/load": {
    summary: "Load the vendors' CVE records now. Answers at once; the state is in GET /admin/vuln/fix-sources.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/vuln/cve-records/import": {
    summary: "Load the vendors' CVE records from an uploaded archive, for a server without internet.",
    tag: "Admin: scanning",
    auth: "admin",
    notes: "multipart/form-data with one file part, `archive`: the .tar.gz of the CVE List.",
  },
  "GET /api/v1/admin/vuln/provider": {
    summary: "Which scanner is active, and how to reach it. Never the token.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "PUT /api/v1/admin/vuln/provider": {
    summary: "Select the active scanner.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "PUT /api/v1/admin/vuln/provider/xray/parallel": {
    summary: "How many requests go to JFrog Xray at the same time (1 to 8, default 2).",
    tag: "Admin: scanning",
    auth: "admin",
    body: setXrayParallelSchema,
  },
  "PUT /api/v1/admin/vuln/provider/xray/round": {
    summary: "Within how many hours JFrog Xray is asked about every package once (6 to 168, default 24).",
    tag: "Admin: scanning",
    auth: "admin",
    body: setXrayRoundSchema,
  },
  "PUT /api/v1/admin/vuln/provider/xray": {
    summary: "Save the JFrog Xray connection.",
    tag: "Admin: scanning",
    auth: "admin",
    body: xrayConnectionInputSchema,
  },
  "POST /api/v1/admin/vuln/provider/xray/test": {
    summary: "Probe Xray, and measure which ecosystems it actually covers.",
    tag: "Admin: scanning",
    auth: "admin",
    notes:
      "The coverage probe matters: Xray answers an ecosystem it holds no data for exactly as " +
      "it answers a clean package, so coverage is measured with known-vulnerable canaries " +
      "rather than assumed.",
  },
  "GET /api/v1/admin/malicious/settings": {
    summary: "Malicious-package feed settings.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "PATCH /api/v1/admin/malicious/settings": {
    summary: "Change the malicious-package feed settings.",
    tag: "Admin: scanning",
    auth: "admin",
    body: updateMaliciousSettingsSchema,
  },
  "GET /api/v1/admin/malicious/history": {
    summary: "Past feed updates and their outcomes.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/malicious/update": {
    summary: "Fetch the malicious-package feed now.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/malicious/xray-check": {
    summary: "Run the JFrog Xray malicious-package check now.",
    tag: "Admin: scanning",
    auth: "admin",
  },
  "POST /api/v1/admin/malicious/acknowledgements": {
    summary: "Acknowledge a malicious-package match, with a reason.",
    tag: "Admin: scanning",
    auth: "admin",
    body: acknowledgeMaliciousRequestSchema,
  },
  "DELETE /api/v1/admin/malicious/acknowledgements/:id": {
    summary: "Withdraw an acknowledgement.",
    tag: "Admin: scanning",
    auth: "admin",
  },

  // --- admin: monthly report ------------------------------------------------
  "GET /api/v1/admin/reports/settings": {
    summary: "The mail server and time zone that automatic emails use.",
    tag: "Admin: reports",
    auth: "admin",
  },
  "PUT /api/v1/admin/reports/settings": {
    summary: "Change the mail server and time zone.",
    tag: "Admin: reports",
    auth: "admin",
  },
  "POST /api/v1/admin/reports/settings/verify": {
    summary: "Check the mail relay answers, without sending anything.",
    tag: "Admin: reports",
    auth: "admin",
    body: verifySmtpSchema,
  },
  "POST /api/v1/admin/reports/settings/test": {
    summary: "Send a test email now.",
    tag: "Admin: reports",
    auth: "admin",
  },
  "GET /api/v1/admin/reports": {
    summary: "Past report runs, with their period and delivery outcome.",
    tag: "Admin: reports",
    auth: "admin",
  },
  "GET /api/v1/admin/reports/:id": {
    summary: "One report run.",
    tag: "Admin: reports",
    auth: "admin",
  },
  "GET /api/v1/admin/reports/:id.pdf": {
    summary: "A report run's PDF.",
    tag: "Admin: reports",
    auth: "admin",
  },
  "POST /api/v1/admin/reports": {
    summary: "Generate a report for a period, or return the existing run for it.",
    tag: "Admin: reports",
    auth: "admin",
    notes:
      "Records whether a run already existed, so a scheduler retry in the trail does not read " +
      "as a second report to management.",
  },
};
