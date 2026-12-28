import type { WalkStored } from "./modules/vulnerabilities/fix-advisor.js";
import type { FastifyBaseLogger } from "fastify";
import { getConfig, type Config } from "./config.js";
import { getDb, type Database } from "./db/client.js";
import { AccessRequestService } from "./modules/auth/access-request.service.js";
import { SignInLogService } from "./modules/auth/sign-in-log.service.js";
import { DirectoryPasswordSignInService } from "./modules/directory/password-sign-in.js";

import { ApiTokenService } from "./modules/auth/api-token.service.js";
import { AuthService } from "./modules/auth/auth.service.js";
import { AuthProviderRegistry } from "./modules/auth/provider.js";
import { LocalPasswordProvider } from "./modules/auth/providers/local.js";
import { SessionService } from "./modules/auth/session.service.js";
import { AdminProjectInstancesService } from "./modules/admin/project-instances.admin.service.js";
import { AdminUsersService } from "./modules/admin/users.service.js";
import { AttributeDefinitionsService } from "./modules/admin/attribute-definitions.service.js";
import { AuditService } from "./modules/admin/audit.service.js";
import { DatabaseService } from "./modules/database/database.service.js";
import { ApiErrorService } from "./modules/admin/api-error.service.js";
import { AnalyticsService } from "./modules/analytics/analytics.service.js";
import { ProjectInstancesService } from "./modules/projects/project-instances.service.js";
import { BulkSearchService } from "./modules/components/bulk-search.service.js";
import { ComponentsService } from "./modules/components/components.service.js";
import { PackageSearchService } from "./modules/components/package-search.service.js";
import { InventoryService } from "./modules/inventory/inventory.service.js";
import { ProgressService } from "./modules/analytics/progress.service.js";
import { VulnHistoryService } from "./modules/analytics/vuln-history.service.js";
import { ManagementReportService } from "./modules/analytics/management-report.service.js";
import { DashboardService } from "./modules/dashboard/dashboard.service.js";
import { DiffService } from "./modules/diff/diff.service.js";
import { GroupsAdminService } from "./modules/groups/groups.admin.service.js";
import { SquadsService } from "./modules/squads/squads.service.js";
import { TeamAttributes } from "./modules/squads/team-attributes.js";
import { TribesService } from "./modules/squads/tribes.service.js";
import { RolesService } from "./modules/squads/roles.service.js";
import { ScansAdminService } from "./modules/scans/scans.admin.service.js";
import { ExportService } from "./modules/exports/export.service.js";
import { MaliciousService } from "./modules/malicious/malicious.service.js";
import { MaliciousAdminService } from "./modules/malicious/malicious.admin.service.js";
import { MaliciousFeedService } from "./modules/malicious/malicious-feed.service.js";
import { MaliciousMatchService } from "./modules/malicious/malicious-match.service.js";
import { MaliciousWorker } from "./modules/malicious/malicious-worker.js";
import type { XrayMaliciousService } from "./modules/malicious/xray-malicious.service.js";
import { GroupsService } from "./modules/groups/groups.service.js";
import { ProjectAccessService } from "./modules/access/project-access.service.js";
import { EnvironmentService } from "./modules/environments/environment.service.js";
import { IngestTokenService } from "./modules/ingestion/ingest-token.service.js";
import { IngestionService } from "./modules/ingestion/ingestion.service.js";
import { SbomBackfillService } from "./modules/ingestion/sbom-backfill.service.js";
import { Mailer } from "./modules/reports/mailer.js";
import { ReportService } from "./modules/reports/report.service.js";
import { ScansService } from "./modules/scans/scans.service.js";
import { SettingsService } from "./modules/settings/settings.service.js";
import { CveRecordService, type CveLoadLimits } from "./modules/cve-records/cve-record.service.js";
import { PackageVersionsService, type VersionLimits } from "./modules/package-versions/package-versions.service.js";
import { askForFixes } from "./modules/vulnerabilities/fix-answers.js";
import { SweepService } from "./modules/vulnerabilities/sweep.service.js";
import type { PackageRowsService } from "./modules/vulnerabilities/package-rows.service.js";
import { FixAdvisorService } from "./modules/vulnerabilities/fix-advisor.js";
import { VulnDbService } from "./modules/vulnerabilities/vuln-db.service.js";
import { VulnWorker } from "./modules/vulnerabilities/vuln-worker.js";
import type { XrayLane } from "./modules/vulnerabilities/xray-lane.js";
import { VulnerabilityService } from "./modules/vulnerabilities/vulnerability.service.js";
import { AutomaticEmailsService } from "./modules/automatic-emails/automatic-emails.service.js";
import { EmailDataService } from "./modules/automatic-emails/email-data.service.js";
import { AutomaticEmailEngine } from "./modules/automatic-emails/engine.js";
import { RecipientResolver } from "./modules/automatic-emails/recipients.js";
import { VulnReportService } from "./modules/vulnerabilities/vuln-report.service.js";
import { createBlobStore, type BlobStore } from "./services/blob-store/index.js";
import { type VulnerabilityScanner } from "./services/scanner/index.js";
import { PLATFORM_MODULES } from "./modules/platform/index.js";
import { buildMaliciousServices } from "./modules/malicious/services.js";
import { DirectoryService } from "./modules/directory/directory.service.js";
import { DirectoryLinksService } from "./modules/directory/links.service.js";
import { DirectorySyncService } from "./modules/directory/sync.service.js";
import { buildVulnerabilityServices } from "./modules/vulnerabilities/services.js";
import type { PlatformModule } from "./modules/platform/module.js";
import { ModuleRegistry } from "./modules/platform/registry.js";

/**
 * Wiring for the whole application.
 *
 * Constructor injection with one explicit factory, rather than a DI framework:
 * the graph is small, and this way "what does the ingest path depend on" is
 * answerable by reading one file. It also makes tests able to swap the blob
 * store for a fake without touching module state.
 */
export interface AppContext {
  config: Config;
  db: Database;
  logger: FastifyBaseLogger;
  blobStore: BlobStore;
  providers: AuthProviderRegistry;
  sessions: SessionService;
  auth: AuthService;
  accessRequests: AccessRequestService;
  signInLog: SignInLogService;
  directoryPassword: DirectoryPasswordSignInService;

  apiTokens: ApiTokenService;
  ingestTokens: IngestTokenService;
  ingestion: IngestionService;
  /** Recovers component locations from SBOMs ingested before the platform recorded them. */
  sbomBackfill: SbomBackfillService;
  projects: ProjectInstancesService;
  /** Reads over named sets of projects. Counts distinct advisories, not summed findings. */
  groups: GroupsService;
  /*
   * Constructed before anything that reads the estate: every one of those services
   * takes an ReadScope, and a scope can only be produced here.
   */
  environments: EnvironmentService;
  projectAccess: ProjectAccessService;
  scans: ScansService;
  components: ComponentsService;
  packageSearch: PackageSearchService;
  bulkSearch: BulkSearchService;
  diff: DiffService;
  dashboard: DashboardService;
  analytics: AnalyticsService;
  inventory: InventoryService;
  vulnReport: VulnReportService;
  /*
   * Vulnerability scanning.
   *
   * Present in the graph whether or not scanning is enabled. The feature flag is a
   * runtime setting rather than a wiring decision, so these are always constructed and
   * simply report "disabled" - which is what lets the admin panel explain the state
   * instead of the routes disappearing.
   */
  settings: SettingsService;
  /*
   * The monthly report: the analytics report for the month, filed with its payload so the record
   * outlives the live data it was computed from, and guarded against duplicate monthly runs.
   */
  reports: ReportService;
  mailer: Mailer;
  automaticEmails: AutomaticEmailsService;
  automaticEmailEngine: AutomaticEmailEngine;
  vulnHistory: VulnHistoryService;
  managementReport: ManagementReportService;
  scanner: VulnerabilityScanner;
  vulnerabilities: VulnerabilityService;
  vulnDb: VulnDbService;
  sweep: SweepService;
  fixAdvisor: FixAdvisorService;
  packageRows: PackageRowsService;
  vulnWorker: VulnWorker;
  xrayLane: XrayLane;
  /** The vendors' CVE records: loading them, and how old they are. */
  cveRecords: CveRecordService;
  /** The lists of published versions: which packages, asking, and the own repository. */
  packageVersions: PackageVersionsService;
  /*
   * Malicious-package detection.
   *
   * A parallel pipeline to the vulnerability one rather than a mode of it: its own feed, its
   * own watermark on `component`, its own schedule and its own switch. The two answer
   * different questions and are independently switchable on purpose -- this one needs no
   * scanner binary and no gigabytes of database, so an estate can reasonably run it alone.
   */
  maliciousFeed: MaliciousFeedService;
  maliciousMatch: MaliciousMatchService;
  malicious: MaliciousService;
  exports: ExportService;
  maliciousWorker: MaliciousWorker;
  // Write side. Every one of these is reachable only through `requireAdmin`.
  audit: AuditService;
  /** Where the data is kept, and moving it to another server. */
  database: DatabaseService;
  /**
   * The record of failed requests. Written from the error handler rather than from a route,
   * which is why it is constructed early and depends on nothing but the database.
   */
  apiErrors: ApiErrorService;
  adminUsers: AdminUsersService;
  adminProjects: AdminProjectInstancesService;
  adminGroups: GroupsAdminService;
  squads: SquadsService;
  tribes: TribesService;
  /** The four roles: names, descriptions, and one person's roles as a whole. */
  roles: RolesService;
  adminScans: ScansAdminService;
  adminMalicious: MaliciousAdminService;
  xrayMalicious: XrayMaliciousService;
  /** The organization's directory (Active Directory): connection, test, and a connector. */
  directory: DirectoryService;
  /** Which squad takes its members from which directory group, and the groups waiting for approval. */
  directoryLinks: DirectoryLinksService;
  /** Linked squads' members from their directory groups, and the squad-group rule: preview, run, every N hours. */
  directorySync: DirectorySyncService;
  attributeDefinitions: AttributeDefinitionsService;
  /**
   * The modules this server runs (modules/platform/index.ts), their switches, their own
   * services and the action plan they contribute to.
   */
  modules: ModuleRegistry;
}

export interface BuildContextOverrides {
  /** For tests: small archives, and less than the real list holds. */
  cveLimits?: Partial<CveLoadLimits>;
  versionLimits?: Partial<VersionLimits>;
  config?: Config;
  db?: Database;
  blobStore?: BlobStore;
  /** Substituted by the wiring tests so they never spawn a subprocess. */
  scanner?: VulnerabilityScanner;
  /** The module list. Tests pass their own to prove a module plugs in without central edits. */
  modules?: readonly PlatformModule[];
}

export function buildContext(logger: FastifyBaseLogger, overrides: BuildContextOverrides = {}): AppContext {
  const config = overrides.config ?? getConfig();
  // Config is threaded through rather than let `getDb()` reach for process.env,
  // so an injected config always decides which database is used.
  const db = overrides.db ?? getDb(config);
  const blobStore = overrides.blobStore ?? createBlobStore(config);

  // Registered in the order given by AUTH_PROVIDERS. Only `local` exists in this
  // phase; an LdapProvider would be constructed and registered here, and nothing
  // downstream would change.
  const providers = new AuthProviderRegistry();
  for (const name of config.AUTH_PROVIDERS) {
    switch (name) {
      case "local":
        providers.register(new LocalPasswordProvider(db));
        break;
      default:
        // Unreachable: config validation rejects unknown provider names.
        throw new Error(`unsupported auth provider "${name}"`);
    }
  }

  const sessions = new SessionService(db, config.SESSION_TTL_HOURS);

  /*
    Constructed before `auth`, which depends on it.

    Needs the pool and somewhere to log -- no settings, no audit service. Resolving whether
    sign-on is enabled stays with the route, which already holds `settings`, and keeping it out
    of here is what avoids a cycle: `settings` is built further down, after the read side.
  */
  const accessRequests = new AccessRequestService({ db, logger });

  /*
    Constructed before the auth plugin needs it, and taking only the pool and a logger. It
    deliberately holds no permission state: a token names a user, and the account is re-read on
    every request so that narrowing somebody's access takes effect on their tokens at once.
  */
  const apiTokens = new ApiTokenService({ db, logger });

  // Needs only the pool, and the sign-in path records the accounts it provisions through it.
  const audit = new AuditService({ db });
  const database = new DatabaseService({ db, config, audit });

  // Every sign-in attempt, for Admin > Users > Sign-ins.
  const signInLog = new SignInLogService({ db, logger });

  const auth = new AuthService({
    db,
    config,
    providers,
    sessions,
    accessRequests,
    signInLog,
    logger,
    audit,
    /*
      A thunk, because `settings` is built further down with the read side. It is only called
      on a sign-in, long after this function has returned.
    */
    provisioning: () => settings.oidcProvisioning(),
    // Built further down with the directory module's services; only called on a sign-in.
    directoryMembership: () => directorySync,
    // Built further down with the directory module; only called on a sign-in.
    directoryPassword: () => directoryPassword,
  });

  const ingestTokens = new IngestTokenService({ db, config });
  const ingestion = new IngestionService({ db, blobStore, logger });
  const sbomBackfill = new SbomBackfillService({ db, blobs: blobStore, logger });

  // Read side. Stateless query services over the same pool.
  //
  // Settings first: the projects list, the overview and the analytics report all
  // resolve the stale threshold through it, and resolving it independently would let them
  // disagree about which projects are stale.
  const settings = new SettingsService({ db, config });
  const projects = new ProjectInstancesService({ db, config, settings });
  const environments = new EnvironmentService({ db });
  /*
    The second access axis. Constructed beside `environments` and never after a service that
    reads estate data, because every one of those resolves both restrictions together.
  */
  const projectAccess = new ProjectAccessService({ db });
  const groups = new GroupsService({ db, settings });
  const scans = new ScansService({ db, blobStore });
  const components = new ComponentsService({ db });
  const packageSearch = new PackageSearchService({ db });
  const bulkSearch = new BulkSearchService({ db });
  const diff = new DiffService({ db });
  const dashboard = new DashboardService({ db, config, settings });
  // Composed onto the dashboard rather than duplicating its aggregates: the
  // report's ecosystem, platform and top-package sections must be the same
  // numbers the overview page shows, and sharing the query is the only way to
  // guarantee that as either one changes.
  // The estate's vulnerability aggregates, which the report composes in alongside the
  // inventory sections it owns itself.
  /*
    A thunk rather than a value: coverage is measured when an administrator tests the
    connection, so a value captured at construction would be whatever was true when the
    process started. Shared by every reader that must not report an unassessable base image
    as clean.
  */
  const uncoveredEcosystems = async (): Promise<string[]> => {
    // Only Xray running alone can leave ecosystems unassessed; the local scanners match all.
    const scanners = await settings.vulnScanners();
    if (!scanners.xray || scanners.grype || scanners.trivy || scanners.osv) return [];
    const coverage = (await settings.xraySettings()).coverage;
    /*
      Never measured is not the same as nothing uncovered, and defaulting to the empty
      list would make the two identical -- reporting a base image with no vulnerabilities
      on the strength of a probe that never ran. Selecting Xray requires a tested
      connection, so this is reachable mainly when the probe itself failed; the answer
      there is "we cannot vouch for these", not "they are clean".
    */
    if (!coverage) return ["deb", "rpm", "apk"];
    return coverage.uncovered;
  };
  // Built further down; asked only when a request needs it.
  const walk: WalkStored = (packages) => fixAdvisor.walkCached(packages);
  const vulnReport = new VulnReportService({ db, uncoveredEcosystems, walk });
  const inventory = new InventoryService({ db, settings, uncoveredEcosystems });
  const progress = new ProgressService({ db, walk });
  const analytics = new AnalyticsService({ db, config, settings, progress });

  const mailer = new Mailer({ logger, caDir: config.GRYPE_DB_CA_DIR || null });
  const managementReport = new ManagementReportService({ db, settings, walk });
  const reports = new ReportService({ db, blobStore, analytics, managementReport, settings, mailer, logger });
  const vulnHistory = new VulnHistoryService({ db, settings, logger });

  // Vulnerability scanning: built by its module (vulnerabilities/services.ts).
  const { scanner, vulnerabilities, packageRows, vulnDb, sweep, fixAdvisor, vulnWorker, xrayLane } = buildVulnerabilityServices({
    db,
    config,
    settings,
    logger,
    ...(overrides.scanner ? { scanner: overrides.scanner } : {}),
  });

  /*
    Constructed after `settings` because it resolves both feature toggles to decide whether an
    enriched export may claim the estate was assessed. It reads nothing else, so it does not
    need to wait on the vulnerability or malicious services themselves.
  */
  const exports = new ExportService({ db, settings });

  // Malicious-package detection: built by its module (malicious/services.ts).
  const { maliciousFeed, maliciousMatch, malicious, maliciousWorker, adminMalicious, xrayMalicious } =
    buildMaliciousServices({ db, config, settings, logger, mailer, audit });
  // Malware the scanners report moves to Malicious Packages after each sweep batch, and the
  // vulnerability figures are recounted when findings move in or out outside a sweep.
  sweep.setAfterBatch(() => maliciousWorker.afterSweepBatch());
  maliciousWorker.setFigureRefresh(() => sweep.refreshFigures());
  // A package on that list is never named as the place of a fix.
  maliciousWorker.setListChanged(async () => {
    if (!(await settings.fixSources()).otherPackages) return;
    await askForFixes(db);
    await sweep.workOutFixes();
  });

  const cveRecords = new CveRecordService({ db, settings, logger, url: config.CVE_RECORDS_URL, changed: () => sweep.workOutFixes(), ...(overrides.cveLimits ? { limits: overrides.cveLimits } : {}) });
  const packageVersions = new PackageVersionsService({ db, config, settings, logger, changed: () => sweep.workOutFixes(), ...(overrides.versionLimits ? { limits: overrides.versionLimits } : {}) });

  // The organization's directory: its module (directory/module.ts) switches and configures it.
  const directory = new DirectoryService({ db, config, audit });
  const directorySync = new DirectorySyncService({ db, audit, directory, sessions, logger });
  const directoryPassword = new DirectoryPasswordSignInService({ directory, logger });
  const directoryLinks = new DirectoryLinksService({ db, audit, directory, sync: directorySync });

  // Write side. (`audit` is built above, with the auth service that also writes to it.)
  const apiErrors = new ApiErrorService({ db });
  const adminUsers = new AdminUsersService({ db, sessions, audit, environments });
  // Keeps each project's squad and tribe attributes in step with the assignment tables,
  // from whichever side changes them.
  const teams = new TeamAttributes({ db });
  const adminProjects = new AdminProjectInstancesService({ db, audit, projects, teams });
  const adminGroups = new GroupsAdminService({ db, audit, groups });
  const squads = new SquadsService({ db, audit, teams, settings });
  const tribes = new TribesService({ db, audit, teams });
  const roles = new RolesService({ db, audit, adminUsers, squads });
  const adminScans = new ScansAdminService({ db, blobStore, audit });
  const attributeDefinitions = new AttributeDefinitionsService({ db, audit });

  // Automatic emails: read what each recipient may see through the same services as the pages.
  const emailRecipients = new RecipientResolver({ db, projectAccess, environments });
  const emailData = new EmailDataService({ db, settings, managementReport, reports, publicUrl: config.PUBLIC_URL, packageRows });
  const automaticEmailEngine = new AutomaticEmailEngine({
    db, settings, mailer, recipients: emailRecipients, environments, data: emailData, logger,
    checking: (type) => (type === "malicious_package" ? maliciousWorker.isChecking : sweep.isRunning),
  });
  const automaticEmails = new AutomaticEmailsService({
    db, audit, settings, mailer, recipients: emailRecipients, data: emailData, engine: automaticEmailEngine, publicUrl: config.PUBLIC_URL,
  });

  const ctx: AppContext = {
    config,
    db,
    logger,
    blobStore,
    providers,
    sessions,
    auth,
    accessRequests,
    signInLog,
    directoryPassword,
    apiTokens,
    ingestTokens,
    ingestion,
    sbomBackfill,
    projects,
    groups,
    environments,
    projectAccess,
    scans,
    components,
    packageSearch,
    bulkSearch,
    diff,
    dashboard,
    analytics,
    inventory,
    vulnReport,
    settings,
    reports,
    mailer,
    automaticEmails,
    automaticEmailEngine,
    vulnHistory,
    managementReport,
    scanner,
    vulnerabilities,
    vulnDb,
    sweep,
    fixAdvisor,
    packageRows,
    vulnWorker,
    xrayLane,
    cveRecords,
    packageVersions,
    maliciousFeed,
    maliciousMatch,
    malicious,
    maliciousWorker,
    exports,
    audit,
    database,
    apiErrors,
    adminUsers,
    adminProjects,
    adminGroups,
    squads,
    tribes,
    roles,
    adminScans,
    adminMalicious,
    xrayMalicious,
    directory,
    directoryLinks,
    directorySync,
    attributeDefinitions,
    modules: new ModuleRegistry(overrides.modules ?? PLATFORM_MODULES),
  };
  // After the core graph exists, so a module's services can depend on any of it.
  ctx.modules.buildServices(ctx);
  return ctx;
}
