import { sql } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { CompositeScanner, type ScannerMember } from "../../services/scanner/composite.js";
import { LocalGate } from "../../services/scanner/local-gate.js";
import { GrypeScanner } from "../../services/scanner/grype.js";
import type { VulnerabilityScanner } from "../../services/scanner/index.js";
import { linkNames } from "../../services/scanner/merge.js";
import { OsvScanner, OSV_DB_SOURCE } from "../../services/scanner/osv.js";
import { UnavailableScanner } from "../../services/scanner/provider-scanner.js";
import { TrivyScanner } from "../../services/scanner/trivy.js";
import { XrayScanner } from "../../services/scanner/xray.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import { advisoryStore } from "./fix-answers.js";
import { storedLists } from "../package-versions/stored-lists.js";
import { FixAdvisorService } from "./fix-advisor.js";
import { PackageRowsService } from "./package-rows.service.js";
import { checkAllRecommendations } from "./recommend.js";
import { scanResultStore } from "./scan-results.js";
import { SweepService } from "./sweep.service.js";
import { VulnDbService } from "./vuln-db.service.js";
import { VulnWorker } from "./vuln-worker.js";
import { XrayLane } from "./xray-lane.js";
import { VulnerabilityService } from "./vulnerability.service.js";

/**
 * The vulnerability module's services, built here rather than in context.ts so the module's
 * wiring lives with the module. context.ts calls this once and keeps the results on the context
 * under the same names as before.
 */
export function buildVulnerabilityServices(deps: {
  db: Database;
  config: Config;
  settings: SettingsService;
  logger: FastifyBaseLogger;
  /** Substituted by the wiring tests so they never spawn a subprocess. */
  scanner?: VulnerabilityScanner;
  /** Runs the clocks faster; for the timing test. */
  speedup?: number;
}) {
  const { db, config, settings, logger } = deps;
  const overrides = { scanner: deps.scanner };

  // Vulnerability scanning. The scanner is a port so the wiring tests can supply a
  // fake and never spawn grype.
  /*
    Resolved per call rather than constructed once. The provider is a runtime setting now, so
    a scanner chosen at boot would keep talking to the database it was born with until
    somebody restarted the process -- and nothing on the admin panel would say so.

    Constructed after `settings`, which it reads on every resolve.
  */
  const gate = new LocalGate();
  const swap = <T>(work: () => Promise<T>) => gate.swap(work);
  const grypeScanner = new GrypeScanner(config, swap);
  const caCert = () => grypeScanner.caCertificate();
  const trivyScanner = new TrivyScanner(config, { caCert, swap });
  const osvScanner = new OsvScanner(config, {
    caCert,
    swap,
    /*
      One package per purl type and distribution: osv-scanner downloads a database for every
      ecosystem a scan touches, so this is the smallest scan that fetches all of them.
    */
    representativePackages: async () => {
      const rows = await db.execute<
        Row<{ id: number | string; name: string; version: string | null; purl: string; ecosystem: string }>
      >(sql`
        SELECT DISTINCT ON (split_part(substr(c.purl, 5), '/', 1), coalesce(substring(c.purl from 'distro=([^&#]+)'), ''))
               c.id, c.name, c.version, c.purl, c.ecosystem
        FROM component c
        WHERE c.purl LIKE 'pkg:%'
        ORDER BY split_part(substr(c.purl, 5), '/', 1), coalesce(substring(c.purl from 'distro=([^&#]+)'), ''), c.id
      `);
      return rowsOf(rows).map((r) => ({
        componentId: Number(r.id),
        name: r.name,
        version: r.version,
        purl: r.purl,
        ecosystem: r.ecosystem,
      }));
    },
  });
  const scanner: VulnerabilityScanner =
    overrides.scanner ??
    new CompositeScanner({
      logger,
      gate,
      settings: () => settings.vulnScanners(),
      watermarkStore: {
        read: () => settings.readVulnWatermark(),
        write: (value) => settings.writeVulnWatermark(value),
      },
      results: scanResultStore(db),
      advisories: advisoryStore(db),
      members: async () => {
        const enabled = await settings.vulnScanners();
        const members: ScannerMember[] = [];
        if (enabled.grype) members.push({ name: "grype", scanner: grypeScanner });
        if (enabled.trivy) members.push({ name: "trivy", scanner: trivyScanner });
        if (enabled.osv) members.push({ name: "osv", scanner: osvScanner });
        if (enabled.xray) {
          const credentials = await settings.xrayCredentials();
          members.push({
            name: "xray",
            scanner: credentials
              ? new XrayScanner(credentials, {
                  logger,
                  assessmentEpoch: await settings.xrayAssessmentEpoch(),
                  caDir: config.GRYPE_DB_CA_DIR || null,
                  parallel: await settings.xrayParallelRequests(),
                })
              : new UnavailableScanner(
                  config.SECRETS_KEY
                    ? "JFrog Xray is switched on but no connection is configured, or the stored API token could not be decrypted. Re-enter it in Administration."
                    : "JFrog Xray is switched on but SECRETS_KEY is not set on this deployment, so the stored API token cannot be read.",
                  "settings",
                ),
          });
        }
        return members;
      },
      knownAdvisories: async (names) => {
        const known = new Map<string, string>();
        if (names.length === 0) return known;
        const rows = await db.execute<Row<{ id: string; aliases: string[] | null }>>(sql`
          SELECT id, aliases FROM vulnerability
          WHERE id = ANY(${sql.param(names)}::text[]) OR aliases && ${sql.param(names)}::text[]
        `);
        const wanted = new Set(names.map((n) => n.toUpperCase()));
        // Ids first, so a name that is itself a stored advisory maps to that advisory rather
        // than to another one that happens to list it as an alias.
        for (const row of rowsOf(rows)) known.set(row.id.toUpperCase(), row.id);
        for (const row of rowsOf(rows)) {
          // A row naming several CVEs does not stand for any of them but its own id.
          for (const alias of linkNames(row.id, row.aliases ?? [])) {
            const key = alias.toUpperCase();
            if (wanted.has(key) && !known.has(key)) known.set(key, row.id);
          }
        }
        return known;
      },
      acceptedAdvisories: async (ids) => {
        if (ids.length === 0) return new Set();
        const rows = await db.execute<Row<{ id: string }>>(sql`
          SELECT DISTINCT vulnerability_id AS id FROM vulnerability_suppression
          WHERE vulnerability_id = ANY(${sql.param(ids)}::text[]) AND (expires_at IS NULL OR expires_at > now())
        `);
        return new Set(rowsOf(rows).map((r) => r.id.toUpperCase()));
      },
      installed: async (componentIds) => {
        if (componentIds.length === 0) return new Map();
        const rows = await db.execute<Row<{ id: string | number; version: string | null; purl: string | null }>>(sql`
          SELECT id, version, purl FROM component WHERE id = ANY(${sql.param(componentIds)}::bigint[])
        `);
        return new Map(rowsOf(rows).map((r) => [Number(r.id), { version: r.version, purl: r.purl }]));
      },
      updateSources: {
        grype: async () => config.GRYPE_DB_UPDATE_URL,
        trivy: async () => config.TRIVY_DB_REPOSITORY,
        osv: async () => OSV_DB_SOURCE,
        xray: async () => (await settings.xraySettings()).connection?.baseUrl ?? null,
      },
    });
  const vulnerabilities = new VulnerabilityService({ db, xrayOn: async () => (await settings.vulnScanners()).xray, packageRows: () => packageRows, walk: (p) => fixAdvisor.walkCached(p) });
  const packageRows = new PackageRowsService({ db, fixAdvisor: () => fixAdvisor });
  const vulnDb = new VulnDbService({ db, config, scanner, settings });
  const sweep = new SweepService({
    db,
    config,
    scanner,
    settings,
    logger,
    ...(deps.speedup ? { batchTargetMs: 120_000 / deps.speedup } : {}),
  });
  const xrayLane = new XrayLane({ db, scanner, settings, sweep, logger, ...(deps.speedup ? { speedup: deps.speedup } : {}) });
  const vulnWorker = new VulnWorker({
    settings,
    vulnDb,
    sweep,
    xrayLane,
    checkRecommendations: () => checkAllRecommendations(db, (p) => fixAdvisor.walkMany(p), packageRows),
    logger,
  });
  const fixAdvisor = new FixAdvisorService({
    db,
    scanner,
    // The cached answers are only good for the scanner set that gave them.
    provider: async () => {
      const s = await settings.vulnScanners();
      return (["grype", "trivy", "osv", "xray"] as const).filter((n) => s[n]).join("+");
    },
    dbUpdating: (): boolean => vulnDb.updating,
    logger,
    packageRows: () => packageRows,
    lists: (purls) => storedLists(db, settings, purls),
  });

  return { scanner, vulnerabilities, packageRows, vulnDb, sweep, fixAdvisor, vulnWorker, xrayLane };
}
