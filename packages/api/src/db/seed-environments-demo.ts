import { sql } from "drizzle-orm";
import { getConfig } from "../config.js";
import { rowsOf, type Row } from "../lib/rows.js";
import { hashPassword } from "../modules/auth/password.js";
import { IngestionService } from "../modules/ingestion/ingestion.service.js";
import { TeamAttributes } from "../modules/squads/team-attributes.js";
import { EnvironmentService, UNRESTRICTED_READ } from "../modules/environments/environment.service.js";
import { createBlobStore } from "../services/blob-store/index.js";
import { closeDb, getDb } from "./client.js";

/**
 * Demo data for the multi-environment views: three estates, one set of projects deployed
 * across them at different points of promotion.
 *
 * Opt-in (`npm run db:seed:environments`) and refused under NODE_ENV=production. Builds go
 * through the real IngestionService, so projects are created exactly as a pipeline would
 * create them. A build promoted from one stage to the next is the same commit and image in
 * both, which is what the overview compares.
 *
 * Vulnerability counts are written straight into the per-scan summaries rather than produced
 * by a scanner, so the screens have figures without Grype. They are dummy numbers.
 */

const PASSWORD = "Demo-Password-2026!";

interface Pkg {
  name: string;
  version: string;
  ecosystem: string;
  namespace?: string;
}

const BASE: Pkg[] = [
  { name: "express", version: "4.19.2", ecosystem: "npm" },
  { name: "lodash", version: "4.17.21", ecosystem: "npm" },
  { name: "jackson-databind", version: "2.17.2", ecosystem: "maven", namespace: "com.fasterxml.jackson.core" },
  { name: "requests", version: "2.32.3", ecosystem: "pypi" },
  { name: "openssl", version: "3.0.14-1~deb12u2", ecosystem: "deb", namespace: "debian" },
];

/** One deployment: which version runs there, how long ago it was built, and its findings. */
interface Deploy {
  version: string;
  daysAgo: number;
  /** critical, high, medium, low */
  vulns: [number, number, number, number];
}

interface DemoProject {
  name: string;
  squad: string;
  /** The project's status, in every environment: projects are platform-wide. */
  status?: "active" | "inactive" | "pending_confirmation";
  /** Keyed by environment key. Absent means not deployed there. */
  deploys: Partial<Record<EnvKey, Deploy>>;
}

type EnvKey = "test" | "preprod" | "prod";

const ENVIRONMENTS: Array<{ key: EnvKey; name: string; stageOrder: number; isProduction: boolean; description: string }> = [
  { key: "test", name: "test", stageOrder: 10, isProduction: false, description: "Integration testing" },
  { key: "preprod", name: "preprod", stageOrder: 20, isProduction: false, description: "Release candidates" },
  // The default estate the migrations create; renamed here only if it does not exist.
  { key: "prod", name: "Production", stageOrder: 30, isProduction: true, description: "Live" },
];

const PROJECTS: DemoProject[] = [
  {
    // Released to preprod, waiting for production.
    name: "payments-api",
    squad: "Payments",
    deploys: {
      test: { version: "1.8.0", daysAgo: 1, vulns: [0, 2, 5, 3] },
      preprod: { version: "1.8.0", daysAgo: 1, vulns: [0, 2, 5, 3] },
      prod: { version: "1.7.2", daysAgo: 9, vulns: [1, 4, 6, 3] },
    },
  },
  {
    // The same build everywhere: fully promoted.
    name: "payments-worker",
    squad: "Payments",
    deploys: {
      test: { version: "2.3.1", daysAgo: 6, vulns: [0, 1, 2, 1] },
      preprod: { version: "2.3.1", daysAgo: 5, vulns: [0, 1, 2, 1] },
      prod: { version: "2.3.1", daysAgo: 4, vulns: [0, 1, 2, 1] },
    },
  },
  {
    // A new build in test; preprod and production agree with each other.
    name: "checkout-web",
    squad: "Storefront",
    deploys: {
      test: { version: "3.1.0", daysAgo: 0, vulns: [0, 0, 3, 4] },
      preprod: { version: "3.0.4", daysAgo: 12, vulns: [2, 3, 4, 4] },
      prod: { version: "3.0.4", daysAgo: 11, vulns: [2, 3, 4, 4] },
    },
  },
  {
    // Brand new: only in test so far.
    name: "catalogue-service",
    squad: "Storefront",
    deploys: {
      test: { version: "0.2.0", daysAgo: 2, vulns: [0, 1, 1, 0] },
    },
  },
  {
    // Production has not been rebuilt in a long time and is stale.
    name: "identity-provider",
    squad: "Platform",
    deploys: {
      test: { version: "5.0.0", daysAgo: 3, vulns: [0, 1, 2, 2] },
      preprod: { version: "4.9.3", daysAgo: 20, vulns: [1, 2, 3, 2] },
      prod: { version: "4.9.3", daysAgo: 45, vulns: [3, 5, 3, 2] },
    },
  },
  {
    // Production runs something that never went through preprod.
    name: "notification-relay",
    squad: "Platform",
    deploys: {
      test: { version: "1.4.0", daysAgo: 8, vulns: [0, 0, 1, 1] },
      preprod: { version: "1.4.0", daysAgo: 8, vulns: [0, 0, 1, 1] },
      prod: { version: "1.2.7-hotfix", daysAgo: 74, vulns: [1, 2, 2, 5] },
    },
  },
  {
    // In test and preprod, not released yet, and not confirmed by an administrator.
    name: "risk-scoring-svc",
    squad: "Data",
    status: "pending_confirmation",
    deploys: {
      test: { version: "0.9.0", daysAgo: 1, vulns: [0, 2, 2, 1] },
      preprod: { version: "0.8.5", daysAgo: 7, vulns: [0, 3, 2, 1] },
    },
  },
  {
    // Only production, and retired.
    name: "legacy-reporting",
    squad: "Data",
    status: "inactive",
    deploys: {
      prod: { version: "2019.4", daysAgo: 190, vulns: [4, 9, 12, 7] },
    },
  },
];

const SQUADS = [
  { name: "Payments", tribe: "Commerce" },
  { name: "Storefront", tribe: "Commerce" },
  { name: "Platform", tribe: "Core" },
  { name: "Data", tribe: "Core" },
];

const USERS: Array<{ email: string; role: "admin" | "user"; restricted: boolean; squad?: string; lead?: boolean; tribeManager?: string }> = [
  { email: "admin@demo.local", role: "admin", restricted: false },
  // A developer on one squad: sees only the squad's projects, in every environment.
  { email: "dev.payments@demo.local", role: "user", restricted: true, squad: "Payments" },
  // A squad lead.
  { email: "lead.storefront@demo.local", role: "user", restricted: true, squad: "Storefront", lead: true },
  // A tribe manager over two squads.
  { email: "manager.commerce@demo.local", role: "user", restricted: true, tribeManager: "Commerce" },
  // Restriction off: every project in every environment.
  { email: "viewer@demo.local", role: "user", restricted: false },
];

/** Deterministic per project and version, so a promoted build has the same identity everywhere. */
function shaFor(project: string, version: string): string {
  let h = 2166136261;
  const out: string[] = [];
  const text = `${project}@${version}`;
  for (let round = 0; round < 5; round++) {
    for (const ch of text + round) {
      h ^= ch.charCodeAt(0);
      h = Math.imul(h, 16777619) >>> 0;
    }
    out.push(h.toString(16).padStart(8, "0"));
  }
  return out.join("").slice(0, 40);
}

function purl(p: Pkg): string {
  const ns = p.namespace ? `${p.namespace}/` : "";
  return `pkg:${p.ecosystem}/${ns}${p.name}@${encodeURIComponent(p.version)}`;
}

function sbomFor(image: string, packages: Pkg[]): Buffer {
  return Buffer.from(
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: { components: [{ type: "application", name: "syft", version: "1.18.1" }] },
        component: { type: "container", name: image, version: "latest" },
      },
      components: packages.map((p) => ({
        "bom-ref": purl(p),
        type: "library",
        name: p.name,
        version: p.version,
        purl: purl(p),
      })),
    }),
  );
}

function packagesFor(project: string, version: string): Pkg[] {
  // Version-specific packages, so builds of different versions genuinely differ: the
  // application's own code, and a runtime-image library whose patch level follows the build.
  return [
    ...BASE,
    { name: `${project}-core`, version, ecosystem: "npm" },
    { name: "libssl3", version: runtimeLibVersion(project, version), ecosystem: "deb", namespace: "debian" },
  ];
}

/** Unique per project and build, so no two projects share the component (and its findings). */
function runtimeLibVersion(project: string, version: string): string {
  return `3.0.${parseInt(shaFor(project, version).slice(0, 6), 16) % 100000}-1~deb12u1`;
}

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

/**
 * The demo findings' identities. Stable per project, side and severity: a build with N findings
 * of a severity carries the first N. So an older build carries every CVE its successor has
 * fixed, which is what "fixed in test, not yet promoted" needs to show.
 */
function demoCve(projectIndex: number, side: "app" | "os", severity: number, i: number): string {
  return `CVE-2026-${20000 + projectIndex * 100 + (side === "os" ? 50 : 0) + severity * 12 + i}`;
}

async function main(): Promise<void> {
  const config = getConfig();
  if (config.isProduction) throw new Error("refusing to seed demo data with NODE_ENV=production");

  const db = getDb();
  const blobStore = createBlobStore(config);
  await blobStore.verify();
  const ingestion = new IngestionService({
    db,
    blobStore,
    logger: { info: () => undefined, warn: (o: unknown, m?: string) => console.warn("[warn]", m ?? "", o) },
  });
  const environments = new EnvironmentService({ db });

  // --- environments --------------------------------------------------------
  const envIds = new Map<EnvKey, string>();
  for (const env of ENVIRONMENTS) {
    const existing = rowsOf(
      await db.execute<Row<{ id: string }>>(sql`SELECT id FROM environment WHERE lower(name) = lower(${env.name})`),
    )[0];
    const id = existing
      ? existing.id
      : (
          await environments.create({
            name: env.name,
            description: env.description,
            stageOrder: env.stageOrder,
            isProduction: env.isProduction,
          })
        ).id;
    await db.execute(sql`
      UPDATE environment SET stage_order = ${env.stageOrder}, is_production = ${env.isProduction},
             description = coalesce(description, ${env.description}), updated_at = now()
       WHERE id = ${id}::uuid
    `);
    envIds.set(env.key, id);
  }
  console.log(`[seed:environments] environments: ${ENVIRONMENTS.map((e) => e.name).join(", ")}`);

  // --- builds ----------------------------------------------------------------
  for (const [projectIndex, project] of PROJECTS.entries()) {
    for (const env of ENVIRONMENTS) {
      const deploy = project.deploys[env.key];
      if (!deploy) continue;
      const scope = await environments.resolve(envIds.get(env.key)!, UNRESTRICTED_READ);
      const image = `registry.example.com/${project.name}:${deploy.version}`;

      // One older build before the current one, so each instance has a little history.
      const history: Array<{ version: string; daysAgo: number }> = [
        { version: `${deploy.version}-rc0`, daysAgo: deploy.daysAgo + 14 },
        { version: deploy.version, daysAgo: deploy.daysAgo },
      ];
      let scanId = "";
      for (const [i, build] of history.entries()) {
        const result = await ingestion.ingest({
          scope,
          fields: {
            app_name: project.name,
            commit_sha: shaFor(project.name, build.version),
            build_number: String(100 + i),
            pipeline_id: String(5000 + i),
            image_ref: `registry.example.com/${project.name}:${build.version}`,
            branch: env.key === "test" ? "develop" : "main",
          },
          rawSbom: sbomFor(image, packagesFor(project.name, build.version)),
          tokenName: "environments-demo-seed",
        });
        scanId = result.scanId;
        const age = sql.raw(`interval '${build.daysAgo} days'`);
        await db.execute(sql`UPDATE scan SET created_at = now() - ${age} WHERE id = ${scanId}::uuid`);
        await db.execute(sql`UPDATE scan_component SET created_at = now() - ${age} WHERE scan_id = ${scanId}::uuid`);
      }

      // Roughly a third of each severity in the runtime image, the rest in the application.
      const [tc, th, tm, tl] = deploy.vulns;
      const [oc, oh, om, ol] = [tc, th, tm, tl].map((n) => Math.floor(n / 3)) as [number, number, number, number];
      const [c, h, m, l] = [tc - oc, th - oh, tm - om, tl - ol];
      // Real finding rows behind the counts, on the build's own versioned packages.
      for (const [side, perSeverity, pkg] of [
        ["app", [c, h, m, l], `${project.name}-core`],
        ["os", [oc, oh, om, ol], "libssl3"],
      ] as const) {
        for (const [si, n] of perSeverity.entries()) {
          for (let i = 0; i < n; i++) {
            const id = demoCve(projectIndex, side, si, i);
            const severity = SEVERITIES[si]!;
            await db.execute(sql`
              INSERT INTO vulnerability (id, severity, summary)
              VALUES (${id}, ${severity}, ${`Demo ${severity} finding in ${side === "app" ? `${project.name}-core` : "libssl3"}`})
              ON CONFLICT (id) DO NOTHING
            `);
            await db.execute(sql`
              INSERT INTO component_vulnerability (component_id, vulnerability_id, severity, fix_state, found_by)
              SELECT sc.component_id, ${id}, ${severity}, 'unknown', ARRAY['demo']
                FROM scan_component sc JOIN component c ON c.id = sc.component_id
               WHERE sc.scan_id = ${scanId}::uuid AND c.name = ${pkg}
              ON CONFLICT DO NOTHING
            `);
          }
        }
      }
      const counts = JSON.stringify({
        app: { critical: c, high: h, medium: m, low: l, negligible: 0, unknown: 0 },
        os: { critical: oc, high: oh, medium: om, low: ol, negligible: 0, unknown: 0 },
      });
      await db.execute(sql`
        INSERT INTO scan_vuln_summary (scan_id, instance_id, app_findings, app_critical, app_high, counts)
        SELECT ${scanId}::uuid, s.instance_id, ${c + h + m + l}, ${c}, ${h}, ${counts}::jsonb
          FROM scan s WHERE s.id = ${scanId}::uuid
        ON CONFLICT (scan_id) DO UPDATE SET counts = excluded.counts, app_findings = excluded.app_findings,
          app_critical = excluded.app_critical, app_high = excluded.app_high
      `);
      await db.execute(sql`
        UPDATE project_instance
           SET status = ${project.status ?? "active"}
         WHERE project_id = (SELECT i.project_id FROM scan s JOIN project_instance i ON i.id = s.instance_id
                              WHERE s.id = ${scanId}::uuid)
      `);
      await db.execute(sql`
        UPDATE project_instance a
           SET last_scan_at = (SELECT max(created_at) FROM scan WHERE instance_id = a.id),
               latest_scan_id = (SELECT id FROM scan WHERE instance_id = a.id ORDER BY created_at DESC, id DESC LIMIT 1),
               created_at = (SELECT min(created_at) FROM scan WHERE instance_id = a.id),
               updated_at = now()
         WHERE a.id = (SELECT instance_id FROM scan WHERE id = ${scanId}::uuid)
      `);
    }
    const where = Object.keys(project.deploys).join(", ");
    console.log(`[seed:environments]   ${project.name.padEnd(20)} ${where}`);
  }

  // --- business attributes, for the overview's attribute filter -----------------
  const DEMO_ATTRIBUTES: Record<string, { owner: string; severity: string }> = {
    "payments-api": { owner: "Bob Jones", severity: "critical" },
    "payments-worker": { owner: "Bob Jones", severity: "high" },
    "checkout-web": { owner: "Giorgi Kapanadze", severity: "critical" },
    "catalogue-service": { owner: "Giorgi Kapanadze", severity: "medium" },
    "identity-provider": { owner: "Ana Lomidze", severity: "critical" },
    "notification-relay": { owner: "Ana Lomidze", severity: "low" },
    "risk-scoring-svc": { owner: "Luka Javakhishvili", severity: "high" },
    "legacy-reporting": { owner: "Luka Javakhishvili", severity: "low" },
  };
  for (const [name, attrs] of Object.entries(DEMO_ATTRIBUTES)) {
    await db.execute(sql`
      UPDATE project_instance SET attributes = attributes || ${JSON.stringify(attrs)}::jsonb WHERE lower(name) = lower(${name})
    `);
  }

  // --- squads, tribes, groups -----------------------------------------------
  const squadIds = new Map<string, string>();
  const tribeIds = new Map<string, string>();
  for (const s of SQUADS) {
    for (const [table, name, map] of [
      ["tribe", s.tribe, tribeIds],
      ["squad", s.name, squadIds],
    ] as const) {
      if (map.has(name)) continue;
      const found = rowsOf(
        await db.execute<Row<{ id: string }>>(sql`SELECT id FROM ${sql.raw(table)} WHERE lower(name) = lower(${name})`),
      )[0];
      const id =
        found?.id ??
        rowsOf(
          await db.execute<Row<{ id: string }>>(sql`INSERT INTO ${sql.raw(table)} (name) VALUES (${name}) RETURNING id`),
        )[0]!.id;
      map.set(name, id);
    }
    await db.execute(sql`INSERT INTO squad_tribe (squad_id, tribe_id)
      VALUES (${squadIds.get(s.name)!}::uuid, ${tribeIds.get(s.tribe)!}::uuid) ON CONFLICT DO NOTHING`);
  }
  for (const project of PROJECTS) {
    await db.execute(sql`
      INSERT INTO squad_project (squad_id, project_id)
      SELECT ${squadIds.get(project.squad)!}::uuid, id FROM project WHERE lower(name) = lower(${project.name})
      ON CONFLICT DO NOTHING
    `);
  }
  // The Squad and Tribe attributes mirror the grants, as when an administrator sets them.
  const allApps = rowsOf(await db.execute<Row<{ id: string }>>(sql`SELECT id FROM project_instance`)).map((r) => r.id);
  await new TeamAttributes({ db }).refresh(allApps);

  const group = rowsOf(
    await db.execute<Row<{ id: string }>>(sql`
      INSERT INTO project_group (name, description) VALUES ('Public facing', 'Reachable from the internet')
      ON CONFLICT DO NOTHING RETURNING id
    `),
  )[0];
  if (group) {
    await db.execute(sql`
      INSERT INTO project_group_member (group_id, project_id)
      SELECT ${group.id}::uuid, id FROM project WHERE lower(name) IN ('checkout-web', 'payments-api', 'identity-provider')
      ON CONFLICT DO NOTHING
    `);
  }

  // --- accounts ----------------------------------------------------------------
  const hash = await hashPassword(PASSWORD);
  for (const u of USERS) {
    const found = rowsOf(
      await db.execute<Row<{ id: string }>>(sql`SELECT id FROM "user" WHERE lower(email) = lower(${u.email})`),
    )[0];
    const id =
      found?.id ??
      rowsOf(
        await db.execute<Row<{ id: string }>>(sql`
          INSERT INTO "user" (email, password_hash, role, auth_provider, is_active, must_change_password,
                              project_access_restricted)
          VALUES (${u.email}, ${hash}, ${u.role}, 'local', TRUE, FALSE, ${u.restricted})
          RETURNING id
        `),
      )[0]!.id;
    if (u.squad) {
      await db.execute(sql`INSERT INTO squad_member (squad_id, user_id, is_lead)
        VALUES (${squadIds.get(u.squad)!}::uuid, ${id}::uuid, ${u.lead ?? false}) ON CONFLICT DO NOTHING`);
    }
    if (u.tribeManager) {
      await db.execute(sql`INSERT INTO tribe_manager (tribe_id, user_id)
        VALUES (${tribeIds.get(u.tribeManager)!}::uuid, ${id}::uuid) ON CONFLICT DO NOTHING`);
    }
  }

  // Figures need scanning switched on to be shown.
  await db.execute(sql`
    INSERT INTO setting (key, value) VALUES ('vuln.enabled', 'true'::jsonb)
    ON CONFLICT (key) DO UPDATE SET value = excluded.value
  `);

  console.log("");
  console.log(`[seed:environments] accounts (password ${PASSWORD}):`);
  for (const u of USERS) console.log(`  - ${u.email}`);
  console.log("[seed:environments] done");
}

main()
  .then(() => closeDb())
  .then(() => process.exit(0))
  .catch(async (err: unknown) => {
    console.error("[seed:environments] failed:", err);
    await closeDb().catch(() => undefined);
    process.exit(1);
  });
