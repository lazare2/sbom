import { randomBytes } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import type { FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { AutomaticEmail, EmailTemplateList, SaveAutomaticEmail } from "@sbom/shared";
import { buildApp } from "../../src/app.js";
import { loadConfig } from "../../src/config.js";
import type { Database } from "../../src/db/client.js";
import * as schema from "../../src/db/schema.js";
import type { MailMessage } from "../../src/modules/reports/mailer.js";
import { fillNotificationEmail } from "../../src/modules/directory/sync.service.js";

/**
 * Automatic emails against a real database: who gets what, once, and what the migration carries over.
 *
 * Needs TEST_DATABASE_URL, a PostgreSQL server where databases may be created. Every run makes its own
 * databases and drops them again; the one named in the address is only used to connect. No mail is sent:
 * the mailer is replaced.
 */
const SERVER = process.env.TEST_DATABASE_URL;
const migrations = fileURLToPath(new URL("../../drizzle", import.meta.url));
const created: string[] = [];

async function admin(statement: string): Promise<void> {
  const client = new pg.Client({ connectionString: SERVER });
  await client.connect();
  try {
    await client.query(statement);
  } finally {
    await client.end();
  }
}

async function newDatabase(): Promise<{ url: string; pool: pg.Pool; db: Database }> {
  const name = `sbom_test_${randomBytes(6).toString("hex")}`;
  await admin(`CREATE DATABASE ${name}`);
  created.push(name);
  const url = new URL(SERVER!);
  url.pathname = `/${name}`;
  const pool = new pg.Pool({ connectionString: url.toString(), max: 10 });
  return { url: url.toString(), pool, db: drizzle(pool, { schema }) };
}

// Monday 21 December 2026, 08:30 in Berlin.
const MONDAY = new Date("2026-12-21T07:30:00Z");
const minutes = (from: Date, n: number) => new Date(from.getTime() + n * 60_000);

describe.skipIf(!SERVER)("automatic emails", () => {
  let app: FastifyInstance;
  let db: Database;
  let pool: pg.Pool;
  let send: ReturnType<typeof vi.fn>;
  let cookie: Record<string, string>;
  const id: Record<string, string> = {};
  const templates: Record<string, string> = {};

  const one = async (query: ReturnType<typeof sql>): Promise<any> => (await db.execute(query)).rows[0];
  const all = async (query: ReturnType<typeof sql>): Promise<any[]> => (await db.execute(query)).rows;
  const add = async (key: string, query: ReturnType<typeof sql>) => (id[key] = String((await one(query)).id));
  const call = (method: "GET" | "POST" | "PUT" | "DELETE", url: string, payload?: object, as = cookie) =>
    app.inject({ method, url: `/api/v1/admin/automatic-emails${url}`, cookies: as, ...(payload ? { payload } : {}) });
  const tick = (now: Date) => app.ctx.automaticEmailEngine.tick(now);
  const sent = (): MailMessage[] => send.mock.calls.map((c) => c[1] as MailMessage);
  const to = (address: string) => sent().filter((m) => m.to.includes(address));
  const results = (email: string) =>
    all(sql`SELECT recipient_name AS name, status, reason, attempts FROM automatic_email_message WHERE automatic_email_id = ${email}::uuid AND period_key <> 'baseline' ORDER BY created_at, recipient_name`);

  const user = (key: string, over: { email?: string | null; restricted?: boolean; active?: boolean; optOut?: boolean; role?: string } = {}) =>
    add(key, sql`
      INSERT INTO "user" (email, first_name, role, is_active, project_access_restricted, notification_email, daily_summary_opt_out)
      VALUES (${`${key}-login@example.com`}, ${key}, ${over.role ?? "user"}, ${over.active ?? true}, ${over.restricted ?? true},
              ${over.email === undefined ? `${key}@example.com` : over.email}, ${over.optOut ?? false}) RETURNING id`);
  const grant = (who: string, project: string) =>
    db.execute(sql`INSERT INTO user_project (user_id, project_id) VALUES (${id[who]}::uuid, ${id[project]}::uuid)`);

  /** A project in an environment, with its build, one finding open and one that appeared on `introduced`. */
  async function deploy(project: string, environment: string, introduced: string, critical: number): Promise<void> {
    const key = `${project}@${environment}`;
    await add(key, sql`INSERT INTO project_instance (name, environment_id, project_id) VALUES (${project}, ${id[environment]}::uuid, ${id[project]}::uuid) RETURNING id`);
    const scan = await one(sql`INSERT INTO scan (instance_id, sbom_blob_key, sbom_sha256) VALUES (${id[key]}::uuid, ${key}, ${key}) RETURNING id`);
    await db.execute(sql`UPDATE project_instance SET latest_scan_id = ${scan.id}::uuid WHERE id = ${id[key]}::uuid`);
    id[`scan:${key}`] = scan.id;
    await db.execute(sql`
      INSERT INTO vuln_finding_span (environment_id, instance_id, vulnerability_id, package_ecosystem, package_name, severity, opened_on)
      SELECT ${id[environment]}::uuid, ${id[key]}::uuid, 'CVE-0000-' || n, 'npm', 'pkg-' || n, 'critical',
             CASE WHEN n = 1 THEN ${introduced}::date ELSE '2026-10-05'::date END
      FROM generate_series(1, ${critical}::int) n`);
    await db.execute(sql`
      INSERT INTO vuln_snapshot_day (snapshot_on, environment_id, instance_id, project_name, status, critical, db_built_at)
      SELECT d::date, ${id[environment]}::uuid, ${id[key]}::uuid, ${project}, 'active', ${critical}, d
      FROM generate_series('2026-10-31'::date, '2026-12-21'::date, '1 day') d`);
  }

  async function putInBuild(key: string, component: string): Promise<void> {
    await db.execute(sql`INSERT INTO scan_component (scan_id, component_id, instance_id) VALUES (${id[`scan:${key}`]}::uuid, ${id[component]}::bigint, ${id[key]}::uuid)`);
  }

  async function malicious(report: string, name: string): Promise<void> {
    await add(name, sql`INSERT INTO component (identity_hash, name, version, ecosystem) VALUES (${name}, ${name}, '9.9.9', 'npm') RETURNING id`);
    await db.execute(sql`INSERT INTO malicious_package (id, ecosystem, package_name, normalized_name, match_mode, summary) VALUES (${report}, 'npm', ${name}, ${name}, 'exact', 'Steals variables')`);
    await db.execute(sql`INSERT INTO component_malicious (component_id, malicious_package_id, match_mode) VALUES (${id[name]}::bigint, ${report}, 'exact')`);
  }

  /** Saved through the API, and counted as switched on since November. */
  async function create(template: string, over: Partial<SaveAutomaticEmail> & { recipients: object }): Promise<string> {
    const res = await call("POST", "", { name: `Test ${randomBytes(4).toString("hex")}`, templateId: templates[template], environmentId: id.production, sendTime: "08:00", weekdaysOnly: true, ...over });
    expect(res.statusCode, res.body).toBe(201);
    const email = res.json() as AutomaticEmail;
    await db.execute(sql`UPDATE automatic_email SET enabled_at = '2026-11-01' WHERE id = ${email.id}::uuid`);
    return email.id;
  }
  const people = (...keys: string[]) => ({ usersMode: "selected" as const, userIds: keys.map((k) => id[k]) });

  beforeAll(async () => {
    const made = await newDatabase();
    ({ db, pool } = made);
    await migrate(db as never, { migrationsFolder: migrations });
    const config = loadConfig({
      DATABASE_URL: made.url, NODE_ENV: "test", LOG_LEVEL: "silent", SESSION_SECRET: randomBytes(32).toString("hex"),
      PUBLIC_URL: "https://sbom.example.com", BLOB_STORE_DRIVER: "fs", BLOB_STORE_FS_ROOT: mkdtempSync(path.join(tmpdir(), "sbom-test-")),
    });
    app = await buildApp({ config, db });
    send = vi.fn(async () => ({}));
    app.ctx.mailer.send = send as never;
    // The tests say when a pass runs, and at what time.
    app.ctx.automaticEmailEngine.request = () => {};

    await app.ctx.settings.updateMailServer(
      { smtpHost: "mail.example.com", smtpPort: 25, smtpEncryption: "auto", smtpFrom: "sbom@example.com", timeZone: "Europe/Berlin" }, null);
    await app.ctx.settings.updateVulnSettings({ enabled: true }, null);
    await db.execute(sql`INSERT INTO setting (key, value) VALUES ('malicious.detection', '{"enabled": true}') ON CONFLICT (key) DO UPDATE SET value = excluded.value`);

    await db.execute(sql`DELETE FROM environment`);
    await add("production", sql`INSERT INTO environment (name) VALUES ('Production') RETURNING id`);
    await add("staging", sql`INSERT INTO environment (name) VALUES ('Staging') RETURNING id`);
    for (const p of ["alpha", "beta", "gamma"]) await add(p, sql`INSERT INTO project (name) VALUES (${p}) RETURNING id`);
    await deploy("alpha", "production", "2026-12-18", 3);
    await deploy("beta", "production", "2026-12-20", 5);
    await deploy("gamma", "staging", "2026-12-20", 7);

    await user("admin", { role: "admin" });
    await user("ann");
    await user("ben");
    await user("noaddress", { email: null });
    await user("stranger");
    await user("leaver", { active: false });
    await user("quiet", { optOut: true });
    for (const [who, what] of [["ann", "alpha"], ["ben", "beta"], ["noaddress", "alpha"], ["leaver", "alpha"], ["quiet", "alpha"], ["stranger", "gamma"]] as const) await grant(who, what);

    await add("harbor", sql`INSERT INTO squad (name, email) VALUES ('Harbor', 'harbor@example.com') RETURNING id`);
    await add("mute", sql`INSERT INTO squad (name) VALUES ('Mute') RETURNING id`);
    await db.execute(sql`INSERT INTO squad_project (squad_id, project_id) VALUES (${id.harbor}::uuid, ${id.alpha}::uuid), (${id.mute}::uuid, ${id.alpha}::uuid)`);
    await add("north", sql`INSERT INTO tribe (name, email) VALUES ('North', 'north@example.com') RETURNING id`);
    await db.execute(sql`INSERT INTO squad_tribe (squad_id, tribe_id) VALUES (${id.harbor}::uuid, ${id.north}::uuid)`);

    const session = await app.ctx.sessions.create(id.admin!);
    cookie = { sbom_session: session.token };
    const list = (await call("GET", "/templates")).json() as EmailTemplateList;
    for (const t of list.items) templates[t.type] = t.id;
  }, 60_000);

  beforeEach(() => {
    send.mockReset();
    send.mockResolvedValue({});
  });
  afterEach(async () => {
    await db.execute(sql`DELETE FROM automatic_email`);
    await db.execute(sql`DELETE FROM automatic_email_message`);
    await db.execute(sql`DELETE FROM scan_component`);
    await db.execute(sql`DELETE FROM component`);
    await db.execute(sql`DELETE FROM malicious_package`);
    await db.execute(sql`DELETE FROM vulnerability`);
  });
  afterAll(async () => {
    await app?.close();
    await pool?.end();
    for (const name of created) await admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  });

  it("refuses everybody but an administrator", async () => {
    const plain = { sbom_session: (await app.ctx.sessions.create(id.ann!)).token };
    const some = id.alpha!;
    for (const [method, url] of [
      ["GET", ""], ["POST", ""], ["PUT", `/${some}`], ["DELETE", `/${some}`], ["PUT", `/${some}/enabled`], ["POST", "/test"], ["GET", "/choices"], ["POST", "/reach"],
      ["POST", "/preview"], ["GET", "/history"], ["POST", `/history/${some}/retry`], ["GET", "/templates"], ["PUT", `/templates/${some}`],
      ["POST", `/templates/${some}/duplicate`], ["POST", `/templates/${some}/restore`], ["DELETE", `/templates/${some}`],
    ] as const) {
      expect((await call(method, url, method === "GET" ? undefined : {}, plain)).statusCode, `${method} ${url}`).toBe(403);
      expect((await call(method, url, method === "GET" ? undefined : {}, {})).statusCode, `${method} ${url}`).toBe(401);
    }
  });

  it("sends each person only their own projects of the chosen environment, one message each", async () => {
    await create("daily_summary", { recipients: { ...people("ann", "ben"), addresses: ["board@example.com"] } });
    await tick(MONDAY);
    expect(sent()).toHaveLength(3);
    expect(sent().every((m) => m.to.length === 1)).toBe(true);
    const [ann, ben, board] = ["ann", "ben", "board"].map((n) => to(`${n}@example.com`)[0]!);
    // Friday to Sunday: alpha's Friday finding and beta's Sunday one.
    expect(ann!.text).toContain("alpha");
    expect(ann!.html! + ann!.text).not.toMatch(/beta|gamma|ben|board/);
    expect(ann!.text).toContain("Open now: 3");
    expect(ann!.text).toContain("Introduced: 1");
    expect(ben!.html! + ben!.text).not.toMatch(/alpha|gamma/);
    expect(ben!.text).toContain("Open now: 5");
    expect(board!.text).toContain("Open now: 8");
    expect(board!.html).not.toContain("gamma");
    for (const m of sent()) {
      expect(m.html).toContain("Environment: <b>Production</b>");
      expect(m.html! + m.text).not.toMatch(/Staging|-login@example.com/);
    }
  });

  it("does not send what somebody may no longer see, also when that changes after planning", async () => {
    const email = await create("daily_summary", { recipients: people("ann") });
    send.mockRejectedValueOnce(new Error("connection refused"));
    await tick(MONDAY);
    await db.execute(sql`DELETE FROM user_project WHERE user_id = ${id.ann}::uuid`);
    try {
      await tick(minutes(MONDAY, 6));
      expect(send).toHaveBeenCalledTimes(1);
      expect(await results(email)).toMatchObject([{ status: "skipped", reason: "No projects in this environment" }]);
    } finally {
      await grant("ann", "alpha");
    }
  });

  it("leaves out people with a reason, and says the same before sending", async () => {
    const recipients = { ...people("ann", "noaddress", "stranger", "leaver", "quiet"), squadsMode: "all" as const, addresses: [] };
    const email = await create("daily_summary", { recipients });
    await tick(MONDAY);
    // Harbor sees the same project at another address; Mute has none.
    expect(sent().map((m) => m.to[0]).sort()).toEqual(["ann@example.com", "harbor@example.com"]);
    const reasons = Object.fromEntries((await results(email)).map((r) => [r.name, r.reason]));
    expect(reasons).toMatchObject({
      ann: null, noaddress: "No notification email", stranger: "No projects in this environment", leaver: "The account is deactivated",
      quiet: "Turned off the Daily Summary", Mute: "The team has no email address",
    });
    const reach = (await call("POST", "/reach", { templateId: templates.daily_summary, environmentId: id.production, recipients })).json();
    expect(reach).toMatchObject({ total: 7, receiving: 2 });
    expect(reach.skipped).toHaveLength(5);
    // The opt-out is about the Daily Summary only.
    const alert = (await call("POST", "/reach", { templateId: templates.malicious_package, environmentId: id.production, recipients })).json();
    expect(alert.receiving).toBe(3);
  });

  it("includes people added later with All, not the exceptions, and nobody new with Selected", async () => {
    await create("daily_summary", { recipients: { usersMode: "all", exceptUserIds: [id.ben] } });
    const fixed = await create("daily_summary", { recipients: people("ann") });
    await user("later", { restricted: false });
    try {
      await tick(MONDAY);
      expect(to("later@example.com")).toHaveLength(1);
      expect(to("ben@example.com")).toHaveLength(0);
      expect(to("ann@example.com")).toHaveLength(2);
      expect(await results(fixed)).toHaveLength(1);
    } finally {
      await db.execute(sql`DELETE FROM "user" WHERE id = ${id.later}::uuid`);
    }
  });

  it("gives one address the same content once, and different content twice", async () => {
    await db.execute(sql`UPDATE "user" SET notification_email = 'Shared@example.com' WHERE id IN (${id.ann}::uuid, ${id.ben}::uuid)`);
    await db.execute(sql`UPDATE squad SET email = 'shared@example.com' WHERE id = ${id.harbor}::uuid`);
    try {
      const email = await create("daily_summary", { recipients: { ...people("ann", "ben"), squadsMode: "selected", squadIds: [id.harbor!] } });
      await tick(MONDAY);
      // Harbor and ann see alpha, ben sees beta.
      expect(sent()).toHaveLength(2);
      expect((await results(email)).find((r) => r.name === "ann").reason).toBe("The same email already goes to this address");
    } finally {
      await db.execute(sql`UPDATE "user" SET notification_email = first_name || '@example.com' WHERE id IN (${id.ann}::uuid, ${id.ben}::uuid)`);
      await db.execute(sql`UPDATE squad SET email = 'harbor@example.com' WHERE id = ${id.harbor}::uuid`);
    }
  });

  it("sends a tribe the projects of its squads", async () => {
    await create("daily_summary", { recipients: { tribesMode: "all" } });
    await tick(MONDAY);
    expect(sent()).toHaveLength(1);
    expect(sent()[0]!.text).toContain("alpha");
    expect(sent()[0]!.text).not.toContain("beta");
  });

  it("sends once, with overlapping runs and after a restart", async () => {
    const { AutomaticEmailEngine } = await import("../../src/modules/automatic-emails/engine.js");
    const twin = () => new AutomaticEmailEngine((app.ctx.automaticEmailEngine as any).deps);
    await create("daily_summary", { recipients: { ...people("ann", "ben"), addresses: ["board@example.com"] } });
    await Promise.all([twin().tick(MONDAY), twin().tick(MONDAY), twin().tick(MONDAY), tick(MONDAY)]);
    await twin().tick(minutes(MONDAY, 60));
    expect(sent().map((m) => m.to[0]).sort()).toEqual(["ann@example.com", "ben@example.com", "board@example.com"]);
  });

  it("does not repeat a message that was being sent when the platform stopped", async () => {
    const email = await create("daily_summary", { recipients: people("ann") });
    await tick(MONDAY);
    await db.execute(sql`UPDATE automatic_email_message SET status = 'sending', started_at = ${MONDAY.toISOString()}::timestamptz`);
    await tick(minutes(MONDAY, 30));
    expect(send).toHaveBeenCalledTimes(1);
    expect((await results(email))[0].status).toBe("unsure");
  });

  it("tries again with growing waits, does not hold up the others, and stops at the end of the day", async () => {
    const email = await create("daily_summary", { recipients: people("ann", "ben") });
    send.mockImplementation(async (_c: unknown, m: MailMessage) => {
      if (m.to[0] === "ann@example.com") throw new Error("mailbox unavailable");
      return {};
    });
    await tick(MONDAY);
    expect(to("ben@example.com")).toHaveLength(1);
    await tick(minutes(MONDAY, 4));
    expect(to("ann@example.com")).toHaveLength(1);
    await tick(minutes(MONDAY, 5));
    await tick(minutes(MONDAY, 20));
    await tick(minutes(MONDAY, 80));
    await tick(minutes(MONDAY, 320));
    // The next wait of 12 hours would end tomorrow.
    expect(to("ann@example.com")).toHaveLength(5);
    const failed = (await results(email)).find((r) => r.name === "ann");
    expect(failed).toMatchObject({ status: "failed", reason: "mailbox unavailable", attempts: 5 });

    // Retry from the History tab.
    send.mockResolvedValue({});
    send.mockImplementation(async () => ({}));
    const history = (await call("GET", "/history?result=failed")).json();
    expect(history).toMatchObject({ total: 1, items: [{ recipientName: "ann", canRetry: true }] });
    expect((await call("POST", `/history/${history.items[0].id}/retry`)).statusCode).toBe(204);
    // A minute on: Retry uses the clock of the database, which may be a little ahead of this one.
    await tick(minutes(new Date(), 1));
    expect((await one(sql`SELECT status FROM automatic_email_message WHERE id = ${history.items[0].id}::uuid`)).status).toBe("sent");
    expect((await call("POST", `/history/${history.items[0].id}/retry`)).statusCode).toBe(409);
  });

  it("sends today's after an outage, and never a backlog", async () => {
    await create("daily_summary", { recipients: people("ann") });
    await tick(new Date("2026-12-21T16:00:00Z"));
    await tick(new Date("2026-12-21T17:00:00Z"));
    expect(sent()).toHaveLength(1);
  });

  it("skips a quiet day, unless told not to", async () => {
    const quiet = await create("daily_summary", { recipients: people("ann") });
    await create("daily_summary", { recipients: people("ben"), skipEmpty: false });
    // Thursday 17 December covers the 16th: nothing happened.
    await tick(new Date("2026-12-17T07:30:00Z"));
    expect(sent().map((m) => m.to[0])).toEqual(["ben@example.com"]);
    expect(await results(quiet)).toMatchObject([{ status: "skipped", reason: "Nothing to report" }]);
  });

  it("switching off or editing stops messages that were not sent yet", async () => {
    const email = await create("daily_summary", { recipients: people("ann", "ben") });
    send.mockRejectedValue(new Error("down"));
    await tick(MONDAY);
    await call("PUT", `/${email}/enabled`, { enabled: false });
    expect((await results(email)).map((r) => r.status)).toEqual(["cancelled", "cancelled"]);
    send.mockResolvedValue({});
    send.mockClear();
    await tick(minutes(MONDAY, 10));
    expect(send).not.toHaveBeenCalled();
  });

  it("an edit replaces the waiting messages by the edited email", async () => {
    const email = await create("daily_summary", { recipients: people("ann", "ben"), name: "Edited" });
    send.mockRejectedValueOnce(new Error("down")).mockRejectedValueOnce(new Error("down"));
    await tick(MONDAY);
    const res = await call("PUT", `/${email}`, { name: "Edited", templateId: templates.daily_summary, environmentId: id.production, sendTime: "08:00", weekdaysOnly: true, recipients: people("ben") });
    expect(res.statusCode, res.body).toBe(200);
    await db.execute(sql`UPDATE automatic_email SET enabled_at = '2026-11-01'`);
    await tick(minutes(MONDAY, 10));
    expect(Object.fromEntries((await results(email)).map((r) => [r.name, r.status]))).toEqual({ ann: "skipped", ben: "sent" });
    expect(to("ann@example.com").length + to("ben@example.com").length).toBe(3);
  });

  it("alerts once, about everything found together, only to those affected", async () => {
    await malicious("MAL-0000-0001", "example-one");
    await malicious("MAL-0000-0002", "example-two");
    await putInBuild("alpha@production", "example-one");
    await putInBuild("alpha@production", "example-two");
    await putInBuild("gamma@staging", "example-one");
    const email = await create("malicious_package", { recipients: people("ann", "ben", "stranger"), enabled: false });
    await db.execute(sql`UPDATE automatic_email SET enabled = true WHERE id = ${email}::uuid`);
    await tick(MONDAY);
    await tick(minutes(MONDAY, 1));
    expect(sent()).toHaveLength(1);
    expect(to("ann@example.com")[0]!.text).toMatch(/example-one[\s\S]*example-two/);
    expect(to("ann@example.com")[0]!.text).not.toContain("gamma");

    // Another project: ben is told, ann is not told again.
    await putInBuild("beta@production", "example-one");
    await tick(minutes(MONDAY, 2));
    expect(sent()).toHaveLength(2);
    expect(to("ben@example.com")[0]!.text).not.toMatch(/alpha|example-two/);

    // Fixed and back: no second alert.
    await db.execute(sql`DELETE FROM scan_component WHERE component_id = ${id["example-one"]}::bigint`);
    await tick(minutes(MONDAY, 3));
    await putInBuild("alpha@production", "example-one");
    await tick(minutes(MONDAY, 4));
    expect(sent()).toHaveLength(2);
  });

  it("with only new problems, stays silent about what was there", async () => {
    await malicious("MAL-0000-0001", "example-one");
    await putInBuild("alpha@production", "example-one");
    const email = await create("malicious_package", { recipients: people("ann"), enabled: false, includeExisting: false });
    await db.execute(sql`UPDATE automatic_email SET enabled = true WHERE id = ${email}::uuid`);
    await tick(MONDAY);
    expect(send).not.toHaveBeenCalled();
    await malicious("MAL-0000-0002", "example-two");
    await putInBuild("alpha@production", "example-two");
    await tick(minutes(MONDAY, 1));
    expect(sent()).toHaveLength(1);
    expect(sent()[0]!.text).toContain("example-two");
    expect(sent()[0]!.text).not.toContain("example-one");
  });

  it("an alert switched off before it went out is sent once it is on again", async () => {
    await malicious("MAL-0000-0001", "example-one");
    await putInBuild("alpha@production", "example-one");
    const email = await create("malicious_package", { recipients: people("ann"), enabled: false });
    await db.execute(sql`UPDATE automatic_email SET enabled = true WHERE id = ${email}::uuid`);
    send.mockRejectedValueOnce(new Error("down"));
    await tick(MONDAY);
    await call("PUT", `/${email}/enabled`, { enabled: false });
    send.mockClear();
    await call("PUT", `/${email}/enabled`, { enabled: true });
    await tick(minutes(MONDAY, 10));
    expect(sent()).toHaveLength(1);
    await tick(minutes(MONDAY, 60 * 24 * 3));
    expect(sent()).toHaveLength(1);
  });

  it("reports a vulnerability when it becomes known as exploited, with a fix that is never older", async () => {
    await add("web-core", sql`INSERT INTO component (identity_hash, name, version, ecosystem) VALUES ('w', 'web-core', '4.1.2', 'npm') RETURNING id`);
    await db.execute(sql`INSERT INTO vulnerability (id, severity, aliases) VALUES ('GHSA-0000-0000-0001', 'high', ARRAY['CVE-0000-0099'])`);
    await db.execute(sql`INSERT INTO component_vulnerability (component_id, vulnerability_id, fix_versions) VALUES (${id["web-core"]}::bigint, 'GHSA-0000-0000-0001', ARRAY['3.9.9', '4.1.9'])`);
    await putInBuild("alpha@production", "web-core");
    await create("exploited_vulnerability", { recipients: people("ann", "ben") });
    await tick(MONDAY);
    expect(send).not.toHaveBeenCalled();
    await db.execute(sql`UPDATE vulnerability SET known_exploited = true`);
    await tick(minutes(MONDAY, 1));
    expect(sent()).toHaveLength(1);
    expect(sent()[0]!.subject).toContain("CVE-0000-0099");
    expect(sent()[0]!.text).toContain("4.1.9");
    expect(sent()[0]!.text).not.toContain("3.9.9");
  });

  it("the monthly report and its PDF cover only what the recipient sees, and are filed once", async () => {
    const email = await create("monthly_report", { recipients: { ...people("ann"), addresses: ["board@example.com"] }, sendTime: "09:00" });
    await tick(MONDAY);
    expect(sent()).toHaveLength(2);
    for (const m of sent()) {
      expect(m.attachments).toHaveLength(1);
      expect(m.attachments![0]!.content.subarray(0, 5).toString()).toBe("%PDF-");
      expect(m.attachments![0]!.filename).toBe("sbom-report-production-2026-11.pdf");
    }
    const runs = await all(sql`SELECT access_key, sent_at IS NOT NULL AS sent, recipients, totals, report::text AS report FROM report_run ORDER BY access_key = 'all' DESC`);
    expect(runs).toHaveLength(2);
    expect(runs[0]).toMatchObject({ access_key: "all", sent: true, recipients: ["board@example.com"] });
    expect(runs[1].report).not.toContain("beta");
    // The Reports page lists the whole-environment one only.
    const page = await app.inject({ method: "GET", url: `/api/v1/admin/reports?environment=${id.production}`, cookies: cookie });
    expect(page.statusCode, page.body).toBe(200);
    expect(JSON.stringify(page.json())).not.toContain(runs[1].access_key);

    // A failed one sent again in the next month still reports November.
    await db.execute(sql`UPDATE automatic_email_message SET status = 'queued', next_attempt_at = '2027-01-05' WHERE automatic_email_id = ${email}::uuid AND recipient_name = 'ann'`);
    send.mockClear();
    await db.execute(sql`UPDATE automatic_email SET enabled_at = '2027-01-31' WHERE id = ${email}::uuid`);
    await tick(new Date("2027-01-05T09:00:00Z"));
    expect(sent()[0]!.attachments![0]!.filename).toBe("sbom-report-production-2026-11.pdf");
  });

  it("follows a renamed environment, and pauses when it is deleted", async () => {
    await add("temporary", sql`INSERT INTO environment (name) VALUES ('Temporary') RETURNING id`);
    const email = await create("daily_summary", { environmentId: id.temporary!, recipients: { addresses: ["board@example.com"] }, skipEmpty: false, name: "Temp" });
    const find = async () => ((await call("GET", "")).json().items as AutomaticEmail[]).find((e) => e.id === email)!;
    await db.execute(sql`UPDATE environment SET name = 'Renamed' WHERE id = ${id.temporary}::uuid`);
    expect((await find()).environmentName).toBe("Renamed");
    await db.execute(sql`DELETE FROM environment WHERE id = ${id.temporary}::uuid`);
    expect(await find()).toMatchObject({ environmentId: null, enabled: false, paused: "The environment was deleted" });
    await tick(MONDAY);
    expect(send).not.toHaveBeenCalled();
    expect((await call("PUT", `/${email}/enabled`, { enabled: true })).statusCode).toBe(409);
  });

  it("sends a test only to the caller, marked, and outside the history", async () => {
    const email = await create("malicious_package", { recipients: people("ann"), enabled: false });
    const res = await call("POST", "/test", { templateId: templates.malicious_package, environmentId: id.production });
    expect(res.json()).toEqual({ address: "admin@example.com" });
    expect(sent()).toHaveLength(1);
    expect(sent()[0]!.subject.startsWith("[Test]")).toBe(true);
    expect(await results(email)).toEqual([]);
    await db.execute(sql`UPDATE "user" SET notification_email = NULL WHERE id = ${id.admin}::uuid`);
    try {
      const refused = await call("POST", "/test", { templateId: templates.malicious_package, environmentId: id.production });
      expect(refused.statusCode).toBe(409);
      expect(refused.body).toContain("no notification email");
    } finally {
      await db.execute(sql`UPDATE "user" SET notification_email = 'admin@example.com' WHERE id = ${id.admin}::uuid`);
    }
  });

  it("previews exactly what is sent, for one recipient", async () => {
    await create("daily_summary", { recipients: people("ann") });
    const res = await call("POST", "/preview", { templateId: templates.daily_summary, environmentId: id.production, recipient: `user:${id.ann}` });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toMatchObject({ example: false });
    expect(res.json().html).not.toMatch(/beta|gamma/);
    expect((await call("POST", "/preview", { templateId: templates.monthly_report })).json()).toMatchObject({ example: true });
  });

  it("names the built-in alert KEV Alert, and keeps a name someone chose", async () => {
    const step = readFileSync(path.join(migrations, "0059_kev_alert_template.sql"), "utf8");
    const name = async () => (await pool.query("SELECT name FROM email_template WHERE builtin_key = 'exploited_vulnerability'")).rows[0].name as string;
    const rename = (to: string) => pool.query("UPDATE email_template SET name = $1 WHERE builtin_key = 'exploited_vulnerability'", [to]);
    expect(await name()).toBe("KEV Alert");
    try {
      await rename("Our own name");
      await pool.query(step);
      expect(await name()).toBe("Our own name");
      await rename("Exploited Vulnerability");
      await pool.query("INSERT INTO email_template (type, name) VALUES ('exploited_vulnerability', 'KEV alert')");
      await pool.query(step);
      expect(await name()).toBe("Exploited Vulnerability");
    } finally {
      await pool.query("DELETE FROM email_template WHERE name = 'KEV alert'");
      await pool.query(step);
    }
    expect(await name()).toBe("KEV Alert");
  });

  it("templates: edit, warn, restore, copy, delete only what is unused, and record it", async () => {
    const t = templates.malicious_package!;
    const body = { name: "Renamed", subject: "{{package}} {{typo}}", blocks: [{ id: "a", type: "text", enabled: true, options: { text: "Hello" } }] };
    const saved = await call("PUT", `/templates/${t}`, body);
    expect(saved.json()).toMatchObject({ template: { name: "Malicious Package", edited: true }, unknownPlaceholders: ["typo"] });
    expect((await call("POST", `/templates/${t}/restore`)).json()).toMatchObject({ edited: false });
    const copy = (await call("POST", `/templates/${t}/duplicate`)).json();
    expect(copy).toMatchObject({ builtin: false, name: "Malicious Package (copy)" });
    const email = await call("POST", "", { name: "Uses it", templateId: copy.id, environmentId: id.production, recipients: people("ann"), enabled: false });
    expect((await call("DELETE", `/templates/${copy.id}`)).statusCode).toBe(409);
    expect((await call("DELETE", `/${email.json().id}`)).statusCode).toBe(204);
    expect((await call("DELETE", `/templates/${copy.id}`)).statusCode).toBe(204);
    expect((await call("DELETE", `/templates/${t}`)).statusCode).toBe(409);
    const actions = (await all(sql`SELECT DISTINCT action FROM audit_log`)).map((a) => a.action);
    expect(actions).toEqual(expect.arrayContaining([
      "automatic_email.create", "automatic_email.update", "automatic_email.disable", "automatic_email.delete",
      "email_template.update", "email_template.restore", "email_template.create", "email_template.delete",
    ]));
    // The audit log is no second address book.
    expect(JSON.stringify(await all(sql`SELECT metadata FROM audit_log WHERE action LIKE 'automatic_email.%'`))).not.toContain("board@example.com");
  });

  it("the directory fills an empty notification email and never one set or cleared by an administrator", async () => {
    const address = async (who: string) => (await one(sql`SELECT notification_email AS a FROM "user" WHERE id = ${id[who]}::uuid`)).a;
    await db.execute(fillNotificationEmail(id.noaddress!, "person@example.com"));
    expect(await address("noaddress")).toBe("person@example.com");
    await db.execute(fillNotificationEmail(id.noaddress!, "not an address"));
    expect(await address("noaddress")).toBe("person@example.com");
    const patch = (notificationEmail: string | null) =>
      app.inject({ method: "PATCH", url: `/api/v1/admin/users/${id.noaddress}`, cookies: cookie, payload: { notificationEmail } });
    expect((await patch("typed@example.com")).statusCode).toBe(200);
    await db.execute(fillNotificationEmail(id.noaddress!, "person@example.com"));
    expect(await address("noaddress")).toBe("typed@example.com");
    expect((await patch(null)).statusCode).toBe(200);
    await db.execute(fillNotificationEmail(id.noaddress!, "person@example.com"));
    expect(await address("noaddress")).toBeNull();
  });

  it("a user can turn off the Daily Summary, and cannot change the address", async () => {
    const mine = { sbom_session: (await app.ctx.sessions.create(id.ann!)).token };
    const patch = (payload: object) => app.inject({ method: "PATCH", url: "/api/v1/auth/profile", cookies: mine, payload });
    expect((await patch({ dailySummary: false })).json()).toEqual({ email: "ann-login@example.com", notificationEmail: "ann@example.com", dailySummary: false });
    expect((await patch({ dailySummary: true, notificationEmail: "x@example.com" })).statusCode).toBe(400);
    expect((await patch({ dailySummary: true })).json().dailySummary).toBe(true);
  });
});

describe.skipIf(!SERVER)("moving the settings of 0.14.0", () => {
  /** A database as 0.14.0 left it, filled by `before`, then upgraded. */
  async function upgraded(before: (pool: pg.Pool) => Promise<void>): Promise<pg.Pool> {
    const { pool, db } = await newDatabase();
    const old = mkdtempSync(path.join(tmpdir(), "sbom-migrations-"));
    cpSync(migrations, old, { recursive: true });
    const file = path.join(old, "meta/_journal.json");
    const journal = JSON.parse(readFileSync(file, "utf8"));
    journal.entries = journal.entries.filter((e: { idx: number }) => e.idx < 58);
    writeFileSync(file, JSON.stringify(journal));
    await migrate(db as never, { migrationsFolder: old });
    rmSync(old, { recursive: true, force: true });
    await pool.query("DELETE FROM environment");
    await pool.query("INSERT INTO environment (name) VALUES ('Production'), ('Staging')");
    await before(pool);
    await migrate(db as never, { migrationsFolder: migrations });
    return pool;
  }
  afterAll(async () => {
    for (const name of created) await admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  });

  it("makes one email per environment and remembers what was sent", async () => {
    const pool = await upgraded(async (p) => {
      await p.query(`INSERT INTO "user" (email) VALUES ('person@example.com')`);
      await p.query(`INSERT INTO setting (key, value) VALUES
        ('report.delivery', '{"enabled": true, "recipients": ["Board@example.com", "team@example.com"], "sendHour": 7, "subjectTemplate": "Report {{period}}", "bodyTemplate": "Hello {{applications}}", "smtpHost": "mail.example.com"}'),
        ('malicious.detection', '{"enabled": true, "alertsEnabled": false, "alertRecipients": ["security@example.com"]}')
        ON CONFLICT (key) DO UPDATE SET value = excluded.value`);
      await p.query(`INSERT INTO report_run (kind, period_start, period_end, period_label, time_zone, environment_id, sent_at)
        SELECT 'monthly', '2026-10-31T23:00Z', '2026-11-30T23:00Z', '2026-11', 'Europe/Berlin', id, '2026-12-01T06:00Z' FROM environment WHERE name = 'Production'`);
      await p.query(`INSERT INTO project (name) VALUES ('alpha')`);
      await p.query(`INSERT INTO project_instance (name, environment_id, project_id) SELECT 'alpha', e.id, p.id FROM environment e, project p WHERE e.name = 'Production'`);
      await p.query(`INSERT INTO malicious_package (id, ecosystem, package_name, normalized_name, match_mode) VALUES ('MAL-0000-0001', 'npm', 'x', 'x', 'exact')`);
      await p.query(`INSERT INTO malicious_alert_sent (malicious_package_id, instance_id) SELECT 'MAL-0000-0001', id FROM project_instance`);
    });
    try {
      const q = async (text: string) => (await pool.query(text)).rows;
      expect(await q(`SELECT e.name, e.enabled, e.send_time, string_agg(r.address, ',' ORDER BY r.address) AS to
        FROM automatic_email e JOIN automatic_email_recipient r ON r.automatic_email_id = e.id GROUP BY e.id ORDER BY e.name`)).toEqual([
        { name: "Malicious Package - Production", enabled: false, send_time: null, to: "security@example.com" },
        { name: "Malicious Package - Staging", enabled: false, send_time: null, to: "security@example.com" },
        { name: "Monthly Report - Production", enabled: true, send_time: "07:00", to: "board@example.com,team@example.com" },
        { name: "Monthly Report - Staging", enabled: true, send_time: "07:00", to: "board@example.com,team@example.com" },
      ]);
      const [t] = await q(`SELECT subject, blocks FROM email_template WHERE builtin_key = 'monthly_report'`);
      expect(t.subject).toBe("Report {{period}}");
      expect(t.blocks.map((b: { type: string }) => b.type)).toEqual(["text", "report_pdf"]);
      expect(await q(`SELECT email_name, period_key, period_from::text, period_to::text, status FROM automatic_email_message ORDER BY address`)).toEqual(
        Array.from({ length: 2 }, () => ({ email_name: "Monthly Report - Production", period_key: "2026-11", period_from: "2026-11-01", period_to: "2026-11-30", status: "sent" })),
      );
      expect(await q(`SELECT recipient_key, finding FROM automatic_email_alert_sent`)).toEqual([{ recipient_key: "address:security@example.com", finding: "MAL-0000-0001" }]);
      // A login email is never taken for a mailbox.
      expect(await q(`SELECT notification_email FROM "user" WHERE email = 'person@example.com'`)).toEqual([{ notification_email: null }]);
      expect(await q(`SELECT count(*)::int AS n FROM report_run`)).toEqual([{ n: 1 }]);
    } finally {
      await pool.end();
    }
  }, 60_000);

  it("adds nothing but the four templates when neither was set up", async () => {
    const pool = await upgraded(async () => {});
    try {
      expect((await pool.query("SELECT count(*)::int AS n FROM automatic_email")).rows[0].n).toBe(0);
      expect((await pool.query("SELECT count(*)::int AS n FROM email_template WHERE builtin_key IS NOT NULL AND blocks IS NULL")).rows[0].n).toBe(4);
    } finally {
      await pool.end();
    }
  }, 60_000);
});
