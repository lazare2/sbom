import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import pg from "pg";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { DatabaseMovingDetails } from "@sbom/shared";
import { loadConfig, type Config } from "../../src/config.js";
import { DATABASE_ID_KEY, localDatabase, readActive, writeActive } from "../../src/db/connection-file.js";
import { openClient, readDatabaseId } from "../../src/db/database-check.js";
import { copyDatabase, dropPreviousDatabase, previousDatabases, reopenPreviousDatabase, setLocalAside } from "../../src/db/database-move.js";

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const SERVER = process.env.TEST_DATABASE_URL;
const prefix = `sbom_test_${randomBytes(5).toString("hex")}`;
const url = (name: string) => { const u = new URL(SERVER!); u.pathname = `/${name}`; return u.toString(); };
const connect = (name: string) => openClient({ connectionString: url(name) });
const free = () => ({ onProgress: () => undefined, signal: new AbortController().signal });

/** The copy between two databases of one server. Across servers and versions: scripts/database-lab.sh. */
describe.skipIf(!SERVER)("moving the database", () => {
  let admin: pg.Client;
  let source: pg.Client;
  let target: pg.Client;
  let dir: string;
  let config: Config;
  const from = `${prefix}_from`;
  const to = `${prefix}_to`;

  beforeAll(async () => {
    admin = await openClient({ connectionString: SERVER! });
    await admin.query(`CREATE DATABASE ${from}`);
    const client = await connect(from);
    await migrate(drizzle(client), { migrationsFolder: join(import.meta.dirname, "../../drizzle") });
    // What a copy could get wrong: text with separators and line ends, no value beside an empty one, JSON, times, ids.
    await client.query(`INSERT INTO "user" (email, role, auth_provider) VALUES ('a@example.com', 'admin', 'local'), ('b@example.com', 'viewer', 'local')`);
    await client.query(`INSERT INTO setting (key, value, updated_by_user_id, updated_by_email, updated_at)
      SELECT 'k' || i, jsonb_build_object('t', E'tab\\tline\\nback\\\\slash "q" \\u10D0 ' || i, 'n', 0.1 * i, 'nothing', null), (SELECT id FROM "user" LIMIT 1),
             CASE i % 3 WHEN 0 THEN NULL WHEN 1 THEN '' ELSE '\\N' END, now() + i * interval '1 microsecond' FROM generate_series(1, 2000) i`);
    await client.query(`INSERT INTO component (identity_hash, name, version, purl, ecosystem) SELECT md5(i::text), 'p' || i, '1.' || i, 'pkg:npm/p' || i || '@1.' || i, 'npm' FROM generate_series(1, 500) i`);
    await client.end();
  });
  beforeEach(async () => {
    await admin.query(`CREATE DATABASE ${to}`);
    source = await connect(from);
    target = await connect(to);
    dir = mkdtempSync(join(tmpdir(), "sbom-config-"));
    config = loadConfig({ DATABASE_URL: url(to), SESSION_SECRET: randomBytes(24).toString("hex"), SECRETS_KEY: randomBytes(24).toString("hex"), PLATFORM_CONFIG_DIR: dir });
  });
  afterEach(async () => {
    await source.end().catch(() => undefined);
    await target.end().catch(() => undefined);
    await admin.query(`DROP DATABASE IF EXISTS ${to} WITH (FORCE)`);
    rmSync(dir, { recursive: true, force: true });
  });
  afterAll(async () => {
    await admin.query(`DROP DATABASE IF EXISTS ${from} WITH (FORCE)`);
    await admin.end();
  });

  const tables = async (c: pg.Client) => (await c.query("SELECT count(*)::int AS n FROM pg_tables WHERE schemaname IN ('public', 'drizzle')")).rows[0].n as number;
  /** Indexes, references and the next number of each sequence. */
  const shape = async (c: pg.Client) => (await c.query(`
      SELECT replace(indexdef, ' ONLY ', ' ') AS x FROM pg_indexes WHERE schemaname IN ('public', 'drizzle')
      UNION ALL SELECT conrelid::regclass || ' ' || conname || ' ' || pg_get_constraintdef(oid) || convalidated FROM pg_constraint WHERE connamespace IN ('public'::regnamespace, 'drizzle'::regnamespace) AND contype <> 'n'
      UNION ALL SELECT sequencename || coalesce(last_value::text, '-') FROM pg_sequences ORDER BY 1`)).rows.map((r) => r.x as string);

  it("copies every row, index, reference and sequence", async () => {
    const seen: DatabaseMovingDetails[] = [];
    const result = await copyDatabase(source, target, "the-id", { ...free(), onProgress: (p) => seen.push(p) });
    expect(result.tables).toBe(await tables(source));
    expect(result.rows).toBeGreaterThan(2500);
    await source.query("ROLLBACK");
    expect(await shape(target)).toEqual(await shape(source));
    const settings = "SELECT * FROM setting WHERE key LIKE 'k%' ORDER BY key";
    expect((await target.query(settings)).rows).toEqual((await source.query(settings)).rows);
    expect(await readDatabaseId(target)).toBe("the-id");
    // Goes on counting, instead of taking a number twice.
    await target.query(`INSERT INTO component (identity_hash, name, version, purl, ecosystem) VALUES ('new', 'x', '1', 'pkg:npm/x@1', 'npm')`);
    expect(seen.map((p) => p.percent)).toEqual(seen.map((p) => p.percent).toSorted((a, b) => a - b));
    expect(new Set(seen.map((p) => p.step))).toEqual(new Set(["prepare", "copy", "compare", "switch"]));
    expect((await source.query("SELECT 1 FROM setting WHERE key = $1", [DATABASE_ID_KEY])).rowCount).toBe(0);
  });

  it.each(["copy", "compare"] as const)("leaves nothing behind when it is stopped at: %s", async (step) => {
    const stop = new AbortController();
    await expect(copyDatabase(source, target, "x", { signal: stop.signal, onProgress: (p) => { if (p.step === step && p.tablesDone > 2) stop.abort(); } })).rejects.toThrow();
    await target.end().catch(() => undefined);
    const again = await connect(to);
    expect(await tables(again)).toBe(0);
    await again.end();
  });

  it("does not wait for what a cut-off move left behind", async () => {
    // Its machine lost power: the session is still there, with the first table half made.
    const lost = await connect(to);
    await lost.query("SET application_name = 'sbom-platform-move'");
    await lost.query("BEGIN; CREATE SCHEMA drizzle; CREATE TABLE drizzle.__drizzle_migrations (id int)");
    await copyDatabase(source, target, "x", free());
    expect(await tables(target)).toBe(await tables(source));
    await lost.end().catch(() => undefined);
  });

  it("refuses a database whose tables are not this version's", async () => {
    await source.query("ALTER TABLE setting ADD COLUMN extra text");
    try {
      await expect(copyDatabase(source, target, "x", free())).rejects.toThrow(/not the ones of this version \(public\.setting\)/);
    } finally {
      await source.query("ROLLBACK");
      await source.query("ALTER TABLE setting DROP COLUMN extra");
    }
  });

  it("sets the old database aside, and can go back to it", async () => {
    // An empty database, as on a new server, is left alone.
    expect(await setLocalAside(config)).toBeNull();
    await copyDatabase(source, target, "x", free());
    await target.end();
    const before = (await previousDatabases(config)).map((p) => p.name);
    const name = await setLocalAside(config);
    expect(name).toMatch(/^sbom_old_\d{14}$/);
    await expect(connect(to)).rejects.toThrow(/does not exist/);
    expect(await setLocalAside(config)).toBeNull();
    const mine = (await previousDatabases(config)).filter((p) => !before.includes(p.name));
    expect(mine).toMatchObject([{ name }]);
    expect(mine[0]!.sizeBytes).toBeGreaterThan(1_000_000);

    const connection = { host: "db.example.com", port: 5432, database: "sbom", user: "sbom", password: "made up", caCertificate: "", encryption: "ca" as const, pinnedCertificate: "" };
    writeActive(config, { connection, databaseId: "x", since: new Date().toISOString() });
    expect(readActive(config)!.connection).toEqual(connection);
    await reopenPreviousDatabase(config);
    expect(readActive(config)).toBeNull();
    expect(existsSync(join(dir, "database.json"))).toBe(false);
    const back = await connect(to);
    expect(await tables(back)).toBeGreaterThan(50);
    await back.end();
    await expect(dropPreviousDatabase(config, "postgres")).rejects.toThrow();
    expect(localDatabase(config).name).toBe(to);
  });
});
