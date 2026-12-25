import path from "node:path";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { readMigrationFiles } from "drizzle-orm/migrator";
import type pg from "pg";
import { from as copyFrom, to as copyTo } from "pg-copy-streams";
import type { DatabaseMovingDetails, PreviousDatabase } from "@sbom/shared";
import type { Config } from "../config.js";
import { openClient } from "./database-check.js";
import {
  DATABASE_ID_KEY,
  externalClientConfig,
  localDatabase,
  NOTICE_LOST_CLIENT,
  readActive,
  removeActive,
  writeActive,
  type ExternalConnection,
} from "./connection-file.js";

/*
  Moves the platform's data to a database on another server, or back.

  Runs while nothing else uses the database: start.ts has stopped the server first. The database in
  use is only read. Everything on the other side happens in ONE transaction, so it either receives
  all the data, compared row by row, or stays as it was. Only then does the platform switch.
*/

const MIGRATIONS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../drizzle");
/** The local database a move back fills before it takes the real name. */
const INCOMING = "sbom_incoming";
const PREVIOUS = /^sbom_old_(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)$/;

export class MoveStopped extends Error {}
export class MoveRefused extends Error {}

export interface MoveOptions {
  onProgress: (p: DatabaseMovingDetails) => void;
  /** Aborts the copy. Without effect once the new database is being saved. */
  signal: AbortSignal;
}

/** Marks the sessions of a move, so the next one can end what a cut-off one left behind. */
const SESSION_NAME = "sbom-platform-move";

const id = (name: string) => `"${name.replaceAll('"', '""')}"`;
const lit = (value: string) => `'${value.replaceAll("'", "''")}'`;

/** The same text for the same value on both servers, whatever their settings; and no time limits. */
const SESSION = `
  SET client_encoding = 'UTF8'; SET timezone = 'UTC'; SET datestyle = 'ISO, YMD'; SET intervalstyle = 'postgres';
  SET bytea_output = 'hex'; SET extra_float_digits = 1; SET standard_conforming_strings = on;
  SET statement_timeout = 0; SET lock_timeout = 0; SET idle_in_transaction_session_timeout = 0; SET idle_session_timeout = 0;`;

interface Table {
  name: string;
  columns: string[];
  shape: string;
}

async function tablesOf(client: pg.Client): Promise<Table[]> {
  const { rows } = await client.query<{ name: string; columns: string[]; shape: string }>(`
    SELECT format('%I.%I', n.nspname, c.relname) AS name,
           array_agg(a.attname::text ORDER BY a.attname) FILTER (WHERE a.attgenerated = '') AS columns,
           string_agg(a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull, ', ' ORDER BY a.attname) AS shape
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    WHERE c.relkind = 'r' AND n.nspname IN ('public', 'drizzle')
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
    GROUP BY n.nspname, c.relname`);
  return rows.sort((a, b) => (a.name < b.name ? -1 : 1));
}

/** Creates the platform's tables the way a new installation gets them, inside the open transaction. */
async function createTables(target: pg.Client): Promise<void> {
  await target.query(`CREATE SCHEMA IF NOT EXISTS drizzle`);
  await target.query(`CREATE TABLE drizzle.__drizzle_migrations (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint)`);
  for (const migration of readMigrationFiles({ migrationsFolder: MIGRATIONS })) {
    for (const statement of migration.sql) if (statement.trim() !== "") await target.query(statement);
  }
}

/** Row count and the sum of a hash of every complete row: one changed value changes it. Columns by name, not by position. */
async function fingerprint(client: pg.Client, t: Table): Promise<{ rows: number; sum: string }> {
  const { rows } = await client.query<{ n: string | number; sum: string }>(
    `SELECT count(*) AS n, coalesce(sum(hashtextextended(ROW(${t.columns.map(id).join(", ")})::text, 0)::numeric), 0)::text AS sum FROM ONLY ${t.name}`,
  );
  return { rows: Number(rows[0]!.n), sum: rows[0]!.sum };
}

/** Copies everything from `source` into the empty `target`, compares it, and commits. */
export async function copyDatabase(
  source: pg.Client,
  target: pg.Client,
  databaseId: string,
  options: MoveOptions,
): Promise<{ tables: number; rows: number }> {
  const { onProgress, signal } = options;
  const stopIfAsked = () => {
    if (signal.aborted) throw new MoveStopped("Stopped.");
  };
  const report = (step: DatabaseMovingDetails["step"], tablesDone: number, tablesTotal: number, percent: number) =>
    onProgress({ step, tablesDone, tablesTotal, percent: Math.round(percent) });

  report("prepare", 0, 0, 1);
  await source.query(SESSION);
  await target.query(SESSION);
  await target.query(NOTICE_LOST_CLIENT);
  await target.query(`SET application_name = '${SESSION_NAME}'`);
  await target.query(
    `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
     WHERE application_name = '${SESSION_NAME}' AND datname = current_database() AND usename = current_user AND pid <> pg_backend_pid()`,
  );
  // One unchanging view of everything, and no way to write by mistake.
  await source.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
  await target.query("BEGIN");
  // The database is empty, so anything to wait for is somebody else working in it.
  await target.query("SET LOCAL lock_timeout = '30s'");
  try {
    await createTables(target);
  } catch (err) {
    if ((err as { code?: string }).code === "55P03") throw new MoveRefused("Something else is working in the new database. Ask the database team to end its sessions, and try again.");
    throw err;
  }
  await target.query("SET LOCAL lock_timeout = 0");

  const tables = await tablesOf(source);
  const made = await tablesOf(target);
  const difference = tables.length !== made.length || tables.some((t, i) => t.name !== made[i]!.name || t.shape !== made[i]!.shape);
  if (difference) {
    const other = new Map(made.map((t) => [t.name, t.shape]));
    const names = [
      ...tables.filter((t) => other.get(t.name) !== t.shape).map((t) => t.name),
      ...made.filter((t) => !tables.some((s) => s.name === t.name)).map((t) => t.name),
    ];
    throw new MoveRefused(`The tables of the present database are not the ones of this version (${names.slice(0, 5).join(", ")}).`);
  }

  // Indexes and references are made again after the copy: faster, and the order of the tables does not matter.
  const references = (
    await target.query<{ on: string; name: string; def: string }>(`
      SELECT c.conrelid::regclass::text AS on, c.conname AS name, pg_get_constraintdef(c.oid) AS def
      FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.contype = 'f' AND n.nspname IN ('public', 'drizzle')`)
  ).rows;
  for (const r of references) await target.query(`ALTER TABLE ${r.on} DROP CONSTRAINT ${id(r.name)}`);
  const indexes = (
    await target.query<{ name: string; def: string }>(`
      SELECT i.indexrelid::regclass::text AS name, pg_get_indexdef(i.indexrelid) AS def
      FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('public', 'drizzle') AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid)`)
  ).rows;
  for (const i of indexes) await target.query(`DROP INDEX ${i.name}`);
  // Rows the migrations themselves wrote come with the copy.
  await target.query(`TRUNCATE ${tables.map((t) => t.name).join(", ")}`);

  const sizes = new Map(
    (
      await source.query<{ name: string; bytes: string | number }>(
        `SELECT t.name, pg_table_size(t.name::regclass) AS bytes FROM unnest($1::text[]) AS t(name)`,
        [tables.map((t) => t.name)],
      )
    ).rows.map((r) => [r.name, Number(r.bytes)]),
  );
  const total = Math.max(1, [...sizes.values()].reduce((a, b) => a + b, 0));

  // Percent: the copy up to 60, the indexes up to 75, comparing up to 95.
  let copied = 0;
  for (const [i, t] of tables.entries()) {
    stopIfAsked();
    report("copy", i, tables.length, 2 + (58 * copied) / total);
    const columns = t.columns.map(id).join(", ");
    await pipeline(
      source.query(copyTo(`COPY (SELECT ${columns} FROM ONLY ${t.name}) TO STDOUT`)),
      target.query(copyFrom(`COPY ${t.name} (${columns}) FROM STDIN`)),
      { signal },
    );
    copied += sizes.get(t.name) ?? 0;
  }
  for (const [i, x] of [...indexes.map((x) => x.def), ...references.map((r) => `ALTER TABLE ${r.on} ADD CONSTRAINT ${id(r.name)} ${r.def}`)].entries()) {
    stopIfAsked();
    report("copy", tables.length, tables.length, 60 + (15 * i) / (indexes.length + references.length));
    await target.query(x);
  }
  const sequences = await source.query<{ name: string; last: string | number | null }>(
    `SELECT format('%I.%I', schemaname, sequencename) AS name, last_value AS last FROM pg_sequences WHERE schemaname IN ('public', 'drizzle')`,
  );
  for (const s of sequences.rows) {
    if (s.last !== null) await target.query(`SELECT setval(${lit(s.name)}::regclass, ${String(s.last)})`);
  }

  let rows = 0;
  let compared = 0;
  for (const [i, t] of tables.entries()) {
    stopIfAsked();
    report("compare", i, tables.length, 75 + (20 * compared) / total);
    const [a, b] = await Promise.all([fingerprint(source, t), fingerprint(target, t)]);
    if (a.rows !== b.rows || a.sum !== b.sum) throw new MoveRefused(`The copy of ${t.name} is not the same as the original.`);
    rows += a.rows;
    compared += sizes.get(t.name) ?? 0;
  }

  await target.query(
    `INSERT INTO public.setting (key, value) VALUES ($1, to_jsonb($2::text)) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
    [DATABASE_ID_KEY, databaseId],
  );
  stopIfAsked();
  report("switch", tables.length, tables.length, 96);
  await target.query("COMMIT");
  // Only makes the first queries faster.
  await target.query("ANALYZE").catch(() => undefined);
  return { tables: tables.length, rows };
}

/** Ends a client at once, also in the middle of a query. The server undoes its transaction. */
function cut(client: pg.Client | undefined): void {
  (client as unknown as { connection?: { stream?: { destroy: () => void } } } | undefined)?.connection?.stream?.destroy();
}

const stamp = () => new Date().toISOString().replace(/\D/g, "").slice(0, 14);

/** Gives a local database another name, so nothing opens it by mistake. */
async function rename(admin: pg.Client, from: string, to: string): Promise<void> {
  await admin.query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", [from]);
  await admin.query(`ALTER DATABASE ${id(from)} RENAME TO ${id(to)}`);
}

const databaseExists = async (admin: pg.Client, name: string): Promise<boolean> =>
  (await admin.query("SELECT 1 FROM pg_database WHERE datname = $1", [name])).rowCount === 1;

async function withLocalAdmin<T>(config: Config, work: (admin: pg.Client) => Promise<T>): Promise<T> {
  const admin = await openClient(localDatabase(config).client("postgres"));
  try {
    return await work(admin);
  } finally {
    await admin.end().catch(() => undefined);
  }
}

/**
 * While another server holds the data, the local database must not have its usual name: a lost
 * connection file, or an older version of the platform, would otherwise go on with old data.
 * Done after a move and checked at every start, in case a move was cut off right before it.
 */
export async function setLocalAside(config: Config): Promise<string | null> {
  const local = localDatabase(config);
  return withLocalAdmin(config, async (admin) => {
    if (!(await databaseExists(admin, local.name))) return null;
    const client = await openClient(local.client());
    const used = (await client.query<{ t: string | null }>("SELECT to_regclass('public.setting')::text AS t")).rows[0]!.t !== null;
    await client.end();
    if (!used) return null;
    const name = `sbom_old_${stamp()}`;
    await rename(admin, local.name, name);
    return name;
  });
}

export async function previousDatabases(config: Config): Promise<PreviousDatabase[]> {
  return withLocalAdmin(config, async (admin) => {
    const { rows } = await admin.query<{ name: string; bytes: string | number }>(
      "SELECT datname AS name, pg_database_size(oid) AS bytes FROM pg_database WHERE datname LIKE 'sbom\\_old\\_%' ORDER BY datname DESC",
    );
    return rows.flatMap((r) => {
      const at = PREVIOUS.exec(r.name);
      return at ? [{ name: r.name, sizeBytes: Number(r.bytes), movedAt: `${at[1]}-${at[2]}-${at[3]}T${at[4]}:${at[5]}:${at[6]}.000Z` }] : [];
    });
  });
}

export async function dropPreviousDatabase(config: Config, name: string): Promise<void> {
  if (!PREVIOUS.test(name)) throw new MoveRefused("That is not a previous database.");
  await withLocalAdmin(config, (admin) => admin.query(`DROP DATABASE IF EXISTS ${id(name)}`));
}

/** Goes back to the newest previous local database WITHOUT copying: for when the other server is lost for good. */
export async function reopenPreviousDatabase(config: Config): Promise<PreviousDatabase> {
  const newest = (await previousDatabases(config))[0];
  if (!newest) throw new MoveRefused("There is no previous database on this server.");
  const { name } = localDatabase(config);
  await withLocalAdmin(config, async (admin) => {
    if (await databaseExists(admin, name)) throw new MoveRefused(`A database named ${name} already exists on this server.`);
    await rename(admin, newest.name, name);
  });
  removeActive(config);
  return newest;
}

/** The whole move, up to and including the switch. Throws with the present database still in use. */
export async function moveDatabase(
  config: Config,
  to: { to: "external"; connection: ExternalConnection } | { to: "here" },
  options: MoveOptions,
): Promise<{ tables: number; rows: number }> {
  const active = readActive(config);
  const local = localDatabase(config);
  if (to.to === "external" && active) throw new MoveRefused("The data is already on another server. Move it back first.");
  if (to.to === "here" && !active) throw new MoveRefused("The data is already on this server.");

  let source: pg.Client | undefined;
  let target: pg.Client | undefined;
  const stop = () => {
    cut(source);
    cut(target);
  };
  options.signal.addEventListener("abort", stop, { once: true });
  try {
    if (to.to === "external") {
      source = await openClient(local.client());
      target = await openClient(externalClientConfig(config, to.connection));
      const databaseId = randomUUID();
      const result = await copyDatabase(source, target, databaseId, options);
      writeActive(config, { connection: to.connection, databaseId, since: new Date().toISOString() });
      await source.end().catch(() => undefined);
      return result;
    }
    await withLocalAdmin(config, async (admin) => {
      // Left over from a move back that was cut off.
      await admin.query(`DROP DATABASE IF EXISTS ${id(INCOMING)} WITH (FORCE)`);
      await admin.query(`CREATE DATABASE ${id(INCOMING)} TEMPLATE template0 ENCODING 'UTF8'`);
    });
    source = await openClient(externalClientConfig(config, active!.connection));
    target = await openClient(local.client(INCOMING));
    const result = await copyDatabase(source, target, randomUUID(), options);
    await target.end().catch(() => undefined);
    await withLocalAdmin(config, async (admin) => {
      if (await databaseExists(admin, local.name)) await rename(admin, local.name, `sbom_old_${stamp()}`);
      await rename(admin, INCOMING, local.name);
    });
    removeActive(config);
    return result;
  } catch (err) {
    if (to.to === "here") {
      await withLocalAdmin(config, (admin) => admin.query(`DROP DATABASE IF EXISTS ${id(INCOMING)} WITH (FORCE)`)).catch(() => undefined);
    }
    throw options.signal.aborted ? new MoveStopped("Stopped.") : err;
  } finally {
    options.signal.removeEventListener("abort", stop);
    await Promise.all([source?.end().catch(() => undefined), target?.end().catch(() => undefined)]);
  }
}
