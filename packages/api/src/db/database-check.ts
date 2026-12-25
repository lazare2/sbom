import type { EventEmitter } from "node:events";
import type { TLSSocket } from "node:tls";
import pg from "pg";
import type { DatabaseCheck, DatabaseTestResult } from "@sbom/shared";
import type { Config } from "../config.js";
import { DATABASE_ID_KEY, externalClientConfig, OTHER_CERTIFICATE, toolSettings, type ExternalConnection } from "./connection-file.js";

/** The PostgreSQL versions the platform is tested on. */
export const OLDEST_POSTGRES = 16;
export const NEWEST_POSTGRES = 19;
const EXTENSIONS = ["pg_trgm", "pgcrypto"];

/** `err` and everything it wraps. */
function* causes(err: unknown): Generator<{ code?: string; message: string }> {
  let current: unknown = err;
  for (let depth = 0; depth < 6 && typeof current === "object" && current !== null; depth++) {
    const e = current as { code?: unknown; message?: unknown; cause?: unknown; errors?: unknown[] };
    yield { ...(typeof e.code === "string" ? { code: e.code } : {}), message: String(e.message ?? "") };
    // Node wraps one refusal per address (IPv6, IPv4) in an AggregateError.
    current = e.cause ?? e.errors?.[0];
  }
}

const NETWORK = new Set(["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH", "ECONNRESET", "EPIPE"]);
/** Shutting down, starting up, no room for one more connection, connection lost, sign-in refused, no such database. */
const SERVER_SIDE = /^(57P0[1-5]|53300|08...|28P01|28000|3D000)$/;
const LOST = /timeout exceeded when trying to connect|Connection terminated|timeout expired|not queryable|Client was closed/i;

/** Whether this may mean that the database cannot be reached. Other services fail with the same codes: ask the database to be sure. */
export function looksLikeLostDatabase(err: unknown): boolean {
  for (const { code, message } of causes(err)) {
    if (code && (NETWORK.has(code) || SERVER_SIDE.test(code))) return true;
    if (LOST.test(message)) return true;
  }
  return false;
}

const NOT_ENCRYPTED = "None. The connection is not encrypted";

type Refusal = { check: DatabaseCheck["name"]; text: string };

/** Why a connection failed, for a person who has to do something about it. */
export function explainConnectError(err: unknown, c: Pick<ExternalConnection, "host" | "port" | "user" | "database"> & Partial<Pick<ExternalConnection, "encryption">>): Refusal {
  const all = [...causes(err)];
  const has = (...codes: string[]) => all.some((e) => e.code !== undefined && codes.includes(e.code));
  const says = (pattern: RegExp) => all.some((e) => pattern.test(e.message));
  if (has("ENOTFOUND", "EAI_AGAIN")) return { check: "Server", text: `The name ${c.host} is not known on this network. Check the spelling.` };
  if (has("ECONNREFUSED")) return { check: "Server", text: `${c.host} refuses connections on port ${c.port}. Check the port, and that PostgreSQL accepts connections from other servers.` };
  if (has("ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH") || says(/timeout/i)) {
    return { check: "Server", text: `No answer from ${c.host} on port ${c.port}. A firewall probably blocks it: ask for access from this server.` };
  }
  if (says(/does not support SSL/i)) return { check: "Certificate", text: "The server offers no encrypted connections. Ask the database team to switch on TLS (ssl = on), or choose \"Not encrypted\"." };
  const untrusted = has("SELF_SIGNED_CERT_IN_CHAIN", "DEPTH_ZERO_SELF_SIGNED_CERT", "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "UNABLE_TO_GET_ISSUER_CERT", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY");
  if (has(OTHER_CERTIFICATE) || (untrusted && c.encryption === "pinned")) {
    return { check: "Certificate", text: "The server shows another certificate than the one that was confirmed. Ask the database team whether they renewed it. If they did, confirm the new one." };
  }
  if (has("ERR_TLS_CERT_ALTNAME_INVALID")) {
    return { check: "Certificate", text: `The server's certificate is not for the name ${c.host}. Use the name that is on the certificate, or trust this server's certificate.` };
  }
  if (has("CERT_HAS_EXPIRED")) return { check: "Certificate", text: "The server's certificate has expired. Ask the database team for a new one." };
  if (untrusted) {
    return { check: "Certificate", text: "The server's certificate comes from a CA this server does not know. Paste your organization's CA certificate, or trust this server's certificate." };
  }
  if (has("28P01")) return { check: "Sign-in", text: `The password of user ${c.user} is wrong, or the user does not exist.` };
  if (has("28000") && c.encryption === "none" && says(/no encryption|SSL off/i)) {
    return { check: "Sign-in", text: `The server does not let user ${c.user} in without encryption. Choose one of the encrypted connections, or ask the database team (pg_hba.conf).` };
  }
  if (has("28000")) return { check: "Sign-in", text: `The server does not let user ${c.user} in from this address. Ask the database team to allow it (pg_hba.conf).` };
  if (has("3D000")) return { check: "Sign-in", text: `There is no database named ${c.database} on that server.` };
  if (has("53300")) return { check: "Free connections", text: "The server has no free connections left. Ask the database team for at least 10." };
  if (has("57P03")) return { check: "Server", text: "PostgreSQL is still starting. Try again in a minute." };
  if (has("ECONNRESET", "EPIPE") || says(/Connection terminated/i)) return { check: "Server", text: `${c.host} closed the connection. Is this the PostgreSQL port?` };
  if (all.some((e) => e.code?.startsWith("ERR_SSL") || e.code?.startsWith("ERR_TLS") || e.code?.startsWith("CERT_"))) {
    return { check: "Certificate", text: `The encrypted connection failed: ${all[0]?.message ?? "unknown reason"}` };
  }
  return { check: "Server", text: all[0]?.message || "The connection failed for an unknown reason." };
}

export async function openClient(config: pg.ClientConfig, prepare?: (client: pg.Client) => void): Promise<pg.Client> {
  const client = new pg.Client(config);
  prepare?.(client);
  // A lost connection also fails the query that was running; without a listener it would end the process.
  client.on("error", () => undefined);
  try {
    await client.connect();
  } catch (err) {
    void client.end().catch(() => undefined);
    throw err;
  }
  return client;
}

/** Tables, views and sequences that belong to nobody's extension, and whose they are. */
async function contentOf(client: pg.Client): Promise<{ objects: number; platform: boolean; databaseId: string | null }> {
  const { rows } = await client.query<{ objects: number; migrations: string | null; setting: string | null }>(`
    SELECT count(*)::int AS objects,
           to_regclass('drizzle.__drizzle_migrations')::text AS migrations,
           to_regclass('public.setting')::text AS setting
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
      AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')`);
  const found = rows[0]!;
  const platform = found.migrations !== null && found.setting !== null;
  if (!platform) return { objects: found.objects, platform, databaseId: null };
  const id = await client.query<{ id: string }>("SELECT value #>> '{}' AS id FROM public.setting WHERE key = $1", [DATABASE_ID_KEY]);
  return { objects: found.objects, platform, databaseId: id.rows[0]?.id ?? null };
}

export const readDatabaseId = async (client: pg.Client): Promise<string | null> => (await contentOf(client)).databaseId;

/**
 * Everything a database on another server needs, checked without changing anything on it.
 *
 * `expect` is what it must hold: nothing before a move, or the platform's own data (by its id) when
 * the connection to a database in use changes.
 */
export async function testDatabase(
  config: Config,
  connection: ExternalConnection,
  expect: { empty: true } | { databaseId: string },
): Promise<DatabaseTestResult> {
  const checks: DatabaseCheck[] = [];
  const add = (name: DatabaseCheck["name"], ok: boolean, text: string, warn = false) => checks.push({ name, ok, text, ...(warn ? { warn } : {}) });
  const encrypted = connection.encryption !== "none";
  const done = (): DatabaseTestResult => ({ ok: checks.every((c) => c.ok), checks });

  let client: pg.Client;
  // What the server offers for signing in, when it asks for a password the modern way (SCRAM).
  let offered: string[] = [];
  try {
    client = await openClient(externalClientConfig(config, connection), (c) => {
      (c as unknown as { connection: EventEmitter }).connection.once("authenticationSASL", (msg: { mechanisms: string[] }) => { offered = msg.mechanisms; });
    });
  } catch (err) {
    const refusal = explainConnectError(err, connection);
    // What came before the refusal did work, and saying so narrows the search.
    const order: DatabaseCheck["name"][] = ["Server", "Certificate", "Sign-in"];
    const reached = order.indexOf(refusal.check);
    for (const name of reached === -1 ? order.slice(0, 2) : order.slice(0, reached)) {
      if (name === "Certificate" && !encrypted) add(name, true, NOT_ENCRYPTED, true);
      else add(name, true, name === "Server" ? "Reached" : "Trusted");
    }
    add(refusal.check, false, refusal.text);
    return done();
  }

  try {
    const times: number[] = [];
    for (let i = 0; i < 5; i++) {
      const start = performance.now();
      await client.query("SELECT 1");
      times.push(performance.now() - start);
    }
    const ms = times.sort((a, b) => a - b)[2]!;
    const answers = ms < 1 ? "less than 1 ms" : `${Math.round(ms)} ms`;
    add("Server", true, `Answers in ${answers}${ms > 10 ? ". That is slow: every page would take longer" : ""}`);

    if (encrypted) {
      const socket = (client as unknown as { connection: { stream: TLSSocket } }).connection.stream;
      const until = new Date(socket.getPeerCertificate().valid_to);
      const what = connection.encryption === "pinned" ? "The confirmed one" : "Trusted";
      add("Certificate", true, Number.isNaN(until.getTime()) ? what : `${what}, valid until ${until.toISOString().slice(0, 10)}`);
    } else {
      add("Certificate", true, NOT_ENCRYPTED, true);
    }
    // Backups of such a server need it: see toolSettings.
    const canBackUp = toolSettings(config, connection).PGCHANNELBINDING !== "require" || offered.includes("SCRAM-SHA-256-PLUS");
    add(
      "Sign-in",
      canBackUp,
      canBackUp
        ? `User ${connection.user}`
        : "The server does not sign users in with SCRAM, which backups need when a certificate is trusted by hand. Paste the CA certificate instead, or ask the database team for SCRAM (scram-sha-256).",
    );

    const { rows } = await client.query<{
      num: number; version: string; encoding: string; replica: boolean; readonly: string;
      make_schema: boolean; make_table: boolean; temp: boolean; free: number;
    }>(`
      SELECT current_setting('server_version_num')::int AS num, current_setting('server_version') AS version,
             pg_encoding_to_char(d.encoding) AS encoding, pg_is_in_recovery() AS replica,
             current_setting('default_transaction_read_only') AS readonly,
             has_database_privilege(d.oid, 'CREATE') AS make_schema,
             coalesce(has_schema_privilege(to_regnamespace('public')::oid, 'CREATE'), false) AS make_table,
             has_database_privilege(d.oid, 'TEMP') AS temp,
             least(
               current_setting('max_connections')::int - current_setting('superuser_reserved_connections')::int
                 - (SELECT count(*)::int FROM pg_stat_activity WHERE backend_type = 'client backend'),
               CASE WHEN d.datconnlimit < 0 THEN 100000 ELSE d.datconnlimit
                 - (SELECT count(*)::int FROM pg_stat_activity a WHERE a.datid = d.oid AND a.backend_type = 'client backend') END,
               CASE WHEN r.rolconnlimit < 0 THEN 100000 ELSE r.rolconnlimit
                 - (SELECT count(*)::int FROM pg_stat_activity a WHERE a.usesysid = r.oid AND a.backend_type = 'client backend') END
             ) + 1 AS free
      FROM pg_database d, pg_roles r WHERE d.datname = current_database() AND r.rolname = current_user`);
    const s = rows[0]!;
    const major = Math.floor(s.num / 10_000);
    add(
      "Version",
      major >= OLDEST_POSTGRES && major <= NEWEST_POSTGRES,
      major >= OLDEST_POSTGRES && major <= NEWEST_POSTGRES
        ? `PostgreSQL ${s.version}`
        : `PostgreSQL ${s.version}. The platform needs version ${OLDEST_POSTGRES} to ${NEWEST_POSTGRES}.`,
    );

    const missing = [
      ...(s.replica || s.readonly === "on" ? ["This is a read-only copy of a database. Use the address of the main server"] : []),
      ...(s.encoding !== "UTF8" ? [`The database's encoding is ${s.encoding}. It has to be created with UTF8`] : []),
      ...(!s.make_schema || !s.make_table || !s.temp ? [`User ${connection.user} may not create everything it needs. Make it the owner of the database`] : []),
    ];
    add("Rights", missing.length === 0, missing.length === 0 ? "May create tables" : `${missing.join(". ")}.`);

    const extensions = await client.query<{ name: string; installed: boolean; available: boolean; trusted: boolean }>(
      `SELECT w.name, e.oid IS NOT NULL AS installed, count(v.name) > 0 AS available, coalesce(bool_or(v.trusted), false) AS trusted
       FROM unnest($1::text[]) AS w(name) LEFT JOIN pg_extension e ON e.extname = w.name
       LEFT JOIN pg_available_extension_versions v ON v.name = w.name GROUP BY w.name, e.oid ORDER BY w.name`,
      [EXTENSIONS],
    );
    const absent = extensions.rows.filter((e) => !e.installed);
    // The owner of a database may add a trusted extension: the move does it.
    const blocked = absent.filter((e) => !e.available || !e.trusted || !s.make_schema);
    add(
      "Extensions",
      blocked.length === 0,
      blocked.length === 0
        ? absent.length === 0
          ? EXTENSIONS.join(", ")
          : `${absent.map((e) => e.name).join(", ")} will be added by the move`
        : blocked.some((e) => !e.available)
          ? `${blocked.map((e) => e.name).join(" and ")} is not installed on the server. Ask the database team for PostgreSQL's "contrib" package.`
          : `Missing. Ask the database team to run in this database: ${blocked.map((e) => `CREATE EXTENSION ${e.name};`).join(" ")}`,
    );

    const content = await contentOf(client);
    if ("empty" in expect) {
      add(
        "Content",
        content.objects === 0,
        content.objects === 0
          ? "Empty"
          : content.platform
            ? "It already holds the data of an SBOM Platform. Nothing is ever overwritten: ask the database team for an empty database."
            : `Not empty: it holds ${content.objects === 1 ? "a table or view" : `${content.objects} tables or views`} of something else. Use an empty database, so nothing is overwritten.`,
      );
    } else {
      const same = content.databaseId === expect.databaseId;
      add("Content", same, same ? "This platform's data" : "This is not the database the platform uses now. To use another one, move the data.");
    }

    const need = config.DATABASE_POOL_MAX;
    add("Free connections", s.free >= need, s.free >= need ? (s.free > 1000 ? "Enough" : String(s.free)) : `Only ${Math.max(0, s.free)}. The platform needs ${need}.`);
  } catch (err) {
    const refusal = explainConnectError(err, connection);
    add(refusal.check, false, refusal.text);
  } finally {
    await client.end().catch(() => undefined);
  }
  return done();
}
