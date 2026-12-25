import { X509Certificate } from "node:crypto";
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { join } from "node:path";
import type pg from "pg";
import type { DatabaseEncryption, DatabaseMoveResult } from "@sbom/shared";
import type { Config } from "../config.js";
import { trustedCertificates } from "../lib/ca-certificates.js";
import { openSecret, sealSecret } from "../lib/secret-box.js";
import { isSelfSigned } from "./server-certificate.js";

/*
  Which database the platform uses, and a move that is waiting or has ended.

  Kept in files on a small volume of their own (PLATFORM_CONFIG_DIR), never in the database: the
  platform needs them to open the database. No file means the database installed with the platform
  (DATABASE_URL). The password is sealed with SECRETS_KEY.
*/

export interface ExternalConnection {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  caCertificate: string;
  encryption: DatabaseEncryption;
  /** The one certificate that is accepted, with `pinned`. */
  pinnedCertificate: string;
}

interface SealedConnection extends Omit<ExternalConnection, "password"> {
  passwordSealed: string;
}

export interface ActiveExternal {
  connection: ExternalConnection;
  /** Written into the database at the move, so another database is never mistaken for it. */
  databaseId: string;
  since: string;
}

export type PendingMove = { stopTokenHash: string; requestedAt: string; started: boolean } & (
  | { to: "external"; connection: ExternalConnection }
  | { to: "here" }
);

/** The setting that holds the id of a database that was moved. */
export const DATABASE_ID_KEY = "platform.database_id";

const ACTIVE = "database.json";
const PENDING = "database-move.json";
const RESULT = "database-last-move.json";
const LAST_BACKUP = "last-backup";

export class ConnectionFileError extends Error {}

/** The folder, or null on an installation without one (development). */
export function configDir(config: Config): string | null {
  return config.PLATFORM_CONFIG_DIR && existsSync(config.PLATFORM_CONFIG_DIR) ? config.PLATFORM_CONFIG_DIR : null;
}

function read<T>(config: Config, name: string): T | null {
  const dir = configDir(config);
  if (!dir || !existsSync(join(dir, name))) return null;
  try {
    return JSON.parse(readFileSync(join(dir, name), "utf8")) as T;
  } catch {
    throw new ConnectionFileError(`${join(dir, name)} cannot be read.`);
  }
}

/** Whole or not at all, also when the machine loses power. */
function write(config: Config, name: string, value: unknown): void {
  const dir = configDir(config);
  if (!dir) throw new ConnectionFileError("This installation has no folder for the database connection (PLATFORM_CONFIG_DIR).");
  const target = join(dir, name);
  const part = `${target}.part`;
  const fd = openSync(part, "w", 0o600);
  try {
    writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(part, target);
}

function remove(config: Config, name: string): void {
  const dir = configDir(config);
  if (dir) rmSync(join(dir, name), { force: true });
}

function key(config: Config): string {
  if (!config.SECRETS_KEY) throw new ConnectionFileError("SECRETS_KEY is not set, so the database password cannot be stored or read.");
  return config.SECRETS_KEY;
}

function seal(config: Config, { password, ...rest }: ExternalConnection): SealedConnection {
  return { ...rest, passwordSealed: sealSecret(password, key(config)) };
}

function open(config: Config, { passwordSealed, ...rest }: SealedConnection): ExternalConnection {
  try {
    return { ...rest, password: openSecret(passwordSealed, key(config)) };
  } catch (err) {
    if (err instanceof ConnectionFileError) throw err;
    throw new ConnectionFileError("The stored database password cannot be read: SECRETS_KEY has changed since it was saved.");
  }
}

export function readActive(config: Config): ActiveExternal | null {
  const stored = read<{ connection: SealedConnection; databaseId: string; since: string }>(config, ACTIVE);
  return stored && { ...stored, connection: open(config, stored.connection) };
}
export function writeActive(config: Config, active: ActiveExternal): void {
  write(config, ACTIVE, { ...active, connection: seal(config, active.connection) });
}
export const removeActive = (config: Config): void => remove(config, ACTIVE);

export function readPending(config: Config): PendingMove | null {
  const stored = read<Record<string, unknown> & { connection?: SealedConnection }>(config, PENDING);
  if (!stored) return null;
  return (stored.connection ? { ...stored, connection: open(config, stored.connection) } : stored) as unknown as PendingMove;
}
export function writePending(config: Config, move: PendingMove): void {
  write(config, PENDING, move.to === "external" ? { ...move, connection: seal(config, move.connection) } : move);
}
export const removePending = (config: Config): void => remove(config, PENDING);

export const readResult = (config: Config): DatabaseMoveResult | null => read(config, RESULT);
export const writeResult = (config: Config, result: DatabaseMoveResult): void => write(config, RESULT, result);

/** Written by backup.sh after a backup that could be read back. */
export function lastBackupAt(config: Config): string | null {
  const dir = configDir(config);
  if (!dir || !existsSync(join(dir, LAST_BACKUP))) return null;
  const at = new Date(readFileSync(join(dir, LAST_BACKUP), "utf8").trim());
  return Number.isNaN(at.getTime()) ? null : at.toISOString();
}

/** Every CA certificate the connection trusts: public ones, the ca folder, and the pasted one. */
export const databaseCertificates = (config: Config, c: Pick<ExternalConnection, "caCertificate">): string[] =>
  trustedCertificates(config.GRYPE_DB_CA_DIR || null, c.caCertificate);

/** The code of the error when a server shows another certificate than the confirmed one. */
export const OTHER_CERTIFICATE = "ERR_DATABASE_OTHER_CERTIFICATE";

/**
 * Which certificate is accepted. Node checks it before pg sends the user or the password, so a
 * refused server learns neither.
 */
function sslOptions(config: Config, c: ExternalConnection): Exclude<pg.ClientConfig["ssl"], undefined> {
  if (c.encryption === "none") return false;
  const servername = isIP(c.host) ? {} : { servername: c.host };
  if (c.encryption !== "pinned") return { ca: databaseCertificates(config, c), rejectUnauthorized: true, ...servername };
  const { fingerprint256 } = new X509Certificate(c.pinnedCertificate);
  return {
    // The confirmed certificate is the only one trusted, also when a CA signed it (partial chain).
    ca: [c.pinnedCertificate],
    allowPartialTrustChain: true,
    rejectUnauthorized: true,
    // Instead of the name. Also refuses what a confirmed certificate may have signed itself.
    checkServerIdentity: (_host, shown) =>
      shown.fingerprint256 === fingerprint256 ? undefined : Object.assign(new Error("The server showed another certificate"), { code: OTHER_CERTIFICATE }),
    ...servername,
  };
}

/** The same rules for pg_dump and the other tools of PostgreSQL (libpq). */
export function toolSettings(config: Config, c: ExternalConnection): { PGSSLMODE: string; PGCHANNELBINDING: string; CA: string } {
  if (c.encryption === "none") return { PGSSLMODE: "disable", PGCHANNELBINDING: "disable", CA: "" };
  if (c.encryption !== "pinned") return { PGSSLMODE: "verify-full", PGCHANNELBINDING: "prefer", CA: databaseCertificates(config, c).join("\n") };
  // They accept one certificate only when it is signed by itself. Otherwise the server has to prove,
  // over this very connection, that it knows the password: nobody in between can.
  return isSelfSigned(new X509Certificate(c.pinnedCertificate))
    ? { PGSSLMODE: "verify-ca", PGCHANNELBINDING: "prefer", CA: c.pinnedCertificate }
    : { PGSSLMODE: "require", PGCHANNELBINDING: "require", CA: "" };
}

export function externalClientConfig(config: Config, c: ExternalConnection): pg.ClientConfig {
  return {
    host: c.host,
    port: c.port,
    database: c.database,
    user: c.user,
    password: c.password,
    ssl: sslOptions(config, c),
    // A firewall between the two servers forgets connections that say nothing.
    keepAlive: true,
    connectionTimeoutMillis: 10_000,
  };
}

/**
 * Run on every connection to another server. When the platform's machine loses power, that server
 * otherwise keeps its sessions, and what they had locked, for two hours.
 */
export const NOTICE_LOST_CLIENT = "SET tcp_keepalives_idle = 30; SET tcp_keepalives_interval = 10; SET tcp_keepalives_count = 3";

/** How to reach the database in use. */
export function activeClientConfig(config: Config): pg.ClientConfig {
  const active = readActive(config);
  return active
    ? externalClientConfig(config, active.connection)
    : { connectionString: config.DATABASE_URL, connectionTimeoutMillis: 10_000 };
}

/** The database installed with the platform: its name, and how to reach another one on that server. */
export function localDatabase(config: Config): { name: string; client: (database?: string) => pg.ClientConfig } {
  const url = new URL(config.DATABASE_URL);
  const name = decodeURIComponent(url.pathname.slice(1));
  return {
    name,
    client: (database = name) => {
      const other = new URL(url);
      other.pathname = `/${encodeURIComponent(database)}`;
      return { connectionString: other.toString(), connectionTimeoutMillis: 10_000 };
    },
  };
}
