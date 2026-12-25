import { createHash, randomBytes } from "node:crypto";
import { sql } from "drizzle-orm";
import type { z } from "zod";
import type { databaseConnectionSchema, databaseMoveSchema, DatabaseStatus, DatabaseTestResult, ServerCertificate } from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import {
  configDir,
  lastBackupAt,
  readActive,
  readResult,
  writeActive,
  writePending,
  type ActiveExternal,
  type ExternalConnection,
} from "../../db/connection-file.js";
import { explainConnectError, testDatabase } from "../../db/database-check.js";
import { dropPreviousDatabase, MoveRefused, previousDatabases } from "../../db/database-move.js";
import { describeCertificate, fetchServerCertificate } from "../../db/server-certificate.js";
import { AppError, BadRequestError } from "../../lib/errors.js";
import { canRestart, requestRestart } from "../../restart.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { rowsOf } from "../projects/project-instances.service.js";

type ConnectionInput = z.output<typeof databaseConnectionSchema>;
const refused = (message: string) => new AppError({ statusCode: 409, code: "database_move_refused", message });

/**
 * Administration > Database: where the data is kept, a test of another server, and asking for a
 * move. The move itself runs in start.ts, with this server stopped.
 */
export class DatabaseService {
  constructor(private readonly deps: { db: Database; config: Config; audit: AuditService }) {}

  async status(): Promise<DatabaseStatus> {
    const { config, db } = this.deps;
    const active = readActive(config);
    const start = performance.now();
    await db.execute(sql`SELECT 1`);
    const answersInMs = Math.round((performance.now() - start) * 10) / 10;
    const facts = rowsOf(await db.execute(sql`
      SELECT current_setting('server_version') AS version, pg_database_size(current_database())::text AS size`))[0]!;
    const cannotMove = this.cannotMove();
    return {
      where: active ? "external" : "here",
      version: String(facts.version),
      sizeBytes: Number(facts.size),
      answersInMs,
      external: active ? this.shown(active) : null,
      lastBackupAt: lastBackupAt(config),
      cannotMove,
      previous: cannotMove === null ? await previousDatabases(config).catch(() => []) : [],
      lastMove: readResult(config),
    };
  }

  private shown({ connection: { password: _password, pinnedCertificate, ...rest }, since }: ActiveExternal): DatabaseStatus["external"] {
    return { ...rest, certificate: rest.encryption === "pinned" ? describeCertificate(pinnedCertificate) : null, since };
  }

  private cannotMove(): string | null {
    const { config } = this.deps;
    if (!configDir(config) || !canRestart()) return "This installation was not started from the server image, so its database cannot be moved here.";
    if (!config.SECRETS_KEY) return "SECRETS_KEY is not set in the installation's .env, so a database password cannot be stored. Set it and restart.";
    return null;
  }

  private checkCanMove(): void {
    const why = this.cannotMove();
    if (why) throw refused(why);
  }

  private pinned(pem: string): string {
    try {
      return describeCertificate(pem).pem;
    } catch {
      throw new BadRequestError("The confirmed certificate cannot be read. Fetch it again.");
    }
  }

  /** What the server shows, for a person to compare. Nothing is trusted by this. */
  async certificate({ host, port }: { host: string; port: number }): Promise<ServerCertificate> {
    try {
      return await fetchServerCertificate(host, port);
    } catch (err) {
      throw new BadRequestError(explainConnectError(err, { host, port, user: "", database: "" }).text);
    }
  }

  /** How the connection is protected, for the audit log. */
  private protection(c: ExternalConnection): Record<string, string> {
    return { encryption: c.encryption, ...(c.encryption === "pinned" ? { certificate: describeCertificate(c.pinnedCertificate).fingerprint } : {}) };
  }

  /** The form, with the stored password when none was typed and the server is the same one. */
  private complete(input: ConnectionInput, active: ActiveExternal | null): ExternalConnection {
    const { password, acceptUnencrypted: _accepted, ...fields } = input;
    // Only what belongs to the chosen encryption is kept.
    const rest = {
      ...fields,
      caCertificate: fields.encryption === "ca" ? fields.caCertificate : "",
      pinnedCertificate: fields.encryption === "pinned" ? this.pinned(fields.pinnedCertificate) : "",
    };
    if (password !== undefined) return { ...rest, password };
    if (!active) throw new BadRequestError("Enter the password.");
    // Never sent to a server it was not typed for.
    if (rest.host !== active.connection.host || rest.port !== active.connection.port) throw new BadRequestError("Enter the password again: the server changed.");
    return { ...rest, password: active.connection.password };
  }

  /** Changes nothing, here or there. Without a connection, tests the one in use. */
  async test(input?: ConnectionInput): Promise<DatabaseTestResult> {
    const active = readActive(this.deps.config);
    if (!input && !active) throw new BadRequestError("Enter the connection to test.");
    const connection = input ? this.complete(input, active) : active!.connection;
    return testDatabase(this.deps.config, connection, active ? { databaseId: active.databaseId } : { empty: true });
  }

  /** Another address, password or certificate for the database in use. */
  async changeConnection(input: ConnectionInput, actor: Actor): Promise<DatabaseTestResult> {
    this.checkCanMove();
    const { config, audit } = this.deps;
    const active = readActive(config);
    if (!active) throw refused("The database is on this server, so there is no connection to change.");
    const connection = this.complete(input, active);
    const result = await testDatabase(config, connection, { databaseId: active.databaseId });
    if (!result.ok) return result;
    await audit.record({
      actor,
      action: "database.connection_changed",
      targetType: "database",
      metadata: { host: connection.host, port: connection.port, database: connection.database, user: connection.user, ...this.protection(connection), passwordChanged: input.password !== undefined },
    });
    writeActive(config, { ...active, connection });
    requestRestart();
    return result;
  }

  /** Files the move and restarts into it. The token lets this browser stop it: nobody can sign in meanwhile. */
  async requestMove(input: z.output<typeof databaseMoveSchema>, actor: Actor): Promise<{ stopToken: string }> {
    this.checkCanMove();
    const { config, audit } = this.deps;
    const active = readActive(config);
    if (input.to === "here" ? !active : active) throw refused(input.to === "here" ? "The data is already on this server." : "The data is already on another server. Move it back first.");
    const connection = input.to === "external" ? this.complete(input.connection, null) : null;
    if (connection) {
      const test = await testDatabase(config, connection, { empty: true });
      const problem = test.checks.find((c) => !c.ok);
      if (problem) throw refused(`${problem.name}: ${problem.text}`);
    }
    const stopToken = randomBytes(24).toString("base64url");
    // Before the copy, so the entry is in both databases.
    await audit.record({
      actor,
      action: "database.move_requested",
      targetType: "database",
      metadata: { to: input.to, ...(connection ? { host: connection.host, port: connection.port, database: connection.database, ...this.protection(connection) } : {}) },
    });
    const common = { stopTokenHash: createHash("sha256").update(stopToken).digest("hex"), requestedAt: new Date().toISOString(), started: false };
    writePending(config, connection ? { ...common, to: "external", connection } : { ...common, to: "here" });
    requestRestart();
    return { stopToken };
  }

  async deletePrevious(name: string, actor: Actor): Promise<void> {
    this.checkCanMove();
    if (!(await previousDatabases(this.deps.config)).some((p) => p.name === name)) throw new AppError({ statusCode: 404, code: "not_found", message: "That previous database is no longer there." });
    try {
      await dropPreviousDatabase(this.deps.config, name);
    } catch (err) {
      if (err instanceof MoveRefused) throw refused(err.message);
      throw err;
    }
    await this.deps.audit.record({ actor, action: "database.previous_deleted", targetType: "database", metadata: { name } });
  }
}
