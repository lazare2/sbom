import { sql } from "drizzle-orm";
import type { DirectoryConnection, DirectoryDetectResponse, DirectoryDiagnosis, DirectoryGroup, DirectoryPasswordSignIn, DirectorySettings } from "@sbom/shared";
import { jsonSafe } from "../../lib/json-safe.js";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { setting } from "../../db/schema.js";
import { BadRequestError } from "../../lib/errors.js";
import { openSecret, sealSecret } from "../../lib/secret-box.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import { DirectoryError, type DirectoryConnector } from "./connector.js";
import { hintFor, LdapConnector } from "./ldap-connector.js";

/** A test that has not finished by then is reported as an unreachable server. */
const TEST_TIMEOUT_MS = 45_000;

async function withTimeout<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new DirectoryError("unreachable", `No answer within ${ms / 1000} seconds.`, "The server, or something in between, kept the connection open without answering.")),
      ms,
    );
  });
  try {
    return await Promise.race([work, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** A plain connection sends the password readable: only once an administrator has said so. */
function requireConsentForPlain(conn: DirectoryConnection): void {
  if (conn.security === "plain" && !conn.allowUnencrypted) {
    throw new BadRequestError(
      "A plain connection is unencrypted: the service account's password and everything read can be seen on the network. Tick the box to accept that, or use StartTLS or LDAPS.",
    );
  }
}

/** One setting row: the switch, the connection, its sealed password and the last test. */
export const DIRECTORY_SETTING_KEY = "directory.connection";

type StoredConnection = Omit<DirectoryConnection, "bindPassword">;
interface Stored {
  enabled: boolean;
  connection: StoredConnection | null;
  /** The service account's password, sealed with SECRETS_KEY. Never returned in any form. */
  passwordEnvelope: string | null;
  lastTest: DirectoryDiagnosis | null;
  /** Signing in with the AD password on the login form. Absent before 0.7.7: off. */
  passwordSignIn: DirectoryPasswordSignIn;
}
const EMPTY: Stored = { enabled: false, connection: null, passwordEnvelope: null, lastTest: null, passwordSignIn: { enabled: false, plainConfirmed: false } };

/**
 * The directory connection: stored, read back without its password, tested, and turned into a
 * connector for the rest of the platform.
 *
 * Off on a fresh install, like any feature that reaches another system. Saving a connection
 * does not switch it on: it can be set up and tested before anything acts on it.
 */
export class DirectoryService {
  constructor(
    private readonly deps: {
      db: Database;
      config: Config;
      audit: AuditService;
      /** Builds the connector; replaced in tests. */
      connectorFor?: (conn: DirectoryConnection & { bindPassword: string }) => DirectoryConnector;
    },
  ) {}

  private async read(): Promise<Stored> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${DIRECTORY_SETTING_KEY}
    `);
    const raw = rowsOf(rows)[0]?.value;
    if (!raw || typeof raw !== "object") return { ...EMPTY };
    const v = raw as Partial<Stored>;
    return {
      enabled: v.enabled === true,
      // Connections saved by 0.7.6 and earlier have no mode: they were all LDAPS.
      connection:
        v.connection && typeof v.connection === "object"
          ? {
              ...(v.connection as StoredConnection),
              security: (v.connection as StoredConnection).security ?? "ldaps",
              allowUnencrypted: (v.connection as StoredConnection).allowUnencrypted === true,
            }
          : null,
      passwordEnvelope: typeof v.passwordEnvelope === "string" ? v.passwordEnvelope : null,
      lastTest: v.lastTest && typeof v.lastTest === "object" ? (v.lastTest as DirectoryDiagnosis) : null,
      passwordSignIn: {
        enabled: v.passwordSignIn?.enabled === true,
        plainConfirmed: v.passwordSignIn?.plainConfirmed === true,
      },
    };
  }

  private async write(stored: Stored): Promise<void> {
    // Directory answers can carry a null character, which jsonb refuses (see jsonSafe).
    const next = jsonSafe(stored);
    await this.deps.db
      .insert(setting)
      .values({ key: DIRECTORY_SETTING_KEY, value: next })
      .onConflictDoUpdate({ target: setting.key, set: { value: next, updatedAt: new Date() } });
  }

  async enabled(): Promise<boolean> {
    return (await this.read()).enabled;
  }

  /** What the admin screen reads. Never the password, only whether one is stored. */
  async settings(): Promise<DirectorySettings> {
    const s = await this.read();
    const blockedBy = blockedBy_(s);
    return {
      enabled: s.enabled,
      connection: s.connection ? { ...s.connection, passwordConfigured: s.passwordEnvelope !== null } : null,
      lastTest: s.lastTest,
      passwordSignIn: { ...s.passwordSignIn, working: s.passwordSignIn.enabled && blockedBy === null, blockedBy: s.passwordSignIn.enabled ? blockedBy : null },
    };
  }

  /** Whether the login form takes AD passwords right now. */
  async passwordSignInWorking(): Promise<boolean> {
    const s = await this.read();
    return s.passwordSignIn.enabled && blockedBy_(s) === null;
  }

  /**
   * Switches AD password sign-in. On a plain connection it can only be switched on with the
   * administrator's confirmation that passwords then cross the network readable.
   */
  async setPasswordSignIn(input: DirectoryPasswordSignIn, actor: Actor): Promise<DirectorySettings> {
    const current = await this.read();
    if (input.enabled) {
      if (!current.connection) throw new BadRequestError("Set up and save the AD connection first.");
      if ((current.connection.security ?? "ldaps") === "plain" && !input.plainConfirmed) {
        throw new BadRequestError(
          "The AD connection is plain (unencrypted), so passwords would cross the network readable. Tick the box to accept that, or switch the connection to StartTLS or LDAPS.",
        );
      }
    }
    const next = { enabled: input.enabled, plainConfirmed: input.plainConfirmed };
    await this.write({ ...current, passwordSignIn: next });
    await this.deps.audit.record({
      actor,
      action: "directory.password_sign_in",
      targetType: "setting",
      targetId: DIRECTORY_SETTING_KEY,
      metadata: { from: current.passwordSignIn, to: next, security: current.connection?.security ?? null },
    });
    return this.settings();
  }

  /**
   * Saves the connection. An omitted password keeps the stored one, so a typo in a server name
   * can be fixed without re-entering a credential. Any change clears the last test: its result
   * described the connection as it was.
   */
  async save(input: DirectoryConnection, actor: Actor): Promise<DirectorySettings> {
    requireConsentForPlain(input);
    const current = await this.read();
    let envelope = current.passwordEnvelope;
    if (input.bindPassword !== undefined && input.bindPassword !== "") {
      const key = this.deps.config.SECRETS_KEY;
      if (!key) {
        throw new BadRequestError(
          "SECRETS_KEY is not set on this installation, so the password cannot be stored. Add it to .env and restart, then save again.",
        );
      }
      envelope = sealSecret(input.bindPassword, key);
    }
    const { bindPassword, ...connection } = input;
    if (connection.caCertificate === "") delete connection.caCertificate;
    await this.write({ ...current, connection, passwordEnvelope: envelope, lastTest: null });
    await this.deps.audit.record({
      actor,
      action: "directory.connection_update",
      targetType: "setting",
      targetId: DIRECTORY_SETTING_KEY,
      metadata: {
        servers: connection.servers,
        security: connection.security,
        baseDn: connection.baseDn,
        bindUser: connection.bindUser,
        passwordChanged: bindPassword !== undefined && bindPassword !== "",
      },
    });
    return this.settings();
  }

  async setEnabled(enabled: boolean, actor: Actor | null): Promise<void> {
    const current = await this.read();
    if (current.enabled === enabled) return;
    if (enabled && !current.connection) {
      throw new BadRequestError("Set up and save the directory connection first (Administration > Directory).");
    }
    await this.write({ ...current, enabled });
    await this.deps.audit.record({
      actor,
      action: "module.switch",
      targetType: "module",
      targetId: "directory",
      metadata: { enabled: { from: current.enabled, to: enabled } },
    });
  }

  /** A connector for the stored connection; a DirectoryError when it cannot be used. */
  async connector(): Promise<DirectoryConnector> {
    const s = await this.read();
    if (!s.connection || !s.passwordEnvelope) {
      throw new DirectoryError("not_configured", "No directory connection is set up.");
    }
    return this.build(s.connection, this.storedPassword(s.passwordEnvelope));
  }

  private build(connection: StoredConnection, bindPassword: string): DirectoryConnector {
    const conn = { ...connection, bindPassword } as DirectoryConnection & { bindPassword: string };
    return this.deps.connectorFor
      ? this.deps.connectorFor(conn)
      : new LdapConnector(conn, this.deps.config.GRYPE_DB_CA_DIR || null);
  }

  private storedPassword(envelope: string): string {
    const key = this.deps.config.SECRETS_KEY;
    if (!key) throw new DirectoryError("secrets_key_missing", "SECRETS_KEY is not set, so the stored password cannot be read.");
    try {
      return openSecret(envelope, key);
    } catch {
      throw new DirectoryError(
        "secrets_key_missing",
        "The stored password cannot be read (SECRETS_KEY changed since it was saved). Enter the password again.",
      );
    }
  }

  /**
   * Runs the connection test. With no `draft`, on the saved connection, and the result is kept for
   * the screen. With one, on the form as it is, unsaved: an empty password means the saved one,
   * and nothing is kept, since the result describes a connection that does not exist yet.
   *
   * Always answers with a diagnosis, never throws, and gives up after TEST_TIMEOUT_MS so a server
   * that never answers cannot leave the screen waiting.
   */
  async test(draft?: DirectoryConnection): Promise<DirectoryDiagnosis> {
    const current = await this.read();
    const security = (draft ?? current.connection)?.security ?? "ldaps";
    let result: DirectoryDiagnosis;
    try {
      let connector: DirectoryConnector;
      if (draft) {
        requireConsentForPlain(draft);
        const { bindPassword, ...connection } = draft;
        if (connection.caCertificate === "") delete connection.caCertificate;
        if (bindPassword) connector = this.build(connection, bindPassword);
        else if (current.passwordEnvelope) connector = this.build(connection, this.storedPassword(current.passwordEnvelope));
        else throw new DirectoryError("not_configured", "Enter the service account's password to test.");
      } else {
        connector = await this.connector();
      }
      result = await withTimeout(connector.test(), TEST_TIMEOUT_MS);
    } catch (error) {
      const e =
        error instanceof DirectoryError
          ? error
          : error instanceof BadRequestError
            ? new DirectoryError("not_configured", error.message)
            : new DirectoryError("search_failed", "The test failed unexpectedly.", String(error));
      result = {
        ok: false,
        code: e.code,
        summary: e.message,
        hint: hintFor(e.code, security),
        detail: e.detail,
        server: null,
        sampleGroups: null,
        security,
        at: new Date().toISOString(),
      };
    }
    if (draft) return { ...result, saved: false };
    await this.write({ ...(await this.read()), lastTest: result });
    return { ...result, saved: true };
  }

  /**
   * The domain's base DN, asked from the server, for the Base DN field. With `draft`, on the form
   * as it is (an empty password means the saved one); its base DN is not used. Never throws.
   */
  async detectBaseDn(draft?: Omit<DirectoryConnection, "baseDn"> & { baseDn?: string }): Promise<DirectoryDetectResponse> {
    const current = await this.read();
    const security = (draft ?? current.connection)?.security ?? "ldaps";
    try {
      let connector: DirectoryConnector;
      if (draft) {
        requireConsentForPlain(draft as DirectoryConnection);
        const { bindPassword, ...rest } = draft;
        const connection = { ...rest, baseDn: rest.baseDn ?? "" } as StoredConnection;
        if (connection.caCertificate === "") delete connection.caCertificate;
        if (bindPassword) connector = this.build(connection, bindPassword);
        else if (current.passwordEnvelope) connector = this.build(connection, this.storedPassword(current.passwordEnvelope));
        else throw new DirectoryError("not_configured", "Enter the service account's password first.");
      } else {
        connector = await this.connector();
      }
      if (!connector.detectBaseDn) throw new DirectoryError("search_failed", "This directory cannot be asked for its base DN.");
      const found = await withTimeout(connector.detectBaseDn(), TEST_TIMEOUT_MS);
      if (!found.baseDn) {
        return { ok: false, baseDn: null, server: found.server, message: "The server did not say which domain it serves.", hint: "Ask IT for the domain's base DN, e.g. DC=corp,DC=example,DC=com." };
      }
      return { ok: true, baseDn: found.baseDn, server: found.server, message: null, hint: null };
    } catch (error) {
      const e =
        error instanceof DirectoryError
          ? error
          : error instanceof BadRequestError
            ? new DirectoryError("not_configured", error.message)
            : new DirectoryError("search_failed", "The server could not be asked.", String(error));
      return { ok: false, baseDn: null, server: null, message: e.message, hint: hintFor(e.code, security) };
    }
  }

  async findGroups(query: string): Promise<DirectoryGroup[]> {
    return (await this.connector()).findGroups(query);
  }
}

/** Why AD password sign-in, though switched on, does not work now; null when it does. */
function blockedBy_(s: Stored): DirectorySettings["passwordSignIn"]["blockedBy"] {
  if (!s.enabled) return "module_off";
  if (!s.connection || !s.passwordEnvelope) return "no_connection";
  if ((s.connection.security ?? "ldaps") === "plain" && !s.passwordSignIn.plainConfirmed) return "plain_not_confirmed";
  return null;
}
