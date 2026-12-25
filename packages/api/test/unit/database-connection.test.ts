import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { databaseConnectionSchema, databaseMoveSchema } from "@sbom/shared";
import { loadConfig, type Config } from "../../src/config.js";
import { activeClientConfig, configDir, externalClientConfig, readActive, readPending, removeActive, writeActive, writePending } from "../../src/db/connection-file.js";
import { explainConnectError, looksLikeLostDatabase } from "../../src/db/database-check.js";

const connection = { host: "db.example.com", port: 5432, database: "sbom", user: "sbom", password: "made up, with 'quotes'", caCertificate: "", encryption: "ca" as const, pinnedCertificate: "" };
const active = { connection, databaseId: "11111111-1111-4111-8111-111111111111", since: "2026-12-25T10:00:00.000Z" };

describe("the file that says which database is in use", () => {
  let dir: string;
  let config: Config;
  const load = (over: Record<string, string> = {}) =>
    loadConfig({ DATABASE_URL: "postgres://sbom:x@db:5432/sbom", SESSION_SECRET: "s".repeat(40), SECRETS_KEY: randomBytes(24).toString("hex"), PLATFORM_CONFIG_DIR: dir, ...over });
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "sbom-config-")); config = load(); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("means the database installed with the platform when there is none", () => {
    expect(readActive(config)).toBeNull();
    expect(activeClientConfig(config)).toMatchObject({ connectionString: "postgres://sbom:x@db:5432/sbom" });
    expect(configDir(load({ PLATFORM_CONFIG_DIR: "" }))).toBeNull();
  });

  it("keeps the password encrypted, and gives it back", () => {
    writeActive(config, active);
    expect(readFileSync(join(dir, "database.json"), "utf8")).not.toContain("made up");
    expect(readActive(config)).toEqual(active);
    writePending(config, { to: "external", connection, stopTokenHash: "00", requestedAt: active.since, started: false });
    expect(readFileSync(join(dir, "database-move.json"), "utf8")).not.toContain("made up");
    expect(readPending(config)).toMatchObject({ to: "external", connection, started: false });
    removeActive(config);
    expect(readActive(config)).toBeNull();
  });

  it("never falls back to the local database when the file cannot be read", () => {
    writeActive(config, active);
    expect(() => activeClientConfig(load())).toThrow(/SECRETS_KEY has changed/);
    writeFileSync(join(dir, "database.json"), "{ half");
    expect(() => activeClientConfig(config)).toThrow(/cannot be read/);
  });

  it("always encrypts, and always checks the certificate", () => {
    expect(externalClientConfig(config, connection)).toMatchObject({ ssl: { rejectUnauthorized: true, servername: "db.example.com" } });
    expect(externalClientConfig(config, { ...connection, host: "192.0.2.7" }).ssl).not.toHaveProperty("servername");
  });
});

describe("what a failed connection is said to be", () => {
  const error = (code: string, message = "") => Object.assign(new Error(message), { code });
  it.each([
    [error("ENOTFOUND"), "Server", /not known on this network/],
    [Object.assign(new AggregateError([error("ECONNREFUSED")]), {}), "Server", /refuses connections on port 5432/],
    [new Error("timeout expired"), "Server", /firewall/],
    [new Error("The server does not support SSL connections"), "Certificate", /no encrypted connections/],
    [error("ERR_TLS_CERT_ALTNAME_INVALID"), "Certificate", /not for the name db\.example\.com/],
    [error("SELF_SIGNED_CERT_IN_CHAIN"), "Certificate", /CA certificate/],
    [error("28P01"), "Sign-in", /password of user sbom/],
    [error("28000"), "Sign-in", /pg_hba/],
    [error("53300"), "Free connections", /no free connections/],
  ])("%s", (err, check, text) => {
    const said = explainConnectError(err, connection);
    expect(said.check).toBe(check);
    expect(said.text).toMatch(text);
    expect(said.text).not.toContain(connection.password);
  });

  it("knows a lost database, also inside another error", () => {
    expect(looksLikeLostDatabase(new Error("Failed query", { cause: error("57P01") }))).toBe(true);
    expect(looksLikeLostDatabase(new Error("Connection terminated unexpectedly"))).toBe(true);
    expect(looksLikeLostDatabase(error("23505", "duplicate key"))).toBe(false);
  });
});

describe("what the form may send", () => {
  it("takes a name or an address, not a link", () => {
    const parse = (host: string) => databaseConnectionSchema.safeParse({ ...connection, host }).success;
    expect([parse("db.example.com"), parse("192.0.2.7"), parse("2001:db8::7")]).toEqual([true, true, true]);
    expect([parse("https://db.example.com"), parse("db.example.com/sbom"), parse("")]).toEqual([false, false, false]);
  });
  it("needs a yes for a certificate trusted by hand, and for no encryption", () => {
    const parse = (over: object) => databaseConnectionSchema.safeParse({ ...connection, ...over }).success;
    expect(parse({ encryption: "pinned" })).toBe(false);
    expect(parse({ encryption: "pinned", pinnedCertificate: "a certificate" })).toBe(true);
    expect(parse({ encryption: "none" })).toBe(false);
    expect(parse({ encryption: "none", acceptUnencrypted: true })).toBe(true);
    expect(parse({ encryption: "any" })).toBe(false);
  });
  it("needs the promise that somebody makes backups", () => {
    expect(databaseMoveSchema.safeParse({ to: "external", connection }).success).toBe(false);
    expect(databaseMoveSchema.safeParse({ to: "external", connection, backupsArranged: true }).success).toBe(true);
  });
});
