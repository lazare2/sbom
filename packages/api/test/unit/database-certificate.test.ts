import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSecureContext, TLSSocket } from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config.js";
import { externalClientConfig, toolSettings, type ExternalConnection } from "../../src/db/connection-file.js";
import { explainConnectError, openClient } from "../../src/db/database-check.js";
import { describeCertificate, fetchServerCertificate } from "../../src/db/server-certificate.js";

/*
  The three kinds of connection, against a server that speaks just enough PostgreSQL to show a
  certificate and to write down what it is sent. Certificates are made with openssl for each run;
  without openssl the test is skipped.
*/
function hasOpenssl(): boolean {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const dir = mkdtempSync(join(tmpdir(), "sbom-pin-"));
const f = (name: string) => join(dir, name);
// openssl on Windows writes CRLF.
const text = (name: string) => readFileSync(f(name), "utf8").replaceAll("\r\n", "\n");
const ssl = (...args: string[]) => execFileSync("openssl", args, { stdio: "ignore", env: { ...process.env, MSYS_NO_PATHCONV: "1" } });

function signed(name: string): void {
  ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f(`${name}.key`), "-out", f(`${name}.csr`), "-subj", "/CN=other.example.com");
  ssl("x509", "-req", "-in", f(`${name}.csr`), "-CA", f("ca.pem"), "-CAkey", f("ca.key"), "-CAcreateserial", "-out", f(`${name}.pem`), "-days", "2", "-extfile", f("san"));
}

(hasOpenssl() ? describe : describe.skip)("the encryption of the connection", () => {
  const config = loadConfig({ DATABASE_URL: "postgres://sbom:x@db:5432/sbom", SESSION_SECRET: "s".repeat(40) });
  let server: Server;
  let port = 0;
  let shows = "one";
  let tlsOn = true;
  /** What arrived after the encryption was agreed, or in the clear. */
  let received = "";

  beforeAll(async () => {
    writeFileSync(f("san"), "subjectAltName=DNS:other.example.com\n");
    ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f("ca.key"), "-out", f("ca.pem"), "-days", "2", "-subj", "/CN=Example CA");
    signed("one");
    signed("two");
    ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f("self.key"), "-out", f("self.pem"), "-days", "2", "-subj", "/CN=self.example.com");
    server = createServer((socket) => {
      socket.on("error", () => undefined);
      socket.once("data", (first) => {
        if (first.length !== 8) { received += first.toString("latin1"); socket.destroy(); return; }
        if (!tlsOn) { socket.write("N"); return; }
        socket.write("S");
        const secure = new TLSSocket(socket, { isServer: true, secureContext: createSecureContext({ key: text(`${shows}.key`), cert: text(`${shows}.pem`) }) });
        secure.on("error", () => undefined);
        secure.on("data", (d) => { received += d.toString("latin1"); secure.destroy(); });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as AddressInfo).port;
  }, 60_000);
  afterAll(() => { server?.close(); rmSync(dir, { recursive: true, force: true }); });

  const connection = (over: Partial<ExternalConnection>): ExternalConnection =>
    ({ host: "127.0.0.1", port, database: "sbom", user: "sbom-user", password: "made up", caCertificate: "", encryption: "ca", pinnedCertificate: "", ...over });
  /** How far a connection gets: the server hangs up after the first message, so it always fails. */
  async function attempt(over: Partial<ExternalConnection>) {
    received = "";
    const c = connection(over);
    const err = await openClient(externalClientConfig(config, c)).then(() => null, (e: unknown) => e);
    return { said: explainConnectError(err, c), userSent: received.includes("sbom-user") };
  }

  it("shows a server's certificate without sending anything", async () => {
    shows = "one"; tlsOn = true; received = "";
    const shown = await fetchServerCertificate("127.0.0.1", port);
    expect(shown).toMatchObject({ pem: text("one.pem").trim(), subject: "CN=other.example.com", issuer: "CN=Example CA", names: ["other.example.com"] });
    expect(shown.fingerprint).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    expect(received).toBe("");
    shows = "self";
    expect((await fetchServerCertificate("127.0.0.1", port)).issuer).toBeNull();
    tlsOn = false;
    await expect(fetchServerCertificate("127.0.0.1", port)).rejects.toThrow(/does not support SSL/);
  });

  it("accepts the confirmed certificate, whatever name or CA it has", async () => {
    tlsOn = true;
    for (const name of ["one", "self"]) {
      shows = name;
      expect((await attempt({ encryption: "pinned", pinnedCertificate: text(`${name}.pem`) })).userSent).toBe(true);
    }
  });

  it("refuses any other certificate before the user or the password is sent", async () => {
    tlsOn = true;
    const other = { said: { check: "Certificate", text: expect.stringMatching(/another certificate than the one that was confirmed/) }, userSent: false };
    shows = "two"; // from the same CA, for the same name
    expect(await attempt({ encryption: "pinned", pinnedCertificate: text("one.pem") })).toEqual(other);
    expect(await attempt({ encryption: "pinned", pinnedCertificate: text("self.pem") })).toEqual(other);
    // Somebody confirmed the CA's own certificate: what it signed is still another one.
    expect(await attempt({ encryption: "pinned", pinnedCertificate: text("ca.pem") })).toEqual(other);
  });

  it("checks CA and name otherwise", async () => {
    tlsOn = true; shows = "one";
    expect(await attempt({})).toMatchObject({ said: { check: "Certificate", text: expect.stringMatching(/a CA this server does not know/) }, userSent: false });
    expect(await attempt({ caCertificate: text("ca.pem") })).toMatchObject({ said: { check: "Certificate", text: expect.stringMatching(/not for the name/) }, userSent: false });
  });

  it("never goes on unencrypted unless that was chosen", async () => {
    tlsOn = false;
    for (const encrypted of [{}, { encryption: "pinned" as const, pinnedCertificate: text("one.pem") }]) {
      expect(await attempt(encrypted)).toMatchObject({ said: { check: "Certificate" }, userSent: false });
    }
    expect((await attempt({ encryption: "none" })).userSent).toBe(true);
  });

  it("gives PostgreSQL's own tools the same rules", () => {
    const rules = (over: Partial<ExternalConnection>) => toolSettings(config, connection(over));
    expect(rules({ caCertificate: text("ca.pem") })).toMatchObject({ PGSSLMODE: "verify-full", CA: expect.stringContaining("BEGIN CERTIFICATE") });
    expect(rules({ encryption: "pinned", pinnedCertificate: text("self.pem") })).toMatchObject({ PGSSLMODE: "verify-ca", CA: text("self.pem") });
    expect(rules({ encryption: "pinned", pinnedCertificate: text("one.pem") })).toEqual({ PGSSLMODE: "require", PGCHANNELBINDING: "require", CA: "" });
    expect(rules({ encryption: "none" }).PGSSLMODE).toBe("disable");
  });

  it("does not take text that is no certificate", () => {
    expect(() => describeCertificate("no certificate")).toThrow();
  });
});
