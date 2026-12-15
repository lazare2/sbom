import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, type Server } from "node:tls";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { certificatesIn, readCaFolder } from "../../src/lib/ca-certificates.js";
import { LdapConnector } from "../../src/modules/directory/ldap-connector.js";

/*
  "I added the root CA and the certificate is still not trusted": a two-tier PKI (root ->
  issuing CA -> domain controller) whose server sends only its own certificate, and a root
  exported from Windows as binary DER. Certificates are made with openssl for each run; without
  openssl the test is skipped.
*/

function hasOpenssl(): boolean {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const dir = mkdtempSync(join(tmpdir(), "sbom-tls-"));
const f = (name: string) => join(dir, name);
const ssl = (...args: string[]) => execFileSync("openssl", args, { stdio: "ignore", env: { ...process.env, MSYS_NO_PATHCONV: "1" } });

function makePki(): void {
  const ext = f("ext.cnf");
  writeFileSync(ext, "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n[leaf]\nsubjectAltName=DNS:localhost\n");
  ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f("root.key"), "-out", f("root.pem"), "-days", "2", "-subj", "/CN=Test Root CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign");
  ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f("int.key"), "-out", f("int.csr"), "-subj", "/CN=Test Issuing CA");
  ssl("x509", "-req", "-in", f("int.csr"), "-CA", f("root.pem"), "-CAkey", f("root.key"), "-CAcreateserial", "-out", f("int.pem"), "-days", "2", "-extfile", ext, "-extensions", "ca");
  ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f("leaf.key"), "-out", f("leaf.csr"), "-subj", "/CN=localhost");
  ssl("x509", "-req", "-in", f("leaf.csr"), "-CA", f("int.pem"), "-CAkey", f("int.key"), "-CAcreateserial", "-out", f("leaf.pem"), "-days", "2", "-extfile", ext, "-extensions", "leaf");
}

const run = hasOpenssl() ? describe : describe.skip;

run("a refused AD certificate is explained", () => {
  let server: Server;
  let port = 0;
  let caDir = "";

  beforeAll(async () => {
    makePki();
    // The domain controller sends its own certificate only, not the issuing CA.
    server = createServer({ key: readFileSync(f("leaf.key")), cert: readFileSync(f("leaf.pem")) }, (s) => s.end());
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as AddressInfo).port;
    // The root, as Windows' "DER encoded binary X.509 (.CER)" export writes it.
    caDir = mkdtempSync(join(tmpdir(), "sbom-ca-"));
    ssl("x509", "-in", f("root.pem"), "-outform", "DER", "-out", join(caDir, "corp-root.cer"));
  }, 60_000);

  afterAll(() => server?.close());

  function connector(caCertificate: string | null) {
    return new LdapConnector(
      {
        servers: [`localhost:${port}`],
        security: "ldaps",
        port,
        baseDn: "DC=test",
        bindUser: "svc@test",
        bindPassword: "x",
        caCertificate,
      } as never,
      caDir,
    );
  }

  it("reads a binary DER root from the ca folder", () => {
    const { report } = readCaFolder(caDir);
    expect(report.skipped).toEqual([]);
    expect(report.loaded).toEqual([{ file: "corp-root.cer", subject: "CN=Test Root CA" }]);
  });

  it("names the missing issuing CA when only the root is trusted", async () => {
    const diagnosis = await connector(null).test();
    expect(diagnosis.code).toBe("tls_untrusted");
    expect(diagnosis.summary).toContain("CN=Test Issuing CA");
    expect(diagnosis.detail).toContain("The server sent: 1. CN=localhost (issued by CN=Test Issuing CA)");
    expect(diagnosis.detail).toContain("CN=Test Root CA (corp-root.cer)");
  }, 30_000);

  it("connects past TLS once the issuing CA is added", async () => {
    const diagnosis = await connector(readFileSync(f("int.pem"), "utf8")).test();
    // The test server speaks no LDAP, so it fails after the handshake - but not on the certificate.
    expect(diagnosis.ok).toBe(false);
    expect(diagnosis.code).not.toBe("tls_untrusted");
  }, 30_000);
});

describe("certificate files", () => {
  const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

  it("reads PEM saved by Notepad as UTF-16, and with a byte-order mark", () => {
    const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(pem, "utf16le")]);
    expect(certificatesIn(utf16)).toEqual([pem]);
    expect(certificatesIn(Buffer.from(`﻿${pem}`, "utf8"))).toEqual([pem]);
  });

  it("reads every certificate of a bundle, with Windows line ends", () => {
    const bundle = `${pem}${pem.replace("MIIB", "MIIC")}`.replace(/\n/g, "\r\n");
    expect(certificatesIn(Buffer.from(bundle))).toHaveLength(2);
  });

  it("reports files that hold no certificate instead of skipping them silently", () => {
    const d = mkdtempSync(join(tmpdir(), "sbom-ca-"));
    writeFileSync(join(d, "root.cer"), "not a certificate");
    writeFileSync(join(d, "README.md"), "Put certificates here.");
    expect(readCaFolder(d).report).toEqual({ loaded: [], skipped: ["root.cer"] });
  });
});
