import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer as createHttpsServer, type Server } from "node:https";
import { createServer as createTcpServer, type Server as TcpServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { XrayClient, type XrayCredentials } from "../../src/services/scanner/xray-client.js";

/*
  An internal Artifactory signed by the organization's own CA, and a network that reaches it only
  through a proxy. Until 0.9.1 the Xray connection trusted neither the installation's ca folder
  nor the proxy variables: the only way through was to switch certificate checking off, and
  behind a proxy there was no way at all. Certificates are made with openssl for each run;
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

const dir = mkdtempSync(join(tmpdir(), "sbom-xray-tls-"));
const f = (name: string) => join(dir, name);
const ssl = (...args: string[]) => execFileSync("openssl", args, { stdio: "ignore", env: { ...process.env, MSYS_NO_PATHCONV: "1" } });

function makePki(): void {
  const ext = f("ext.cnf");
  writeFileSync(ext, "[leaf]\nsubjectAltName=DNS:localhost\n");
  ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f("root.key"), "-out", f("root.pem"), "-days", "2", "-subj", "/CN=Corp Root CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign");
  ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f("leaf.key"), "-out", f("leaf.csr"), "-subj", "/CN=localhost");
  ssl("x509", "-req", "-in", f("leaf.csr"), "-CA", f("root.pem"), "-CAkey", f("root.key"), "-CAcreateserial", "-out", f("leaf.pem"), "-days", "2", "-extfile", ext, "-extensions", "leaf");
}

const run = hasOpenssl() ? describe : describe.skip;

run("the Xray connection on a corporate network", () => {
  let xray: Server;
  let proxy: TcpServer;
  let xrayPort = 0;
  let proxyUrl = "";
  let caDir = "";
  let emptyDir = "";
  const tunnelled: string[] = [];

  beforeAll(async () => {
    makePki();
    xray = createHttpsServer({ key: readFileSync(f("leaf.key")), cert: readFileSync(f("leaf.pem")) }, (_req, res) => {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ xray_version: "3.150.36" }));
    });
    await new Promise<void>((resolve) => xray.listen(0, "127.0.0.1", resolve));
    xrayPort = (xray.address() as AddressInfo).port;

    // Records the first line it is sent, then hangs up: enough to show the request came this way.
    proxy = createTcpServer((socket) => {
      socket.once("data", (d) => {
        tunnelled.push(d.toString().split("\r\n")[0] ?? "");
        socket.destroy();
      });
    });
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;

    // The root as Windows' "DER encoded binary X.509 (.CER)" export writes it.
    caDir = mkdtempSync(join(tmpdir(), "sbom-ca-"));
    ssl("x509", "-in", f("root.pem"), "-outform", "DER", "-out", join(caDir, "corp-root.cer"));
    emptyDir = mkdtempSync(join(tmpdir(), "sbom-ca-empty-"));
  }, 60_000);

  afterAll(() => {
    xray?.close();
    proxy?.close();
  });

  const credentials = (over: Partial<XrayCredentials> = {}): XrayCredentials => ({
    baseUrl: `https://localhost:${xrayPort}`,
    username: "u",
    token: "t",
    allowSelfSigned: false,
    ...over,
  });
  const noProxy: NodeJS.ProcessEnv = {};

  it("refuses a certificate from a CA it was not given", async () => {
    const client = new XrayClient(credentials(), { caDir: emptyDir, proxyEnv: noProxy });
    await expect(client.version()).rejects.toMatchObject({ code: expect.stringMatching(/CERT|SELF_SIGNED|UNABLE_TO/) });
  });

  it("trusts the organization's root CA from the ca folder", async () => {
    const client = new XrayClient(credentials(), { caDir, proxyEnv: noProxy });
    await expect(client.version()).resolves.toBe("3.150.36");
  });

  it("still connects with certificate checking switched off and no CA", async () => {
    const client = new XrayClient(credentials({ allowSelfSigned: true }), { caDir: emptyDir, proxyEnv: noProxy });
    await expect(client.version()).resolves.toBe("3.150.36");
  });

  it("goes through HTTPS_PROXY", async () => {
    tunnelled.length = 0;
    const client = new XrayClient(credentials({ baseUrl: "https://xray.example.test" }), {
      caDir,
      proxyEnv: { HTTPS_PROXY: proxyUrl },
    });
    await expect(client.version()).rejects.toBeTruthy();
    expect(tunnelled).toEqual(["CONNECT xray.example.test:443 HTTP/1.1"]);
  });

  it("goes through HTTP_PROXY for a plain http URL", async () => {
    tunnelled.length = 0;
    const client = new XrayClient(credentials({ baseUrl: "http://xray.example.test" }), {
      proxyEnv: { HTTP_PROXY: proxyUrl },
    });
    await expect(client.version()).rejects.toBeTruthy();
    expect(tunnelled).toEqual(["GET http://xray.example.test/xray/api/v1/system/version HTTP/1.1"]);
  });

  it("connects directly to a host in NO_PROXY", async () => {
    tunnelled.length = 0;
    const client = new XrayClient(credentials(), { caDir, proxyEnv: { HTTPS_PROXY: proxyUrl, NO_PROXY: "localhost" } });
    await expect(client.version()).resolves.toBe("3.150.36");
    expect(tunnelled).toEqual([]);
  });
});
