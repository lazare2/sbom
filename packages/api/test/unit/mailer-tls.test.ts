import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, copyFileSync, readFileSync, rmSync } from "node:fs";
import { createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TLSSocket, createSecureContext, type SecureContextOptions } from "node:tls";
import type { ReportSettings, SmtpEncryption } from "@sbom/shared";
import type { FastifyBaseLogger } from "fastify";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { Mailer, MailTransportError } from "../../src/modules/reports/mailer.js";

/*
  The real Mailer against a small SMTP server on this machine, because the failure this protects
  against lives in nodemailer's own behavior: it upgrades to TLS whenever STARTTLS is offered, and
  no mocked transport shows that. Certificates are made with openssl for each run; without openssl
  the tests are skipped.
*/

function hasOpenssl(): boolean {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const dir = mkdtempSync(join(tmpdir(), "sbom-mailer-tls-"));
const f = (name: string) => join(dir, name);

/** A self-signed certificate for `name`; also usable as its own trust anchor in a ca folder. */
function makeCertificate(file: string, name: string): void {
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f(`${file}.key`), "-out", f(`${file}.pem`), "-days", "2", "-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`],
    { stdio: "ignore", env: { ...process.env, MSYS_NO_PATHCONV: "1" } },
  );
}

interface FakeRelay {
  port: number;
  /** Each message received, and whether it came over TLS. */
  messages: { encrypted: boolean; body: string }[];
}

const open: { server: Server; sockets: Set<Socket> }[] = [];

async function fakeRelay(options: {
  offersStarttls: boolean;
  refusesStarttls?: boolean;
  implicitTls?: boolean;
  tls?: SecureContextOptions;
}): Promise<FakeRelay> {
  const relay: FakeRelay = { port: 0, messages: [] };
  const sockets = new Set<Socket>();
  const secureContext = options.tls ? createSecureContext(options.tls) : undefined;
  const secure = (socket: Socket) => new TLSSocket(socket, { isServer: true, secureContext });

  const talk = (socket: Socket, encrypted: boolean) => {
    let buffer = "";
    let inData = false;
    const say = (line: string) => socket.write(`${line}\r\n`);
    socket.on("error", () => {});
    const onData = (chunk: Buffer) => {
      buffer += chunk.toString("latin1");
      for (;;) {
        if (inData) {
          const end = buffer.indexOf("\r\n.\r\n");
          if (end < 0) return;
          relay.messages.push({ encrypted, body: buffer.slice(0, end) });
          buffer = buffer.slice(end + 5);
          inData = false;
          say("250 queued");
          continue;
        }
        const eol = buffer.indexOf("\r\n");
        if (eol < 0) return;
        const command = buffer.slice(0, eol).toUpperCase();
        buffer = buffer.slice(eol + 2);
        if (command.startsWith("EHLO")) {
          if (options.offersStarttls && !encrypted) say("250-relay.example.org\r\n250 STARTTLS");
          else say("250 relay.example.org");
        } else if (command === "STARTTLS") {
          if (!options.offersStarttls || options.refusesStarttls) {
            say("454 4.7.0 TLS not available");
            continue;
          }
          socket.off("data", onData);
          say("220 ready");
          talk(secure(socket), true);
          return;
        } else if (command === "DATA") {
          inData = true;
          say("354 go ahead");
        } else if (command === "QUIT") {
          say("221 bye");
          socket.end();
        } else say("250 ok");
      }
    };
    socket.on("data", onData);
  };

  const server = createServer((raw) => {
    sockets.add(raw);
    raw.on("error", () => {});
    const socket = options.implicitTls ? secure(raw) : raw;
    talk(socket, options.implicitTls === true);
    socket.write("220 relay.example.org ESMTP\r\n");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  open.push({ server, sockets });
  relay.port = (server.address() as AddressInfo).port;
  return relay;
}

const logger = { info() {}, warn() {}, error() {}, debug() {} } as unknown as FastifyBaseLogger;

function settings(relay: FakeRelay, smtpEncryption: SmtpEncryption): ReportSettings {
  return { smtpHost: "localhost", smtpPort: relay.port, smtpEncryption, smtpFrom: "sbom@example.org" } as ReportSettings;
}

const message = { to: ["lead@example.org"], subject: "Monthly report", text: "the figures" };

async function sendFailure(mailer: Mailer, config: ReportSettings): Promise<string> {
  try {
    await mailer.send(config, message);
  } catch (error) {
    if (error instanceof MailTransportError) return error.diagnosis.code;
    throw error;
  }
  return "sent";
}

(hasOpenssl() ? describe : describe.skip)("the mailer and the relay's certificate", () => {
  let wrongName: SecureContextOptions;
  let rightName: SecureContextOptions;
  const mailer = new Mailer({ logger });

  beforeAll(() => {
    makeCertificate("wrong", "machine-name");
    makeCertificate("right", "localhost");
    const read = (file: string) => ({ key: readFileSync(f(`${file}.key`)), cert: readFileSync(f(`${file}.pem`)) });
    wrongName = read("wrong");
    rightName = read("right");
    for (const file of ["wrong", "right"]) {
      mkdirSync(f(`ca-${file}`));
      copyFileSync(f(`${file}.pem`), join(f(`ca-${file}`), "relay.pem"));
    }
  });

  afterEach(async () => {
    for (const { server, sockets } of open.splice(0)) {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("automatic: sends over TLS to a relay with a self-signed certificate for another name", async () => {
    const relay = await fakeRelay({ offersStarttls: true, tls: wrongName });
    expect(await mailer.verify(settings(relay, "none"))).toMatchObject({ ok: true, code: "ok" });

    const result = await mailer.send(settings(relay, "none"), message);
    expect(result.accepted).toEqual(["lead@example.org"]);
    expect(relay.messages).toHaveLength(1);
    expect(relay.messages[0]!.encrypted).toBe(true);
    expect(relay.messages[0]!.body).toContain("the figures");
  });

  it("automatic: sends in plain text when STARTTLS is not offered", async () => {
    const relay = await fakeRelay({ offersStarttls: false });
    expect((await mailer.verify(settings(relay, "none"))).ok).toBe(true);
    await mailer.send(settings(relay, "none"), message);
    expect(relay.messages).toHaveLength(1);
    expect(relay.messages[0]!.encrypted).toBe(false);
  });

  it("automatic: says so when the relay offers STARTTLS and then refuses it", async () => {
    const relay = await fakeRelay({ offersStarttls: true, refusesStarttls: true });
    expect((await mailer.verify(settings(relay, "none"))).code).toBe("starttls_refused");
  });

  it("automatic: names an old TLS version instead of sending in plain text", async () => {
    const relay = await fakeRelay({
      offersStarttls: true,
      tls: { ...wrongName, minVersion: "TLSv1", maxVersion: "TLSv1.1", ciphers: "DEFAULT@SECLEVEL=0" },
    });
    expect(await sendFailure(mailer, settings(relay, "none"))).toBe("tls_version_unsupported");
    expect(relay.messages).toHaveLength(0);
  });

  it("STARTTLS: refuses the same self-signed certificate, with its own code", async () => {
    const relay = await fakeRelay({ offersStarttls: true, tls: wrongName });
    expect((await mailer.verify(settings(relay, "starttls"))).code).toBe("certificate_untrusted");
    expect(await sendFailure(mailer, settings(relay, "starttls"))).toBe("certificate_untrusted");
    expect(relay.messages).toHaveLength(0);
  });

  it("STARTTLS: still fails when the relay does not offer it", async () => {
    const relay = await fakeRelay({ offersStarttls: false });
    expect((await mailer.verify(settings(relay, "starttls"))).code).toBe("starttls_unavailable");
    expect(await sendFailure(mailer, settings(relay, "starttls"))).toBe("starttls_unavailable");
    expect(relay.messages).toHaveLength(0);
  });

  it("TLS: refuses an untrusted certificate", async () => {
    const relay = await fakeRelay({ offersStarttls: false, implicitTls: true, tls: wrongName });
    expect((await mailer.verify(settings(relay, "tls"))).code).toBe("certificate_untrusted");
  });

  it("STARTTLS and TLS trust the ca folder, and still check the name", async () => {
    const good = await fakeRelay({ offersStarttls: true, tls: rightName });
    const trusting = new Mailer({ logger, caDir: f("ca-right") });
    await trusting.send(settings(good, "starttls"), message);
    expect(good.messages[0]!.encrypted).toBe(true);

    const implicit = await fakeRelay({ offersStarttls: false, implicitTls: true, tls: rightName });
    expect((await trusting.verify(settings(implicit, "tls"))).ok).toBe(true);

    const other = await fakeRelay({ offersStarttls: true, tls: wrongName });
    const diagnosis = await new Mailer({ logger, caDir: f("ca-wrong") }).verify(settings(other, "starttls"));
    expect(diagnosis.code).toBe("certificate_untrusted");
    expect(diagnosis.detail).toMatch(/altnames/);
  });

  it("reports TLS to a plain-text port as a mismatch, not a certificate problem", async () => {
    const relay = await fakeRelay({ offersStarttls: false });
    expect((await mailer.verify(settings(relay, "tls"))).code).toBe("encryption_mismatch");
  });
});
