import { X509Certificate } from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import type { ServerCertificate } from "@sbom/shared";

/** The start of an encrypted PostgreSQL connection (SSLRequest). It carries no name and no password. */
const SSL_REQUEST = Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]);
const TIMEOUT_MS = 10_000;

/** Signed with its own key: there is no CA behind it. */
export const isSelfSigned = (c: X509Certificate): boolean => c.checkIssued(c) && c.verify(c.publicKey);

const oneLine = (name: string | undefined): string => (name ?? "").split("\n").filter(Boolean).join(", ");

/** What a person needs to compare. Throws when the text is no certificate. */
export function describeCertificate(pem: string): ServerCertificate {
  const c = new X509Certificate(pem);
  return {
    pem: c.toString().trim(),
    fingerprint: c.fingerprint256,
    subject: oneLine(c.subject),
    issuer: isSelfSigned(c) ? null : oneLine(c.issuer),
    names: (c.subjectAltName ?? "").split(", ").filter(Boolean).map((n) => n.replace(/^(DNS|IP Address):/, "")),
    validFrom: new Date(c.validFrom).toISOString(),
    validTo: new Date(c.validTo).toISOString(),
  };
}

/**
 * The certificate a PostgreSQL server shows, for a person to compare. It is not checked here, so
 * nothing but the request for it is sent.
 */
export function fetchServerCertificate(host: string, port: number): Promise<ServerCertificate> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    let secure: tls.TLSSocket | undefined;
    const end = (finish: () => void) => {
      clearTimeout(timer);
      secure?.destroy();
      socket.destroy();
      finish();
    };
    const fail = (err: Error) => end(() => reject(err));
    const timer = setTimeout(() => fail(new Error("timeout expired")), TIMEOUT_MS);
    socket.on("error", fail);
    socket.on("close", () => fail(new Error("Connection terminated unexpectedly")));
    socket.once("connect", () => socket.write(SSL_REQUEST));
    socket.once("data", (answer) => {
      if (answer.toString("latin1", 0, 1) !== "S") {
        fail(answer[0] === 0x4e /* N */ ? new Error("The server does not support SSL connections") : new Error("Connection terminated: no PostgreSQL answer"));
        return;
      }
      secure = tls.connect({ socket, rejectUnauthorized: false, ...(net.isIP(host) ? {} : { servername: host }) });
      secure.on("error", fail);
      secure.once("secureConnect", () => {
        const shown = secure?.getPeerX509Certificate();
        if (!shown) return fail(new Error("The server showed no certificate"));
        end(() => resolve(describeCertificate(shown.toString())));
      });
    });
  });
}
