import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect, type DetailedPeerCertificate, type PeerCertificate } from "node:tls";
import type { DirectorySecurity } from "@sbom/shared";

/*
  After a certificate was refused: which certificates the server sent, so the message can say
  which CA is missing instead of only "not trusted".

  This opens a second TLS connection that does not check the certificate, reads the chain and
  closes. Nothing is sent over it - no user name, no password, no LDAP request - so not checking
  is safe: it only looks at what the server presents to anyone who connects.
*/

export interface ServedCertificate {
  subject: string;
  issuer: string;
  validTo: string;
}

const TIMEOUT_MS = 5000;

/** The LDAP StartTLS extended request (OID 1.3.6.1.4.1.1466.20037), message id 1. */
const STARTTLS_REQUEST = Buffer.concat([
  Buffer.from([0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16]),
  Buffer.from("1.3.6.1.4.1.1466.20037", "ascii"),
]);

function dn(part: PeerCertificate["subject"] | undefined): string {
  if (!part) return "";
  return Object.entries(part)
    .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join("+") : v}`)
    .join(", ");
}

function chainOf(cert: DetailedPeerCertificate): ServedCertificate[] {
  const out: ServedCertificate[] = [];
  const seen = new Set<string>();
  let c: DetailedPeerCertificate | undefined = cert;
  while (c && c.fingerprint256 && !seen.has(c.fingerprint256)) {
    seen.add(c.fingerprint256);
    out.push({ subject: dn(c.subject), issuer: dn(c.issuer), validTo: c.valid_to });
    c = c.issuerCertificate;
  }
  return out;
}

/** A plain connection switched by StartTLS, ready for the TLS handshake. */
function startTlsSocket(host: string, port: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = netConnect({ host, port });
    socket.setTimeout(TIMEOUT_MS, () => {
      socket.destroy();
      reject(new Error("timeout"));
    });
    socket.once("error", reject);
    socket.once("connect", () => socket.write(STARTTLS_REQUEST));
    // The reply's content does not matter here: if the server refused, the handshake fails.
    socket.once("data", () => {
      socket.removeAllListeners("error");
      socket.setTimeout(0);
      resolve(socket);
    });
  });
}

/** The chain the server presents, leaf first, or null if it could not be read. */
export async function servedChain(
  host: string,
  port: number,
  security: DirectorySecurity,
): Promise<ServedCertificate[] | null> {
  if (security === "plain") return null;
  try {
    const socket = security === "starttls" ? await startTlsSocket(host, port) : undefined;
    return await new Promise((resolve) => {
      const tls = tlsConnect({
        ...(socket ? { socket } : { host, port }),
        servername: host,
        rejectUnauthorized: false,
      });
      const done = (value: ServedCertificate[] | null) => {
        tls.destroy();
        socket?.destroy();
        resolve(value);
      };
      tls.setTimeout(TIMEOUT_MS, () => done(null));
      tls.once("error", () => done(null));
      tls.once("secureConnect", () => {
        const cert = tls.getPeerCertificate(true);
        done(cert && cert.subject ? chainOf(cert) : null);
      });
    });
  } catch {
    return null;
  }
}
