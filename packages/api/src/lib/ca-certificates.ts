import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { X509Certificate } from "node:crypto";
import { rootCertificates } from "node:tls";

/*
  The CA certificates an AD connection trusts besides the public authorities: every certificate
  file in the installation's ca folder, plus one pasted on the screen.

  Read generously, because the usual way to get the organization's root is Windows' certificate
  export, and its defaults are not PEM: "DER encoded binary X.509 (.CER)" is binary, and a Base-64
  export opened and saved again in Notepad can come out as UTF-16. Both used to be skipped
  without a word, which reads as "I added the root CA and it is still not trusted".
*/

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/** The text of a file that may be UTF-8 (with or without a BOM) or UTF-16 with a BOM. */
function decode(buf: Buffer): string {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(2).toString("utf16le");
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.from(buf.subarray(2));
    swapped.swap16();
    return swapped.toString("utf16le");
  }
  const text = buf.toString("utf8");
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** Every certificate in a file, as PEM: PEM text (one or several), or one binary DER certificate. */
export function certificatesIn(buf: Buffer): string[] {
  const blocks = decode(buf).match(PEM_BLOCK);
  if (blocks) return blocks.map((b) => `${b.replace(/\r\n/g, "\n")}\n`);
  // A DER certificate starts with an ASN.1 SEQUENCE (0x30).
  if (buf[0] === 0x30) {
    try {
      return [new X509Certificate(buf).toString()];
    } catch {
      return [];
    }
  }
  return [];
}

export interface CaFolderReport {
  /** Each certificate read, with the file it came from and whom it names. */
  loaded: { file: string; subject: string | null }[];
  /** Files with a certificate's name that held none that could be read. */
  skipped: string[];
}

const CERT_FILE = /\.(pem|crt|cer|der)$/i;

/** The certificates in the ca folder, and what could not be read. A missing folder is empty. */
export function readCaFolder(dir: string | null): { certificates: string[]; report: CaFolderReport } {
  const certificates: string[] = [];
  const report: CaFolderReport = { loaded: [], skipped: [] };
  if (!dir) return { certificates, report };
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return { certificates, report };
  }
  for (const name of names.sort()) {
    if (!CERT_FILE.test(name)) continue;
    let found: string[] = [];
    try {
      found = certificatesIn(readFileSync(join(dir, name)));
    } catch {
      // Unreadable: reported as skipped below.
    }
    if (found.length === 0) {
      report.skipped.push(name);
      continue;
    }
    for (const pem of found) {
      certificates.push(pem);
      report.loaded.push({ file: name, subject: subjectOf(pem) });
    }
  }
  return { certificates, report };
}

/** A certificate's subject on one line ("CN=Corp Root CA, O=Corp"), or null if it cannot be parsed. */
export function subjectOf(pem: string): string | null {
  try {
    return oneLine(new X509Certificate(pem).subject);
  } catch {
    return null;
  }
}

/** Node writes distinguished names one part per line; the screen wants one line. */
export function oneLine(dn: string): string {
  return dn
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean)
    .join(", ");
}

/** CA certificates trusted besides the public ones: every certificate in `dir`, plus `extra`. */
export function trustedCertificates(dir: string | null, extra: string | null | undefined): string[] {
  const { certificates } = readCaFolder(dir);
  if (extra && extra.trim() !== "") {
    const pasted = certificatesIn(Buffer.from(extra, "utf8"));
    // Kept as typed when it is not recognisable, so a bad paste still fails as untrusted.
    certificates.push(...(pasted.length > 0 ? pasted : [extra]));
  }
  return [...rootCertificates, ...certificates];
}
