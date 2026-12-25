import { z } from "zod";

/** Where the platform keeps its data: the PostgreSQL installed with it, or one on another server. */

/**
 * How the connection to another server is protected.
 *
 * - `ca`: encrypted, and the certificate has to come from a trusted CA and carry the server's name
 * - `pinned`: encrypted, and only the one certificate that a person confirmed is accepted
 * - `none`: not encrypted, for a server without TLS
 */
export const DATABASE_ENCRYPTIONS = ["ca", "pinned", "none"] as const;
export type DatabaseEncryption = (typeof DATABASE_ENCRYPTIONS)[number];

const databaseHost = z.string().trim().min(1, "Enter the server's name").max(253).regex(/^[A-Za-z0-9._:-]+$/, "Only the server's name or address, without https:// or a port");
const databasePort = z.number().int().min(1).max(65535);

export const databaseConnectionSchema = z.object({
  host: databaseHost,
  port: databasePort,
  database: z.string().trim().min(1, "Enter the database's name").max(63),
  user: z.string().trim().min(1, "Enter the user").max(63),
  /** Left out: the stored one is used, for a change of a connection that is in use. */
  password: z.string().min(1).max(1000).optional(),
  /** PEM text, only when the server's certificate comes from the organization's own CA. */
  caCertificate: z.string().trim().max(100_000).default(""),
  encryption: z.enum(DATABASE_ENCRYPTIONS).default("ca"),
  /** PEM text of the confirmed certificate, only with `pinned`. */
  pinnedCertificate: z.string().trim().max(20_000).default(""),
  /** Only with `none`: somebody read what it means. */
  acceptUnencrypted: z.boolean().default(false),
}).superRefine((c, ctx) => {
  if (c.encryption === "pinned" && c.pinnedCertificate === "") {
    ctx.addIssue({ code: "custom", path: ["pinnedCertificate"], message: "Confirm the server's certificate first" });
  }
  if (c.encryption === "none" && !c.acceptUnencrypted) {
    ctx.addIssue({ code: "custom", path: ["acceptUnencrypted"], message: "Confirm that the data may cross the network unencrypted" });
  }
});
export type DatabaseConnectionInput = z.input<typeof databaseConnectionSchema>;

export const databaseCertificateSchema = z.object({ host: databaseHost, port: databasePort });

/** The certificate a server shows, to be compared by a person. */
export interface ServerCertificate {
  pem: string;
  /** SHA-256, as pairs with colons. */
  fingerprint: string;
  subject: string;
  /** Null when the certificate is signed by itself. */
  issuer: string | null;
  names: string[];
  validFrom: string;
  validTo: string;
}

export const databaseTestSchema = z.object({ connection: databaseConnectionSchema.optional() });

export const databaseMoveSchema = z.discriminatedUnion("to", [
  z.object({ to: z.literal("external"), connection: databaseConnectionSchema, backupsArranged: z.literal(true) }),
  z.object({ to: z.literal("here") }),
]);
export type DatabaseMoveInput = z.input<typeof databaseMoveSchema>;

export interface DatabaseCheck {
  name: "Server" | "Certificate" | "Sign-in" | "Version" | "Rights" | "Extensions" | "Content" | "Free connections";
  ok: boolean;
  /** Passed, but somebody should know. */
  warn?: boolean;
  text: string;
}
export interface DatabaseTestResult {
  ok: boolean;
  checks: DatabaseCheck[];
}

export interface PreviousDatabase {
  name: string;
  sizeBytes: number;
  movedAt: string;
}

/** How the last move ended. */
export interface DatabaseMoveResult {
  to: "external" | "here";
  ok: boolean;
  /** What went wrong, in words. Null after a success. */
  message: string | null;
  finishedAt: string;
  seconds: number;
  tables: number;
  rows: number;
}

export interface DatabaseStatus {
  where: "here" | "external";
  version: string;
  sizeBytes: number;
  answersInMs: number;
  /** Without the password. Null when the database is on this server. */
  external: { host: string; port: number; database: string; user: string; caCertificate: string; encryption: DatabaseEncryption; certificate: ServerCertificate | null; since: string } | null;
  /** The last backup the platform's own backup script finished, when it reported one. */
  lastBackupAt: string | null;
  /** Why the database cannot be moved on this installation, or null when it can. */
  cannotMove: string | null;
  previous: PreviousDatabase[];
  lastMove: DatabaseMoveResult | null;
}

export type DatabaseMoveStep = "prepare" | "copy" | "compare" | "switch";

/** What every request gets while the platform has no database: `details` of the 503. */
export interface DatabaseMovingDetails {
  step: DatabaseMoveStep;
  tablesDone: number;
  tablesTotal: number;
  percent: number;
}
