import { z } from "zod";

/** Where the platform keeps its data: the PostgreSQL installed with it, or one on another server. */

export const databaseConnectionSchema = z.object({
  host: z.string().trim().min(1, "Enter the server's name").max(253).regex(/^[A-Za-z0-9._:-]+$/, "Only the server's name or address, without https:// or a port"),
  port: z.number().int().min(1).max(65535),
  database: z.string().trim().min(1, "Enter the database's name").max(63),
  user: z.string().trim().min(1, "Enter the user").max(63),
  /** Left out: the stored one is used, for a change of a connection that is in use. */
  password: z.string().min(1).max(1000).optional(),
  /** PEM text, only when the server's certificate comes from the organization's own CA. */
  caCertificate: z.string().trim().max(100_000).default(""),
});
export type DatabaseConnectionInput = z.input<typeof databaseConnectionSchema>;

export const databaseTestSchema = z.object({ connection: databaseConnectionSchema.optional() });

export const databaseMoveSchema = z.discriminatedUnion("to", [
  z.object({ to: z.literal("external"), connection: databaseConnectionSchema, backupsArranged: z.literal(true) }),
  z.object({ to: z.literal("here") }),
]);
export type DatabaseMoveInput = z.input<typeof databaseMoveSchema>;

export interface DatabaseCheck {
  name: "Server" | "Certificate" | "Sign-in" | "Version" | "Rights" | "Extensions" | "Content" | "Free connections";
  ok: boolean;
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
  external: { host: string; port: number; database: string; user: string; caCertificate: string; since: string } | null;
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
