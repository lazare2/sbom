import type { SeverityFour } from "@sbom/shared";
import type { MailAttachment } from "../reports/mailer.js";

/**
 * What the blocks of one email can read. Everything is for one recipient in one environment.
 *
 * Each getter is worked out once and shared by all blocks and placeholders of the email, so two
 * blocks can never show different numbers. Null always means "not recorded", never zero.
 */

export type ShownSeverity = keyof SeverityFour;

export interface EmailTotals {
  projects: number;
  open: SeverityFour;
  introduced: SeverityFour;
  fixed: SeverityFour;
  /** Seen for the first time because a project's source was read: not introduced by anybody. */
  newlyVisible?: SeverityFour;
  /** Projects whose source was checked before but not for their current build: the open count is without it. */
  sourceNotChecked?: number;
  exploited: number;
  newProjects: number;
}

export interface EmailProjectLine {
  instanceId: string;
  name: string;
  open: SeverityFour;
  introduced: number;
  fixed: number;
  malicious: boolean;
}

export interface EmailMaliciousLine {
  /** Report ids, such as MAL-0000-0001. */
  reports: string[];
  ecosystem: string;
  name: string;
  version: string | null;
  summary: string | null;
  referenceUrl: string | null;
  /** In every project used for building only. */
  buildOnly: boolean;
  projects: Array<{ name: string; inCurrentBuild: boolean; buildOnly: boolean }>;
}

export interface EmailExploitedLine {
  /** The CVE where there is one. */
  id: string;
  severity: string;
  summary: string | null;
  projects: Array<{ name: string; packageName: string; version: string | null; fix: string | null; majorUpgrade?: boolean; staysOpen?: number; noFix?: string }>;
}

export interface EmailPeriod {
  /** First and last day covered, `YYYY-MM-DD`. */
  from: string;
  to: string;
}

export interface EmailData {
  environmentName: string;
  recipientName: string;
  /** The day it is sent, `YYYY-MM-DD` in the platform's time zone. */
  day: string;
  period: EmailPeriod | null;
  severities: ShownSeverity[];
  publicUrl: string;
  generatedAt: Date;
  totals(): Promise<EmailTotals | null>;
  projects(): Promise<EmailProjectLine[]>;
  malicious(): Promise<EmailMaliciousLine[]>;
  exploited(): Promise<EmailExploitedLine[]>;
  reportPdf(): Promise<MailAttachment | null>;
}

/** Runs a loader once, however many blocks ask. */
export function once<T>(load: () => Promise<T>): () => Promise<T> {
  let running: Promise<T> | null = null;
  return () => (running ??= load());
}
