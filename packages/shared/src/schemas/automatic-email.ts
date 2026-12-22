import { z } from "zod";
import { emailAddressSchema, REPORT_RECIPIENT_LIMIT } from "./report-settings.js";

/** Automatic emails: a template, exactly one environment, and who receives it. */

export const emailTemplateTypes = ["monthly_report", "daily_summary", "exploited_vulnerability", "malicious_package"] as const;
export type EmailTemplateType = (typeof emailTemplateTypes)[number];

const mode = z.enum(["none", "all", "selected"]);
const ids = z.array(z.string().uuid()).max(5000).default([]).transform((v) => [...new Set(v)]);

export const recipientSelectionSchema = z.object({
  usersMode: mode.default("none"),
  squadsMode: mode.default("none"),
  tribesMode: mode.default("none"),
  userIds: ids,
  squadIds: ids,
  tribeIds: ids,
  /** With "all": left out. */
  exceptUserIds: ids,
  exceptSquadIds: ids,
  exceptTribeIds: ids,
  /** These receive the data of the whole environment. */
  addresses: z
    .array(emailAddressSchema)
    .max(REPORT_RECIPIENT_LIMIT)
    .default([])
    .transform((list) => [...new Set(list.map((a) => a.toLowerCase()))]),
});
export type EmailRecipientSelection = z.infer<typeof recipientSelectionSchema>;

export function hasRecipients(s: EmailRecipientSelection): boolean {
  const some = (m: string, list: string[]) => m === "all" || (m === "selected" && list.length > 0);
  return some(s.usersMode, s.userIds) || some(s.squadsMode, s.squadIds) || some(s.tribesMode, s.tribeIds) || s.addresses.length > 0;
}

export const saveAutomaticEmailSchema = z.object({
  name: z.string().trim().min(1, "Enter a name").max(120),
  templateId: z.string().uuid(),
  environmentId: z.string().uuid("Choose an environment"),
  recipients: recipientSelectionSchema.refine(hasRecipients, "Choose at least one recipient"),
  /** `HH:MM` in the platform's time zone. Ignored for alerts. */
  sendTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, "must be a time, like 08:00").default("08:00"),
  weekdaysOnly: z.boolean().default(false),
  skipEmpty: z.boolean().default(true),
  /** Alerts, when switched on: also send the problems that are there already. */
  includeExisting: z.boolean().default(true),
  enabled: z.boolean().default(true),
});
export type SaveAutomaticEmail = z.infer<typeof saveAutomaticEmailSchema>;

export const switchAutomaticEmailSchema = z.object({ enabled: z.boolean(), includeExisting: z.boolean().optional() });

export const emailReachSchema = z.object({
  templateId: z.string().uuid(),
  environmentId: z.string().uuid(),
  recipients: recipientSelectionSchema,
});

/** "Send test to me": what is on screen, saved or not. */
export const emailTestSchema = z.object({ templateId: z.string().uuid(), environmentId: z.string().uuid() });

export const templateBlockSchema = z.object({
  id: z.string().min(1).max(64),
  type: z.string().min(1).max(64),
  enabled: z.boolean().default(true),
  options: z.record(z.string(), z.union([z.string().max(10_000), z.number(), z.boolean()])).default({}),
});
export type EmailTemplateBlock = z.infer<typeof templateBlockSchema>;

export const saveEmailTemplateSchema = z.object({
  name: z.string().trim().min(1, "Enter a name").max(120),
  subject: z.string().trim().min(1, "Enter a subject").max(300),
  blocks: z.array(templateBlockSchema).max(40),
});
export type SaveEmailTemplate = z.infer<typeof saveEmailTemplateSchema>;

/** Preview of a stored template, or of what is on screen in the editor. */
export const emailPreviewSchema = z.object({
  templateId: z.string().uuid(),
  draft: saveEmailTemplateSchema.pick({ subject: true, blocks: true }).optional(),
  environmentId: z.string().uuid().optional(),
  /** `user:<id>`, `squad:<id>`, `tribe:<id>` or `address:<address>`. Absent: example data. */
  recipient: z
    .string()
    .max(400)
    .regex(/^(user|squad|tribe|address):.+$/)
    .optional(),
});

export const emailMessageResults = ["queued", "sending", "sent", "skipped", "failed", "cancelled", "unsure"] as const;
export type EmailMessageResult = (typeof emailMessageResults)[number];

export const emailHistoryQuerySchema = z.object({
  email: z.string().uuid().optional(),
  /** Not `environment`: the web app adds that to every request, and it would filter by itself. */
  environmentId: z.string().uuid().optional(),
  result: z.enum(emailMessageResults).optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(200).default(50),
});
export type EmailHistoryQuery = z.infer<typeof emailHistoryQuerySchema>;

export interface AutomaticEmail {
  id: string;
  name: string;
  templateId: string;
  templateName: string;
  templateType: EmailTemplateType;
  /** Null once the environment was deleted: the email is paused. */
  environmentId: string | null;
  environmentName: string;
  recipients: EmailRecipientSelection;
  /** "All users except 2, 3 squads, 1 address". */
  recipientsLabel: string;
  sendTime: string | null;
  weekdaysOnly: boolean;
  skipEmpty: boolean;
  includeExisting: boolean;
  enabled: boolean;
  paused: string | null;
  lastResult: { at: string; sent: number; skipped: number; failed: number; waiting: number; unsure: number } | null;
}

export interface AutomaticEmailList {
  items: AutomaticEmail[];
  timeZone: string;
  mailServerReady: boolean;
  /** Environments with no Monthly Report. */
  withoutMonthlyReport: Array<{ id: string; name: string }>;
  /** The caller's own notification email, for "Send test to me". */
  ownAddress: string | null;
}

/** Everybody and every team that can be picked. No addresses: only whether there is one. */
export interface EmailChoices {
  users: Array<{ id: string; name: string; email: string; role: "admin" | "user"; hasAddress: boolean; squadIds: string[] }>;
  squads: Array<{ id: string; name: string; hasAddress: boolean }>;
  tribes: Array<{ id: string; name: string; hasAddress: boolean }>;
}

export interface EmailReach {
  total: number;
  receiving: number;
  skipped: Array<{ name: string; kind: "user" | "squad" | "tribe" | "address"; reason: string }>;
  /** `words` follows the number: "5 have no notification email". */
  reasons: Array<{ words: string; count: number }>;
}

export interface EmailTemplate {
  id: string;
  type: EmailTemplateType;
  name: string;
  builtin: boolean;
  /** A built-in template whose text was changed. */
  edited: boolean;
  subject: string;
  blocks: EmailTemplateBlock[];
  usedBy: number;
}

export interface EmailBlockInfo {
  type: string;
  label: string;
  description: string;
  fits: EmailTemplateType[];
  repeatable: boolean;
  options: Array<{
    key: string;
    label: string;
    kind: "boolean" | "number" | "text" | "longtext";
    default: boolean | number | string;
    min?: number;
    max?: number;
    maxLength?: number;
  }>;
}

export interface EmailTemplateList {
  items: EmailTemplate[];
  types: Array<{ type: EmailTemplateType; label: string; trigger: "monthly" | "daily" | "check" }>;
  blocks: EmailBlockInfo[];
  placeholders: Array<{ key: string; description: string; example: string; fits: EmailTemplateType[] }>;
}

export interface SavedEmailTemplate {
  template: EmailTemplate;
  /** Placeholders that will not be filled in for this kind of email. */
  unknownPlaceholders: string[];
}

export interface EmailPreview {
  subject: string;
  html: string;
  text: string;
  attachments: string[];
  example: boolean;
}

export interface EmailMessageRow {
  id: string;
  at: string;
  automaticEmailId: string | null;
  emailName: string;
  templateName: string;
  environmentName: string;
  recipientName: string;
  address: string | null;
  result: EmailMessageResult;
  reason: string | null;
  attempts: number;
  nextAttemptAt: string | null;
  canRetry: boolean;
}

export interface EmailHistoryPage {
  items: EmailMessageRow[];
  total: number;
  page: number;
  pageSize: number;
  keptDays: number;
}
