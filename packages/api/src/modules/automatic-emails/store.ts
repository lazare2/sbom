import { sql } from "drizzle-orm";
import type { EmailRecipientSelection } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { templateType, type TemplateBlock, type TemplateTypeId } from "./registry.js";

/** An automatic email as stored, with its template's present text. */
export interface StoredEmail {
  id: string;
  name: string;
  templateId: string;
  templateName: string;
  type: TemplateTypeId;
  subject: string;
  blocks: TemplateBlock[];
  environmentId: string | null;
  /** The present name; the one it was saved with once the environment is gone. */
  environmentName: string;
  enabled: boolean;
  enabledAt: Date | null;
  sendTime: string | null;
  weekdaysOnly: boolean;
  skipEmpty: boolean;
  includeExisting: boolean;
  recipients: EmailRecipientSelection;
}
export type SendableEmail = StoredEmail & { environmentId: string };

interface EmailRow {
  id: string; name: string; template_id: string; template_name: string; type: TemplateTypeId; subject: string | null;
  blocks: TemplateBlock[] | null; environment_id: string | null; environment_name: string; enabled: boolean;
  enabled_at: Date | string | null; send_time: string | null; weekdays_only: boolean; skip_empty: boolean; include_existing: boolean;
  users_mode: EmailRecipientSelection["usersMode"]; squads_mode: EmailRecipientSelection["squadsMode"];
  tribes_mode: EmailRecipientSelection["tribesMode"];
  targets: Array<{ x: boolean; u: string | null; s: string | null; t: string | null; a: string | null }> | null;
}

export async function loadEmails(db: Database, id?: string): Promise<StoredEmail[]> {
  const rows = await db.execute<Row<EmailRow>>(sql`
    SELECT e.id, e.name, e.template_id, t.name AS template_name, t.type, t.subject, t.blocks,
           e.environment_id, coalesce(env.name, e.environment_name) AS environment_name, e.enabled, e.enabled_at, e.send_time,
           e.weekdays_only, e.skip_empty, e.include_existing, e.users_mode, e.squads_mode, e.tribes_mode,
           (SELECT json_agg(json_build_object('x', r.excluded, 'u', r.user_id, 's', r.squad_id, 't', r.tribe_id, 'a', r.address)
                            ORDER BY r.address, r.id)
              FROM automatic_email_recipient r WHERE r.automatic_email_id = e.id) AS targets
    FROM automatic_email e
    JOIN email_template t ON t.id = e.template_id
    LEFT JOIN environment env ON env.id = e.environment_id
    WHERE ${id === undefined ? sql`TRUE` : sql`e.id = ${id}::uuid`}
    ORDER BY lower(e.name)
  `);
  return rowsOf(rows).map((r) => {
    const targets = r.targets ?? [];
    const pick = (key: "u" | "s" | "t", excluded: boolean) =>
      targets.filter((x) => x.x === excluded && x[key] !== null).map((x) => x[key]!);
    const defaults = templateType(r.type);
    return {
      id: r.id, name: r.name, templateId: r.template_id, templateName: r.template_name, type: r.type,
      subject: r.subject ?? defaults.defaultSubject, blocks: r.blocks ?? defaults.defaultBlocks,
      environmentId: r.environment_id, environmentName: r.environment_name, enabled: r.enabled,
      enabledAt: r.enabled_at ? new Date(r.enabled_at) : null, sendTime: r.send_time, weekdaysOnly: r.weekdays_only,
      skipEmpty: r.skip_empty, includeExisting: r.include_existing,
      recipients: {
        usersMode: r.users_mode, squadsMode: r.squads_mode, tribesMode: r.tribes_mode,
        userIds: pick("u", false), squadIds: pick("s", false), tribeIds: pick("t", false),
        exceptUserIds: pick("u", true), exceptSquadIds: pick("s", true), exceptTribeIds: pick("t", true),
        addresses: targets.filter((x) => x.a !== null).map((x) => x.a!),
      },
    };
  });
}

/** The ones that may send now: switched on, and their environment still exists. */
export async function loadSendable(db: Database, id?: string): Promise<SendableEmail[]> {
  return (await loadEmails(db, id)).filter((e): e is SendableEmail => e.enabled && e.environmentId !== null);
}
