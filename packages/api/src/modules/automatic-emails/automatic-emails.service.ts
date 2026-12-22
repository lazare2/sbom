import { sql } from "drizzle-orm";
import {
  shownSeverities,
  type AutomaticEmail,
  type AutomaticEmailList,
  type EmailChoices,
  type EmailHistoryPage,
  type EmailHistoryQuery,
  type EmailMessageResult,
  type EmailPreview,
  type EmailReach,
  type EmailRecipientSelection,
  type EmailTemplate,
  type EmailTemplateBlock,
  type EmailTemplateList,
  type SavedEmailTemplate,
  type SaveAutomaticEmail,
  type SaveEmailTemplate,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { BadRequestError, ConflictError, isPgError, NotFoundError, PG_UNIQUE_VIOLATION } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import type { Mailer } from "../reports/mailer.js";
import { addDays, localDate } from "../reports/period.js";
import type { SettingsService } from "../settings/settings.service.js";
import type { EmailData, EmailPeriod } from "./email-data.js";
import type { EmailDataService } from "./email-data.service.js";
import { HISTORY_DAYS, releaseAlerts, type AutomaticEmailEngine } from "./engine.js";
import { exampleData } from "./example-data.js";
import { SKIP_REASONS, SKIP_WORDS, type RecipientResolver, type RecipientSelection, type ResolvedRecipient, type SkipReason } from "./recipients.js";
import { BLOCKS, blockDefinition, PLACEHOLDERS, TEMPLATE_TYPES, templateType, unknownPlaceholders, type TemplateBlock, type TemplateTypeId } from "./registry.js";
import { renderEmail, type RenderedEmail } from "./render.js";
import { loadEmails, type StoredEmail } from "./store.js";

interface TemplateRow {
  id: string; builtin_key: string | null; type: TemplateTypeId; name: string; subject: string | null; blocks: TemplateBlock[] | null; used_by: number;
}

const PAUSED = "The environment was deleted. Choose another one to send it again.";

const noSelection: RecipientSelection = {
  usersMode: "none", squadsMode: "none", tribesMode: "none", userIds: [], squadIds: [], tribeIds: [],
  exceptUserIds: [], exceptSquadIds: [], exceptTribeIds: [], addresses: [],
};

/** Automatic emails, their templates and their history, for administrators. */
export class AutomaticEmailsService {
  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      settings: SettingsService;
      mailer: Mailer;
      recipients: RecipientResolver;
      data: EmailDataService;
      engine: AutomaticEmailEngine;
      publicUrl: string;
    },
  ) {}

  // -- automatic emails ------------------------------------------------------

  async list(userId: string): Promise<AutomaticEmailList> {
    const { db, settings } = this.deps;
    const [emails, last, missing, own, mail] = await Promise.all([
      loadEmails(db),
      this.lastResults(),
      db.execute<Row<{ id: string; name: string }>>(sql`
        SELECT env.id, env.name FROM environment env
        WHERE NOT EXISTS (
          SELECT 1 FROM automatic_email e JOIN email_template t ON t.id = e.template_id
          WHERE e.environment_id = env.id AND t.type = 'monthly_report')
        ORDER BY env.stage_order, env.created_at
      `),
      this.ownAddress(userId),
      settings.getReportSettings(),
    ]);
    return {
      items: emails.map((e) => this.toEmail(e, last.get(e.id) ?? null)),
      timeZone: mail.timeZone,
      mailServerReady: mail.smtpHost !== "" && mail.smtpFrom !== "",
      withoutMonthlyReport: rowsOf(missing),
      ownAddress: own,
    };
  }

  async create(input: SaveAutomaticEmail, actor: Actor): Promise<AutomaticEmail> {
    const environment = await this.environmentName(input.environmentId);
    const type = (await this.templateRow(input.templateId)).type;
    const id = await this.unique("An automatic email with this name already exists", () =>
      this.deps.db.transaction(async (tx) => {
        const rows = await tx.execute<Row<{ id: string }>>(sql`
          INSERT INTO automatic_email (name, template_id, environment_id, environment_name, enabled, enabled_at, users_mode, squads_mode,
            tribes_mode, send_time, weekdays_only, skip_empty, include_existing)
          VALUES (${input.name}, ${input.templateId}::uuid, ${input.environmentId}::uuid, ${environment}, ${input.enabled},
            CASE WHEN ${input.enabled}::boolean THEN now() END, ${input.recipients.usersMode}, ${input.recipients.squadsMode},
            ${input.recipients.tribesMode}, ${sendTime(type, input)}, ${input.weekdaysOnly}, ${input.skipEmpty}, ${input.includeExisting})
          RETURNING id
        `);
        const created = rowsOf(rows)[0]!.id;
        await this.saveRecipients(tx as unknown as Database, created, input.recipients);
        await this.deps.audit.record(
          { actor, action: "automatic_email.create", targetType: "automatic_email", targetId: created, metadata: auditOf(input, environment) },
          tx as unknown as Database,
        );
        return created;
      }),
    );
    this.deps.engine.request();
    return this.get(id);
  }

  async update(id: string, input: SaveAutomaticEmail, actor: Actor): Promise<AutomaticEmail> {
    const before = await this.stored(id);
    const environment = await this.environmentName(input.environmentId);
    const type = (await this.templateRow(input.templateId)).type;
    // A different environment or kind of email starts afresh, like a new one.
    const restart = (input.enabled && !before.enabled) || before.environmentId !== input.environmentId || before.type !== type;
    await this.unique("An automatic email with this name already exists", () =>
      this.deps.db.transaction(async (tx) => {
        const db = tx as unknown as Database;
        await tx.execute(sql`
          UPDATE automatic_email SET name = ${input.name}, template_id = ${input.templateId}::uuid, environment_id = ${input.environmentId}::uuid,
            environment_name = ${environment}, enabled = ${input.enabled},
            enabled_at = CASE WHEN ${restart}::boolean THEN now() ELSE enabled_at END,
            users_mode = ${input.recipients.usersMode}, squads_mode = ${input.recipients.squadsMode}, tribes_mode = ${input.recipients.tribesMode},
            send_time = ${sendTime(type, input)}, weekdays_only = ${input.weekdaysOnly}, skip_empty = ${input.skipEmpty},
            include_existing = ${input.includeExisting}, updated_at = now()
          WHERE id = ${id}::uuid
        `);
        await tx.execute(sql`DELETE FROM automatic_email_recipient WHERE automatic_email_id = ${id}::uuid`);
        await this.saveRecipients(db, id, input.recipients);
        await this.cancelWaiting(db, id, "The automatic email was changed");
        if (restart) await this.forgetBaseline(db, id);
        await this.deps.audit.record(
          {
            actor, action: "automatic_email.update", targetType: "automatic_email", targetId: id,
            metadata: { ...auditOf(input, environment), previousName: before.name, previousEnvironment: before.environmentName, wasEnabled: before.enabled },
          },
          db,
        );
      }),
    );
    this.deps.engine.request();
    return this.get(id);
  }

  async setEnabled(id: string, enabled: boolean, includeExisting: boolean | undefined, actor: Actor): Promise<AutomaticEmail> {
    const before = await this.stored(id);
    if (enabled && before.environmentId === null) throw new ConflictError(PAUSED);
    if (before.enabled !== enabled) {
      await this.deps.db.transaction(async (tx) => {
        const db = tx as unknown as Database;
        await tx.execute(sql`
          UPDATE automatic_email SET enabled = ${enabled}, enabled_at = CASE WHEN ${enabled}::boolean THEN now() ELSE enabled_at END,
            include_existing = ${includeExisting ?? before.includeExisting}, updated_at = now()
          WHERE id = ${id}::uuid
        `);
        if (enabled) await this.forgetBaseline(db, id);
        else await this.cancelWaiting(db, id, "The automatic email was switched off");
        await this.deps.audit.record(
          {
            actor, action: enabled ? "automatic_email.enable" : "automatic_email.disable", targetType: "automatic_email", targetId: id,
            metadata: { name: before.name, environment: before.environmentName },
          },
          db,
        );
      });
      this.deps.engine.request();
    }
    return this.get(id);
  }

  async remove(id: string, actor: Actor): Promise<void> {
    const before = await this.stored(id);
    await this.deps.db.transaction(async (tx) => {
      const db = tx as unknown as Database;
      await this.cancelWaiting(db, id, "The automatic email was deleted");
      await tx.execute(sql`DELETE FROM automatic_email WHERE id = ${id}::uuid`);
      await this.deps.audit.record(
        {
          actor, action: "automatic_email.delete", targetType: "automatic_email", targetId: id,
          metadata: { name: before.name, environment: before.environmentName },
        },
        db,
      );
    });
  }

  async choices(): Promise<EmailChoices> {
    const team = (table: "squad" | "tribe") =>
      this.deps.db.execute<Row<EmailChoices["squads"][number]>>(sql`
        SELECT id, name, nullif(trim(email), '') IS NOT NULL AS "hasAddress" FROM ${sql.raw(table)} ORDER BY lower(name)
      `);
    const [users, squads, tribes] = await Promise.all([
      this.deps.db.execute<Row<EmailChoices["users"][number]>>(sql`
        SELECT u.id, coalesce(nullif(trim(concat_ws(' ', u.first_name, u.last_name)), ''), u.email) AS name, u.email, u.role,
               u.notification_email IS NOT NULL AS "hasAddress",
               coalesce((SELECT json_agg(m.squad_id) FROM squad_member m WHERE m.user_id = u.id), '[]'::json) AS "squadIds"
        FROM "user" u WHERE u.is_active ORDER BY lower(coalesce(nullif(trim(concat_ws(' ', u.first_name, u.last_name)), ''), u.email))
      `),
      team("squad"),
      team("tribe"),
    ]);
    return { users: rowsOf(users), squads: rowsOf(squads), tribes: rowsOf(tribes) };
  }

  /** Who would receive it now, and why the others would not. */
  async reach(input: { templateId: string; environmentId: string; recipients: RecipientSelection }): Promise<EmailReach> {
    const { type } = await this.templateRow(input.templateId);
    const all = await this.deps.recipients.resolve({
      selection: input.recipients, environmentId: input.environmentId, dailySummary: type === "daily_summary",
    });
    const left = all.filter((r) => r.skip !== null);
    const skipped = left.map((r) => ({ name: r.name, kind: r.kind, reason: SKIP_REASONS[r.skip!] }));
    const counts = new Map<SkipReason, number>();
    for (const r of left) counts.set(r.skip!, (counts.get(r.skip!) ?? 0) + 1);
    return {
      total: all.length,
      receiving: all.length - skipped.length,
      skipped,
      reasons: [...counts].map(([reason, count]) => ({ words: SKIP_WORDS[reason][count === 1 ? 0 : 1], count })).sort((a, b) => b.count - a.count),
    };
  }

  // -- templates -------------------------------------------------------------

  async templates(): Promise<EmailTemplateList> {
    const rows = await this.templateRows();
    return {
      items: rows.map(toTemplate),
      types: TEMPLATE_TYPES.map(({ type, label, trigger }) => ({ type, label, trigger })),
      blocks: BLOCKS.map((b) => ({
        type: b.type, label: b.label, description: b.description, fits: [...b.fits], repeatable: b.repeatable === true, options: b.options,
      })),
      placeholders: PLACEHOLDERS.filter((p) => !p.hidden).map(({ key, description, example, fits }) => ({ key, description, example, fits: [...fits] })),
    };
  }

  async updateTemplate(id: string, input: SaveEmailTemplate, actor: Actor): Promise<SavedEmailTemplate> {
    const before = await this.templateRow(id);
    const blocks = checkBlocks(before.type, input.blocks);
    await this.unique("A template with this name already exists", () =>
      this.deps.db.transaction(async (tx) => {
        await tx.execute(sql`
          UPDATE email_template SET name = ${before.builtin_key ? before.name : input.name}, subject = ${input.subject},
            blocks = ${JSON.stringify(blocks)}::jsonb, updated_at = now()
          WHERE id = ${id}::uuid
        `);
        await this.auditTemplate("update", { ...before, name: before.builtin_key ? before.name : input.name }, actor, tx as unknown as Database);
      }),
    );
    return { template: toTemplate(await this.templateRow(id)), unknownPlaceholders: this.unknown(before.type, input.subject, blocks) };
  }

  async duplicateTemplate(id: string, actor: Actor): Promise<EmailTemplate> {
    const source = await this.templateRow(id);
    const { subject, blocks } = toTemplate(source);
    const names = new Set((await this.templateRows()).map((t) => t.name.toLowerCase()));
    const base = `${source.name.slice(0, 105)} (copy)`;
    let name = base;
    for (let i = 2; names.has(name.toLowerCase()); i += 1) name = `${base} ${i}`;
    const created = await this.deps.db.transaction(async (tx) => {
      const rows = await tx.execute<Row<{ id: string }>>(sql`
        INSERT INTO email_template (type, name, subject, blocks) VALUES (${source.type}, ${name}, ${subject}, ${JSON.stringify(blocks)}::jsonb) RETURNING id
      `);
      const newId = rowsOf(rows)[0]!.id;
      await this.auditTemplate("create", { ...source, id: newId, name }, actor, tx as unknown as Database);
      return newId;
    });
    return toTemplate(await this.templateRow(created));
  }

  async restoreTemplate(id: string, actor: Actor): Promise<EmailTemplate> {
    const row = await this.templateRow(id);
    if (!row.builtin_key) throw new ConflictError("Only a built-in template has a default to go back to.");
    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`UPDATE email_template SET subject = NULL, blocks = NULL, updated_at = now() WHERE id = ${id}::uuid`);
      await this.auditTemplate("restore", row, actor, tx as unknown as Database);
    });
    return toTemplate(await this.templateRow(id));
  }

  async deleteTemplate(id: string, actor: Actor): Promise<void> {
    const row = await this.templateRow(id);
    if (row.builtin_key) throw new ConflictError("A built-in template cannot be deleted.");
    if (Number(row.used_by) > 0) throw new ConflictError("This template is still used by an automatic email.");
    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`DELETE FROM email_template WHERE id = ${id}::uuid`);
      await this.auditTemplate("delete", row, actor, tx as unknown as Database);
    });
  }

  // -- preview and test ------------------------------------------------------

  async preview(input: {
    templateId: string;
    draft?: { subject: string; blocks: EmailTemplateBlock[] } | undefined;
    environmentId?: string | undefined;
    recipient?: string | undefined;
  }): Promise<EmailPreview> {
    const template = toTemplate(await this.templateRow(input.templateId));
    const text = input.draft ? { subject: input.draft.subject, blocks: checkBlocks(template.type, input.draft.blocks) } : template;
    let data: EmailData | null = null;
    if (input.recipient && input.environmentId) {
      const recipient = await this.oneRecipient(input.recipient, input.environmentId);
      data = await this.dataFor(template.type, recipient);
    }
    const rendered = await renderEmail({
      type: template.type, ...text,
      data: data ?? (await this.example(template.type, input.environmentId)),
    });
    return {
      subject: rendered.subject, html: rendered.html, text: rendered.text, attachments: rendered.attachments.map((a) => a.filename), example: data === null,
    };
  }

  /** To the caller's own notification email, marked as a test. Leaves no trace in the history. */
  async sendTest(input: { templateId: string; environmentId: string }, user: { id: string } & Actor): Promise<{ address: string }> {
    const { settings, mailer, audit } = this.deps;
    const template = toTemplate(await this.templateRow(input.templateId));
    const address = await this.ownAddress(user.id!);
    if (!address) {
      throw new ConflictError("Your account has no notification email. Add one in Administration, Users, then try again.");
    }
    const config = await settings.getReportSettings();
    if (config.smtpHost === "" || config.smtpFrom === "") throw new ConflictError("Set up the mail server first.");

    const recipient = await this.oneRecipient(`user:${user.id}`, input.environmentId);
    const data = await this.dataFor(template.type, recipient);
    const rendered: RenderedEmail = await renderEmail({
      type: template.type, subject: template.subject, blocks: template.blocks, test: true,
      data: data ?? (await this.example(template.type, input.environmentId)),
    });
    await mailer.send(config, {
      to: [address], subject: rendered.subject, html: rendered.html, text: rendered.text,
      attachments: rendered.attachments.filter((a) => a.content.length > 0),
    });
    await audit.record({
      actor: user, action: "email_template.test", targetType: "email_template", targetId: template.id, metadata: { name: template.name },
    });
    return { address };
  }

  /** Real data as the recipient sees it now. Null for an alert with nothing to be about. */
  private async dataFor(type: TemplateTypeId, r: ResolvedRecipient): Promise<EmailData | null> {
    const now = new Date();
    const { timeZone } = await this.deps.settings.getReportSettings();
    const today = localDate(now, timeZone);
    const lastOfMonth = addDays(`${today.slice(0, 7)}-01`, -1);
    const period: EmailPeriod | null =
      type === "monthly_report"
        ? { from: `${lastOfMonth.slice(0, 7)}-01`, to: lastOfMonth }
        : type === "daily_summary"
          ? { from: addDays(today, -1), to: addDays(today, -1) }
          : null;
    const data = await this.deps.data.load({
      type, scope: r.scope, accessKey: r.accessKey, recipientName: r.name, day: today, period, now,
    });
    if (period) return data;
    const found = type === "malicious_package" ? await data.malicious() : await data.exploited();
    return found.length > 0 ? data : null;
  }

  private async example(type: TemplateTypeId, environmentId: string | undefined): Promise<EmailData> {
    return exampleData(type, {
      publicUrl: this.deps.publicUrl,
      severities: shownSeverities(await this.deps.settings.getSeverityDisplay()),
      environmentName: environmentId ? await this.environmentName(environmentId) : "Production",
    });
  }

  private async oneRecipient(key: string, environmentId: string): Promise<ResolvedRecipient> {
    const [kind, value] = [key.slice(0, key.indexOf(":")), key.slice(key.indexOf(":") + 1)];
    if (kind !== "address" && !/^[0-9a-f-]{36}$/i.test(value)) throw new BadRequestError("Unknown recipient");
    const selection: RecipientSelection = {
      ...noSelection,
      ...(kind === "user" ? { usersMode: "selected" as const, userIds: [value] } : {}),
      ...(kind === "squad" ? { squadsMode: "selected" as const, squadIds: [value] } : {}),
      ...(kind === "tribe" ? { tribesMode: "selected" as const, tribeIds: [value] } : {}),
      ...(kind === "address" ? { addresses: [value] } : {}),
    };
    const [found] = await this.deps.recipients.resolve({ selection, environmentId, dailySummary: false });
    if (!found) throw new NotFoundError("Recipient");
    return found;
  }

  // -- history ---------------------------------------------------------------

  async history(q: EmailHistoryQuery): Promise<EmailHistoryPage> {
    const where = sql`m.period_key <> 'baseline'
      ${q.email ? sql`AND m.automatic_email_id = ${q.email}::uuid` : sql``}
      ${q.environmentId ? sql`AND m.environment_id = ${q.environmentId}::uuid` : sql``}
      ${q.result ? sql`AND m.status = ${q.result}` : sql``}`;
    const [total, rows] = await Promise.all([
      this.deps.db.execute<Row<{ n: number }>>(sql`SELECT count(*)::int AS n FROM automatic_email_message m WHERE ${where}`),
      this.deps.db.execute<
        Row<{
          id: string; at: Date | string; automatic_email_id: string | null; email_name: string; template_name: string; environment_name: string;
          recipient_name: string; address: string | null; status: EmailMessageResult; reason: string | null; attempts: number;
          next_attempt_at: Date | string | null; can_retry: boolean;
        }>
      >(sql`
        SELECT m.id, coalesce(m.finished_at, m.started_at, m.created_at) AS at, m.automatic_email_id, m.email_name, m.template_name,
               m.environment_name, m.recipient_name, m.address, m.status, m.reason, m.attempts, m.next_attempt_at,
               (m.status IN ('failed', 'unsure') AND coalesce(e.enabled AND e.environment_id IS NOT NULL, false)) AS can_retry
        FROM automatic_email_message m LEFT JOIN automatic_email e ON e.id = m.automatic_email_id
        WHERE ${where}
        ORDER BY coalesce(m.finished_at, m.started_at, m.created_at) DESC, m.id
        LIMIT ${q.pageSize} OFFSET ${(q.page - 1) * q.pageSize}
      `),
    ]);
    return {
      items: rowsOf(rows).map((r) => ({
        id: r.id, at: new Date(r.at).toISOString(), automaticEmailId: r.automatic_email_id, emailName: r.email_name, templateName: r.template_name,
        environmentName: r.environment_name, recipientName: r.recipient_name, address: r.address, result: r.status, reason: r.reason,
        attempts: Number(r.attempts), nextAttemptAt: r.next_attempt_at ? new Date(r.next_attempt_at).toISOString() : null, canRetry: r.can_retry,
      })),
      total: Number(rowsOf(total)[0]?.n ?? 0),
      page: q.page,
      pageSize: q.pageSize,
      keptDays: HISTORY_DAYS,
    };
  }

  /** Six tries again, from now. Allowed after its day too: somebody asked for it. */
  async retry(messageId: string, actor: Actor): Promise<void> {
    const rows = await this.deps.db.execute<Row<{ id: string; email_name: string }>>(sql`
      UPDATE automatic_email_message m
      SET status = 'queued', attempts = 0, next_attempt_at = now(), expires_at = NULL, finished_at = NULL, reason = NULL
      FROM automatic_email e
      WHERE m.id = ${messageId}::uuid AND m.status IN ('failed', 'unsure')
        AND e.id = m.automatic_email_id AND e.enabled AND e.environment_id IS NOT NULL
      RETURNING m.id, m.email_name
    `);
    const row = rowsOf(rows)[0];
    if (!row) throw new ConflictError("Only a failed message of an automatic email that is switched on can be sent again.");
    await this.deps.audit.record({
      actor, action: "automatic_email.retry", targetType: "automatic_email_message", targetId: messageId, metadata: { name: row.email_name },
    });
    this.deps.engine.request();
  }

  // -- internals -------------------------------------------------------------

  private async get(id: string): Promise<AutomaticEmail> {
    return this.toEmail(await this.stored(id), (await this.lastResults(id)).get(id) ?? null);
  }

  private async stored(id: string): Promise<StoredEmail> {
    const [found] = await loadEmails(this.deps.db, id);
    if (!found) throw new NotFoundError("Automatic email");
    return found;
  }

  private toEmail(e: StoredEmail, lastResult: AutomaticEmail["lastResult"]): AutomaticEmail {
    return {
      id: e.id, name: e.name, templateId: e.templateId, templateName: e.templateName, templateType: e.type,
      environmentId: e.environmentId, environmentName: e.environmentName, recipients: e.recipients,
      recipientsLabel: recipientsLabel(e.recipients), sendTime: e.sendTime, weekdaysOnly: e.weekdaysOnly, skipEmpty: e.skipEmpty,
      includeExisting: e.includeExisting, enabled: e.enabled && e.environmentId !== null,
      paused: e.environmentId === null ? "The environment was deleted" : null, lastResult,
    };
  }

  /** The newest round of each: every message of its latest period, or of its latest alert run. */
  private async lastResults(id?: string): Promise<Map<string, NonNullable<AutomaticEmail["lastResult"]>>> {
    const rows = await this.deps.db.execute<
      Row<{ id: string; at: Date | string; sent: number; skipped: number; failed: number; waiting: number; unsure: number }>
    >(sql`
      SELECT e.id, l.created_at AS at,
             count(*) FILTER (WHERE m.status = 'sent')::int AS sent, count(*) FILTER (WHERE m.status = 'skipped')::int AS skipped,
             count(*) FILTER (WHERE m.status = 'failed')::int AS failed, count(*) FILTER (WHERE m.status IN ('queued', 'sending'))::int AS waiting,
             count(*) FILTER (WHERE m.status = 'unsure')::int AS unsure
      FROM automatic_email e
      CROSS JOIN LATERAL (
        SELECT created_at, period_key FROM automatic_email_message
        WHERE automatic_email_id = e.id AND status <> 'cancelled' AND period_key <> 'baseline'
        ORDER BY created_at DESC LIMIT 1
      ) l
      JOIN automatic_email_message m ON m.automatic_email_id = e.id AND m.status <> 'cancelled'
        AND (m.period_key = l.period_key OR (l.period_key LIKE 'alert:%' AND m.created_at = l.created_at))
      WHERE ${id === undefined ? sql`TRUE` : sql`e.id = ${id}::uuid`}
      GROUP BY e.id, l.created_at
    `);
    return new Map(
      rowsOf(rows).map((r) => [
        r.id,
        { at: new Date(r.at).toISOString(), sent: Number(r.sent), skipped: Number(r.skipped), failed: Number(r.failed), waiting: Number(r.waiting), unsure: Number(r.unsure) },
      ]),
    );
  }

  private async saveRecipients(db: Database, id: string, r: EmailRecipientSelection): Promise<void> {
    const add = (column: "user_id" | "squad_id" | "tribe_id", mode: string, ids: string[], except: string[]) => {
      const list = mode === "all" ? except : mode === "selected" ? ids : [];
      if (list.length === 0) return Promise.resolve();
      const table = sql.raw({ user_id: `"user"`, squad_id: "squad", tribe_id: "tribe" }[column]);
      // Joined to the table, so somebody deleted meanwhile is left out instead of failing the save.
      return db.execute(sql`
        INSERT INTO automatic_email_recipient (automatic_email_id, ${sql.raw(column)}, excluded)
        SELECT ${id}::uuid, x.id, ${mode === "all"} FROM ${table} x WHERE x.id = ANY(${sql.param(list)}::uuid[])
      `);
    };
    await add("user_id", r.usersMode, r.userIds, r.exceptUserIds);
    await add("squad_id", r.squadsMode, r.squadIds, r.exceptSquadIds);
    await add("tribe_id", r.tribesMode, r.tribeIds, r.exceptTribeIds);
    for (const address of r.addresses) {
      await db.execute(sql`INSERT INTO automatic_email_recipient (automatic_email_id, address) VALUES (${id}::uuid, ${address})`);
    }
  }

  private async cancelWaiting(db: Database, id: string, reason: string): Promise<void> {
    const rows = await db.execute<Row<{ id: string }>>(sql`
      UPDATE automatic_email_message SET status = 'cancelled', reason = ${reason}, next_attempt_at = NULL, finished_at = now()
      WHERE automatic_email_id = ${id}::uuid AND status = 'queued' RETURNING id
    `);
    await releaseAlerts(db, rowsOf(rows).map((r) => r.id));
  }

  /** "Only new problems" is decided again each time it is switched on. */
  private async forgetBaseline(db: Database, id: string): Promise<void> {
    await db.execute(sql`DELETE FROM automatic_email_message WHERE automatic_email_id = ${id}::uuid AND period_key = 'baseline'`);
  }

  private async templateRows(id?: string): Promise<TemplateRow[]> {
    const rows = await this.deps.db.execute<Row<TemplateRow>>(sql`
      SELECT t.id, t.builtin_key, t.type, t.name, t.subject, t.blocks,
             (SELECT count(*) FROM automatic_email e WHERE e.template_id = t.id)::int AS used_by
      FROM email_template t WHERE ${id === undefined ? sql`TRUE` : sql`t.id = ${id}::uuid`}
      ORDER BY (t.builtin_key IS NULL), t.created_at, lower(t.name)
    `);
    const order = TEMPLATE_TYPES.map((t) => t.type);
    return rowsOf(rows).sort((a, b) =>
      a.builtin_key && b.builtin_key ? order.indexOf(a.type) - order.indexOf(b.type) : 0,
    );
  }

  private async templateRow(id: string): Promise<TemplateRow> {
    const [row] = await this.templateRows(id);
    if (!row) throw new NotFoundError("Template");
    return row;
  }

  private unknown(type: TemplateTypeId, subject: string, blocks: readonly TemplateBlock[]): string[] {
    return unknownPlaceholders(type, [subject, ...blocks.flatMap((b) => (b.type === "text" ? [String(b.options.text ?? "")] : []))]);
  }

  private auditTemplate(what: string, t: { id: string; name: string; type: string }, actor: Actor, db: Database): Promise<void> {
    return this.deps.audit.record(
      { actor, action: `email_template.${what}`, targetType: "email_template", targetId: t.id, metadata: { name: t.name, type: t.type } },
      db,
    );
  }

  private async environmentName(id: string): Promise<string> {
    const rows = await this.deps.db.execute<Row<{ name: string }>>(sql`SELECT name FROM environment WHERE id = ${id}::uuid`);
    const name = rowsOf(rows)[0]?.name;
    if (!name) throw new NotFoundError("Environment");
    return name;
  }

  private async ownAddress(userId: string): Promise<string | null> {
    const rows = await this.deps.db.execute<Row<{ a: string | null }>>(sql`SELECT notification_email AS a FROM "user" WHERE id = ${userId}::uuid`);
    return rowsOf(rows)[0]?.a ?? null;
  }

  private async unique<T>(message: string, run: () => Promise<T>): Promise<T> {
    try {
      return await run();
    } catch (err) {
      if (isPgError(err, PG_UNIQUE_VIOLATION)) throw new ConflictError(message);
      throw err;
    }
  }
}

const sendTime = (type: TemplateTypeId, input: SaveAutomaticEmail): string | null =>
  templateType(type).trigger === "check" ? null : input.sendTime;

/** Counts, never addresses: the audit log is kept for good and is not a second address book. */
function auditOf(input: SaveAutomaticEmail, environment: string): Record<string, unknown> {
  return { name: input.name, environment, enabled: input.enabled, recipients: recipientsLabel(input.recipients) };
}

export function recipientsLabel(r: EmailRecipientSelection): string {
  const part = (mode: string, chosen: number, except: number, one: string): string | null => {
    if (mode === "all") return `All ${one}s${except > 0 ? ` except ${except}` : ""}`;
    return mode === "selected" && chosen > 0 ? `${chosen} ${one}${chosen === 1 ? "" : "s"}` : null;
  };
  const n = r.addresses.length;
  const parts = [
    part(r.usersMode, r.userIds.length, r.exceptUserIds.length, "user"),
    part(r.squadsMode, r.squadIds.length, r.exceptSquadIds.length, "squad"),
    part(r.tribesMode, r.tribeIds.length, r.exceptTribeIds.length, "tribe"),
    n > 0 ? `${n} address${n === 1 ? "" : "es"}` : null,
  ].filter((p): p is string => p !== null);
  return parts.length === 0 ? "Nobody" : parts.join(", ").replace(/, All/g, ", all");
}

function toTemplate(r: TemplateRow): EmailTemplate {
  const d = templateType(r.type);
  return {
    id: r.id, type: r.type, name: r.name, builtin: r.builtin_key !== null, edited: r.builtin_key !== null && r.blocks !== null,
    subject: r.subject ?? d.defaultSubject, blocks: (r.blocks ?? d.defaultBlocks) as EmailTemplateBlock[], usedBy: Number(r.used_by),
  };
}

/** Only known blocks that fit, once each unless repeatable, with every option checked against its definition. */
export function checkBlocks(type: TemplateTypeId, blocks: readonly EmailTemplateBlock[]): TemplateBlock[] {
  const seen = new Set<string>();
  const ids = new Set<string>();
  return blocks.map((b) => {
    const definition = blockDefinition(b.type);
    if (!definition || !definition.fits.includes(type)) throw new BadRequestError(`The block "${b.type}" does not fit this template.`);
    if (seen.has(b.type) && !definition.repeatable) throw new BadRequestError(`"${definition.label}" can only be used once.`);
    if (ids.has(b.id)) throw new BadRequestError("Two blocks have the same id.");
    seen.add(b.type);
    ids.add(b.id);
    const options: Record<string, unknown> = {};
    for (const o of definition.options) {
      const value = b.options[o.key] ?? o.default;
      if (o.kind === "boolean") {
        if (typeof value !== "boolean") throw new BadRequestError(`"${o.label}" must be on or off.`);
      } else if (o.kind === "number") {
        if (typeof value !== "number" || !Number.isInteger(value) || value < (o.min ?? 0) || value > (o.max ?? 1000)) {
          throw new BadRequestError(`"${o.label}" must be a whole number from ${o.min ?? 0} to ${o.max ?? 1000}.`);
        }
      } else if (typeof value !== "string" || value.length > (o.maxLength ?? 300)) {
        throw new BadRequestError(`"${o.label}" is too long.`);
      }
      options[o.key] = value;
    }
    return { id: b.id, type: b.type, enabled: b.enabled, options };
  });
}
