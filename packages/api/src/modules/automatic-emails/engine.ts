import { randomUUID } from "node:crypto";
import { sql } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { UNRESTRICTED_READ, type EnvironmentService, type ReadScope } from "../environments/environment.service.js";
import type { Mailer } from "../reports/mailer.js";
import { localDate } from "../reports/period.js";
import type { SettingsService } from "../settings/settings.service.js";
import type { EmailData, EmailPeriod } from "./email-data.js";
import { pairKey, type AlertPair, type EmailDataService } from "./email-data.service.js";
import { SKIP_REASONS, type RecipientResolver, type ResolvedRecipient } from "./recipients.js";
import { sumShown, templateType, type TemplateTypeId } from "./registry.js";
import { renderEmail } from "./render.js";
import { duePeriod, nextAttempt } from "./schedule.js";
import { loadSendable, type SendableEmail } from "./store.js";

/**
 * Sends the automatic emails: scheduled ones when they are due, alerts after a check.
 *
 * A heartbeat first writes one row per recipient (plan), then sends what is waiting (deliver). The
 * guarantees are in the database, because a process that is restarting cannot be trusted to remember:
 *
 *   - one message per email, recipient and period: a unique index;
 *   - one alert per email, recipient, finding and project: the pair is claimed in
 *     `automatic_email_alert_sent` in the transaction that writes the message;
 *   - one sender per message: it is claimed with a conditional update before it is sent. A crash in
 *     between leaves it as "may have been sent", and it is not repeated by itself.
 *
 * Who receives it and what they may see is worked out again right before sending. Nothing here may
 * throw into the rest of the platform.
 */

const HEARTBEAT_MS = 60_000;
const STARTUP_DELAY_MS = 60_000;
/** Mail servers limit how much one sender may deliver at once. */
const PARALLEL_SENDS = 2;
/** Longer than any send can take: two reports to render and a mail server that times out. */
const STUCK_MINUTES = 15;
/** How long a daily email waits for the nightly record before it says that there is none. */
const WAIT_FOR_HISTORY_MS = 60 * 60_000;
const WAIT_FOR_CHECK_MS = 30 * 60_000;
export const HISTORY_DAYS = 180;
const BASELINE = "baseline";

interface MessageRow {
  id: string;
  automatic_email_id: string | null;
  recipient_key: string;
  period_key: string;
  period_from: string | null;
  period_to: string | null;
  attempts: number;
  expires_at: Date | string | null;
  findings: AlertPair[] | null;
}

type Outcome = { status: "sent" } | { status: "skipped" | "cancelled"; reason: string };

export class AutomaticEmailEngine {
  private timer: NodeJS.Timeout | null = null;
  private running: Promise<void> | null = null;
  private again = false;
  private readonly checkingSince = new Map<TemplateTypeId, Date>();

  constructor(
    private readonly deps: {
      db: Database;
      settings: SettingsService;
      mailer: Mailer;
      recipients: RecipientResolver;
      environments: EnvironmentService;
      data: EmailDataService;
      logger: FastifyBaseLogger;
      /** Whether the check behind this alert is running now. */
      checking: (type: TemplateTypeId) => boolean;
    },
  ) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => this.request(), HEARTBEAT_MS);
    this.timer.unref();
    setTimeout(() => this.request(), STARTUP_DELAY_MS).unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** Run soon: a check found something, or a message was retried. Never throws, never waits. */
  request(): void {
    void this.tick();
  }

  /** One pass at a time; asked for during a pass, one more follows it. */
  async tick(now: Date = new Date()): Promise<void> {
    if (this.running) {
      this.again = true;
      return this.running;
    }
    this.running = this.run(now)
      .catch((err: unknown) => this.deps.logger.warn({ err }, "automatic emails tick failed"))
      .finally(() => {
        this.running = null;
      });
    await this.running;
    if (this.again) {
      this.again = false;
      await this.tick();
    }
  }

  private async run(now: Date): Promise<void> {
    await this.tidy(now);
    const mail = await this.deps.settings.getReportSettings();
    // Nothing is planned without a mail server, so switching one on does not release a backlog.
    if (mail.smtpHost.trim() === "" || mail.smtpFrom.trim() === "") return;

    for (const email of await loadSendable(this.deps.db)) {
      try {
        if (!(await this.active(email.type))) continue;
        if (templateType(email.type).trigger === "check") await this.planAlert(email, now);
        else await this.planScheduled(email, now, mail.timeZone);
      } catch (err) {
        // One automatic email that cannot be planned must not hold up the others.
        this.deps.logger.warn({ err, automaticEmail: email.id }, "automatic email could not be planned");
      }
    }
    await this.deliverWaiting(now);
  }

  /** The feature behind a template: with it off there is nothing to report on. */
  private async active(type: TemplateTypeId): Promise<boolean> {
    const { settings } = this.deps;
    if (type === "malicious_package") return (await settings.getMaliciousSettings()).enabled;
    if (type === "exploited_vulnerability") return settings.vulnScanningEnabled();
    return settings.moduleEnabled("reports");
  }

  private async tidy(now: Date): Promise<void> {
    const { db } = this.deps;
    await db.execute(sql`
      UPDATE automatic_email_message
      SET status = 'unsure', finished_at = ${now.toISOString()}::timestamptz,
          reason = 'The platform stopped while sending, so it may have been sent'
      WHERE status = 'sending' AND started_at < ${now.toISOString()}::timestamptz - make_interval(mins => ${STUCK_MINUTES})
    `);
    await db.execute(sql`
      DELETE FROM automatic_email_message
      WHERE status NOT IN ('queued', 'sending') AND period_key <> ${BASELINE}
        AND created_at < ${now.toISOString()}::timestamptz - make_interval(days => ${HISTORY_DAYS})
    `);
    // One recipient's version of a report goes with the message it was made for; the whole-environment one stays.
    await db.execute(sql`
      DELETE FROM report_run
      WHERE access_key <> 'all' AND generated_at < ${now.toISOString()}::timestamptz - make_interval(days => ${HISTORY_DAYS})
    `);
  }

  // -- planning --------------------------------------------------------------

  private async planScheduled(email: SendableEmail, now: Date, timeZone: string): Promise<void> {
    const trigger = templateType(email.type).trigger as "daily" | "monthly";
    const due = duePeriod({ trigger, sendTime: email.sendTime ?? "08:00", weekdaysOnly: email.weekdaysOnly, timeZone, now });
    if (!due) return;
    // Switched on after today's time: it starts with the next one.
    if (!email.enabledAt || email.enabledAt > due.dueAt) return;
    if (await this.planned(email, due.key)) return;

    if (
      trigger === "daily" &&
      now.getTime() - due.dueAt.getTime() < WAIT_FOR_HISTORY_MS &&
      (await this.deps.settings.vulnScanningEnabled()) &&
      !(await this.deps.data.recorded({ id: email.environmentId }, due.period.to))
    ) {
      return;
    }

    // Filed for the Reports page every month, also when no recipient gets the whole environment.
    if (email.type === "monthly_report") {
      const scope = await this.deps.environments.resolve(email.environmentId, UNRESTRICTED_READ);
      await this.deps.data.fileMonthly(scope, now);
    }

    const recipients = await this.resolve(email);
    for (const r of recipients) {
      await this.deps.db.execute(sql`
        INSERT INTO automatic_email_message (automatic_email_id, email_name, template_name, environment_id, environment_name,
          recipient_key, recipient_name, address, period_key, period_from, period_to, status, reason, next_attempt_at, expires_at,
          finished_at, created_at)
        VALUES (${email.id}::uuid, ${email.name}, ${email.templateName}, ${email.environmentId}::uuid, ${email.environmentName},
          ${r.key}, ${r.name}, ${r.address}, ${due.key}, ${due.period.from}::date, ${due.period.to}::date,
          ${r.skip ? "skipped" : "queued"}, ${r.skip ? SKIP_REASONS[r.skip] : null},
          ${r.skip ? null : now.toISOString()}::timestamptz, ${due.expiresAt.toISOString()}::timestamptz,
          ${r.skip ? now.toISOString() : null}::timestamptz, ${now.toISOString()}::timestamptz)
        -- Cancelled by an edit: the edited email replaces it. Anything else already happened.
        ON CONFLICT (automatic_email_id, recipient_key, period_key) DO UPDATE
          SET status = excluded.status, reason = excluded.reason, next_attempt_at = excluded.next_attempt_at,
              address = excluded.address, attempts = 0, finished_at = excluded.finished_at
          WHERE automatic_email_message.status = 'cancelled'
      `);
    }
    // Left over from before an edit: settled, so this period is not planned again.
    await this.deps.db.execute(sql`
      UPDATE automatic_email_message SET status = 'skipped', reason = 'No longer a recipient'
      WHERE automatic_email_id = ${email.id}::uuid AND period_key = ${due.key} AND status = 'cancelled'
    `);
  }

  /** Whether this period was planned already, and not cancelled by an edit since. */
  private async planned(email: SendableEmail, key: string): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ live: number; cancelled: number }>>(sql`
      SELECT count(*) FILTER (WHERE status <> 'cancelled')::int AS live,
             count(*) FILTER (WHERE status = 'cancelled')::int AS cancelled
      FROM automatic_email_message WHERE automatic_email_id = ${email.id}::uuid AND period_key = ${key}
    `);
    const r = rowsOf(rows)[0];
    return Number(r?.live ?? 0) > 0 && Number(r?.cancelled ?? 0) === 0;
  }

  /** Alerts wait for a running check, so what it finds is one email; a very long check does not hold them for ever. */
  private waitForCheck(type: TemplateTypeId, now: Date): boolean {
    if (!this.deps.checking(type)) {
      this.checkingSince.delete(type);
      return false;
    }
    const since = this.checkingSince.get(type) ?? now;
    this.checkingSince.set(type, since);
    return now.getTime() - since.getTime() < WAIT_FOR_CHECK_MS;
  }

  private async planAlert(email: SendableEmail, now: Date): Promise<void> {
    const { db, data } = this.deps;
    if (this.waitForCheck(email.type, now)) return;
    const known = await db.execute<Row<{ k: string; seen: boolean }>>(sql`
      SELECT recipient_key || '|' || finding || '|' || project_id AS k, false AS seen
      FROM automatic_email_alert_sent WHERE automatic_email_id = ${email.id}::uuid
      UNION ALL
      SELECT recipient_key, true FROM automatic_email_message
      WHERE automatic_email_id = ${email.id}::uuid AND period_key = ${BASELINE}
    `);
    const told = new Set(rowsOf(known).filter((r) => !r.seen).map((r) => r.k));
    const baselined = new Set(rowsOf(known).filter((r) => r.seen).map((r) => r.k));
    // Asked once for the environment, then narrowed to the projects each recipient can see.
    const scope = await this.deps.environments.resolve(email.environmentId, UNRESTRICTED_READ);
    const problems = await data.problems(email.type, scope);
    const held = email.type === "exploited_vulnerability" ? await data.heldAlerts(scope, now) : await data.heldBuildAlerts(scope, now);

    for (const r of await this.resolve(email)) {
      // Not claimed: once the address is filled in or the projects are visible, the alert still goes out.
      if (r.skip) continue;
      const silent = !email.includeExisting && !baselined.has(r.key);
      const fresh = problems.filter((p) => r.projectIds.has(p.projectId) && !told.has(`${r.key}|${pairKey(p)}`)
        // What was there before the first alert counts as known, held or not.
        && (silent || !held.has(pairKey(p))));
      if (fresh.length === 0 && !silent) continue;
      await this.claimAlert(email, r, fresh, silent, now);
    }
  }

  /** Claims the pairs and writes their message together. Whoever claims a pair first is the only one to send it. */
  private async claimAlert(email: SendableEmail, r: ResolvedRecipient, pairs: AlertPair[], silent: boolean, now: Date): Promise<void> {
    await this.deps.db.transaction(async (tx) => {
      let claimed: AlertPair[] = [];
      if (pairs.length > 0) {
        const rows = await tx.execute<Row<{ finding: string; project_id: string }>>(sql`
          INSERT INTO automatic_email_alert_sent (automatic_email_id, recipient_key, finding, project_id, sent_at)
          SELECT ${email.id}::uuid, ${r.key}, p.finding, p.project_id, ${now.toISOString()}::timestamptz
          FROM unnest(${sql.param(pairs.map((p) => p.finding))}::text[], ${sql.param(pairs.map((p) => p.projectId))}::uuid[])
            AS p(finding, project_id)
          ON CONFLICT DO NOTHING
          RETURNING finding, project_id
        `);
        claimed = rowsOf(rows).map((x) => ({ finding: x.finding, projectId: x.project_id }));
      }
      if (claimed.length === 0 && !silent) return;
      await tx.execute(sql`
        INSERT INTO automatic_email_message (automatic_email_id, email_name, template_name, environment_id, environment_name,
          recipient_key, recipient_name, address, period_key, status, reason, next_attempt_at, finished_at, findings, created_at)
        VALUES (${email.id}::uuid, ${email.name}, ${email.templateName}, ${email.environmentId}::uuid, ${email.environmentName},
          ${r.key}, ${r.name}, ${r.address}, ${silent ? BASELINE : `alert:${randomUUID()}`},
          ${silent ? "skipped" : "queued"},
          ${silent ? `Only new problems are sent; ${claimed.length} were there already` : null},
          ${silent ? null : now.toISOString()}::timestamptz, ${silent ? now.toISOString() : null}::timestamptz,
          ${silent ? null : JSON.stringify(claimed)}::jsonb, ${now.toISOString()}::timestamptz)
        ON CONFLICT DO NOTHING
      `);
    });
  }

  private resolve(email: SendableEmail, only?: string): Promise<ResolvedRecipient[]> {
    return this.deps.recipients.resolve({
      ...(only === undefined ? {} : { only }),
      selection: email.recipients,
      environmentId: email.environmentId,
      dailySummary: email.type === "daily_summary",
    });
  }

  // -- sending ---------------------------------------------------------------

  private async deliverWaiting(now: Date): Promise<void> {
    // Shared by the messages of this pass: recipients with the same projects cost one calculation.
    const shared = new Map<string, Promise<EmailData>>();
    const worker = async () => {
      for (;;) {
        const message = await this.claimNext(now);
        if (!message) return;
        await this.deliver(message, now, shared);
      }
    };
    await Promise.all(Array.from({ length: PARALLEL_SENDS }, worker));
  }

  private async claimNext(now: Date): Promise<MessageRow | null> {
    const rows = await this.deps.db.execute<Row<MessageRow>>(sql`
      UPDATE automatic_email_message SET status = 'sending', attempts = attempts + 1, started_at = now()
      WHERE id = (
        SELECT id FROM automatic_email_message
        WHERE status = 'queued' AND next_attempt_at <= ${now.toISOString()}::timestamptz
        ORDER BY next_attempt_at, created_at
        LIMIT 1 FOR UPDATE SKIP LOCKED
      )
      RETURNING id, automatic_email_id, recipient_key, period_key, period_from::text, period_to::text, attempts, expires_at, findings
    `);
    return rowsOf(rows)[0] ?? null;
  }

  private async deliver(message: MessageRow, now: Date, shared: Map<string, Promise<EmailData>>): Promise<void> {
    const { db, logger } = this.deps;
    let outcome: Outcome;
    try {
      outcome = await this.attempt(message, now, shared);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      const retryAt = nextAttempt(message.attempts, now, message.expires_at ? new Date(message.expires_at) : null);
      await db.execute(sql`
        UPDATE automatic_email_message
        SET status = ${retryAt ? "queued" : "failed"}, reason = ${reason}, next_attempt_at = ${retryAt?.toISOString() ?? null}::timestamptz,
            finished_at = ${retryAt ? null : now.toISOString()}::timestamptz
        WHERE id = ${message.id}::uuid AND status = 'sending'
      `);
      logger.warn({ message: message.id, attempts: message.attempts, err: reason }, "automatic email not sent");
      return;
    }
    // Outside the try: once the mail server accepted it, a failure to note that must never send it again.
    await db.execute(sql`
      UPDATE automatic_email_message
      SET status = ${outcome.status}, reason = ${outcome.status === "sent" ? null : outcome.reason},
          finished_at = now(), next_attempt_at = NULL
      WHERE id = ${message.id}::uuid
    `);
    if (outcome.status !== "sent" && message.findings) await releaseAlerts(db, [message.id]);
  }

  private async attempt(message: MessageRow, now: Date, shared: Map<string, Promise<EmailData>>): Promise<Outcome> {
    const { settings, mailer, db } = this.deps;
    // Read again: it may have been switched off, edited or moved out of reach since it was planned.
    const email = message.automatic_email_id ? (await loadSendable(db, message.automatic_email_id))[0] : undefined;
    if (!email) return { status: "cancelled", reason: "The automatic email was switched off" };
    const [recipient] = await this.resolve(email, message.recipient_key);
    if (!recipient) return { status: "cancelled", reason: "No longer a recipient" };
    if (recipient.skip) return { status: "skipped", reason: SKIP_REASONS[recipient.skip] };

    const config = await settings.getReportSettings();
    const period: EmailPeriod | null =
      message.period_from && message.period_to ? { from: message.period_from, to: message.period_to } : null;

    let data: EmailData;
    if (message.findings) {
      data = await this.load(email, recipient, period, now, config.timeZone, message.findings);
      const left = email.type === "malicious_package" ? await data.malicious() : await data.exploited();
      if (left.length === 0) return { status: "skipped", reason: "The problem is gone, or its projects are no longer visible" };
    } else {
      const key = `${email.id}|${message.period_key}|${recipient.accessKey}`;
      let load = shared.get(key);
      if (!load) shared.set(key, (load = this.load(email, recipient, period, now, config.timeZone)));
      data = { ...(await load), recipientName: recipient.name };
      if (email.type === "daily_summary" && email.skipEmpty && (await nothingToReport(data))) {
        return { status: "skipped", reason: "Nothing to report" };
      }
    }

    const rendered = await renderEmail({ type: email.type, subject: email.subject, blocks: email.blocks, data });
    await mailer.send(config, { to: [recipient.address!], ...rendered });
    if (email.type === "monthly_report" && recipient.accessKey === "all" && period) {
      await this.markReportSent(email.environmentId, period, recipient.address!);
    }
    return { status: "sent" };
  }

  private load(
    email: SendableEmail,
    recipient: { scope: ReadScope; accessKey: string; name: string },
    period: EmailPeriod | null,
    now: Date,
    timeZone: string,
    only?: AlertPair[],
  ): Promise<EmailData> {
    return this.deps.data.load({
      type: email.type, scope: recipient.scope, accessKey: recipient.accessKey, recipientName: recipient.name,
      day: localDate(now, timeZone), period, now, ...(only ? { only } : {}),
    });
  }

  /** The Reports page says when a month's report went out, and to whom. A failure here is not a failed send. */
  private async markReportSent(environmentId: string, period: EmailPeriod, address: string): Promise<void> {
    await this.deps.db
      .execute(sql`
        UPDATE report_run
        SET sent_at = coalesce(sent_at, now()), delivery_error = NULL,
            recipients = (SELECT jsonb_agg(DISTINCT x) FROM jsonb_array_elements(coalesce(nullif(recipients, 'null'::jsonb), '[]'::jsonb) || ${JSON.stringify([address])}::jsonb) x)
        WHERE kind = 'monthly' AND access_key = 'all' AND environment_id = ${environmentId}::uuid
          AND period_label = ${period.from.slice(0, 7)}
      `)
      .catch((err: unknown) => this.deps.logger.warn({ err }, "monthly report could not be marked as sent"));
  }
}

/** The recipients of these unsent alerts were not told, so the problems count as new again. */
export async function releaseAlerts(db: Database, messageIds: readonly string[]): Promise<void> {
  if (messageIds.length === 0) return;
  await db.execute(sql`
    DELETE FROM automatic_email_alert_sent s
    USING automatic_email_message m, jsonb_to_recordset(m.findings) AS f(finding text, "projectId" uuid)
    WHERE m.id = ANY(${sql.param([...messageIds])}::uuid[]) AND m.findings IS NOT NULL
      AND s.automatic_email_id = m.automatic_email_id AND s.recipient_key = m.recipient_key
      AND s.finding = f.finding AND s.project_id = f."projectId"
  `);
}

/** No malicious package and no change. A period that was not recorded is news, so it is not empty. */
export async function nothingToReport(data: EmailData): Promise<boolean> {
  const totals = await data.totals();
  if (!totals) return false;
  if ((await data.malicious()).length > 0) return false;
  return sumShown(totals.introduced, data.severities) === 0 && sumShown(totals.fixed, data.severities) === 0;
}
