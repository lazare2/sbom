import { sql } from "drizzle-orm";
import { SIGN_IN_LOG_DAYS, type SignInEvent, type SignInMethod, type SignInOutcome, type SignInPage, type SignInQuery } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { AuthContext } from "./provider.js";

export interface SignInRecord {
  userId?: string | null;
  login: string;
  method: SignInMethod;
  outcome: SignInOutcome;
  accountCreated?: boolean;
  squadsAdded?: readonly string[];
  /** For AD password attempts: the AD person, once found. */
  directoryId?: string | null;
}

/** Longest stored login and browser text: a refused attempt's login is whatever was typed. */
const MAX_TEXT = 200;
const cut = (s: string | null | undefined) => (s ? s.slice(0, MAX_TEXT) : null);

/**
 * The sign-in log behind Admin > Users > Sign-ins: every attempt, kept 90 days.
 *
 * Writing never fails a sign-in: a log that cannot be written is logged and skipped. Rows older
 * than 90 days go at each write, so the table stays small without a scheduled job.
 */
export class SignInLogService {
  constructor(private readonly deps: { db: Database; logger: { warn(obj: unknown, msg?: string): void } }) {}

  async record(entry: SignInRecord, ctx: AuthContext): Promise<void> {
    try {
      const squads = [...(entry.squadsAdded ?? [])];
      await this.deps.db.execute(sql`
        INSERT INTO sign_in_event (user_id, login, method, outcome, account_created, squads_added, ip_address, user_agent, directory_id)
        VALUES (${entry.userId ?? null}, ${cut(entry.login.trim().toLowerCase()) ?? ""}, ${entry.method}, ${entry.outcome},
                ${entry.accountCreated === true}, ${sql.param(squads)}::text[], ${cut(ctx.ipAddress)}, ${cut(ctx.userAgent)},
                ${entry.directoryId ?? null})
      `);
      await this.deps.db.execute(sql`DELETE FROM sign_in_event WHERE at < now() - make_interval(days => ${SIGN_IN_LOG_DAYS})`);
    } catch (error) {
      this.deps.logger.warn({ err: error }, "could not write the sign-in log");
    }
  }

  /**
   * Wrong AD passwords for one AD person in the last `minutes`, since their last successful AD
   * sign-in. Whatever name was typed, it is the same person. A failure to read counts as none:
   * AD's own lockout still applies.
   */
  async recentAdFailures(directoryId: string, minutes: number): Promise<number> {
    try {
      const rows = rowsOf(
        await this.deps.db.execute<Row<{ n: number | string }>>(sql`
          SELECT count(*) AS n FROM sign_in_event f
           WHERE f.directory_id = ${directoryId} AND f.method = 'ad' AND f.outcome = 'wrong_password'
             AND f.at > now() - make_interval(mins => ${minutes})
             AND f.at > coalesce((SELECT max(o.at) FROM sign_in_event o
                                   WHERE o.directory_id = ${directoryId} AND o.method = 'ad' AND o.outcome = 'ok'), '-infinity'::timestamptz)
        `),
      );
      return Number(rows[0]?.n ?? 0);
    } catch (error) {
      this.deps.logger.warn({ err: error }, "could not count recent AD sign-in failures");
      return 0;
    }
  }

  async list(query: SignInQuery): Promise<SignInPage> {
    const where = [sql`TRUE`];
    if (query.search) {
      const like = `%${query.search.toLowerCase().replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
      where.push(sql`(e.login LIKE ${like} OR lower(coalesce(u.email, '')) LIKE ${like})`);
    }
    if (query.method) where.push(sql`e.method = ${query.method}`);
    if (query.result === "ok") where.push(sql`e.outcome = 'ok'`);
    if (query.result === "refused") where.push(sql`e.outcome <> 'ok'`);
    if (query.result === "created") where.push(sql`e.account_created`);
    const filter = sql.join(where, sql` AND `);
    const offset = (query.page - 1) * query.pageSize;

    const rows = rowsOf(
      await this.deps.db.execute<
        Row<{
          id: string;
          at: string | Date;
          user_id: string | null;
          login: string;
          method: SignInEvent["method"];
          outcome: SignInEvent["outcome"];
          account_created: boolean;
          squads_added: string[] | null;
          ip_address: string | null;
          total: number | string;
        }>
      >(sql`
        SELECT e.id, e.at, e.user_id, e.login, e.method, e.outcome, e.account_created, e.squads_added, e.ip_address,
               count(*) OVER () AS total
          FROM sign_in_event e
          LEFT JOIN "user" u ON u.id = e.user_id
         WHERE ${filter}
         ORDER BY e.at DESC, e.id
         LIMIT ${query.pageSize} OFFSET ${offset}
      `),
    );
    const total = rows.length > 0 ? Number(rows[0]!.total) : offset === 0 ? 0 : await this.count(filter);
    return {
      items: rows.map((r) => ({
        id: r.id,
        at: new Date(r.at).toISOString(),
        userId: r.user_id,
        login: r.login,
        method: r.method,
        outcome: r.outcome,
        accountCreated: r.account_created === true,
        squadsAdded: r.squads_added ?? [],
        ipAddress: r.ip_address,
      })),
      page: query.page,
      pageSize: query.pageSize,
      total,
      totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
    };
  }

  /** The total for a page past the end, where the window count has no row to ride on. */
  private async count(filter: ReturnType<typeof sql.join>): Promise<number> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ n: number | string }>>(sql`
        SELECT count(*) AS n FROM sign_in_event e LEFT JOIN "user" u ON u.id = e.user_id WHERE ${filter}
      `),
    );
    return Number(rows[0]?.n ?? 0);
  }
}
