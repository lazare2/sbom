import { sql, type SQL } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import { jsonSafe } from "../../lib/json-safe.js";
import {
  directorySyncSettingsSchema,
  emailAddressSchema,
  type DirectoryGroup,
  type DirectoryPerson,
  type DirectorySyncPerson,
  type DirectorySyncPlan,
  type DirectorySyncRun,
  type DirectorySyncSettings,
  type DirectorySyncSquadChange,
  type DirectorySyncState,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { setting } from "../../db/schema.js";
import { AppError } from "../../lib/errors.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { SessionService } from "../auth/session.service.js";
import { DirectoryError, type DirectoryConnector } from "./connector.js";
import type { DirectoryService } from "./directory.service.js";
import { compileRule, literalPrefix } from "./rule.js";

export const DIRECTORY_SYNC_KEY = "directory.sync";

interface Stored {
  settings: DirectorySyncSettings;
  lastRun: DirectorySyncRun | null;
  lastAppliedAt: string | null;
  /** When the scheduled sync last ran, so it runs every `everyHours`. */
  lastScheduledAt: string | null;
}

interface Account {
  id: string;
  email: string;
  name: string | null;
  directoryId: string | null;
  authProvider: string;
  role: string;
  isActive: boolean;
}

/** One directory person resolved against the accounts here. */
type Match =
  | { kind: "matched"; account: Account; firstMatch: boolean; newEmail: string | null }
  | { kind: "not_in_platform" }
  | { kind: "no_email" }
  | { kind: "conflict"; reason: string };

type LinkStatus = "ok" | "gone" | "unmatched";

/** The work a plan stands for, kept beside it so applying never recomputes something different. */
interface Work {
  /** The directory\'s mail address of each matched account. */
  mail: Map<string, string>;
  plan: DirectorySyncPlan;
  /** Every link as the directory has it now: name, DN and whether it still stands. */
  links: Array<{ squadId: string; groupId: string; groupName: string; groupDn: string; status: LinkStatus }>;
  setDirectoryId: Array<{ userId: string; directoryId: string }>;
  changes: Array<{ squadId: string; add: string[]; remove: string[] }>;
  deactivate: string[];
  /** Groups matching the rule that no squad is linked to. Null when there is no rule. */
  candidates: DirectoryGroup[] | null;
  /** Everybody in each linked group that could be read, account or not, by squad. */
  snapshot: Map<string, DirectoryPerson[]>;
}

const person = (p: DirectoryPerson, account?: Account): DirectorySyncPerson => ({
  userId: account?.id ?? null,
  email: account?.email ?? p.email,
  name: p.name ?? account?.name ?? null,
});

const HOUR_MS = 60 * 60 * 1000;

/** When the scheduled sync is next due: `everyHours` after the last one, or within a minute if none ran yet. */
export function nextRun(everyHours: number, lastScheduledAt: string | null, now = new Date()): Date {
  if (!lastScheduledAt) return new Date(now.getTime() + 60 * 1000);
  const due = new Date(new Date(lastScheduledAt).getTime() + everyHours * HOUR_MS);
  return due.getTime() > now.getTime() ? due : new Date(now.getTime() + 60 * 1000);
}

/** How long a sign-in waits for the directory before going ahead with squads as they were. */
export const SIGN_IN_TIMEOUT_MS = 5_000;

async function withTimeout<T>(work: Promise<T>, ms: number): Promise<T | "timeout"> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<"timeout">((resolve) => {
    timer = setTimeout(() => resolve("timeout"), ms);
  });
  try {
    return await Promise.race([work, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** Each read group's members, replacing what the last read left for that squad. */
async function writeSnapshot(tx: { execute: (q: ReturnType<typeof sql>) => Promise<unknown> }, snapshot: Map<string, DirectoryPerson[]>): Promise<void> {
  for (const [squadId, people] of snapshot) {
    await tx.execute(sql`DELETE FROM squad_directory_member WHERE squad_id = ${squadId}::uuid`);
    if (people.length === 0) continue;
    await tx.execute(sql`
      INSERT INTO squad_directory_member (squad_id, directory_id, email, name, login, enabled)
      SELECT ${squadId}::uuid, p.id, p.email, p.name, p.login, p.enabled
        FROM unnest(${sql.param(people.map((p) => p.id))}::text[],
                    ${sql.param(people.map((p) => p.email))}::text[],
                    ${sql.param(people.map((p) => p.name))}::text[],
                    ${sql.param(people.map((p) => p.login ?? null))}::text[],
                    ${sql.param(people.map((p) => p.enabled))}::boolean[]) AS p(id, email, name, login, enabled)
      ON CONFLICT DO NOTHING`);
  }
}

/**
 * The sync: every linked squad's directory members made equal to its directory group's, and the
 * squad-group rule's findings brought up to date.
 *
 * - People are matched by the directory id stored on their account; the first time, by email,
 *   and the id is stored then. An address that now belongs to a different directory person is
 *   refused, never taken over. An address changed in the directory is followed.
 * - Only members who came through the group (squad_member.source "directory") are added and
 *   removed. People added by hand stay, whatever the group says.
 * - People disabled in the directory leave every linked squad, and an account that came from
 *   single sign-on is deactivated and signed out. Local accounts and administrators never are.
 * - Nobody is created here: someone with no account gets one, and their squads, at first sign-in.
 * - A read that fails changes nothing. A squad whose group is gone, or (approved from the rule) no
 *   longer matches it, is left as it is and marked, for an administrator to decide.
 * - Groups the rule finds that no squad is linked to wait for an administrator's approval. That
 *   list, the marks and the groups' names are refreshed on every run, also a held one: they
 *   change nobody's access.
 * - A plan that removes a lot - or the first sync - waits for an administrator.
 * - Applying is one transaction. The team-lead mark of people who stay is kept.
 */
/**
 * The part of a sync that only adds: people into their squads, and the directory id on accounts
 * matched for the first time (which adding them needs). Removals, deactivations and address
 * changes are left out; they wait for the safety limits and an administrator.
 */
function additionsOnly(work: Work): Work {
  return {
    ...work,
    changes: work.changes.filter((c) => c.add.length > 0).map((c) => ({ squadId: c.squadId, add: c.add, remove: [] })),
    deactivate: [],
    plan: { ...work.plan, emailUpdates: [], deactivate: [] },
  };
}

/**
 * Fills the notification email from the directory's `mail`, and follows it from then on. An address an
 * administrator typed, or cleared, is never touched.
 */
export function fillNotificationEmail(userId: string, mail: string): SQL {
  const address = emailAddressSchema.safeParse(mail);
  return sql`UPDATE "user" SET notification_email = ${address.success ? address.data : null}, notification_email_source = 'directory', updated_at = now()
             WHERE id = ${userId}::uuid AND notification_email_source IS DISTINCT FROM 'manual' AND ${address.success}
               AND notification_email IS DISTINCT FROM ${address.success ? address.data : null}`;
}

export class DirectorySyncService {
  private running = false;
  private timer: NodeJS.Timeout | null = null;

  constructor(
    private readonly deps: {
      db: Database;
      audit: AuditService;
      directory: DirectoryService;
      sessions: SessionService;
      logger: FastifyBaseLogger;
    },
  ) {}

  // ---- state -----------------------------------------------------------------------------------

  private async read(): Promise<Stored> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${DIRECTORY_SYNC_KEY}
    `);
    const raw = (rowsOf(rows)[0]?.value ?? {}) as Partial<Stored>;
    // Settings saved by 0.7.6 have a nightly hour and no rule: they read as the defaults.
    const parsed = directorySyncSettingsSchema.safeParse(raw.settings ?? {});
    return {
      settings: parsed.success ? parsed.data : directorySyncSettingsSchema.parse({}),
      lastRun: raw.lastRun ?? null,
      lastAppliedAt: raw.lastAppliedAt ?? null,
      lastScheduledAt: raw.lastScheduledAt ?? null,
    };
  }

  private async write(stored: Stored): Promise<void> {
    // Directory answers can carry a null character, which jsonb refuses (see jsonSafe).
    const next = jsonSafe(stored);
    await this.deps.db
      .insert(setting)
      .values({ key: DIRECTORY_SYNC_KEY, value: next })
      .onConflictDoUpdate({ target: setting.key, set: { value: next, updatedAt: new Date() } });
  }

  async settings(): Promise<DirectorySyncSettings> {
    return (await this.read()).settings;
  }

  async state(): Promise<DirectorySyncState> {
    const s = await this.read();
    return {
      settings: s.settings,
      timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      running: this.running,
      lastRun: s.lastRun,
      lastAppliedAt: s.lastAppliedAt,
      nextRunAt: nextRun(s.settings.everyHours, s.lastScheduledAt).toISOString(),
    };
  }

  async updateSettings(input: DirectorySyncSettings, actor: Actor): Promise<DirectorySyncState> {
    const current = await this.read();
    await this.write({ ...current, settings: input });
    await this.deps.audit.record({
      actor,
      action: "directory.sync_settings",
      targetType: "setting",
      targetId: DIRECTORY_SYNC_KEY,
      metadata: { from: current.settings, to: input },
    });
    return this.state();
  }

  // ---- the rule --------------------------------------------------------------------------------

  /** Every group matching the rule, read with the fixed start of the pattern when it has one. */
  async matchingGroups(
    connector: DirectoryConnector,
    rule: { pattern: string; ignoreCase: boolean; searchBase: string | null },
  ): Promise<{ groups: DirectoryGroup[]; scanned: number; prefix: string | null }> {
    const prefix = literalPrefix(rule.pattern);
    const test = compileRule(rule.pattern, rule.ignoreCase);
    const read = await connector.listGroups({ searchBase: rule.searchBase, nameStartsWith: prefix });
    return { groups: read.filter((g) => test(g.name)), scanned: read.length, prefix };
  }

  // ---- the plan --------------------------------------------------------------------------------

  /** What a sync would do now. Changes nothing. */
  async preview(): Promise<DirectorySyncPlan> {
    return (await this.compute()).plan;
  }

  private async compute(onlySquadId: string | null = null): Promise<Work> {
    const stored = await this.read();
    const db = this.deps.db;
    const { groupPattern, groupPatternIgnoreCase, groupSearchBase } = stored.settings;
    const rule = groupPattern && !onlySquadId ? compileRule(groupPattern, groupPatternIgnoreCase) : null;

    const links = rowsOf(
      await db.execute<
        Row<{ squad_id: string; squad_name: string; group_id: string; group_name: string; group_dn: string; origin: string; status: string }>
      >(sql`
        SELECT l.squad_id, s.name AS squad_name, l.group_id, l.group_name, l.group_dn, l.origin, l.status
          FROM squad_directory_link l JOIN squad s ON s.id = l.squad_id
         ORDER BY lower(s.name)
      `),
    ).filter((l) => !onlySquadId || l.squad_id === onlySquadId);
    const accounts = rowsOf(
      await db.execute<
        Row<{ id: string; email: string; first_name: string | null; last_name: string | null; directory_id: string | null; auth_provider: string; role: string; is_active: boolean }>
      >(sql`SELECT id, lower(email) AS email, first_name, last_name, directory_id, auth_provider, role, is_active FROM "user"`),
    ).map(
      (r): Account => ({
        id: r.id,
        email: r.email,
        name: [r.first_name, r.last_name].filter(Boolean).join(" ") || null,
        directoryId: r.directory_id,
        authProvider: r.auth_provider,
        role: r.role,
        isActive: r.is_active,
      }),
    );
    const byDirectoryId = new Map(accounts.filter((a) => a.directoryId).map((a) => [a.directoryId!, a]));
    const byEmail = new Map(accounts.map((a) => [a.email, a]));
    const squadIds = links.map((l) => l.squad_id);
    const currentRows =
      squadIds.length === 0
        ? []
        : rowsOf(
            await db.execute<Row<{ squad_id: string; user_id: string; source?: string }>>(sql`
              SELECT squad_id, user_id, source FROM squad_member WHERE squad_id = ANY(${sql.param(squadIds)}::uuid[])
            `),
          );
    // Who is on each squad through its group, and who was added by hand (left alone).
    const current = new Map<string, Set<string>>(squadIds.map((id) => [id, new Set<string>()]));
    const byHand = new Map<string, Set<string>>(squadIds.map((id) => [id, new Set<string>()]));
    for (const r of currentRows) (r.source === "manual" ? byHand : current).get(r.squad_id)?.add(r.user_id);
    const accountById = new Map(accounts.map((a) => [a.id, a]));

    // One answer per directory person, however many groups they are in.
    const matches = new Map<string, Match>();
    const resolve = (p: DirectoryPerson): Match => {
      const known = matches.get(p.id);
      if (known) return known;
      let m: Match;
      const byId = byDirectoryId.get(p.id);
      if (byId) {
        const other = p.email ? byEmail.get(p.email) : undefined;
        m =
          p.email && p.email !== byId.email && other && other.id !== byId.id
            ? { kind: "conflict", reason: `the directory gives ${byId.email} the address ${p.email}, which another account here already has` }
            : { kind: "matched", account: byId, firstMatch: false, newEmail: p.email && p.email !== byId.email ? p.email : null };
      } else if (!p.email) {
        m = { kind: "no_email" };
      } else {
        const account = byEmail.get(p.email);
        if (!account) m = { kind: "not_in_platform" };
        else if (account.directoryId && account.directoryId !== p.id) {
          m = { kind: "conflict", reason: "this address belongs to a different directory person than the one this account was matched to" };
        } else m = { kind: "matched", account, firstMatch: true, newEmail: null };
      }
      matches.set(p.id, m);
      if (m.kind === "matched" && p.mail) work.mail.set(m.account.id, p.mail);
      return m;
    };

    const plan: DirectorySyncPlan = {
      computedAt: new Date().toISOString(),
      squads: [],
      totals: { add: 0, remove: 0 },
      newlyMatched: 0,
      emailUpdates: [],
      deactivate: [],
      notInPlatform: [],
      noEmail: [],
      conflicts: [],
      holdReasons: [],
      discovery: null,
    };
    const work: Work = {
      plan,
      links: links.map((l) => ({
        squadId: l.squad_id,
        groupId: l.group_id,
        groupName: l.group_name,
        groupDn: l.group_dn,
        status: (l.status as LinkStatus) ?? "ok",
      })),
      setDirectoryId: [],
      mail: new Map(),
      changes: [],
      deactivate: [],
      candidates: null,
      snapshot: new Map(),
    };

    if (links.length === 0 && !rule) return work;
    const connector = await this.deps.directory.connector();
    const seen = { notIn: new Set<string>(), noEmail: new Set<string>(), conflict: new Set<string>(), deactivate: new Set<string>() };

    if (rule && groupPattern) {
      const { groups } = await this.matchingGroups(connector, {
        pattern: groupPattern,
        ignoreCase: groupPatternIgnoreCase,
        searchBase: groupSearchBase,
      });
      const linked = new Set(links.map((l) => l.group_id));
      work.candidates = groups.filter((g) => !linked.has(g.id));
      const known = new Map(
        rowsOf(
          await db.execute<Row<{ group_id: string; dismissed: boolean }>>(sql`
            SELECT group_id, dismissed_at IS NOT NULL AS dismissed FROM directory_group_candidate
          `),
        ).map((r) => [r.group_id, r.dismissed === true]),
      );
      plan.discovery = {
        matched: groups.length,
        waiting: work.candidates.filter((g) => known.get(g.id) !== true).length,
        newlyWaiting: work.candidates.filter((g) => !known.has(g.id)).map((g) => g.name),
      };
    }

    for (const link of links) {
      const l = work.links.find((x) => x.squadId === link.squad_id)!;
      const before = current.get(link.squad_id)!;
      const change: DirectorySyncSquadChange = {
        squadId: link.squad_id,
        squadName: link.squad_name,
        groupName: link.group_name,
        current: before.size + byHand.get(link.squad_id)!.size,
        add: [],
        remove: [],
        skipped: null,
      };
      plan.squads.push(change);

      // Any failure to read here stops the whole sync before anything is changed.
      const group = await connector.group(link.group_id);
      if (!group) {
        l.status = "gone";
        change.skipped = `The group "${link.group_name}" no longer exists in the directory; the squad is left as it is. Link it to another group, unlink it or delete the squad.`;
        continue;
      }
      l.groupName = group.name;
      l.groupDn = group.dn;
      change.groupName = group.name;
      if (rule && link.origin === "rule" && !rule(group.name)) {
        l.status = "unmatched";
        change.skipped = `The group "${group.name}" no longer matches the squad-group rule; the squad is left as it is. Unlink it, delete the squad, or change the rule.`;
        continue;
      }
      l.status = "ok";

      const wanted = new Set<string>();
      const people = await connector.members(link.group_id);
      work.snapshot.set(link.squad_id, people);
      for (const p of people) {
        const m = resolve(p);
        if (m.kind === "not_in_platform") {
          if (!seen.notIn.has(p.id)) plan.notInPlatform.push(person(p));
          seen.notIn.add(p.id);
        } else if (m.kind === "no_email") {
          if (!seen.noEmail.has(p.id)) plan.noEmail.push(person(p));
          seen.noEmail.add(p.id);
        } else if (m.kind === "conflict") {
          if (!seen.conflict.has(p.id)) plan.conflicts.push({ email: p.email ?? "(none)", reason: m.reason });
          seen.conflict.add(p.id);
        } else {
          if (p.enabled) wanted.add(m.account.id);
          else if (
            m.account.isActive &&
            m.account.authProvider === "oidc" &&
            m.account.role !== "admin" &&
            !seen.deactivate.has(m.account.id)
          ) {
            seen.deactivate.add(m.account.id);
            plan.deactivate.push(person(p, m.account));
            work.deactivate.push(m.account.id);
          }
        }
      }

      const manual = byHand.get(link.squad_id)!;
      // Somebody already on the squad by hand stays a hand-added member.
      const add = [...wanted].filter((id) => !before.has(id) && !manual.has(id));
      // People on the squad through the group but disabled, unmatched or gone from it all leave it.
      const remove = [...before].filter((id) => !wanted.has(id));
      change.add = add.map((id) => ({ userId: id, email: accountById.get(id)!.email, name: accountById.get(id)!.name }));
      change.remove = remove.map((id) => ({ userId: id, email: accountById.get(id)?.email ?? null, name: accountById.get(id)?.name ?? null }));
      work.changes.push({ squadId: link.squad_id, add, remove });
    }

    for (const [directoryId, m] of matches) {
      if (m.kind !== "matched") continue;
      if (m.firstMatch) work.setDirectoryId.push({ userId: m.account.id, directoryId });
      if (m.newEmail) plan.emailUpdates.push({ userId: m.account.id, from: m.account.email, to: m.newEmail });
    }
    plan.newlyMatched = work.setDirectoryId.length;
    plan.totals = {
      add: plan.squads.reduce((n, s) => n + s.add.length, 0),
      remove: plan.squads.reduce((n, s) => n + s.remove.length, 0),
    };

    // When to wait for an administrator.
    const { maxRemovals, maxSquadSharePct } = stored.settings;
    if (!stored.lastAppliedAt) plan.holdReasons.push("This is the first sync: check what it will do before it runs.");
    if (plan.totals.remove > maxRemovals) {
      plan.holdReasons.push(`It would remove ${plan.totals.remove} people from squads (the limit is ${maxRemovals}).`);
    }
    if (plan.deactivate.length > maxRemovals) {
      plan.holdReasons.push(`It would deactivate ${plan.deactivate.length} accounts (the limit is ${maxRemovals}).`);
    }
    for (const s of plan.squads) {
      if (s.current === 0 || s.remove.length === 0) continue;
      if (s.current - s.remove.length + s.add.length === 0) {
        plan.holdReasons.push(`It would leave "${s.squadName}" with nobody.`);
      } else if ((s.remove.length / s.current) * 100 > maxSquadSharePct) {
        plan.holdReasons.push(
          `It would remove ${s.remove.length} of the ${s.current} members of "${s.squadName}" (the limit is ${maxSquadSharePct}%).`,
        );
      }
    }
    return work;
  }

  // ---- running ---------------------------------------------------------------------------------

  /**
   * Runs a sync. A plan with hold reasons is stored as "held" unless `approve` says an
   * administrator has seen it. Never throws for a directory problem: the run says it failed.
   */
  async run(
    trigger: DirectorySyncRun["trigger"],
    actor: Actor | null,
    approve = false,
    now = new Date(),
  ): Promise<DirectorySyncRun> {
    if (!(await this.deps.directory.enabled())) {
      throw new AppError({ statusCode: 409, code: "module_disabled", message: "The directory is switched off." });
    }
    if (this.running) {
      throw new AppError({ statusCode: 409, code: "sync_running", message: "A sync is already running. Try again in a moment." });
    }
    this.running = true;
    const at = now.toISOString();
    let result: DirectorySyncRun;
    try {
      const work = await this.compute();
      const { plan } = work;
      await this.applyDiscovery(work);
      const nothing =
        plan.totals.add + plan.totals.remove + plan.deactivate.length + plan.emailUpdates.length + work.setDirectoryId.length === 0;
      if (plan.holdReasons.length > 0 && !approve) {
        // What is held back is what takes something away. Adding people to their squads goes ahead.
        const adding = additionsOnly(work);
        const addedWhileHeld = adding.changes.reduce((n, c) => n + c.add.length, 0);
        if (addedWhileHeld > 0) {
          if (work.snapshot.size > 0) await this.deps.db.transaction((tx) => writeSnapshot(tx, work.snapshot));
          await this.apply(adding, actor);
        }
        result = { at, trigger, status: "held", plan, addedWhileHeld, error: null };
      } else if (nothing) {
        result = { at, trigger: approve ? "approval" : trigger, status: "nothing_to_do", plan, error: null };
        if (plan.holdReasons.length > 0) await this.markApplied(at);
      } else {
        await this.apply(work, actor);
        result = { at, trigger: approve ? "approval" : trigger, status: "applied", plan, error: null };
        await this.markApplied(at);
      }
    } catch (error) {
      const message =
        error instanceof DirectoryError
          ? `${error.message}${error.detail ? ` (${error.detail})` : ""} Nothing was changed.`
          : `The sync failed: ${error instanceof Error ? error.message : String(error)}. Nothing was changed.`;
      this.deps.logger.warn({ err: error }, "directory sync failed");
      result = { at, trigger, status: "failed", plan: null, error: message };
    } finally {
      this.running = false;
    }

    const current = await this.read();
    await this.write({
      ...current,
      lastRun: result,
      lastScheduledAt: trigger === "scheduled" ? at : current.lastScheduledAt,
    });
    await this.deps.audit.record({
      actor,
      action: "directory.sync",
      targetType: "module",
      targetId: "directory",
      metadata: {
        trigger: result.trigger,
        status: result.status,
        added: result.status === "held" ? (result.addedWhileHeld ?? 0) : (result.plan?.totals.add ?? 0),
        removed: result.plan?.totals.remove ?? 0,
        deactivated: result.status === "applied" ? (result.plan?.deactivate.length ?? 0) : 0,
        waiting: result.plan?.discovery?.waiting ?? null,
        held: result.plan?.holdReasons ?? [],
        error: result.error,
      },
    });
    return result;
  }

  /**
   * Fills one newly linked squad from its group straight away, so an approved group does not
   * wait for the next run to have members. Adds only: anybody it would remove is left for the
   * next full sync, which applies the safety limits.
   */
  async fillSquad(squadId: string, actor: Actor): Promise<number> {
    const work = await this.compute(squadId);
    const only = additionsOnly(work);
    const change = only.changes.find((c) => c.squadId === squadId);
    if (!change || change.add.length === 0) return 0;
    if (work.snapshot.size > 0) await this.deps.db.transaction((tx) => writeSnapshot(tx, work.snapshot));
    await this.apply(only, actor);
    return change.add.length;
  }



  private async markApplied(at: string): Promise<void> {
    const current = await this.read();
    await this.write({ ...current, lastAppliedAt: at });
  }

  /** Names, marks, who is in each group and the waiting list: what the directory says now, held plan or not. */
  private async applyDiscovery(work: Work): Promise<void> {
    await this.deps.db.transaction(async (tx) => {
      await writeSnapshot(tx, work.snapshot);
      for (const [userId, mail] of work.mail) await tx.execute(fillNotificationEmail(userId, mail));
      for (const l of work.links) {
        await tx.execute(sql`UPDATE squad_directory_link
                                SET group_name = ${l.groupName}, group_dn = ${l.groupDn},
                                    status_since = CASE WHEN status = ${l.status} THEN status_since
                                                        WHEN ${l.status} = 'ok' THEN NULL ELSE now() END,
                                    status = ${l.status}
                              WHERE squad_id = ${l.squadId}::uuid`);
      }
      if (work.candidates === null) return;
      for (const g of work.candidates) {
        await tx.execute(sql`INSERT INTO directory_group_candidate (group_id, group_name, group_dn, description)
                             VALUES (${g.id}, ${g.name}, ${g.dn}, ${g.description})
                             ON CONFLICT (group_id) DO UPDATE
                               SET group_name = EXCLUDED.group_name, group_dn = EXCLUDED.group_dn,
                                   description = EXCLUDED.description, last_seen_at = now()`);
      }
      // Groups that stopped matching, or got a squad, leave the list. A dismissed one is kept, so
      // it stays dismissed if it comes back.
      const ids = work.candidates.map((g) => g.id);
      await tx.execute(sql`DELETE FROM directory_group_candidate
                            WHERE dismissed_at IS NULL AND NOT (group_id = ANY(${sql.param(ids)}::text[]))`);
    });
    const added = work.plan.discovery?.newlyWaiting ?? [];
    if (added.length > 0) {
      await this.deps.audit.record({
        actor: null,
        action: "directory.groups_found",
        targetType: "module",
        targetId: "directory",
        metadata: { groups: added },
      });
    }
  }

  private async apply(work: Work, actor: Actor | null): Promise<void> {
    const { plan } = work;
    await this.deps.db.transaction(async (tx) => {
      for (const s of work.setDirectoryId) {
        await tx.execute(sql`UPDATE "user" SET directory_id = ${s.directoryId}, updated_at = now()
                               WHERE id = ${s.userId}::uuid AND directory_id IS NULL`);
      }
      for (const e of plan.emailUpdates) {
        await tx.execute(sql`UPDATE "user" SET email = ${e.to}, updated_at = now()
                               WHERE id = ${e.userId}::uuid
                                 AND NOT EXISTS (SELECT 1 FROM "user" o WHERE lower(o.email) = ${e.to} AND o.id <> ${e.userId}::uuid)`);
      }
      for (const c of work.changes) {
        if (c.remove.length > 0) {
          await tx.execute(sql`DELETE FROM squad_member
                                 WHERE squad_id = ${c.squadId}::uuid AND source = 'directory'
                                   AND user_id = ANY(${sql.param(c.remove)}::uuid[])`);
        }
        for (const userId of c.add) {
          await tx.execute(sql`INSERT INTO squad_member (squad_id, user_id, source) VALUES (${c.squadId}::uuid, ${userId}::uuid, 'directory')
                                 ON CONFLICT DO NOTHING`);
        }
      }
      if (work.deactivate.length > 0) {
        await tx.execute(sql`UPDATE "user" SET is_active = false, updated_at = now()
                               WHERE id = ANY(${sql.param(work.deactivate)}::uuid[])
                                 AND role <> 'admin' AND auth_provider = 'oidc'`);
      }
    });

    for (const id of work.deactivate) await this.deps.sessions.revokeAllForUser(id);
    for (const c of work.changes) {
      if (c.add.length + c.remove.length === 0) continue;
      await this.deps.audit.record({
        actor,
        action: "squad.members_synced",
        targetType: "squad",
        targetId: c.squadId,
        metadata: { added: c.add, removed: c.remove },
      });
    }
    for (const p of plan.deactivate) {
      await this.deps.audit.record({
        actor,
        action: "user.deactivated_by_directory",
        targetType: "user",
        targetId: p.userId,
        metadata: { email: p.email, reason: "disabled in the directory" },
      });
    }
  }

  // ---- one person, at sign-in ------------------------------------------------------------------

  /**
   * At sign-in: the person's squads from their directory groups, at once, rather than at the
   * next scheduled sync - so somebody signing in for the first time sees their team's projects
   * straight away, and a team change applies at their next sign-in.
   *
   * Only memberships that came through a linked squad's group change; squads set by hand,
   * squads whose group is gone or unmatched, and people added by hand are never touched. Never
   * throws and never blocks a sign-in for long: when the directory cannot answer within
   * SIGN_IN_TIMEOUT_MS the person signs in with their squads as they were, and the scheduled
   * sync catches up.
   *
   * "disabled": the directory has the person switched off. An account that came from single
   * sign-on (not an administrator) is then deactivated, as the sync would, and the caller
   * refuses the sign-in.
   */
  /**
   * For someone signing in who has no account yet: their AD person and the linked squads AD puts
   * them in, or null when they are not in AD, switched off there, or in no linked squad's group.
   * Never throws: an unreachable directory means no account, and the sign-in goes on as before.
   */
  async accountFromSquads(email: string): Promise<{ personId: string; squads: string[] } | null> {
    try {
      if (!(await this.deps.directory.enabled())) return null;
      const links = rowsOf(
        await this.deps.db.execute<Row<{ group_id: string; name: string }>>(sql`
          SELECT l.group_id, s.name FROM squad_directory_link l JOIN squad s ON s.id = l.squad_id WHERE l.status = 'ok'
        `),
      );
      if (links.length === 0) return null;
      const connector = await this.deps.directory.connector();
      const facts = await withTimeout(
        (async () => {
          const person = await connector.personByEmail(email.toLowerCase());
          if (!person?.enabled) return null;
          return { person, groups: new Set(await connector.groupsOf(person.id)) };
        })(),
        SIGN_IN_TIMEOUT_MS,
      );
      if (facts === "timeout") {
        this.deps.logger.warn({}, "directory did not answer in time at a first sign-in; no account created from squads");
        return null;
      }
      if (!facts) return null;
      const squads = [...new Set(links.filter((l) => facts.groups.has(l.group_id)).map((l) => l.name))];
      return squads.length > 0 ? { personId: facts.person.id, squads } : null;
    } catch (error) {
      this.deps.logger.warn({ err: error }, "directory lookup at a first sign-in failed; no account created from squads");
      return null;
    }
  }

  async applyForSignIn(userId: string): Promise<"applied" | "unchanged" | "skipped" | "disabled"> {
    try {
      if (!(await this.deps.directory.enabled())) return "skipped";
      const db = this.deps.db;
      const links = rowsOf(
        await db.execute<Row<{ squad_id: string; group_id: string }>>(sql`
          SELECT squad_id, group_id FROM squad_directory_link WHERE status = 'ok'
        `),
      );
      const account = rowsOf(
        await db.execute<Row<{ id: string; email: string; directory_id: string | null; auth_provider: string; role: string; is_active: boolean }>>(sql`
          SELECT id, lower(email) AS email, directory_id, auth_provider, role, is_active FROM "user" WHERE id = ${userId}::uuid
        `),
      )[0];
      if (!account) return "skipped";

      const connector = await this.deps.directory.connector();
      const facts = await withTimeout(
        (async () => {
          const person = await connector.personByEmail(account.email);
          if (!person) return null;
          return { person, groups: person.enabled && links.length > 0 ? new Set(await connector.groupsOf(person.id)) : new Set<string>() };
        })(),
        SIGN_IN_TIMEOUT_MS,
      );
      if (facts === "timeout") {
        this.deps.logger.warn({ userId }, "directory did not answer in time at sign-in; squads left as they were");
        return "skipped";
      }
      if (!facts) return "skipped";
      const { person, groups } = facts;
      if (account.directory_id && account.directory_id !== person.id) {
        this.deps.logger.warn({ userId }, "the address now belongs to a different directory person; squads left as they were");
        return "skipped";
      }

      const linkedIds = links.map((l) => l.squad_id);
      const memberships =
        linkedIds.length === 0
          ? []
          : rowsOf(
              await db.execute<Row<{ squad_id: string; source?: string }>>(sql`
                SELECT squad_id, source FROM squad_member WHERE user_id = ${userId}::uuid AND squad_id = ANY(${sql.param(linkedIds)}::uuid[])
              `),
            );
      const current = new Set(memberships.filter((m) => m.source !== "manual").map((m) => m.squad_id));
      const byHand = new Set(memberships.filter((m) => m.source === "manual").map((m) => m.squad_id));
      const wanted = new Set(person.enabled ? links.filter((l) => groups.has(l.group_id)).map((l) => l.squad_id) : []);
      const add = [...wanted].filter((id) => !current.has(id) && !byHand.has(id));
      const remove = [...current].filter((id) => !wanted.has(id));
      const deactivate = !person.enabled && account.is_active && account.auth_provider === "oidc" && account.role !== "admin";

      await db.transaction(async (tx) => {
        if (person.mail) await tx.execute(fillNotificationEmail(userId, person.mail));
        // Stored once; the unique index makes a second account with the same person impossible.
        await tx.execute(sql`UPDATE "user" SET directory_id = ${person.id}
                               WHERE id = ${userId}::uuid AND directory_id IS NULL
                                 AND NOT EXISTS (SELECT 1 FROM "user" o WHERE o.directory_id = ${person.id})`);
        if (remove.length > 0) {
          await tx.execute(sql`DELETE FROM squad_member WHERE user_id = ${userId}::uuid AND source = 'directory'
                                 AND squad_id = ANY(${sql.param(remove)}::uuid[])`);
        }
        for (const squadId of add) {
          await tx.execute(sql`INSERT INTO squad_member (squad_id, user_id, source) VALUES (${squadId}::uuid, ${userId}::uuid, 'directory')
                                 ON CONFLICT DO NOTHING`);
        }
        if (deactivate) await tx.execute(sql`UPDATE "user" SET is_active = false, updated_at = now() WHERE id = ${userId}::uuid`);
      });

      if (add.length + remove.length > 0) {
        await this.deps.audit.record({
          actor: null,
          action: "user.squads_from_directory",
          targetType: "user",
          targetId: userId,
          metadata: { trigger: "sign-in", added: add, removed: remove },
        });
      }
      if (deactivate) {
        await this.deps.sessions.revokeAllForUser(userId);
        await this.deps.audit.record({
          actor: null,
          action: "user.deactivated_by_directory",
          targetType: "user",
          targetId: userId,
          metadata: { email: account.email, reason: "disabled in the directory", trigger: "sign-in" },
        });
        return "disabled";
      }
      return add.length + remove.length > 0 ? "applied" : "unchanged";
    } catch (error) {
      // A directory problem never stops somebody signing in; the scheduled sync catches up.
      this.deps.logger.warn({ err: error, userId }, "directory membership at sign-in failed; squads left as they were");
      return "skipped";
    }
  }

  // ---- scheduled -------------------------------------------------------------------------------

  /** Checks once a minute whether a sync is due. Inert while the module is off. */
  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), 60_000);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  async tick(now = new Date()): Promise<void> {
    try {
      if (this.running || !(await this.deps.directory.enabled())) return;
      const s = await this.read();
      if (s.lastScheduledAt && now.getTime() - new Date(s.lastScheduledAt).getTime() < s.settings.everyHours * HOUR_MS) return;
      await this.run("scheduled", null, false, now);
    } catch (error) {
      this.deps.logger.warn({ err: error }, "directory scheduled sync could not start");
    }
  }
}
