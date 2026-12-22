import { eq, sql } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import {
  DEFAULT_SECRET_RULES,
  DEFAULT_SECRET_SCANNING_CONFIG,
  GITLEAKS_PINNED_VERSION,
  listedBranches,
  secretRulesSchema,
  secretScanningConfigSchema,
  type SecretGroupHit,
  type SecretGroupsPreview,
  type SecretHiddenBy,
  type SecretScanGroup,
  type SecretRules,
  type SecretRulesPreview,
  type SecretRulesState,
  type GitStatus,
  type GitleaksStatus,
  type SecretScanCoverage,
  type SecretScanningConfig,
  type SecretScanningSettings,
  type SecretsAccess,
} from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { setting } from "../../db/schema.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { GIT_TOOL, GITLEAKS_TOOL, resolveToolBinary } from "../../services/scanner/grype-binary.js";
import { lastLine, runProcess } from "../../services/scanner/process.js";
import { gitlabGet, GitlabError, refusal, type GitlabTarget } from "../repositories/gitlab-client.js";
import type { RepositoryServersService } from "../repositories/repositories.service.js";
import { ValidationError } from "../../lib/errors.js";
import { gitVersion, rulesToml, ScanError, scanRepository, type BranchScan, type FoundSecret, type ScanTools } from "./git-scan.js";
import { formatMb, hiddenCase } from "./finding-sql.js";
import { groupsOf, listGroupRepositories, listRepositories, searchGroups, type ListedRepository } from "./group-scope.js";
import { OneOffScans } from "./one-off.service.js";

/** The setting that switches secret scanning. Off on a fresh install and after an upgrade. */
export const SECRETS_ENABLED_KEY = "secrets.enabled";
const CONFIG_KEY = "secrets.config";
const SCHEDULE_KEY = "secrets.schedule";
const RULES_KEY = "secrets.rules";
const HOUR_MS = 3600_000;
/** How often the queue looks for work. A "Scan now" starts at once regardless. */
const TICK_MS = 15_000;

export interface SecretScanningDeps {
  db: Database;
  config: Config;
  audit: AuditService;
  servers: () => RepositoryServersService;
  logger?: FastifyBaseLogger;
}

/** The person asking, as far as secret scanning cares. */
export interface SecretViewer {
  id: string;
  email: string;
  role: string;
}

type RepoRow = Row<{
  id: string;
  server_id: string;
  repo_id: number | string;
  path: string;
  web_url: string;
  last_commit: string | null;
  last_commit_at: string | Date | null;
}>;

/**
 * Secret scanning with gitleaks: the switch and settings, who may see findings, and the queue that
 * scans repositories one after another (a few at a time) on a schedule and on "Scan now".
 */
export class SecretScanningService {
  private versionCache: { value: { gitleaks: GitleaksStatus; git: GitStatus }; expiresAt: number } | null = null;
  private timer: NodeJS.Timeout | null = null;
  private ticking = false;
  private readonly active = new Set<string>();
  private lastQuickSync = 0;
  private lastPurge = 0;
  readonly oneOff: OneOffScans;

  constructor(private readonly deps: SecretScanningDeps) {
    this.oneOff = new OneOffScans({
      db: deps.db,
      audit: deps.audit,
      servers: deps.servers,
      tools: () => this.toolPaths(),
      config: () => this.config(),
      rules: () => this.rules(),
      kick: () => this.kick(),
      logger: deps.logger,
    });
  }

  // ---- switch and settings ---------------------------------------------------------------------

  async enabled(): Promise<boolean> {
    const rows = await this.deps.db.select({ value: setting.value }).from(setting).where(eq(setting.key, SECRETS_ENABLED_KEY));
    return rows[0]?.value === true;
  }

  async setEnabled(enabled: boolean, actor: Actor | null): Promise<void> {
    const before = await this.enabled();
    if (before === enabled) return;
    await this.writeSetting(SECRETS_ENABLED_KEY, enabled, actor);
    await this.deps.audit.record({
      actor,
      action: "module.switch",
      targetType: "module",
      targetId: "secrets",
      metadata: { enabled: { from: before, to: enabled } },
    });
    if (enabled) this.kick();
  }

  async config(): Promise<SecretScanningConfig> {
    const rows = await this.deps.db.select({ value: setting.value }).from(setting).where(eq(setting.key, CONFIG_KEY));
    const parsed = secretScanningConfigSchema.safeParse({ ...DEFAULT_SECRET_SCANNING_CONFIG, ...((rows[0]?.value as object | undefined) ?? {}) });
    return parsed.success ? parsed.data : DEFAULT_SECRET_SCANNING_CONFIG;
  }

  async setConfig(next: SecretScanningConfig, actor: Actor): Promise<void> {
    const before = await this.config();
    await this.writeSetting(CONFIG_KEY, next, actor);
    const changed = Object.fromEntries(
      (Object.keys(next) as (keyof SecretScanningConfig)[])
        .filter((k) => JSON.stringify(before[k]) !== JSON.stringify(next[k]))
        .map((k) => [k, { from: before[k], to: next[k] }]),
    );
    await this.deps.audit.record({ actor, action: "secret_scanning.settings", targetType: "module", targetId: "secrets", metadata: changed });
    if (before.scope !== next.scope || (next.scope === "groups" && JSON.stringify(before.groups) !== JSON.stringify(next.groups))) await this.syncScope(next).catch((error) => this.deps.logger?.warn({ err: error }, "secret scanning scope sync failed"));
  }

  // ---- detection rules ---------------------------------------------------------------------------

  /** The platform's detection rules; the cautious starter set until an administrator saves some. */
  async rules(): Promise<SecretRules> {
    const rows = await this.deps.db.select({ value: setting.value }).from(setting).where(eq(setting.key, RULES_KEY));
    if (!rows[0]) return DEFAULT_SECRET_RULES;
    const parsed = secretRulesSchema.safeParse(rows[0].value);
    return parsed.success ? parsed.data : DEFAULT_SECRET_RULES;
  }

  async rulesState(): Promise<SecretRulesState> {
    const [rules, hidden, seen] = await Promise.all([
      this.rules(),
      this.deps.db.execute<Row<{ n: number }>>(sql`SELECT count(*)::int AS n FROM secret_finding WHERE status = 'open' AND hidden_by IS NOT NULL`),
      this.deps.db.execute<Row<{ rule_id: string; open: number }>>(sql`
        SELECT rule_id, (count(*) FILTER (WHERE status = 'open'))::int AS open FROM secret_finding GROUP BY rule_id ORDER BY 2 DESC, 1`),
    ]);
    return {
      rules,
      hiddenOpen: rowsOf(hidden)[0]?.n ?? 0,
      rulesSeen: rowsOf(seen).map((r) => ({ ruleId: r.rule_id, open: r.open })),
    };
  }

  /** Each skipped path must be a pattern PostgreSQL accepts: it is what applies them. */
  private async checkPatterns(rules: SecretRules): Promise<void> {
    for (const [i, pattern] of rules.skipPaths.entries()) {
      try {
        await this.deps.db.execute(sql`SELECT '' ~* ${pattern}`);
      } catch {
        throw new ValidationError(`Skipped path ${i + 1} ("${pattern.slice(0, 60)}") is not a valid pattern.`);
      }
    }
  }

  /** What a set of rules would hide, counted on the findings stored now. Nothing is changed. */
  async previewRules(rules: SecretRules): Promise<SecretRulesPreview> {
    await this.checkPatterns(rules);
    const hidden = hiddenCase(rules);
    const [counts, examples] = await Promise.all([
      this.deps.db.execute<Row<{ rule: number; path: number; test_folder: number; total: number; all: number; now: number }>>(sql`
        SELECT (count(*) FILTER (WHERE status = 'open' AND h = 'rule'))::int AS rule,
               (count(*) FILTER (WHERE status = 'open' AND h = 'path'))::int AS path,
               (count(*) FILTER (WHERE status = 'open' AND h = 'test_folder'))::int AS test_folder,
               (count(*) FILTER (WHERE status = 'open' AND h IS NOT NULL))::int AS total,
               (count(*) FILTER (WHERE h IS NOT NULL))::int AS all,
               (count(*) FILTER (WHERE status = 'open' AND hidden_by IS NOT NULL))::int AS now
          FROM (SELECT f.status, f.hidden_by, ${hidden} AS h FROM secret_finding f) x`),
      this.deps.db.execute<Row<{ path: string; file: string; rule_id: string; h: SecretHiddenBy }>>(sql`
        SELECT sr.path, x.file, x.rule_id, x.h
          FROM (SELECT f.repository_id, f.file, f.rule_id, f.status, ${hidden} AS h FROM secret_finding f) x
          JOIN secret_repository sr ON sr.id = x.repository_id
         WHERE x.status = 'open' AND x.h IS NOT NULL
         ORDER BY sr.path, x.file LIMIT 8`),
    ]);
    const c = rowsOf(counts)[0];
    return {
      open: { rule: c?.rule ?? 0, path: c?.path ?? 0, testFolder: c?.test_folder ?? 0, total: c?.total ?? 0 },
      all: c?.all ?? 0,
      hiddenNow: c?.now ?? 0,
      examples: rowsOf(examples).map((e) => ({ repositoryPath: e.path, file: e.file, ruleId: e.rule_id, hiddenBy: e.h })),
    };
  }

  async setRules(next: SecretRules, actor: Actor): Promise<void> {
    await this.checkPatterns(next);
    const before = await this.rules();
    await this.writeSetting(RULES_KEY, next, actor);
    const changed = Object.fromEntries(
      (Object.keys(next) as (keyof SecretRules)[])
        .filter((k) => JSON.stringify(before[k]) !== JSON.stringify(next[k]))
        .map((k) => [k, { from: before[k], to: next[k] }]),
    );
    await this.deps.audit.record({ actor, action: "secret_scanning.rules", targetType: "module", targetId: "secrets", metadata: changed });
    await this.applyRules(next, null);
  }

  /** Marks which findings the rules hide, in one repository or everywhere. */
  async applyRules(rules: SecretRules, repositoryId: string | null): Promise<void> {
    const hidden = hiddenCase(rules);
    const where = repositoryId ? sql`f.repository_id = ${repositoryId}::uuid AND` : sql``;
    await this.deps.db.execute(sql`
      UPDATE secret_finding f SET hidden_by = ${hidden}
       WHERE ${where} f.hidden_by IS DISTINCT FROM (${hidden})`);
  }

  /**
   * Later copies of a value decided "everywhere" get the same decision: only findings never
   * decided (a reopened one stays open).
   */
  private async applyEverywhereDecisions(repositoryId: string): Promise<void> {
    await this.deps.db.execute(sql`
      UPDATE secret_finding n
         SET status = o.status, status_reason = o.status_reason, status_by_user_id = o.status_by_user_id,
             status_by_email = o.status_by_email, status_at = now(), status_everywhere = TRUE
        FROM (SELECT DISTINCT ON (secret_hash) secret_hash, status, status_reason, status_by_user_id, status_by_email
                FROM secret_finding
               WHERE status_everywhere AND status <> 'open'
               ORDER BY secret_hash, status_at DESC) o
       WHERE n.repository_id = ${repositoryId}::uuid AND n.secret_hash = o.secret_hash
         AND n.status = 'open' AND n.status_at IS NULL`);
  }

  private async writeSetting(key: string, value: unknown, actor: Actor | null): Promise<void> {
    await this.deps.db
      .insert(setting)
      .values({ key, value, updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value, updatedAt: new Date(), updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null },
      });
  }

  private async lastScheduledAt(): Promise<string | null> {
    const rows = await this.deps.db.select({ value: setting.value }).from(setting).where(eq(setting.key, SCHEDULE_KEY));
    const v = rows[0]?.value as { lastScheduledAt?: string } | undefined;
    return v?.lastScheduledAt ?? null;
  }

  async settings(): Promise<SecretScanningSettings> {
    const [enabled, tools, config, coverage, queue, lastScheduledAt, servers] = await Promise.all([
      this.enabled(),
      this.tools(),
      this.config(),
      this.coverage(null),
      this.queueCounts(),
      this.lastScheduledAt(),
      this.deps.servers().rows(),
    ]);
    const next = config.scheduled ? nextScheduled(config.everyHours, lastScheduledAt) : null;
    return {
      enabled,
      gitleaks: tools.gitleaks,
      git: tools.git,
      config,
      coverage,
      queue,
      lastScheduledAt,
      nextScheduledAt: next ? next.toISOString() : null,
      servers: servers.length,
    };
  }

  // ---- who may see ------------------------------------------------------------------------------

  /**
   * Administrators always; with the "roles" setting, also the chosen roles, each only on the
   * projects they can open. Every account counts as a member; leads and tribe managers as such.
   */
  async access(viewer: SecretViewer): Promise<SecretsAccess> {
    const enabled = await this.enabled();
    const isAdmin = viewer.role === "admin";
    if (isAdmin) return { enabled, canSee: enabled, isAdmin };
    if (!enabled) return { enabled, canSee: false, isAdmin };
    const config = await this.config();
    if (config.visibility === "admins") return { enabled, canSee: false, isAdmin };
    if (config.roles.includes("member")) return { enabled, canSee: true, isAdmin };
    const rows = await this.deps.db.execute<Row<{ manager: boolean; lead: boolean }>>(sql`
      SELECT EXISTS (SELECT 1 FROM tribe_manager WHERE user_id = ${viewer.id}::uuid) AS manager,
             EXISTS (SELECT 1 FROM squad_member WHERE user_id = ${viewer.id}::uuid AND is_lead) AS lead`);
    const r = rowsOf(rows)[0];
    const canSee = (config.roles.includes("tribe_manager") && r?.manager === true) || (config.roles.includes("squad_lead") && r?.lead === true);
    return { enabled, canSee, isAdmin };
  }

  // ---- tools -------------------------------------------------------------------------------------

  async gitleaks(): Promise<GitleaksStatus> {
    return (await this.tools()).gitleaks;
  }

  /** Finds gitleaks and git and asks for their versions. Kept a minute. */
  async tools(): Promise<{ gitleaks: GitleaksStatus; git: GitStatus }> {
    if (this.versionCache && this.versionCache.expiresAt > Date.now()) return this.versionCache.value;
    const value = { gitleaks: await this.probeGitleaks(), git: await this.probeGit() };
    this.versionCache = { value, expiresAt: Date.now() + 60_000 };
    return value;
  }

  private async toolPaths(): Promise<ScanTools | null> {
    const [leaks, git] = await Promise.all([resolveToolBinary(GITLEAKS_TOOL, this.deps.config.GITLEAKS_PATH), resolveToolBinary(GIT_TOOL)]);
    if (!leaks.binary || !git.binary) return null;
    return { gitleaks: leaks.binary.path, git: git.binary.path };
  }

  private async probeGit(): Promise<GitStatus> {
    const resolution = await resolveToolBinary(GIT_TOOL);
    if (!resolution.binary) return { found: false, version: null, problem: "git is not installed on this server. It comes with the server image." };
    const v = await gitVersion(resolution.binary.path);
    return { found: true, version: v.version, problem: v.problem };
  }

  private async probeGitleaks(): Promise<GitleaksStatus> {
    const resolution = await resolveToolBinary(GITLEAKS_TOOL, this.deps.config.GITLEAKS_PATH);
    const base = { pinnedVersion: GITLEAKS_PINNED_VERSION };
    if (!resolution.binary) {
      return { ...base, found: false, path: null, version: null, problem: "gitleaks is not installed on this server. It comes with the server image." };
    }
    const result = await runProcess(resolution.binary.path, ["version"], {
      label: "gitleaks",
      timeoutMs: 15_000,
      env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "/tmp", NO_COLOR: "1" },
    });
    if (result.code !== 0) {
      const why = result.error?.message || lastLine(result.stderr) || `exit code ${result.code}`;
      return { ...base, found: true, path: resolution.binary.path, version: null, problem: `gitleaks is there but did not run: ${why}` };
    }
    return { ...base, found: true, path: resolution.binary.path, version: parseGitleaksVersion(result.stdout), problem: null };
  }

  // ---- scope ------------------------------------------------------------------------------------

  /**
   * Brings `secret_repository` in line with what should be scanned: every linked repository, and
   * with the "chosen groups" or "every repository" setting what GitLab lists. Rows that fall out
   * of scope keep their findings and stop being scanned.
   */
  async syncScope(config: SecretScanningConfig, listServers = config.scope !== "linked"): Promise<void> {
    const db = this.deps.db;
    await db.execute(sql`
      INSERT INTO secret_repository (server_id, repo_id, path, web_url, in_scope)
      SELECT DISTINCT ON (pr.server_id, pr.repo_id) pr.server_id, pr.repo_id, pr.path, pr.web_url, TRUE
        FROM project_repository pr
       WHERE pr.state <> 'not_found'
       ORDER BY pr.server_id, pr.repo_id, pr.checked_at DESC NULLS LAST
      ON CONFLICT (server_id, repo_id) DO UPDATE SET path = EXCLUDED.path, web_url = EXCLUDED.web_url, in_scope = TRUE`);
    if (config.scope === "linked") {
      await db.execute(sql`
        UPDATE secret_repository sr SET in_scope = FALSE
         WHERE sr.in_scope AND NOT EXISTS (
           SELECT 1 FROM project_repository pr WHERE pr.server_id = sr.server_id AND pr.repo_id = sr.repo_id AND pr.state <> 'not_found')`);
      return;
    }
    if (!listServers) return;
    for (const server of await this.deps.servers().rows()) {
      try {
        const { repositories, complete } = await this.listScope(config, server.id);
        for (let i = 0; i < repositories.length; i += 200) {
          await db.execute(sql`
            INSERT INTO secret_repository (server_id, repo_id, path, web_url, default_branch, in_scope)
            SELECT ${server.id}::uuid, x.repo_id, x.path, x.web_url, x.default_branch, TRUE
              FROM json_to_recordset(${JSON.stringify(repositories.slice(i, i + 200))}::json) AS x(repo_id bigint, path text, web_url text, default_branch text)
            ON CONFLICT (server_id, repo_id) DO UPDATE SET path = EXCLUDED.path, web_url = EXCLUDED.web_url,
              default_branch = COALESCE(EXCLUDED.default_branch, secret_repository.default_branch), in_scope = TRUE`);
        }
        // A group that could not be listed: its repositories are not known, so none is taken out.
        if (!complete) continue;
        await db.execute(sql`
          UPDATE secret_repository sr SET in_scope = FALSE
           WHERE sr.server_id = ${server.id}::uuid AND sr.in_scope
             AND NOT (sr.repo_id = ANY(${sql.param(repositories.map((r) => r.repo_id))}::bigint[]))
             AND NOT EXISTS (SELECT 1 FROM project_repository pr WHERE pr.server_id = sr.server_id AND pr.repo_id = sr.repo_id)`);
      } catch (error) {
        // This server's repositories stay as they were; the others go on.
        this.deps.logger?.warn({ err: error, server: server.name }, "secret scanning could not list a server's repositories");
      }
    }
  }

  /** What a server lists for the setting: every repository, or those of its chosen groups. */
  private async listScope(config: SecretScanningConfig, serverId: string): Promise<{ repositories: ListedRepository[]; complete: boolean }> {
    const groups = config.scope === "groups" ? groupsOf(config.groups, serverId) : null;
    if (groups?.length === 0) return { repositories: [], complete: true };
    const target = await this.deps.servers().connection(serverId);
    if (!groups) return { repositories: await listRepositories(target, "/projects"), complete: true };
    const found = new Map<number, ListedRepository>();
    let complete = true;
    for (const group of groups) {
      try {
        for (const r of await listGroupRepositories(target, group.id)) found.set(r.repo_id, r);
      } catch (error) {
        complete = false;
        this.deps.logger?.warn({ err: error, group: group.path }, "secret scanning could not list a group's repositories");
      }
    }
    return { repositories: [...found.values()], complete };
  }

  async searchGroups(serverId: string, q: string): Promise<SecretGroupHit[]> {
    return searchGroups(await this.deps.servers().connection(serverId), q);
  }

  /** What chosen groups hold, asked from GitLab now: each group's repositories, and all together. */
  async previewGroups(groups: readonly SecretScanGroup[]): Promise<SecretGroupsPreview> {
    const linkedRows = await this.deps.db.execute<Row<{ key: string }>>(sql`
      SELECT DISTINCT server_id || ':' || repo_id AS key FROM project_repository WHERE state <> 'not_found'`);
    const linked = new Set(rowsOf(linkedRows).map((r) => r.key));
    const more = new Set<string>();
    const targets = new Map<string, GitlabTarget>();
    const result: SecretGroupsPreview["groups"] = [];
    for (const g of groups) {
      try {
        const target = targets.get(g.serverId) ?? (await this.deps.servers().connection(g.serverId));
        targets.set(g.serverId, target);
        const keys = (await listGroupRepositories(target, g.id)).map((r) => `${g.serverId}:${r.repo_id}`);
        for (const k of keys) if (!linked.has(k)) more.add(k);
        result.push({ serverId: g.serverId, id: g.id, repositories: keys.length, linked: keys.filter((k) => linked.has(k)).length, problem: null });
      } catch (error) {
        const gone = error instanceof GitlabError && error.status === 404;
        const problem = gone ? "GitLab no longer finds this group, or the token cannot see it." : error instanceof Error ? error.message : "GitLab could not be asked.";
        result.push({ serverId: g.serverId, id: g.id, repositories: null, linked: null, problem });
      }
    }
    return { groups: result, linked: linked.size, more: more.size };
  }

  async coverage(restrict: ReturnType<typeof sql> | null): Promise<SecretScanCoverage> {
    const rows = await this.deps.db.execute<Row<{ in_scope: number; scanned: number; waiting: number; failed: number; too_large: number }>>(sql`
      SELECT count(*)::int AS in_scope,
             count(*) FILTER (WHERE sr.last_status = 'ok')::int AS scanned,
             count(*) FILTER (WHERE sr.last_status IS NULL)::int AS waiting,
             count(*) FILTER (WHERE sr.last_status = 'failed')::int AS failed,
             count(*) FILTER (WHERE sr.last_status = 'too_large')::int AS too_large
        FROM secret_repository sr
       WHERE sr.in_scope AND ${restrict ?? sql`TRUE`}`);
    const r = rowsOf(rows)[0];
    return { inScope: r?.in_scope ?? 0, scanned: r?.scanned ?? 0, waiting: r?.waiting ?? 0, failed: r?.failed ?? 0, tooLarge: r?.too_large ?? 0 };
  }

  private async queueCounts(): Promise<{ waiting: number; running: number }> {
    const rows = await this.deps.db.execute<Row<{ waiting: number; running: number }>>(sql`
      SELECT count(*) FILTER (WHERE status = 'waiting')::int AS waiting, count(*) FILTER (WHERE status = 'running')::int AS running
        FROM secret_scan_run WHERE status IN ('waiting', 'running')`);
    const r = rowsOf(rows)[0];
    return { waiting: r?.waiting ?? 0, running: r?.running ?? 0 };
  }

  // ---- the queue --------------------------------------------------------------------------------

  /**
   * Puts repositories in the queue. One already waiting or running is not added twice; a manual
   * request moves a waiting scheduled one to the front. Returns how many will be scanned.
   */
  async enqueue(repositoryIds: readonly string[], trigger: "manual" | "scheduled", actor: Actor | null): Promise<number> {
    if (repositoryIds.length === 0) return 0;
    const ids = sql.param([...new Set(repositoryIds)]);
    if (trigger === "manual") {
      await this.deps.db.execute(sql`
        UPDATE secret_scan_run SET trigger = 'manual', requested_by_user_id = ${actor?.id ?? null}
         WHERE status = 'waiting' AND repository_id = ANY(${ids}::uuid[])`);
    }
    await this.deps.db.execute(sql`
      INSERT INTO secret_scan_run (repository_id, trigger, requested_by_user_id)
      SELECT sr.id, ${trigger}, ${actor?.id ?? null}
        FROM secret_repository sr
       WHERE sr.id = ANY(${ids}::uuid[])
         AND NOT EXISTS (SELECT 1 FROM secret_scan_run r WHERE r.repository_id = sr.id AND r.status IN ('waiting', 'running'))`);
    const rows = await this.deps.db.execute<Row<{ n: number }>>(sql`
      SELECT count(*)::int AS n FROM secret_scan_run WHERE status IN ('waiting', 'running') AND repository_id = ANY(${ids}::uuid[])`);
    this.kick();
    return rowsOf(rows)[0]?.n ?? 0;
  }

  /** Every repository in scope, now (Administration's "Scan all now"). */
  async scanAll(actor: Actor): Promise<number> {
    await this.syncScope(await this.config());
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`SELECT id FROM secret_repository WHERE in_scope`);
    const ids = rowsOf(rows).map((r) => r.id);
    const n = await this.enqueue(ids, "manual", actor);
    await this.deps.audit.record({ actor, action: "secret_scan.request", targetType: "module", targetId: "secrets", metadata: { repositories: n, all: true } });
    return n;
  }

  /** Runs that a stopped server left running go back to waiting. */
  async reconcile(): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      UPDATE secret_scan_run SET status = 'waiting', started_at = NULL WHERE status = 'running' RETURNING id`);
    return rowsOf(rows).length + (await this.oneOff.reconcile());
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), TICK_MS);
    this.timer.unref?.();
    setTimeout(() => void this.tick(), 2_000).unref?.();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  private kick(): void {
    setTimeout(() => void this.tick(), 0).unref?.();
  }

  async tick(now = new Date()): Promise<void> {
    if (this.ticking) return;
    this.ticking = true;
    try {
      // Also while switched off: one-off results are deleted on time either way.
      if (now.getTime() - this.lastPurge > HOUR_MS) {
        this.lastPurge = now.getTime();
        await this.oneOff.purge();
      }
      if (!(await this.enabled())) return;
      const config = await this.config();
      if (now.getTime() - this.lastQuickSync > 60_000) {
        this.lastQuickSync = now.getTime();
        await this.syncScope(config, false);
      }
      if (config.scheduled && inWindow(config, now)) {
        const last = await this.lastScheduledAt();
        if (nextScheduled(config.everyHours, last, now).getTime() <= now.getTime()) {
          await this.writeSetting(SCHEDULE_KEY, { lastScheduledAt: now.toISOString() }, null);
          if (config.scope !== "linked") await this.syncScope(config);
          const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`SELECT id FROM secret_repository WHERE in_scope`);
          await this.enqueue(rowsOf(rows).map((r) => r.id), "scheduled", null);
        }
      }
      await this.startWaiting(config, now);
    } catch (error) {
      this.deps.logger?.warn({ err: error }, "secret scanning queue could not run");
    } finally {
      this.ticking = false;
    }
  }

  private async startWaiting(config: SecretScanningConfig, now: Date): Promise<void> {
    for (const id of await this.oneOff.claim(config.parallel - this.active.size)) this.run(id, this.oneOff.execute(id));
    const slots = config.parallel - this.active.size;
    if (slots <= 0) return;
    const scheduledToo = inWindow(config, now);
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      UPDATE secret_scan_run SET status = 'running', started_at = now()
       WHERE id IN (
         SELECT r.id FROM secret_scan_run r
          WHERE r.status = 'waiting' AND (r.trigger = 'manual' OR ${scheduledToo})
            AND NOT EXISTS (SELECT 1 FROM secret_scan_run o WHERE o.repository_id = r.repository_id AND o.status = 'running')
          ORDER BY (r.trigger = 'manual') DESC, r.queued_at
          LIMIT ${slots})
       RETURNING id`);
    for (const { id } of rowsOf(rows)) this.run(id, this.execute(id));
  }

  /** Counts a scan against the "at the same time" setting until it ends. */
  private run(id: string, scan: Promise<void>): void {
    this.active.add(id);
    void scan.finally(() => {
      this.active.delete(id);
      this.kick();
    });
  }

  /** One scan, start to finish. Never throws: the run and the repository say how it went. */
  async execute(runId: string): Promise<void> {
    const db = this.deps.db;
    const repo = rowsOf(
      await db.execute<RepoRow>(sql`
        SELECT sr.id, sr.server_id, sr.repo_id, sr.path, sr.web_url, sr.last_commit, sr.last_commit_at
          FROM secret_scan_run r JOIN secret_repository sr ON sr.id = r.repository_id WHERE r.id = ${runId}::uuid`),
    )[0];
    if (!repo) return;
    const finish = async (status: string, fields: { head?: string | null; newFindings?: number | null; error?: string | null }) => {
      await db.execute(sql`
        UPDATE secret_scan_run SET status = ${status}, finished_at = now(), head_commit = ${fields.head ?? null},
               new_findings = ${fields.newFindings ?? null}, error = ${fields.error ?? null}
         WHERE id = ${runId}::uuid`);
      const repoStatus = status === "done" || status === "unchanged" ? "ok" : status;
      await db.execute(sql`
        UPDATE secret_repository SET last_scan_at = now(), last_status = ${repoStatus}, last_error = ${fields.error ?? null}
         WHERE id = ${repo.id}::uuid`);
    };
    try {
      const tools = await this.toolPaths();
      if (!tools) throw new ScanError("gitleaks or git is not installed on this server.");
      const config = await this.config();
      const target = await this.deps.servers().connection(repo.server_id);

      // What GitLab says about the repository now: where it is, its default branch, its size.
      const answer = await gitlabGet(target, `/projects/${repo.repo_id}`, { statistics: true });
      if (answer.status === 404) throw new ScanError("GitLab no longer finds this repository, or the token cannot see it.");
      const refused = refusal(answer);
      if (refused) throw refused;
      const info = answer.body as { path_with_namespace?: string; web_url?: string; default_branch?: string | null; statistics?: { repository_size?: number } };
      const path = info.path_with_namespace ?? repo.path;
      await db.execute(sql`
        UPDATE secret_repository SET path = ${path}, web_url = ${info.web_url ?? repo.web_url}, default_branch = ${info.default_branch ?? null}
         WHERE id = ${repo.id}::uuid`);
      const size = info.statistics?.repository_size;
      if (typeof size === "number" && size > config.maxRepositoryMb * 1024 * 1024) {
        await finish("too_large", {
          error: `${formatMb(size)}, over the ${config.maxRepositoryMb.toLocaleString("en-US")} MB limit set in Admin > Security > Secret Scanning.`,
        });
        return;
      }

      const rules = await this.rules();
      const defaultBranch = info.default_branch ?? null;
      const known = await this.knownBranches(repo, defaultBranch);
      const outcome = await scanRepository(tools, {
        target,
        path,
        defaultBranch,
        listed: listedBranches(config.environmentBranches),
        known,
        force: false,
        timeoutMs: config.timeoutMinutes * 60_000,
        rulesToml: rulesToml(rules.placeholderWords),
      });
      if (outcome.defaultBranch !== defaultBranch) {
        // GitLab named a branch the repository does not have; HEAD's branch was scanned instead.
        await db.execute(sql`UPDATE secret_repository SET default_branch = ${outcome.defaultBranch} WHERE id = ${repo.id}::uuid`);
      }
      if (outcome.kind === "unchanged") {
        // No new commits, but the lists may have changed: which branches count is kept current.
        await this.settleBranches(repo.id, outcome.branches, []);
        await finish("unchanged", { head: outcome.head, newFindings: 0 });
        return;
      }
      const added = await this.store(repo.id, outcome.scanned);
      await this.settleBranches(repo.id, outcome.branches, outcome.scanned);
      await this.applyRules(rules, repo.id);
      await this.applyEverywhereDecisions(repo.id);
      await db.execute(sql`
        UPDATE secret_repository SET last_commit = ${outcome.head}, last_commit_at = ${outcome.headAt}::timestamptz,
               ignore_files = ${outcome.ignoreFiles.length > 0 ? outcome.ignoreFiles.join(", ") : null}
         WHERE id = ${repo.id}::uuid`);
      await finish("done", { head: outcome.head, newFindings: added });
    } catch (error) {
      const message =
        error instanceof ScanError || error instanceof GitlabError ? error.message : "The scan failed unexpectedly. The server log has the details.";
      if (!(error instanceof ScanError) && !(error instanceof GitlabError)) this.deps.logger?.error({ err: error, repository: repo.path }, "secret scan failed");
      else this.deps.logger?.warn({ repository: repo.path, reason: message, detail: error instanceof ScanError ? error.detail : null }, "secret scan failed");
      await finish("failed", { error: message }).catch(() => undefined);
    }
  }

  /**
   * Where each branch's last good scan stopped. A repository scanned before branches were kept
   * (or whose default branch was unknown then) continues from its own last commit, and its
   * findings are put on its default branch, so nothing is read twice or left without a branch.
   */
  private async knownBranches(repo: RepoRow, defaultBranch: string | null): Promise<Map<string, { lastCommit: string | null; lastCommitAt: string | null }>> {
    const db = this.deps.db;
    const rows = rowsOf(
      await db.execute<Row<{ branch: string; last_commit: string | null; last_commit_at: string | Date | null }>>(sql`
        SELECT branch, last_commit, last_commit_at FROM secret_repository_branch WHERE repository_id = ${repo.id}::uuid`),
    );
    const at = (v: string | Date | null) => (v ? new Date(v).toISOString() : null);
    const known = new Map(rows.map((r) => [r.branch, { lastCommit: r.last_commit, lastCommitAt: at(r.last_commit_at) }]));
    if (defaultBranch && !known.has(defaultBranch) && repo.last_commit && rows.length === 0) {
      known.set(defaultBranch, { lastCommit: repo.last_commit, lastCommitAt: at(repo.last_commit_at) });
      await db.execute(sql`
        INSERT INTO secret_repository_branch (repository_id, branch, last_commit, last_commit_at, scanned)
        VALUES (${repo.id}::uuid, ${defaultBranch}, ${repo.last_commit}, ${at(repo.last_commit_at)}::timestamptz, TRUE)
        ON CONFLICT DO NOTHING`);
      await db.execute(sql`
        INSERT INTO secret_finding_branch (finding_id, branch, in_current, first_seen_at, last_seen_at)
        SELECT f.id, ${defaultBranch}, f.in_current, f.first_seen_at, f.last_seen_at
          FROM secret_finding f
         WHERE f.repository_id = ${repo.id}::uuid AND NOT EXISTS (SELECT 1 FROM secret_finding_branch b WHERE b.finding_id = f.id)
        ON CONFLICT DO NOTHING`);
    }
    return known;
  }

  /**
   * After a scan: each branch read records where it stopped; the branches this scan covers are
   * marked scanned and the others not (their findings are kept); and a finding is in the current
   * code when it is in the current files of a branch still scanned.
   */
  async settleBranches(repositoryId: string, branches: string[], scanned: BranchScan[]): Promise<void> {
    await this.deps.db.transaction(async (tx) => {
      for (const b of scanned) {
        await tx.execute(sql`
          INSERT INTO secret_repository_branch (repository_id, branch, last_commit, last_commit_at, last_scan_at, scanned)
          VALUES (${repositoryId}::uuid, ${b.branch}, ${b.head}, ${b.headAt}::timestamptz, now(), TRUE)
          ON CONFLICT (repository_id, branch) DO UPDATE SET last_commit = EXCLUDED.last_commit,
            last_commit_at = EXCLUDED.last_commit_at, last_scan_at = now(), scanned = TRUE`);
      }
      const names = JSON.stringify(branches);
      await tx.execute(sql`
        UPDATE secret_repository_branch SET scanned = (branch IN (SELECT json_array_elements_text(${names}::json))),
               last_scan_at = CASE WHEN branch IN (SELECT json_array_elements_text(${names}::json)) THEN now() ELSE last_scan_at END
         WHERE repository_id = ${repositoryId}::uuid`);
      await tx.execute(sql`
        UPDATE secret_finding f SET in_current = EXISTS (
                 SELECT 1 FROM secret_finding_branch fb
                   JOIN secret_repository_branch rb ON rb.repository_id = f.repository_id AND rb.branch = fb.branch AND rb.scanned
                  WHERE fb.finding_id = f.id AND fb.in_current IS TRUE)
         WHERE f.repository_id = ${repositoryId}::uuid
           AND EXISTS (SELECT 1 FROM secret_finding_branch fb WHERE fb.finding_id = f.id)`);
    });
  }

  /**
   * Stores what a scan found, branch by branch. One row per rule, file and secret: a secret seen
   * again keeps its first commit (an older one wins), and a gitleaks:allow seen once stays
   * recorded. Each finding records the branches it was seen on; a branch's current files decide
   * which of its findings are still in its code. Returns how many findings are new.
   */
  async store(repositoryId: string, branches: BranchScan[]): Promise<number> {
    let added = 0;
    await this.deps.db.transaction(async (tx) => {
      const db = tx as unknown as Database;
      for (const b of branches) {
        const historyIds: string[] = [];
        for (let i = 0; i < b.history.length; i += 200) {
          const chunk = b.history.slice(i, i + 200).map((f) => ({
            ...f,
            allowedCommit: f.allowedFrom?.commit ?? null,
            allowedAuthorName: f.allowedFrom?.authorName ?? null,
            allowedAt: f.allowedFrom?.at || null,
            allowedMessage: f.allowedFrom?.message ?? null,
            allowedHow: f.allowedHow ?? null,
          }));
          const done = await upsertFindings(db, repositoryId, chunk);
          added += done.added;
          historyIds.push(...done.ids);
        }
        await linkBranch(db, historyIds, b.branch, null);
        // Everything of this repository on this branch is out of its current files, until they say otherwise.
        await tx.execute(sql`
          UPDATE secret_finding_branch fb SET in_current = FALSE
            FROM secret_finding f WHERE f.id = fb.finding_id AND f.repository_id = ${repositoryId}::uuid AND fb.branch = ${b.branch}`);
        const currentIds: string[] = [];
        for (let i = 0; i < b.current.length; i += 200) {
          const chunk = b.current.slice(i, i + 200).map((f) => {
            const by = f.allowedFrom ?? (f.allowedInCode ? b.allowedBy.get(f.file) : undefined);
            return {
              ...f,
              allowedCommit: by?.commit ?? null,
              allowedAuthorName: by?.authorName ?? null,
              allowedAt: by?.at || null,
              allowedMessage: by?.message ?? null,
              allowedHow: f.allowedHow ?? null,
            };
          });
          const done = await upsertFindings(db, repositoryId, chunk);
          added += done.added;
          currentIds.push(...done.ids);
        }
        await linkBranch(db, currentIds, b.branch, true);
      }
    });
    return added;
  }
}

/** Records that these findings were seen on a branch; inCurrent true: in its current files. */
async function linkBranch(db: Database, findingIds: string[], branch: string, inCurrent: true | null): Promise<void> {
  for (let i = 0; i < findingIds.length; i += 1000) {
    const ids = JSON.stringify(findingIds.slice(i, i + 1000));
    await db.execute(sql`
      INSERT INTO secret_finding_branch (finding_id, branch, in_current)
      SELECT x::uuid, ${branch}, ${inCurrent}::boolean FROM json_array_elements_text(${ids}::json) AS t(x)
      ON CONFLICT (finding_id, branch) DO UPDATE SET last_seen_at = now(),
        in_current = COALESCE(EXCLUDED.in_current, secret_finding_branch.in_current)`);
  }
}

type StoredFinding = FoundSecret & {
  allowedCommit: string | null;
  allowedAuthorName: string | null;
  allowedAt: string | null;
  allowedMessage: string | null;
  allowedHow: "comment" | "ignore_file" | null;
};

/**
 * Inserts findings, or updates the stored ones with the same key. Returns how many were new and
 * the ids of all of them. Whether a finding is in the current code is settled per branch after.
 */
async function upsertFindings(db: Database, repositoryId: string, rows: StoredFinding[]): Promise<{ added: number; ids: string[] }> {
  if (rows.length === 0) return { added: 0, ids: [] };
  const json = JSON.stringify(
    rows.map((f) => ({
      rule_id: f.ruleId,
      description: f.description,
      file: f.file,
      start_line: f.startLine,
      end_line: f.endLine,
      start_column: f.startColumn,
      end_column: f.endColumn,
      commit: f.commit,
      commit_message: f.commitMessage,
      committed_at: f.committedAt,
      author_name: f.authorName,
      author_email: f.authorEmail,
      committer_name: f.committerName,
      committer_email: f.committerEmail,
      secret_hash: f.secretHash,
      hint: f.hint,
      entropy: f.entropy,
      in_current: null,
      allowed_in_code: f.allowedInCode,
      allowed_commit: f.allowedCommit,
      allowed_author_name: f.allowedAuthorName,
      allowed_at: f.allowedAt,
      allowed_message: f.allowedMessage,
      allowed_how: f.allowedHow,
    })),
  );
  // Fixed text, no input: the commit columns follow the older commit (the one that added the
  // secret), and a gitleaks:allow seen once stays recorded with who added it.
  const older =
    "(secret_finding.commit IS NULL OR (EXCLUDED.commit IS NOT NULL AND EXCLUDED.committed_at IS NOT NULL AND secret_finding.committed_at > EXCLUDED.committed_at))";
  const commitCols = ["start_line", "end_line", "start_column", "end_column", "commit_message", "committed_at", "author_name", "author_email", "committer_name", "committer_email", "commit"];
  const allowCols = ["allowed_commit", "allowed_author_name", "allowed_at", "allowed_message"];
  const set = sql.raw(
    [
      "last_seen_at = now()",
      "description = EXCLUDED.description",
      // The hint follows the masking rule in force, so a later scan brings old hints up to date.
      "hint = EXCLUDED.hint",
      ...allowCols.map(
        (c) =>
          `${c} = CASE WHEN EXCLUDED.allowed_in_code AND (NOT secret_finding.allowed_in_code OR secret_finding.allowed_commit IS NULL) AND EXCLUDED.allowed_commit IS NOT NULL THEN EXCLUDED.${c} ELSE secret_finding.${c} END`,
      ),
      "allowed_how = COALESCE(secret_finding.allowed_how, EXCLUDED.allowed_how)",
      "allowed_in_code = secret_finding.allowed_in_code OR EXCLUDED.allowed_in_code",
      ...commitCols.map((c) => `${c} = CASE WHEN ${older} THEN EXCLUDED.${c} ELSE secret_finding.${c} END`),
    ].join(", "),
  );
  const result = await db.execute<Row<{ id: string; inserted: boolean }>>(sql`
    INSERT INTO secret_finding (repository_id, rule_id, description, file, start_line, end_line, start_column, end_column,
      commit, commit_message, committed_at, author_name, author_email, committer_name, committer_email, secret_hash, hint,
      entropy, in_current, allowed_in_code, allowed_commit, allowed_author_name, allowed_at, allowed_message, allowed_how)
    SELECT ${repositoryId}::uuid, x.rule_id, x.description, x.file, x.start_line, x.end_line, x.start_column, x.end_column,
      x.commit, x.commit_message, x.committed_at, x.author_name, x.author_email, x.committer_name, x.committer_email, x.secret_hash, x.hint,
      x.entropy, x.in_current, x.allowed_in_code, x.allowed_commit, x.allowed_author_name, x.allowed_at, x.allowed_message, x.allowed_how
      FROM json_to_recordset(${json}::json) AS x(rule_id text, description text, file text, start_line int, end_line int,
        start_column int, end_column int, commit text, commit_message text, committed_at timestamptz, author_name text,
        author_email text, committer_name text, committer_email text, secret_hash text, hint text, entropy double precision,
        in_current boolean, allowed_in_code boolean, allowed_commit text, allowed_author_name text, allowed_at timestamptz,
        allowed_message text, allowed_how text)
    ON CONFLICT (repository_id, rule_id, file, secret_hash) DO UPDATE SET ${set}
    RETURNING id, (xmax = 0) AS inserted`);
  const list = rowsOf(result);
  return { added: list.filter((r) => r.inserted).length, ids: list.map((r) => r.id) };
}

/** Whether scheduled scans may start at this hour (server time). Both ends null: any time. */
export function inWindow(config: Pick<SecretScanningConfig, "windowStartHour" | "windowEndHour">, now: Date): boolean {
  const { windowStartHour: start, windowEndHour: end } = config;
  if (start === null || end === null || start === end) return true;
  const h = now.getHours();
  return start < end ? h >= start && h < end : h >= start || h < end;
}

/** When the next scheduled round is due: `everyHours` after the last, or now if none ran yet. */
export function nextScheduled(everyHours: number, lastScheduledAt: string | null, now = new Date()): Date {
  if (!lastScheduledAt) return now;
  return new Date(new Date(lastScheduledAt).getTime() + everyHours * HOUR_MS);
}

/** "v8.30.1\n" or "8.30.1" -> "8.30.1"; anything else -> null. */
export function parseGitleaksVersion(stdout: string): string | null {
  const match = /v?(\d+\.\d+\.\d+)/.exec(stdout.trim());
  return match?.[1] ?? null;
}
