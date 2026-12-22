import { sql, type SQL } from "drizzle-orm";
import type { FastifyBaseLogger } from "fastify";
import {
  ONE_OFF_KEPT_DAYS,
  secretKind,
  type OneOffFinding,
  type OneOffFindingsPage,
  type OneOffScan,
  type OneOffScanInput,
  type SecretRules,
  type SecretScanningConfig,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { NotFoundError, ValidationError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { gitlabGet, GitlabError, refusal } from "../repositories/gitlab-client.js";
import type { RepositoryServersService } from "../repositories/repositories.service.js";
import { findingKey, rulesToml, ScanError, scanRepository, type BranchScan, type FoundSecret, type ScanTools } from "./git-scan.js";
import { formatMb, hiddenCase, lineUrl } from "./finding-sql.js";

export interface OneOffDeps {
  db: Database;
  audit: AuditService;
  servers: () => RepositoryServersService;
  tools: () => Promise<ScanTools | null>;
  config: () => Promise<SecretScanningConfig>;
  rules: () => Promise<SecretRules>;
  /** Tells the queue there is something to do. */
  kick: () => void;
  logger?: FastifyBaseLogger | undefined;
}

type ScanRow = Row<{
  id: string;
  server_name: string;
  path: string;
  web_url: string;
  branch: string | null;
  status: OneOffScan["status"];
  requested_by_email: string | null;
  queued_at: string | Date;
  finished_at: string | Date | null;
  error: string | null;
  found: number;
  hidden: number;
  regular: boolean;
}>;

const iso = (v: string | Date | null): string | null => (v === null ? null : new Date(v).toISOString());

/** What one branch's scan found, one row per secret: from its history, or only in its files. */
export function oneOffFindings(scan: BranchScan): (FoundSecret & { inCurrent: boolean })[] {
  const current = new Map(scan.current.map((f) => [findingKey(f), f]));
  const rows = new Map<string, FoundSecret & { inCurrent: boolean }>();
  for (const f of [...scan.history, ...scan.current]) {
    const key = findingKey(f);
    if (rows.has(key)) continue;
    const now = current.get(key);
    rows.set(key, { ...f, inCurrent: now !== undefined, allowedInCode: f.allowedInCode || now?.allowedInCode === true, allowedHow: f.allowedHow ?? now?.allowedHow ?? null });
  }
  return [...rows.values()];
}

/**
 * One-off scans: an administrator scans one repository of a connected GitLab server once. Kept in
 * tables of their own, so nothing of them is counted in the Secrets area, and deleted after
 * ONE_OFF_KEPT_DAYS. They share the regular scans' slots, limits and detection rules.
 */
export class OneOffScans {
  constructor(private readonly deps: OneOffDeps) {}

  async list(): Promise<OneOffScan[]> {
    return this.select(sql`TRUE`);
  }

  private async select(where: SQL): Promise<OneOffScan[]> {
    const rows = await this.deps.db.execute<ScanRow>(sql`
      SELECT s.id, rs.name AS server_name, s.path, s.web_url, s.branch, s.status, s.requested_by_email, s.queued_at, s.finished_at, s.error,
             (SELECT count(*)::int FROM secret_one_off_finding f WHERE f.scan_id = s.id AND f.hidden_by IS NULL) AS found,
             (SELECT count(*)::int FROM secret_one_off_finding f WHERE f.scan_id = s.id AND f.hidden_by IS NOT NULL) AS hidden,
             EXISTS (SELECT 1 FROM secret_repository sr WHERE sr.server_id = s.server_id AND sr.repo_id = s.repo_id AND sr.in_scope) AS regular
        FROM secret_one_off_scan s JOIN repository_server rs ON rs.id = s.server_id
       WHERE ${where} ORDER BY s.queued_at DESC`);
    return rowsOf(rows).map((r) => ({
      id: r.id,
      serverName: r.server_name,
      path: r.path,
      webUrl: r.web_url,
      branch: r.branch,
      status: r.status,
      requestedBy: r.requested_by_email,
      requestedAt: iso(r.queued_at) ?? "",
      finishedAt: iso(r.finished_at),
      problem: r.error,
      findings: r.status === "done" ? r.found : null,
      hidden: r.status === "done" ? r.hidden : null,
      deletedOn: r.finished_at ? new Date(new Date(r.finished_at).getTime() + ONE_OFF_KEPT_DAYS * 86_400_000).toISOString() : null,
      scannedRegularly: r.regular,
    }));
  }

  private async one(id: string): Promise<OneOffScan> {
    const [scan] = await this.select(sql`s.id = ${id}::uuid`);
    if (!scan) throw new NotFoundError("One-off scan not found");
    return scan;
  }

  /** Whether the regular scans already cover a repository. */
  async scannedRegularly(serverId: string, repoId: number): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ yes: boolean }>>(sql`
      SELECT EXISTS (SELECT 1 FROM secret_repository WHERE server_id = ${serverId}::uuid AND repo_id = ${repoId} AND in_scope) AS yes`);
    return rowsOf(rows)[0]?.yes === true;
  }

  /** Asks for a scan. The repository is named by its id on a connected server, never by an address. */
  async request(input: OneOffScanInput, actor: Actor): Promise<OneOffScan> {
    const repo = await this.deps.servers().repository(input.serverId, input.repoId);
    if (!repo) throw new ValidationError("GitLab does not find this repository, or the token cannot see it.");
    const branch = input.branch ?? null;
    const waiting = rowsOf(
      await this.deps.db.execute<Row<{ id: string }>>(sql`
        SELECT id FROM secret_one_off_scan
         WHERE server_id = ${input.serverId}::uuid AND repo_id = ${input.repoId} AND branch IS NOT DISTINCT FROM ${branch} AND status IN ('waiting', 'running')`),
    )[0];
    if (waiting) return this.one(waiting.id);
    const id = rowsOf(
      await this.deps.db.execute<Row<{ id: string }>>(sql`
        INSERT INTO secret_one_off_scan (server_id, repo_id, path, web_url, branch, requested_by_user_id, requested_by_email)
        VALUES (${input.serverId}::uuid, ${input.repoId}, ${repo.path}, ${repo.webUrl}, ${branch}, ${actor.id}, ${actor.email}) RETURNING id`),
    )[0]!.id;
    await this.deps.audit.record({ actor, action: "secret_one_off.request", targetType: "secret_one_off_scan", targetId: id, metadata: { repository: repo.path, branch } });
    this.deps.kick();
    return this.one(id);
  }

  async findings(id: string, page: number, pageSize: number): Promise<OneOffFindingsPage> {
    const scan = await this.one(id);
    const rows = rowsOf(
      await this.deps.db.execute<
        Row<{ id: string; rule_id: string; file: string; start_line: number; end_line: number; commit: string | null; committed_at: string | Date | null; author_name: string | null; author_email: string | null; hint: string; in_current: boolean; allowed_how: OneOffFinding["allowedHow"]; head: string | null }>
      >(sql`
        SELECT f.id, f.rule_id, f.file, f.start_line, f.end_line, f.commit, f.committed_at, f.author_name, f.author_email, f.hint, f.in_current,
               f.allowed_how, s.head_commit AS head
          FROM secret_one_off_finding f JOIN secret_one_off_scan s ON s.id = f.scan_id
         WHERE f.scan_id = ${id}::uuid AND f.hidden_by IS NULL
         ORDER BY f.in_current DESC, (f.rule_id LIKE 'generic%'), f.file, f.start_line, f.id
         LIMIT ${pageSize} OFFSET ${(page - 1) * pageSize}`),
    );
    const total = scan.findings ?? 0;
    return {
      scan,
      items: rows.map((r) => ({
        id: r.id,
        ruleId: r.rule_id,
        kind: secretKind(r.rule_id),
        file: r.file,
        startLine: r.start_line,
        commit: r.commit,
        committedAt: iso(r.committed_at),
        authorName: r.author_name,
        authorEmail: r.author_email,
        hint: r.hint,
        inCurrent: r.in_current,
        allowedHow: r.allowed_how,
        lineUrl: lineUrl(scan.webUrl, r.commit ?? r.head ?? "HEAD", r.file, r.start_line, r.end_line),
      })),
      total,
      page,
      pageSize,
      totalPages: Math.max(1, Math.ceil(total / pageSize)),
    };
  }

  /** Deletes a scan and its results. One being scanned stops counting at once; its result is dropped. */
  async remove(id: string, actor: Actor): Promise<void> {
    const scan = await this.one(id);
    await this.deps.db.execute(sql`DELETE FROM secret_one_off_scan WHERE id = ${id}::uuid`);
    await this.deps.audit.record({ actor, action: "secret_one_off.delete", targetType: "secret_one_off_scan", targetId: id, metadata: { repository: scan.path, branch: scan.branch } });
  }

  /** Deletes results past their time; also one that never finished. */
  async purge(): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      DELETE FROM secret_one_off_scan
       WHERE COALESCE(finished_at, queued_at) < now() - make_interval(days => ${ONE_OFF_KEPT_DAYS}::int) AND status <> 'running' RETURNING id`);
    return rowsOf(rows).length;
  }

  async reconcile(): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      UPDATE secret_one_off_scan SET status = 'waiting', started_at = NULL WHERE status = 'running' RETURNING id`);
    return rowsOf(rows).length;
  }

  /** Marks up to `slots` waiting scans as running and gives their ids. */
  async claim(slots: number): Promise<string[]> {
    if (slots <= 0) return [];
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      UPDATE secret_one_off_scan SET status = 'running', started_at = now()
       WHERE id IN (SELECT id FROM secret_one_off_scan WHERE status = 'waiting' ORDER BY queued_at LIMIT ${slots}) RETURNING id`);
    return rowsOf(rows).map((r) => r.id);
  }

  /** One scan, start to finish. Never throws: the row says how it went. */
  async execute(id: string): Promise<void> {
    const db = this.deps.db;
    const finish = (status: string, error: string | null) =>
      db.execute(sql`UPDATE secret_one_off_scan SET status = ${status}, finished_at = now(), error = ${error} WHERE id = ${id}::uuid`);
    try {
      const row = rowsOf(
        await db.execute<Row<{ server_id: string; repo_id: number | string; branch: string | null }>>(sql`
          SELECT server_id, repo_id, branch FROM secret_one_off_scan WHERE id = ${id}::uuid`),
      )[0];
      if (!row) return;
      const tools = await this.deps.tools();
      if (!tools) throw new ScanError("gitleaks or git is not installed on this server.");
      const [config, rules, target] = await Promise.all([this.deps.config(), this.deps.rules(), this.deps.servers().connection(row.server_id)]);
      const answer = await gitlabGet(target, `/projects/${row.repo_id}`, { statistics: true });
      if (answer.status === 404) throw new ScanError("GitLab no longer finds this repository, or the token cannot see it.");
      const refused = refusal(answer);
      if (refused) throw refused;
      const info = answer.body as { path_with_namespace: string; default_branch?: string | null; statistics?: { repository_size?: number } };
      const size = info.statistics?.repository_size;
      if (typeof size === "number" && size > config.maxRepositoryMb * 1024 * 1024) {
        await finish("too_large", `${formatMb(size)}, over the ${config.maxRepositoryMb.toLocaleString("en-US")} MB limit set in Admin > Security > Secret Scanning.`);
        return;
      }
      const outcome = await scanRepository(tools, {
        target,
        path: info.path_with_namespace,
        defaultBranch: info.default_branch ?? null,
        listed: [],
        ...(row.branch ? { only: row.branch } : {}),
        known: new Map(),
        force: true,
        timeoutMs: config.timeoutMinutes * 60_000,
        rulesToml: rulesToml(rules.placeholderWords),
      });
      const scan = outcome.kind === "scanned" ? outcome.scanned[0] : undefined;
      if (!scan) throw new ScanError("The scan read no branch.");
      await db.transaction(async (tx) => {
        // Deleted while it was being scanned: nothing to keep.
        const still = rowsOf(await tx.execute<Row<{ id: string }>>(sql`SELECT id FROM secret_one_off_scan WHERE id = ${id}::uuid FOR UPDATE`));
        if (still.length === 0) return;
        const rows = oneOffFindings(scan);
        for (let i = 0; i < rows.length; i += 200) {
          const chunk = rows.slice(i, i + 200).map((f) => ({
            rule_id: f.ruleId, file: f.file, start_line: f.startLine, end_line: f.endLine, commit: f.commit, committed_at: f.committedAt,
            author_name: f.authorName, author_email: f.authorEmail, hint: f.hint, in_current: f.inCurrent,
            allowed_how: f.allowedInCode ? (f.allowedHow ?? "comment") : null,
          }));
          await tx.execute(sql`
            INSERT INTO secret_one_off_finding (scan_id, rule_id, file, start_line, end_line, commit, committed_at, author_name, author_email, hint, in_current, allowed_how)
            SELECT ${id}::uuid, x.* FROM json_to_recordset(${JSON.stringify(chunk)}::json) AS x(rule_id text, file text, start_line int, end_line int,
              commit text, committed_at timestamptz, author_name text, author_email text, hint text, in_current boolean, allowed_how text)`);
        }
        const hidden: SQL = hiddenCase(rules);
        await tx.execute(sql`UPDATE secret_one_off_finding f SET hidden_by = ${hidden} WHERE f.scan_id = ${id}::uuid`);
        await tx.execute(sql`
          UPDATE secret_one_off_scan SET status = 'done', finished_at = now(), error = NULL, branch = ${scan.branch}, head_commit = ${scan.head} WHERE id = ${id}::uuid`);
      });
    } catch (error) {
      const known = error instanceof ScanError || error instanceof GitlabError;
      this.deps.logger?.[known ? "warn" : "error"]({ err: error, scan: id }, "one-off secret scan failed");
      await finish("failed", known ? error.message : "The scan failed unexpectedly. The server log has the details.").catch(() => undefined);
    }
  }
}

