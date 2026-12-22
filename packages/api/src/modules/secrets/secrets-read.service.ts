import { sql, type SQL } from "drizzle-orm";
import {
  secretKind,
  type SecretDecision,
  type SecretFindingDetail,
  type SecretFindingRow,
  type SecretFindingsPage,
  type SecretFindingsQuery,
  type SecretFindingStatus,
  type SecretHiddenBy,
  type SecretListQuery,
  type SecretProjectDetail,
  type SecretProjectRow,
  type SecretProjectsPage,
  type SecretRepositoriesPage,
  type SecretRepositoryRow,
  type SecretScanState,
  type SecretsOverview,
  type SecretTrends,
  type SecretTrendsQuery,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { ForbiddenError, NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { visibleProjects } from "../access/project-access.service.js";
import type { ReadAccess } from "../environments/environment.service.js";
import { MANAGED_TRIBE_PROJECTS, SQUAD_PEOPLE, SQUAD_PROJECTS } from "../squads/reach.js";
import type { SecretScanningService, SecretViewer } from "./secrets.service.js";
import { buildTrends, filterRepositories, trendMonths, type TrendRepository } from "./trends.js";

/**
 * What the Secrets area shows. Every query starts from the repositories this person may see:
 * administrators every one; anyone else only repositories linked to a project they can open.
 * Findings of a repository linked to no project are for administrators only.
 */
export interface SecretReader {
  viewer: SecretViewer;
  access: ReadAccess;
}

type FindingDbRow = Row<{
  id: string;
  rule_id: string;
  status: SecretFindingStatus;
  file: string;
  start_line: number;
  end_line: number;
  start_column: number;
  end_column: number;
  commit: string | null;
  committed_at: string | Date | null;
  author_name: string | null;
  author_email: string | null;
  hint: string;
  in_current: boolean | null;
  allowed_in_code: boolean;
  allowed_how: "comment" | "ignore_file" | null;
  hidden_by: SecretHiddenBy | null;
  first_seen_at: string | Date;
  repository_id: string;
  path: string;
  web_url: string;
  default_branch: string | null;
  server_name: string;
  projects: { id: string; name: string }[] | null;
  branches: { name: string; inCurrent: boolean | null; stale: boolean }[] | null;
  total?: number;
}>;

/** Which environments list each branch, and which branches each environment lists. */
interface BranchEnvironments {
  ofBranch: Map<string, string[]>;
  ofEnvironment: Map<string, string[]>;
}

function iso(v: string | Date | null | undefined): string | null {
  if (v === null || v === undefined) return null;
  return v instanceof Date ? v.toISOString() : new Date(v).toISOString();
}

/** A file path for a GitLab address: each part encoded, slashes kept. */
function filePath(file: string): string {
  return file.split("/").map(encodeURIComponent).join("/");
}

export function lineUrl(webUrl: string, ref: string, file: string, start: number, end: number): string {
  return `${webUrl}/-/blob/${encodeURIComponent(ref)}/${filePath(file)}#L${start}${end > start ? `-${end}` : ""}`;
}

export class SecretsReadService {
  constructor(private readonly deps: { db: Database; audit: AuditService; scanning: SecretScanningService }) {}

  // ---- who sees what ------------------------------------------------------------------------------

  /** The repositories (alias `sr`) this person may see. */
  private visibleRepo(reader: SecretReader, alias = "sr"): SQL {
    if (reader.viewer.role === "admin") return sql`TRUE`;
    const a = sql.raw(alias);
    return sql`EXISTS (
      SELECT 1 FROM project_repository vpr JOIN project vp ON vp.id = vpr.project_id
       WHERE vpr.server_id = ${a}.server_id AND vpr.repo_id = ${a}.repo_id AND ${visibleProjects(reader.access.projects, "vp")})`;
  }

  /** Projects of this person's own squads and tribes. */
  private myProjects(reader: SecretReader): SQL {
    const me = reader.viewer.id;
    return sql`(
      SELECT sp.project_id FROM ${SQUAD_PEOPLE} sm JOIN ${SQUAD_PROJECTS} sp ON sp.squad_id = sm.squad_id WHERE sm.user_id = ${me}::uuid
      UNION
      SELECT gm.project_id FROM ${SQUAD_PEOPLE} sm JOIN squad_group sg ON sg.squad_id = sm.squad_id
        JOIN project_group_member gm ON gm.group_id = sg.group_id WHERE sm.user_id = ${me}::uuid
      UNION
      SELECT mt.project_id FROM ${MANAGED_TRIBE_PROJECTS} mt WHERE mt.user_id = ${me}::uuid)`;
  }

  private mineRepo(reader: SecretReader, alias = "sr"): SQL {
    const a = sql.raw(alias);
    return sql`EXISTS (SELECT 1 FROM project_repository mpr WHERE mpr.server_id = ${a}.server_id AND mpr.repo_id = ${a}.repo_id
      AND mpr.project_id IN ${this.myProjects(reader)})`;
  }

  /** The projects a repository (alias `sr`) belongs to, that this person can open, as JSON. */
  private projectsOf(reader: SecretReader, alias = "sr"): SQL {
    const a = sql.raw(alias);
    return sql`COALESCE((
      SELECT json_agg(json_build_object('id', pp.id, 'name', pp.name) ORDER BY pp.name)
        FROM project_repository ppr JOIN project pp ON pp.id = ppr.project_id
       WHERE ppr.server_id = ${a}.server_id AND ppr.repo_id = ${a}.repo_id AND ${visibleProjects(reader.access.projects, "pp")}), '[]'::json)`;
  }

  /** Whether this person leads a squad (or manages a tribe) of a project the repository belongs to. */
  private async leadsRepository(reader: SecretReader, repositoryId: string): Promise<boolean> {
    if (reader.viewer.role === "admin") return true;
    const me = reader.viewer.id;
    const rows = await this.deps.db.execute<Row<{ lead: boolean }>>(sql`
      SELECT EXISTS (
        SELECT 1 FROM secret_repository sr JOIN project_repository pr ON pr.server_id = sr.server_id AND pr.repo_id = sr.repo_id
         WHERE sr.id = ${repositoryId}::uuid AND pr.project_id IN (
           SELECT sp.project_id FROM ${SQUAD_PEOPLE} sm JOIN ${SQUAD_PROJECTS} sp ON sp.squad_id = sm.squad_id
            WHERE sm.user_id = ${me}::uuid AND sm.is_lead
           UNION
           SELECT gm.project_id FROM ${SQUAD_PEOPLE} sm JOIN squad_group sg ON sg.squad_id = sm.squad_id
             JOIN project_group_member gm ON gm.group_id = sg.group_id WHERE sm.user_id = ${me}::uuid AND sm.is_lead
           UNION
           SELECT mt.project_id FROM ${MANAGED_TRIBE_PROJECTS} mt WHERE mt.user_id = ${me}::uuid)
      ) AS lead`);
    return rowsOf(rows)[0]?.lead === true;
  }

  // ---- findings -----------------------------------------------------------------------------------

  /** The environments' branch lists, with the environments' names. */
  private async branchEnvironments(): Promise<BranchEnvironments> {
    const [config, envs] = await Promise.all([
      this.deps.scanning.config(),
      this.deps.db.execute<Row<{ id: string; name: string }>>(sql`SELECT id, name FROM environment ORDER BY lower(name)`),
    ]);
    const ofBranch = new Map<string, string[]>();
    const ofEnvironment = new Map<string, string[]>();
    for (const env of rowsOf(envs)) {
      const list = config.environmentBranches[env.id] ?? [];
      ofEnvironment.set(env.id, list);
      for (const b of list) ofBranch.set(b, [...(ofBranch.get(b) ?? []), env.name]);
    }
    return { ofBranch, ofEnvironment };
  }

  private findingFilters(reader: SecretReader, q: SecretFindingsQuery, envs: BranchEnvironments): SQL {
    const parts: SQL[] = [this.visibleRepo(reader)];
    // What the detection rules hide is only listed when asked for.
    if (q.status === "hidden") parts.push(sql`f.hidden_by IS NOT NULL`);
    else parts.push(sql`f.hidden_by IS NULL`);
    if (q.status === "closed") parts.push(sql`f.status <> 'open'`);
    else if (q.status !== "all" && q.status !== "hidden") parts.push(sql`f.status = ${q.status}`);
    if (q.rule) parts.push(sql`f.rule_id = ${q.rule}`);
    if (q.kind === "generic") parts.push(sql`f.rule_id LIKE 'generic%'`);
    if (q.kind === "known") parts.push(sql`f.rule_id NOT LIKE 'generic%'`);
    if (q.where === "current") parts.push(sql`f.in_current IS TRUE`);
    if (q.where === "history") parts.push(sql`f.in_current IS FALSE`);
    if (q.allowed === "yes") parts.push(sql`f.allowed_in_code`);
    if (q.allowed === "no") parts.push(sql`NOT f.allowed_in_code`);
    if (q.repository) parts.push(sql`sr.id = ${q.repository}::uuid`);
    if (q.branch) parts.push(sql`EXISTS (SELECT 1 FROM secret_finding_branch qb WHERE qb.finding_id = f.id AND qb.branch = ${q.branch})`);
    if (q.environmentId) {
      // Found on a branch the environment lists; an environment listing none matches nothing.
      const list = JSON.stringify(envs.ofEnvironment.get(q.environmentId) ?? []);
      parts.push(sql`EXISTS (SELECT 1 FROM secret_finding_branch eb WHERE eb.finding_id = f.id
        AND eb.branch IN (SELECT json_array_elements_text(${list}::json)))`);
    }
    if (q.project) {
      parts.push(sql`EXISTS (SELECT 1 FROM project_repository fpr WHERE fpr.server_id = sr.server_id AND fpr.repo_id = sr.repo_id AND fpr.project_id = ${q.project}::uuid)`);
    }
    if (q.mine === "1") parts.push(this.mineRepo(reader));
    if (q.q) {
      const like = `%${q.q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
      parts.push(sql`(f.file ILIKE ${like} OR f.rule_id ILIKE ${like} OR sr.path ILIKE ${like} OR f.author_name ILIKE ${like}
        OR f.author_email ILIKE ${like} OR f.commit ILIKE ${like}
        OR EXISTS (SELECT 1 FROM project_repository qpr JOIN project qp ON qp.id = qpr.project_id
                    WHERE qpr.server_id = sr.server_id AND qpr.repo_id = sr.repo_id AND qp.name ILIKE ${like}))`);
    }
    return sql.join(parts, sql` AND `);
  }

  private toRow(r: FindingDbRow, envs: BranchEnvironments): SecretFindingRow {
    const ref = r.commit ?? r.default_branch ?? "HEAD";
    return {
      id: r.id,
      ruleId: r.rule_id,
      kind: secretKind(r.rule_id),
      status: r.status,
      repository: { id: r.repository_id, serverName: r.server_name, path: r.path, webUrl: r.web_url, defaultBranch: r.default_branch },
      projects: r.projects ?? [],
      file: r.file,
      startLine: r.start_line,
      endLine: r.end_line,
      startColumn: r.start_column,
      endColumn: r.end_column,
      commit: r.commit,
      committedAt: iso(r.committed_at),
      authorName: r.author_name,
      authorEmail: r.author_email,
      hint: r.hint,
      inCurrent: r.in_current,
      branches: (r.branches ?? []).map((b) => ({ ...b, environments: envs.ofBranch.get(b.name) ?? [] })),
      allowedInCode: r.allowed_in_code,
      allowedHow: r.allowed_in_code ? (r.allowed_how ?? "comment") : null,
      hiddenBy: r.hidden_by,
      firstSeenAt: iso(r.first_seen_at) ?? "",
      lineUrl: lineUrl(r.web_url, ref, r.file, r.start_line, r.end_line),
    };
  }

  private findingColumns(reader: SecretReader): SQL {
    return sql`f.id, f.rule_id, f.status, f.file, f.start_line, f.end_line, f.start_column, f.end_column, f.commit, f.committed_at,
      f.author_name, f.author_email, f.hint, f.in_current, f.allowed_in_code, f.allowed_how, f.hidden_by, f.first_seen_at,
      sr.id AS repository_id, sr.path,
      sr.web_url, sr.default_branch, rs.name AS server_name, ${this.projectsOf(reader)} AS projects,
      (SELECT json_agg(json_build_object('name', fb.branch, 'inCurrent', fb.in_current, 'stale', NOT COALESCE(rb.scanned, FALSE))
                       ORDER BY (fb.branch = sr.default_branch) DESC, fb.branch)
         FROM secret_finding_branch fb
         LEFT JOIN secret_repository_branch rb ON rb.repository_id = f.repository_id AND rb.branch = fb.branch
        WHERE fb.finding_id = f.id) AS branches`;
  }

  async findings(reader: SecretReader, q: SecretFindingsQuery): Promise<SecretFindingsPage> {
    const envs = await this.branchEnvironments();
    const where = this.findingFilters(reader, q, envs);
    const offset = (q.page - 1) * q.pageSize;
    const [rows, rules, branches] = await Promise.all([
      this.deps.db.execute<FindingDbRow>(sql`
        SELECT ${this.findingColumns(reader)}, count(*) OVER ()::int AS total
          FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id JOIN repository_server rs ON rs.id = sr.server_id
         WHERE ${where}
         ORDER BY (f.status = 'open') DESC, f.in_current IS TRUE DESC, f.committed_at DESC NULLS LAST, f.id
         LIMIT ${q.pageSize} OFFSET ${offset}`),
      this.deps.db.execute<Row<{ rule_id: string }>>(sql`
        SELECT DISTINCT f.rule_id FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id
         WHERE ${this.visibleRepo(reader)} ORDER BY f.rule_id`),
      this.deps.db.execute<Row<{ branch: string }>>(sql`
        SELECT DISTINCT fb.branch FROM secret_finding_branch fb JOIN secret_finding f ON f.id = fb.finding_id
          JOIN secret_repository sr ON sr.id = f.repository_id
         WHERE ${this.visibleRepo(reader)} ORDER BY fb.branch`),
    ]);
    const list = rowsOf(rows);
    let total = list[0]?.total ?? 0;
    if (list.length === 0 && q.page > 1) {
      const c = await this.deps.db.execute<Row<{ n: number }>>(sql`
        SELECT count(*)::int AS n FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id WHERE ${where}`);
      total = rowsOf(c)[0]?.n ?? 0;
    }
    return {
      items: list.map((r) => this.toRow(r, envs)),
      total,
      page: q.page,
      pageSize: q.pageSize,
      totalPages: Math.max(1, Math.ceil(total / q.pageSize)),
      rules: rowsOf(rules).map((r) => r.rule_id),
      branches: rowsOf(branches).map((r) => r.branch),
    };
  }

  async finding(reader: SecretReader, id: string): Promise<SecretFindingDetail> {
    const rows = await this.deps.db.execute<
      FindingDbRow &
        Row<{
          description: string;
          commit_message: string | null;
          committer_name: string | null;
          committer_email: string | null;
          allowed_commit: string | null;
          allowed_author_name: string | null;
          allowed_at: string | Date | null;
          allowed_message: string | null;
          status_reason: string | null;
          status_by_email: string | null;
          status_at: string | Date | null;
          secret_hash: string;
          status_everywhere: boolean;
          ignore_files: string | null;
          has_account: boolean;
        }>
    >(sql`
      SELECT ${this.findingColumns(reader)}, f.description, f.commit_message, f.committer_name, f.committer_email, f.allowed_commit,
             f.allowed_author_name, f.allowed_at, f.allowed_message, f.status_reason, f.status_by_email, f.status_at, f.secret_hash,
             f.status_everywhere, sr.ignore_files,
             EXISTS (SELECT 1 FROM "user" u WHERE f.author_email IS NOT NULL AND lower(u.email) = lower(f.author_email)) AS has_account
        FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id JOIN repository_server rs ON rs.id = sr.server_id
       WHERE f.id = ${id}::uuid AND ${this.visibleRepo(reader)}`);
    const r = rowsOf(rows)[0];
    if (!r) throw new NotFoundError("Finding");
    const elsewhere = await this.deps.db.execute<Row<{ id: string; path: string; file: string; web_url: string }>>(sql`
      SELECT f.id, sr.path, f.file, sr.web_url
        FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id
       WHERE f.secret_hash = ${r.secret_hash} AND f.id <> ${id}::uuid AND ${this.visibleRepo(reader)}
       ORDER BY sr.path, f.file LIMIT 50`);
    const base = this.toRow(r, await this.branchEnvironments());
    // The current code's link opens the first branch that still has it (the default one first).
    const currentBranch = base.branches.find((b) => b.inCurrent && !b.stale)?.name ?? r.default_branch ?? "HEAD";
    const commitUrl = (sha: string | null) => (sha ? `${r.web_url}/-/commit/${sha}` : null);
    return {
      ...base,
      description: r.description,
      commitMessage: r.commit_message,
      commitUrl: commitUrl(r.commit),
      currentUrl: r.in_current ? lineUrl(r.web_url, currentBranch, r.file, r.start_line, r.end_line).replace(/#L.*$/, "") : null,
      committerName: r.committer_name,
      committerEmail: r.committer_email,
      authorHasAccount: r.has_account,
      allowed: r.allowed_in_code
        ? { commit: r.allowed_commit, authorName: r.allowed_author_name, at: iso(r.allowed_at), message: r.allowed_message, commitUrl: commitUrl(r.allowed_commit) }
        : null,
      elsewhere: rowsOf(elsewhere).map((e) => ({ findingId: e.id, repositoryPath: e.path, file: e.file, webUrl: e.web_url })),
      decision:
        r.status === "open" && !r.status_at
          ? null
          : { status: r.status, reason: r.status_reason, by: r.status_by_email, at: iso(r.status_at), everywhere: r.status_everywhere },
      repositoryIgnoreFiles: splitList(r.ignore_files),
      canDecide: await this.leadsRepository(reader, r.repository_id),
      canDecideEverywhere: reader.viewer.role === "admin",
      canScan: reader.viewer.role === "admin",
    };
  }

  /** Marks a finding Revoked, False positive or Test data (with a reason), or opens it again. */
  async decide(reader: SecretReader, id: string, decision: SecretDecision, actor: Actor): Promise<SecretFindingDetail> {
    const before = await this.finding(reader, id);
    if (!before.canDecide) {
      throw new ForbiddenError("Only administrators and the leads of this project's squads can decide on a finding.");
    }
    if (decision.everywhere && !before.canDecideEverywhere) {
      throw new ForbiddenError("Only administrators can decide for every repository with this value.");
    }
    let others = 0;
    if (!decision.everywhere) {
      await this.deps.db.execute(sql`
        UPDATE secret_finding SET status = ${decision.status}, status_reason = ${decision.reason || null},
               status_by_user_id = ${actor.id}::uuid, status_by_email = ${actor.email}, status_at = now(), status_everywhere = FALSE
         WHERE id = ${id}::uuid`);
    } else {
      // Every copy of the value, in every repository; later copies follow (see applyEverywhereDecisions).
      // Reopening everywhere reopens the copies that were decided everywhere and stops the copying.
      const scope =
        decision.status === "open"
          ? sql`f.secret_hash = (SELECT secret_hash FROM secret_finding WHERE id = ${id}::uuid) AND (f.status_everywhere OR f.id = ${id}::uuid)`
          : sql`f.secret_hash = (SELECT secret_hash FROM secret_finding WHERE id = ${id}::uuid)`;
      const updated = await this.deps.db.execute<Row<{ id: string }>>(sql`
        UPDATE secret_finding f SET status = ${decision.status}, status_reason = ${decision.reason || null},
               status_by_user_id = ${actor.id}::uuid, status_by_email = ${actor.email}, status_at = now(),
               status_everywhere = ${decision.status !== "open"}
         WHERE ${scope}
        RETURNING f.id`);
      others = rowsOf(updated).filter((u) => u.id !== id).length;
    }
    await this.deps.audit.record({
      actor,
      action: "secret_finding.decision",
      targetType: "secret_finding",
      targetId: id,
      metadata: {
        rule: before.ruleId,
        repository: before.repository.path,
        file: before.file,
        line: before.startLine,
        status: { from: before.status, to: decision.status },
        reason: decision.reason || null,
        ...(decision.everywhere ? { everywhere: true, otherCopies: others } : {}),
      },
    });
    return this.finding(reader, id);
  }

  // ---- overview -----------------------------------------------------------------------------------

  async overview(reader: SecretReader, mine: boolean): Promise<SecretsOverview> {
    const scope = mine ? sql`${this.visibleRepo(reader)} AND ${this.mineRepo(reader)}` : this.visibleRepo(reader);
    const [totals, projects, months, last30, coverage, lastScan] = await Promise.all([
      this.deps.db.execute<Row<{ open: number; in_current: number; known: number; generic: number; allowed: number; repositories: number; hidden: number }>>(sql`
        SELECT count(*) FILTER (WHERE f.hidden_by IS NULL)::int AS open,
               count(*) FILTER (WHERE f.hidden_by IS NULL AND f.in_current IS TRUE)::int AS in_current,
               count(*) FILTER (WHERE f.hidden_by IS NULL AND f.rule_id NOT LIKE 'generic%')::int AS known,
               count(*) FILTER (WHERE f.hidden_by IS NULL AND f.rule_id LIKE 'generic%')::int AS generic,
               count(*) FILTER (WHERE f.hidden_by IS NULL AND f.allowed_in_code)::int AS allowed,
               count(DISTINCT sr.id) FILTER (WHERE f.hidden_by IS NULL)::int AS repositories,
               count(*) FILTER (WHERE f.hidden_by IS NOT NULL)::int AS hidden
          FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id
         WHERE f.status = 'open' AND ${scope}`),
      this.deps.db.execute<Row<{ n: number }>>(sql`
        SELECT count(DISTINCT p.id)::int AS n
          FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id
          JOIN project_repository pr ON pr.server_id = sr.server_id AND pr.repo_id = sr.repo_id JOIN project p ON p.id = pr.project_id
         WHERE f.status = 'open' AND f.hidden_by IS NULL AND ${scope} AND ${visibleProjects(reader.access.projects, "p")}
           ${mine ? sql`AND p.id IN ${this.myProjects(reader)}` : sql``}`),
      this.deps.db.execute<Row<{ month: string; found: number; closed: number }>>(sql`
        WITH m AS (SELECT to_char(d, 'YYYY-MM') AS month FROM generate_series(date_trunc('month', now()) - interval '5 months', date_trunc('month', now()), interval '1 month') d)
        SELECT m.month,
               (SELECT count(*)::int FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id
                 WHERE to_char(f.first_seen_at, 'YYYY-MM') = m.month AND f.hidden_by IS NULL AND ${scope}) AS found,
               (SELECT count(*)::int FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id
                 WHERE f.status <> 'open' AND to_char(f.status_at, 'YYYY-MM') = m.month AND f.hidden_by IS NULL AND ${scope}) AS closed
          FROM m ORDER BY m.month`),
      this.deps.db.execute<Row<{ found: number; closed: number }>>(sql`
        SELECT count(*) FILTER (WHERE f.first_seen_at > now() - interval '30 days')::int AS found,
               count(*) FILTER (WHERE f.status <> 'open' AND f.status_at > now() - interval '30 days')::int AS closed
          FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id WHERE f.hidden_by IS NULL AND ${scope}`),
      this.deps.scanning.coverage(scope),
      this.deps.db.execute<Row<{ at: string | Date | null }>>(sql`SELECT max(sr.last_scan_at) AS at FROM secret_repository sr WHERE ${scope}`),
    ]);
    const t = rowsOf(totals)[0];
    const l = rowsOf(last30)[0];
    return {
      totals: {
        open: t?.open ?? 0,
        inCurrent: t?.in_current ?? 0,
        known: t?.known ?? 0,
        generic: t?.generic ?? 0,
        allowed: t?.allowed ?? 0,
        repositories: t?.repositories ?? 0,
        projects: rowsOf(projects)[0]?.n ?? 0,
        hidden: t?.hidden ?? 0,
      },
      months: rowsOf(months).map((m) => ({ month: m.month, found: m.found, closed: m.closed })),
      last30: { found: l?.found ?? 0, closed: l?.closed ?? 0 },
      coverage,
      lastScanAt: iso(rowsOf(lastScan)[0]?.at ?? null),
    };
  }

  // ---- trends -------------------------------------------------------------------------------------

  /**
   * New, closed and open findings by month, in all and by squad and tribe. Built from when each
   * finding was first seen and when its latest decision was made (a finding closed and opened
   * again counts as open all along). Findings hidden by detection rules are left out, and squads
   * and tribes are the ones the projects have now.
   */
  async trends(reader: SecretReader, q: SecretTrendsQuery): Promise<SecretTrends> {
    const scope = this.visibleRepo(reader);
    const before = Number(q.months) - 1;
    const [events, repos] = await Promise.all([
      this.deps.db.execute<Row<{ id: string; month: string; found: number; first_scan: number; closed: number }>>(sql`
        WITH period AS (SELECT date_trunc('month', now()) - make_interval(months => ${before}::int) AS start),
        first_scan AS (SELECT repository_id, min(finished_at) AS at FROM secret_scan_run WHERE status = 'done' GROUP BY repository_id),
        f AS (
          SELECT f.repository_id, f.first_seen_at, COALESCE(f.first_seen_at <= s.at, FALSE) AS at_first_scan,
                 CASE WHEN f.status <> 'open' THEN COALESCE(f.status_at, f.first_seen_at) END AS closed_at
            FROM secret_finding f JOIN secret_repository sr ON sr.id = f.repository_id
            LEFT JOIN first_scan s ON s.repository_id = f.repository_id
           WHERE f.hidden_by IS NULL AND ${scope}),
        e AS (
          SELECT repository_id, first_seen_at AS at, NOT at_first_scan AS is_found, at_first_scan AS is_first, FALSE AS is_closed FROM f
          UNION ALL
          SELECT repository_id, closed_at, FALSE, FALSE, TRUE FROM f WHERE closed_at IS NOT NULL)
        SELECT e.repository_id AS id, CASE WHEN e.at < p.start THEN '' ELSE to_char(e.at, 'YYYY-MM') END AS month,
               count(*) FILTER (WHERE is_found)::int AS found, count(*) FILTER (WHERE is_first)::int AS first_scan,
               count(*) FILTER (WHERE is_closed)::int AS closed
          FROM e CROSS JOIN period p GROUP BY 1, 2`),
      this.deps.db.execute<Row<{ id: string; month: string; projects: TrendRepository["projects"] }>>(sql`
        SELECT sr.id, to_char(now(), 'YYYY-MM') AS month, COALESCE((
                 SELECT json_agg(json_build_object(
                          'squads', ARRAY(SELECT s.name FROM squad_project sp JOIN squad s ON s.id = sp.squad_id WHERE sp.project_id = p.id),
                          'tribes', ARRAY(SELECT t.name FROM tribe_project tp JOIN tribe t ON t.id = tp.tribe_id WHERE tp.project_id = p.id)))
                   FROM project_repository pr JOIN project p ON p.id = pr.project_id
                  WHERE pr.server_id = sr.server_id AND pr.repo_id = sr.repo_id AND ${visibleProjects(reader.access.projects, "p")}), '[]'::json) AS projects
          FROM secret_repository sr WHERE ${scope}`),
    ]);
    const all = new Map<string, TrendRepository>(rowsOf(repos).map((r) => [r.id, { id: r.id, projects: r.projects, months: new Map() }]));
    for (const e of rowsOf(events)) all.get(e.id)?.months.set(e.month, { found: e.found, firstScan: e.first_scan, closed: e.closed });
    const list = [...all.values()];
    const months = trendMonths(rowsOf(repos)[0]?.month ?? new Date().toISOString().slice(0, 7), Number(q.months));
    const ids = JSON.stringify(filterRepositories(list, q).map((r) => r.id));
    const median = await this.deps.db.execute<Row<{ days: number | null }>>(sql`
      SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY greatest(0, extract(epoch FROM f.status_at - f.first_seen_at)) / 86400)::float8 AS days
        FROM secret_finding f
       WHERE f.status <> 'open' AND f.hidden_by IS NULL
         AND f.status_at >= date_trunc('month', now()) - make_interval(months => ${before}::int)
         AND f.repository_id IN (SELECT x::uuid FROM json_array_elements_text(${ids}::json) AS t(x))`);
    const days = rowsOf(median)[0]?.days ?? null;
    return { ...buildTrends(list, months, q), medianDaysToClose: days === null ? null : Math.max(1, Math.ceil(days)) };
  }

  // ---- projects -----------------------------------------------------------------------------------

  async projects(reader: SecretReader, q: SecretListQuery): Promise<SecretProjectsPage> {
    const filters: SQL[] = [visibleProjects(reader.access.projects, "p")];
    if (q.mine === "1") filters.push(sql`p.id IN ${this.myProjects(reader)}`);
    if (q.q) filters.push(sql`p.name ILIKE ${`%${q.q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`}`);
    const rows = await this.deps.db.execute<
      Row<{
        id: string;
        name: string;
        repos: { path: string; webUrl: string }[];
        squads: string[] | null;
        tribes: string[] | null;
        last_scan_at: string | Date | null;
        failed: boolean;
        too_large: boolean;
        waiting: boolean;
        running: boolean;
        problem: string | null;
        open: number;
        in_current: number;
        known: number;
        generic: number;
        allowed: number;
        closed: number;
        total: number;
      }>
    >(sql`
      SELECT p.id, p.name, x.repos,
             COALESCE((SELECT array_agg(s.name ORDER BY lower(s.name)) FROM squad_project sp JOIN squad s ON s.id = sp.squad_id
                        WHERE sp.project_id = p.id), ARRAY[]::text[]) AS squads,
             COALESCE((SELECT array_agg(t.name ORDER BY lower(t.name)) FROM tribe_project tp JOIN tribe t ON t.id = tp.tribe_id
                        WHERE tp.project_id = p.id), ARRAY[]::text[]) AS tribes,
             x.last_scan_at, x.failed, x.too_large, x.waiting, x.running, x.problem,
             c.open, c.in_current, c.known, c.generic, c.allowed, c.closed, count(*) OVER ()::int AS total
        FROM project p
        JOIN LATERAL (
          SELECT json_agg(json_build_object('path', sr.path, 'webUrl', sr.web_url) ORDER BY sr.path) AS repos,
                 array_agg(sr.id) AS repo_ids,
                 max(sr.last_scan_at) AS last_scan_at,
                 bool_or(sr.last_status = 'failed') AS failed,
                 bool_or(sr.last_status = 'too_large') AS too_large,
                 bool_or(sr.last_status IS NULL) AS waiting,
                 bool_or(EXISTS (SELECT 1 FROM secret_scan_run r WHERE r.repository_id = sr.id AND r.status = 'running')) AS running,
                 max(sr.last_error) FILTER (WHERE sr.last_status IN ('failed', 'too_large')) AS problem
            FROM project_repository l JOIN secret_repository sr ON sr.server_id = l.server_id AND sr.repo_id = l.repo_id
           WHERE l.project_id = p.id
          HAVING count(*) > 0
        ) x ON TRUE
        JOIN LATERAL (
          SELECT count(*) FILTER (WHERE f.status = 'open')::int AS open,
                 count(*) FILTER (WHERE f.status = 'open' AND f.in_current IS TRUE)::int AS in_current,
                 count(*) FILTER (WHERE f.status = 'open' AND f.rule_id NOT LIKE 'generic%')::int AS known,
                 count(*) FILTER (WHERE f.status = 'open' AND f.rule_id LIKE 'generic%')::int AS generic,
                 count(*) FILTER (WHERE f.status = 'open' AND f.allowed_in_code)::int AS allowed,
                 count(*) FILTER (WHERE f.status <> 'open')::int AS closed
            FROM secret_finding f WHERE f.repository_id = ANY(x.repo_ids) AND f.hidden_by IS NULL
        ) c ON TRUE
       WHERE ${sql.join(filters, sql` AND `)}
       ORDER BY c.in_current DESC, c.open DESC, (x.failed OR x.too_large OR x.waiting) DESC, p.name
       LIMIT ${q.pageSize} OFFSET ${(q.page - 1) * q.pageSize}`);
    const list = rowsOf(rows);
    const total = list[0]?.total ?? 0;
    return {
      items: list.map(
        (r): SecretProjectRow => ({
          id: r.id,
          name: r.name,
          repositories: r.repos ?? [],
          squads: r.squads ?? [],
          tribes: r.tribes ?? [],
          open: r.open,
          inCurrent: r.in_current,
          known: r.known,
          generic: r.generic,
          allowed: r.allowed,
          closed: r.closed,
          lastScanAt: iso(r.last_scan_at),
          scanState: worstState(r),
          scanProblem: r.problem,
        }),
      ),
      total,
      page: q.page,
      pageSize: q.pageSize,
      totalPages: Math.max(1, Math.ceil(total / q.pageSize)),
    };
  }

  async project(reader: SecretReader, projectId: string): Promise<SecretProjectDetail> {
    const rows = await this.deps.db.execute<Row<{ id: string; name: string }>>(sql`
      SELECT p.id, p.name FROM project p WHERE p.id = ${projectId}::uuid AND ${visibleProjects(reader.access.projects, "p")}`);
    const p = rowsOf(rows)[0];
    if (!p) throw new NotFoundError("Project");
    const repos = await this.repositoryRows(reader, sql`EXISTS (SELECT 1 FROM project_repository l WHERE l.project_id = ${projectId}::uuid
      AND l.server_id = sr.server_id AND l.repo_id = sr.repo_id)`, 100, 0);
    return { project: { id: p.id, name: p.name }, repositories: repos.rows, canScan: reader.viewer.role === "admin" };
  }

  // ---- repositories -------------------------------------------------------------------------------

  async repositories(reader: SecretReader, q: SecretListQuery): Promise<SecretRepositoriesPage> {
    const scopeAll = (await this.deps.scanning.config()).scope === "all";
    const filters: SQL[] = [sql`(sr.in_scope OR EXISTS (SELECT 1 FROM secret_finding f WHERE f.repository_id = sr.id))`];
    if (q.mine === "1") filters.push(this.mineRepo(reader));
    if (q.unlinked === "1") {
      // Only while every repository is in scope: otherwise a repository without a project is not scanned.
      if (!scopeAll) return { items: [], total: 0, page: q.page, pageSize: q.pageSize, totalPages: 1, scopeAll };
      filters.push(sql`NOT EXISTS (SELECT 1 FROM project_repository l WHERE l.server_id = sr.server_id AND l.repo_id = sr.repo_id)`);
    }
    if (q.q) filters.push(sql`sr.path ILIKE ${`%${q.q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`}`);
    const page = await this.repositoryRows(reader, sql.join(filters, sql` AND `), q.pageSize, (q.page - 1) * q.pageSize);
    return { items: page.rows, total: page.total, page: q.page, pageSize: q.pageSize, totalPages: Math.max(1, Math.ceil(page.total / q.pageSize)), scopeAll };
  }

  private async repositoryRows(reader: SecretReader, where: SQL, limit: number, offset: number): Promise<{ rows: SecretRepositoryRow[]; total: number }> {
    const rows = await this.deps.db.execute<
      Row<{
        id: string;
        server_name: string;
        path: string;
        web_url: string;
        default_branch: string | null;
        projects: { id: string; name: string }[];
        open: number;
        closed: number;
        last_scan_at: string | Date | null;
        last_status: string | null;
        last_error: string | null;
        last_commit: string | null;
        ignore_files: string | null;
        running: boolean;
        in_scope: boolean;
        branches: { name: string; lastScanAt: string | null }[] | null;
        total: number;
      }>
    >(sql`
      SELECT sr.id, rs.name AS server_name, sr.path, sr.web_url, sr.default_branch, ${this.projectsOf(reader)} AS projects,
             (SELECT count(*)::int FROM secret_finding f WHERE f.repository_id = sr.id AND f.status = 'open' AND f.hidden_by IS NULL) AS open,
             (SELECT count(*)::int FROM secret_finding f WHERE f.repository_id = sr.id AND f.status <> 'open' AND f.hidden_by IS NULL) AS closed,
             sr.last_scan_at, sr.last_status, sr.last_error, sr.last_commit, sr.in_scope, sr.ignore_files,
             EXISTS (SELECT 1 FROM secret_scan_run r WHERE r.repository_id = sr.id AND r.status = 'running') AS running,
             (SELECT json_agg(json_build_object('name', rb.branch, 'lastScanAt', rb.last_scan_at)
                              ORDER BY (rb.branch = sr.default_branch) DESC, rb.branch)
                FROM secret_repository_branch rb WHERE rb.repository_id = sr.id AND rb.scanned) AS branches,
             count(*) OVER ()::int AS total
        FROM secret_repository sr JOIN repository_server rs ON rs.id = sr.server_id
       WHERE ${this.visibleRepo(reader)} AND ${where}
       ORDER BY open DESC, (sr.last_status IS DISTINCT FROM 'ok') DESC, sr.path
       LIMIT ${limit} OFFSET ${offset}`);
    const list = rowsOf(rows);
    return {
      rows: list.map((r) => ({
        id: r.id,
        serverName: r.server_name,
        path: r.path,
        webUrl: r.web_url,
        defaultBranch: r.default_branch,
        projects: r.projects ?? [],
        open: r.open,
        closed: r.closed,
        lastScanAt: iso(r.last_scan_at),
        scanState: r.running ? "running" : stateOf(r.last_status),
        scanProblem: !r.in_scope ? "No longer in scope: not scanned, findings kept." : r.last_error,
        lastCommit: r.last_commit,
        branches: (r.branches ?? []).map((b) => ({ name: b.name, lastScanAt: iso(b.lastScanAt) })),
        ignoreFiles: splitList(r.ignore_files),
      })),
      total: list[0]?.total ?? 0,
    };
  }

  // ---- scans ----------------------------------------------------------------------------------------

  /** "Scan now" for a repository this person can see. */
  async scanRepository(reader: SecretReader, repositoryId: string, actor: Actor): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ id: string; path: string }>>(sql`
      SELECT sr.id, sr.path FROM secret_repository sr WHERE sr.id = ${repositoryId}::uuid AND ${this.visibleRepo(reader)}`);
    const r = rowsOf(rows)[0];
    if (!r) throw new NotFoundError("Repository");
    const n = await this.deps.scanning.enqueue([r.id], "manual", actor);
    await this.deps.audit.record({ actor, action: "secret_scan.request", targetType: "secret_repository", targetId: r.id, metadata: { repository: r.path } });
    return n;
  }

  /** "Scan now" for every repository of a project. */
  async scanProject(reader: SecretReader, projectId: string, actor: Actor): Promise<number> {
    await this.deps.scanning.syncScope(await this.deps.scanning.config(), false);
    const detail = await this.project(reader, projectId);
    const ids = detail.repositories.map((r) => r.id);
    const n = await this.deps.scanning.enqueue(ids, "manual", actor);
    await this.deps.audit.record({ actor, action: "secret_scan.request", targetType: "project", targetId: projectId, metadata: { project: detail.project.name, repositories: n } });
    return n;
  }
}

function splitList(v: string | null): string[] {
  return v ? v.split(",").map((s) => s.trim()).filter(Boolean) : [];
}

function stateOf(status: string | null): SecretScanState {
  if (status === "failed") return "failed";
  if (status === "too_large") return "too_large";
  if (status === null) return "waiting";
  return "ok";
}

function worstState(r: { failed: boolean; too_large: boolean; waiting: boolean; running: boolean }): SecretScanState {
  if (r.failed) return "failed";
  if (r.too_large) return "too_large";
  if (r.running) return "running";
  if (r.waiting) return "waiting";
  return "ok";
}
