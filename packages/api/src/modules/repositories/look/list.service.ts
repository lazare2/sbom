import { sql, type SQL } from "drizzle-orm";
import {
  findCycle,
  supportOf,
  SUPPORT_CYCLES,
  TOKEN_NOTICE_DAYS,
  type BaseImage,
  type CheckingProject,
  type LinkProbableResult,
  type Paginated,
  type PhpVersion,
  type ProbableProject,
  type ProjectDockerfiles,
  type RepositoryDetails,
  type RepositoryDiagnosis,
  type RepositoryGone,
  type RepositoryLanguage,
  type RepositoryListQuery,
  type RepositoryListRow,
  type RepositoryLookState,
  type RepositoryLookStatus,
  type RepositoryCheckedState,
  type RepositoryPackagesReport,
  type RepositoryTiles,
  type RepositoryTokenNotice,
} from "@sbom/shared";
import type { Database } from "../../../db/client.js";
import { NotFoundError } from "../../../lib/errors.js";
import { rowsOf, type Row } from "../../../lib/rows.js";
import type { Actor } from "../../admin/audit.service.js";
import type { SettingsService } from "../../settings/settings.service.js";
import { pathOnServer, repositoryAddress } from "../../source/address.js";
import type { RepositoryCheckService } from "../check.service.js";
import { GitlabError } from "../gitlab-client.js";
import type { RepositoryLinksService } from "../links.service.js";
import type { RepositoryServersService } from "../repositories.service.js";
import { packagesFilter, type RepositoryPackagesService } from "../packages/packages.service.js";
import type { LookRounds } from "./round.service.js";
import { isChosen, isIncluded, isLinked, type LookSettings } from "./settings.js";

interface ListRow {
  server_id: string;
  server_name: string;
  repo_id: number | string;
  path: string;
  web_url: string;
  activity_at: Date | string | null;
  listed: boolean;
  gone: RepositoryGone | null;
  checked: RepositoryCheckedState;
  probably: ProbableProject[] | null;
  projects: Array<Omit<CheckingProject, "lastBuildAt"> & { lastBuildAt: string | null; recent: boolean }> | null;
  state: RepositoryLookState | null;
  reasons: string[] | null;
  languages: RepositoryLanguage[] | null;
  dockerfile_count: number | null;
  php_asked: string[] | null;
  images: Array<{ path: string; image: string | null; state: BaseImage["state"]; ships: boolean; product: string | null; version: string | null }> | null;
  looked_at: Date | string | null;
  branch: string | null;
  commit_sha: string | null;
  gitlab_languages: RepositoryDetails["gitlabLanguages"];
  skipped_folders: string[] | null;
  last_error: string | null;
  total: number | string;
}

const iso = (v: Date | string | null): string | null => (v ? new Date(v).toISOString() : null);

/** What each reason means, for the popup. */
const REASONS: Record<string, string> = {
  requests: "It is too large to look through whole: the limit of requests for one repository was reached, so a Dockerfile may still be in a folder that was not looked at.",
  dockerfiles: "It has more than 10 Dockerfiles. The 10 nearest the top were read.",
  composers: "It has more than 5 composer.json files. The 5 nearest the top were read.",
  files: "A Dockerfile or composer.json could not be understood, or is too large.",
};
const STATES: Partial<Record<RepositoryLookState, string>> = {
  empty: "It has no commits yet.",
  no_branch: "It has no default branch.",
  code_off: "The code is switched off for this repository in GitLab.",
  no_access: "GitLab does not let the token read the code. The token needs the Reporter role here.",
};

/** The list of repositories and who checks them. For administrators, but for `ofProject`. */
export class RepositoryListService {
  constructor(
    private readonly deps: {
      db: Database;
      servers: RepositoryServersService;
      links: RepositoryLinksService;
      check: RepositoryCheckService;
      settings: LookSettings;
      rounds: LookRounds;
      packages: RepositoryPackagesService;
      platform: SettingsService;
    },
  ) {}

  // ---- the parts of every query ------------------------------------------------------------------

  /** Whether a missing link can be told from a missing check, and since when. */
  private async linksKnown(): Promise<RepositoryLookStatus["links"] & { since: string | null }> {
    const check = await this.deps.check.status();
    if (!check.settings.enabled || !check.settings.lookForSuggestions) return { known: false, why: "off", detail: null, since: null };
    let last = await this.deps.links.lastLook();
    // From before the look was remembered by itself: the scheduled check says how its own ended.
    if (!last && check.lastRun?.finishedAt && check.lastRun.suggested !== null) {
      last = { startedAt: check.lastRun.startedAt, error: check.lastRun.errors.find((e) => e.server === "Suggestions")?.message ?? null };
    }
    if (!last) return { known: false, why: "never", detail: check.nextRunAt, since: null };
    if (last.error) return { known: false, why: "failed", detail: last.error, since: null };
    return { known: true, why: null, detail: null, since: last.startedAt };
  }

  /** Repositories current builds name, as (server, path, project): what pipelines sent, on a connected server only. */
  private async named(): Promise<string> {
    const servers = await this.deps.servers.rows();
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ project_id: string; repository_url: string }>>(sql`
        SELECT DISTINCT a.project_id, s.repository_url FROM project_instance a JOIN scan s ON s.id = a.latest_scan_id
         WHERE a.status <> 'inactive' AND s.repository_url IS NOT NULL`),
    );
    const found: Array<{ server: string; path: string; project: string }> = [];
    for (const r of rows) {
      const address = repositoryAddress(r.repository_url);
      if (!address) continue;
      for (const server of servers) {
        const path = pathOnServer(address, server.url);
        if (path) found.push({ server: server.id, path: path.toLowerCase(), project: r.project_id });
      }
    }
    return JSON.stringify(found);
  }

  /**
   * `repo`: every repository to show. In the settings' choice now, or looked at before and gone since.
   * `rated`: the same with who checks it. A link is never guessed: "probably" names its reason.
   */
  async rated(): Promise<SQL> {
    const settings = await this.deps.settings.get();
    const links = await this.linksKnown();
    const listed = sql`l0`;
    const included = isIncluded(settings, listed);
    const current = (project: SQL) => sql`EXISTS (SELECT 1 FROM project_instance a WHERE a.project_id = ${project} AND a.status <> 'inactive' AND a.latest_scan_id IS NOT NULL)`;
    return sql`
      WITH named AS (SELECT x.server, x.path, x.project FROM json_to_recordset(${await this.named()}::json) AS x(server uuid, path text, project uuid)),
      repo AS (
        SELECT l0.server_id, l0.repo_id, l0.path, l0.web_url, l0.last_activity_at AS activity_at, l0.first_listed_at, true AS listed, NULL::text AS gone
          FROM repository_list l0 WHERE ${included}
        UNION ALL
        SELECT k.server_id, k.repo_id, k.path, k.web_url, k.activity_at, NULL, false,
               CASE WHEN k.gone IS NOT NULL THEN k.gone
                    WHEN EXISTS (SELECT 1 FROM repository_list o WHERE o.server_id = k.server_id AND o.repo_id = k.repo_id) THEN 'outside' END
          FROM repository_look k
         WHERE NOT EXISTS (SELECT 1 FROM repository_list l0 WHERE l0.server_id = k.server_id AND l0.repo_id = k.repo_id AND ${included})),
      probable AS (
        SELECT rs.server_id, rs.repo_id, rs.project_id, rs.reason, rs.match FROM repository_link_suggestion rs WHERE rs.dismissed_at IS NULL AND ${current(sql`rs.project_id`)}
        UNION
        SELECT r.server_id, r.repo_id, n.project, 'ci', NULL FROM repo r JOIN named n ON n.server = r.server_id AND n.path = lower(r.path)
         WHERE NOT EXISTS (SELECT 1 FROM repository_link_suggestion rs WHERE rs.project_id = n.project AND rs.server_id = r.server_id AND rs.repo_id = r.repo_id)
           AND NOT EXISTS (SELECT 1 FROM project_repository pr WHERE pr.project_id = n.project AND pr.server_id = r.server_id AND pr.repo_id = r.repo_id)),
      rated AS (
        SELECT r.*, CASE
          WHEN EXISTS (SELECT 1 FROM project_repository pr WHERE pr.server_id = r.server_id AND pr.repo_id = r.repo_id AND ${current(sql`pr.project_id`)}) THEN 'checked'
          WHEN ${isLinked(sql`r`)} THEN 'linked'
          WHEN EXISTS (SELECT 1 FROM probable b WHERE b.server_id = r.server_id AND b.repo_id = r.repo_id) THEN 'probably'
          WHEN ${links.known} AND (r.first_listed_at IS NULL OR r.first_listed_at <= ${links.since}::timestamptz + interval '1 hour') THEN 'none'
          ELSE 'unknown' END AS checked
        FROM repo r)`;
  }

  /** Repositories with a base image whose security support is over, by the support list of this release. */
  private ended(): SQL {
    const today = new Date().toISOString().slice(0, 10);
    const over = JSON.stringify(SUPPORT_CYCLES.filter((c) => c.endsOn < today).map((c) => ({ product: c.product, cycle: c.cycle })));
    return sql`EXISTS (
      SELECT 1 FROM repository_base_image i JOIN json_to_recordset(${over}::json) AS c(product text, cycle text)
        ON c.product = i.product AND (i.version = c.cycle OR starts_with(i.version, c.cycle || '.') OR starts_with(i.version, c.cycle || '-'))
       WHERE i.server_id = r.server_id AND i.repo_id = r.repo_id)`;
  }

  private async rows(where: SQL, tail: SQL, order: SQL = sql`r.server_id, r.repo_id`): Promise<ListRow[]> {
    const stale = await this.deps.platform.staleInterval();
    return rowsOf(
      await this.deps.db.execute<Row<ListRow>>(sql`
        ${await this.rated()},
        page AS (SELECT r.*, count(*) OVER () AS total FROM rated r
                   LEFT JOIN repository_look k ON k.server_id = r.server_id AND k.repo_id = r.repo_id
                  WHERE ${where} ${tail})
        SELECT r.server_id, s.name AS server_name, r.repo_id, r.path, r.web_url, r.activity_at, r.listed, r.gone, r.checked, r.total,
               k.state, k.reasons, k.languages, k.dockerfile_count, k.php_asked, k.looked_at, k.branch, k.commit_sha, k.gitlab_languages,
               k.skipped_folders, k.last_error,
               (SELECT json_agg(json_build_object('path', i.path, 'image', i.image, 'state', i.state, 'ships', i.ships, 'product', i.product, 'version', i.version)
                                ORDER BY length(i.path) - length(replace(i.path, '/', '')), i.path, i.position)
                  FROM repository_base_image i WHERE i.server_id = r.server_id AND i.repo_id = r.repo_id) AS images,
               (SELECT json_agg(json_build_object('id', p.id, 'name', p.name, 'reason', b.reason, 'match', b.match)
                                ORDER BY CASE b.reason WHEN 'ci' THEN 0 WHEN 'name_and_commit' THEN 1 ELSE 2 END, lower(p.name))
                  FROM probable b JOIN project p ON p.id = b.project_id WHERE b.server_id = r.server_id AND b.repo_id = r.repo_id) AS probably,
               (SELECT json_agg(json_build_object('id', x.id, 'name', x.name, 'environments', x.environments, 'lastBuildAt', x.last_at,
                                                  'withSource', x.with_source, 'recent', x.recent) ORDER BY lower(x.name))
                  FROM (SELECT p.id, p.name,
                               coalesce(json_agg(e.name ORDER BY e.stage_order, e.name) FILTER (WHERE a.id IS NOT NULL), '[]') AS environments,
                               max(a.last_scan_at) AS last_at, coalesce(bool_or(src.state = 'read'), false) AS with_source,
                               coalesce(max(a.last_scan_at) >= now() - ${stale}, false) AS recent
                          FROM project_repository pr JOIN project p ON p.id = pr.project_id
                          LEFT JOIN project_instance a ON a.project_id = p.id AND a.status <> 'inactive' AND a.latest_scan_id IS NOT NULL
                          LEFT JOIN environment e ON e.id = a.environment_id
                          LEFT JOIN scan_source src ON src.scan_id = a.latest_scan_id
                         WHERE pr.server_id = r.server_id AND pr.repo_id = r.repo_id GROUP BY p.id, p.name) x) AS projects
          FROM page r JOIN repository_server s ON s.id = r.server_id
          LEFT JOIN repository_look k ON k.server_id = r.server_id AND k.repo_id = r.repo_id
         ORDER BY ${order}`),
    );
  }

  // ---- the list ----------------------------------------------------------------------------------

  async list(query: RepositoryListQuery): Promise<Paginated<RepositoryListRow>> {
    const conditions: SQL[] = [query.show === "gone" ? sql`r.gone IS NOT NULL` : sql`r.gone IS NULL`];
    if (query.show === "waiting") conditions.push(sql`k.repo_id IS NULL`);
    else if (query.show && query.show !== "gone") conditions.push(sql`r.checked = ${query.show}`);
    if (query.q) conditions.push(sql`strpos(lower(r.path), ${query.q.toLowerCase()}) > 0`);
    if (query.group) conditions.push(sql`starts_with(lower(r.path), ${`${query.group.toLowerCase()}/`})`);
    if (query.language) conditions.push(sql`${query.language} = ANY(k.languages)`);
    if (query.ended) conditions.push(this.ended());
    if (query.packages) conditions.push(packagesFilter(query.packages));
    const down = query.sortDir === "desc";
    const order =
      query.sortBy === "activity"
        ? sql`r.activity_at ${down ? sql`DESC` : sql`ASC`} NULLS LAST, lower(r.path), r.server_id, r.repo_id`
        : sql`lower(r.path) ${down ? sql`DESC` : sql`ASC`}, r.server_id, r.repo_id`;
    const rows = await this.rows(
      sql.join(conditions, sql` AND `),
      sql`ORDER BY ${order} LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}`,
      order,
    );
    // A page past the end has no row to carry the total.
    const total = rows[0] ? Number(rows[0].total) : query.page === 1 ? 0 : (await this.list({ ...query, page: 1, pageSize: 1 })).total;
    return { items: await this.views(rows), page: query.page, pageSize: query.pageSize, total, totalPages: Math.max(1, Math.ceil(total / query.pageSize)) };
  }

  async details(serverId: string, repoId: number): Promise<RepositoryDetails> {
    const row = (await this.rows(sql`r.server_id = ${serverId}::uuid AND r.repo_id = ${repoId}`, sql`LIMIT 1`))[0];
    if (!row) throw new NotFoundError("Repository");
    const [view] = await this.views([row]);
    const state = row.state ? STATES[row.state] : undefined;
    return {
      ...view!,
      branch: row.branch,
      commitSha: row.commit_sha,
      gitlabLanguages: row.gitlab_languages,
      why: [...(state ? [state] : []), ...(row.state === "incomplete" ? (row.reasons ?? []).map((r) => REASONS[r] ?? r) : [])],
      skippedFolders: row.skipped_folders ?? [],
      lastError: row.last_error,
    };
  }

  /** One repository's packages. Its name, and who checks it, come from the list. */
  async packagesOf(serverId: string, repoId: number): Promise<RepositoryPackagesReport> {
    return this.deps.packages.report(await this.details(serverId, repoId));
  }

  private async views(rows: readonly ListRow[]): Promise<RepositoryListRow[]> {
    const items = rows.map((r) => this.view(r));
    const packages = await this.deps.packages.summaries(items);
    return items.map((r) => ({ ...r, packages: packages.get(`${r.serverId}:${r.repoId}`) ?? null }));
  }

  private view(r: ListRow): Omit<RepositoryListRow, "packages"> {
    const projects = (r.projects ?? []).map(({ recent: _recent, ...p }) => ({ ...p, lastBuildAt: iso(p.lastBuildAt) }));
    const { baseImages, php } = facts(r);
    return {
      serverId: r.server_id,
      serverName: r.server_name,
      repoId: Number(r.repo_id),
      path: r.path,
      webUrl: r.web_url,
      lastActivityAt: iso(r.activity_at),
      checked: r.checked,
      projects,
      probably: r.checked === "checked" || r.checked === "linked" ? [] : (r.probably ?? []),
      noRecentBuild: r.checked === "checked" && !(r.projects ?? []).some((p) => p.recent),
      gone: r.gone,
      notListed: !r.listed && r.gone === null,
      state: r.state,
      languages: r.languages ?? [],
      dockerfiles: r.dockerfile_count ?? 0,
      baseImages,
      php,
      lookedAt: iso(r.looked_at),
    };
  }

  // ---- how it stands -----------------------------------------------------------------------------

  async status(): Promise<RepositoryLookStatus> {
    const settings = await this.deps.settings.get();
    const rated = await this.rated();
    const counts = rowsOf(
      await this.deps.db.execute<Row<{ checked: RepositoryCheckedState; gone: boolean; waiting: boolean; n: string }>>(sql`
        ${rated} SELECT r.checked, r.gone IS NOT NULL AS gone, k.repo_id IS NULL AS waiting, count(*) AS n FROM rated r
          LEFT JOIN repository_look k ON k.server_id = r.server_id AND k.repo_id = r.repo_id GROUP BY 1, 2, 3`),
    );
    const tiles: RepositoryTiles = { total: 0, checked: 0, linked: 0, probably: 0, none: 0, unknown: 0, waiting: 0, gone: 0 };
    for (const c of counts) {
      const n = Number(c.n);
      if (c.gone) {
        tiles.gone += n;
        continue;
      }
      tiles.total += n;
      tiles[c.checked] += n;
      if (c.waiting) tiles.waiting += n;
    }
    const groups = rowsOf(
      await this.deps.db.execute<Row<{ g: string }>>(sql`${rated} SELECT DISTINCT split_part(r.path, '/', 1) AS g FROM rated r ORDER BY 1 LIMIT 500`),
    ).map((r) => r.g);
    const personal = rowsOf(
      await this.deps.db.execute<Row<{ n: string }>>(sql`SELECT count(*) AS n FROM repository_list l WHERE l.personal AND NOT ${isLinked(sql`l`)}`),
    );
    const groupCounts: RepositoryLookStatus["groupCounts"] = [];
    for (const g of settings.groups) {
      const n = rowsOf(
        await this.deps.db.execute<Row<{ n: string }>>(sql`
          SELECT count(*) AS n FROM repository_list l WHERE l.server_id = ${g.serverId}::uuid AND starts_with(lower(l.path), ${`${g.path.toLowerCase()}/`})`),
      )[0];
      groupCounts.push({ serverId: g.serverId, id: g.id, repositories: Number(n?.n ?? 0) });
    }
    const outside =
      settings.mode === "off"
        ? []
        : rowsOf(
            await this.deps.db.execute<Row<{ path: string; total: string }>>(sql`
              SELECT l.path, count(*) OVER () AS total FROM repository_list l WHERE ${isLinked(sql`l`)} AND NOT ${isChosen(settings, sql`l`)} ORDER BY lower(l.path) LIMIT 5`),
          );
    const rounds = await this.deps.rounds.rounds();
    const starts = rounds.map((r) => (r.startedAt && r.finishedAt ? new Date(r.startedAt).getTime() + 24 * 3600_000 : null)).filter((t): t is number => t !== null);
    const { since: _since, ...links } = await this.linksKnown();
    return {
      settings,
      rounds,
      nextRoundAt: settings.mode === "off" || starts.length === 0 ? null : new Date(Math.min(...starts)).toISOString(),
      links,
      tiles,
      groups,
      personal: Number(personal[0]?.n ?? 0),
      groupCounts,
      linkedOutside: { count: Number(outside[0]?.total ?? 0), paths: outside.map((r) => r.path) },
      staleDays: (await this.deps.platform.getPlatformSettings()).staleThresholdDays,
    };
  }

  // ---- links ---------------------------------------------------------------------------------------

  /** Links what is probable, one after the other. A proposal is accepted as on the GitLab page. */
  async linkProbable(items: ReadonlyArray<{ projectId: string; serverId: string; repoId: number }>, actor: Actor): Promise<LinkProbableResult> {
    const result: LinkProbableResult = { linked: 0, failed: [] };
    for (const item of items) {
      const open = (await this.deps.links.suggestions(item.projectId)).find((s) => s.serverId === item.serverId && s.repoId === item.repoId);
      try {
        if (open) await this.deps.links.accept(open.id, actor);
        else await this.deps.links.link(item, actor, "ci");
        result.linked++;
      } catch (error) {
        result.failed.push({ project: open?.projectName ?? "", repository: open?.path ?? String(item.repoId), message: error instanceof Error ? error.message : String(error) });
        // GitLab is away or refuses: the others would only wait for the same answer.
        if (error instanceof GitlabError) break;
      }
    }
    return result;
  }

  /** "Not this project": the pair is not proposed again. */
  async notThis(item: { projectId: string; serverId: string; repoId: number }, actor: Actor): Promise<void> {
    const open = (await this.deps.links.suggestions(item.projectId)).find((s) => s.serverId === item.serverId && s.repoId === item.repoId);
    if (open) return this.deps.links.dismiss(open.id, actor);
    const made = await this.deps.db.execute<Row<{ id: string }>>(sql`
      INSERT INTO repository_link_suggestion (project_id, server_id, repo_id, path, name, web_url, reason, dismissed_at, dismissed_by_user_id)
      SELECT p.id, l.server_id, l.repo_id, l.path, l.name, l.web_url, 'ci', now(), ${actor.id ?? null}::uuid
        FROM repository_list l, project p WHERE l.server_id = ${item.serverId}::uuid AND l.repo_id = ${item.repoId} AND p.id = ${item.projectId}::uuid
      ON CONFLICT (project_id, server_id, repo_id) DO UPDATE SET dismissed_at = now(), dismissed_by_user_id = excluded.dismissed_by_user_id RETURNING id`);
    if (rowsOf(made).length === 0) throw new NotFoundError("Repository");
  }

  // ---- tokens --------------------------------------------------------------------------------------

  /** Tokens that were refused or expire within 30 days: from the last round, or the last connection test. No request. */
  async tokenNotices(now = new Date()): Promise<RepositoryTokenNotice[]> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ id: string; name: string; last_test: RepositoryDiagnosis | null; problem: string | null; since: Date | string | null; expires: string | null; started_at: Date | string | null }>>(sql`
        SELECT s.id, s.name, s.last_test, r.problem, r.problem_since AS since, r.token_expires_on::text AS expires, r.started_at
          FROM repository_server s LEFT JOIN repository_round r ON r.server_id = s.id ORDER BY lower(s.name)`),
    );
    const found: RepositoryTokenNotice[] = [];
    for (const r of rows) {
      const base = { serverId: r.id, serverName: r.name };
      const test = r.last_test;
      const testedLater = !!test && new Date(test.at).getTime() > new Date(r.since ?? 0).getTime();
      const expires = r.expires ?? test?.tokenExpiresAt ?? null;
      const days = expires ? Math.floor((Date.parse(`${expires.slice(0, 10)}T00:00:00Z`) - Date.parse(`${now.toISOString().slice(0, 10)}T00:00:00Z`)) / 86_400_000) : null;
      if (r.problem === "token" && !(testedLater && test.ok)) found.push({ ...base, kind: "refused", at: iso(r.since) });
      else if (test && ["token_rejected", "token_expired", "token_no_read"].includes(test.code)) found.push({ ...base, kind: "refused", at: test.at });
      else if (days !== null && days <= TOKEN_NOTICE_DAYS) found.push({ ...base, kind: days <= 0 ? "expired" : "expires", at: expires!.slice(0, 10) });
    }
    return found;
  }

  // ---- the project page ----------------------------------------------------------------------------

  /**
   * What the Dockerfiles of one project's own repositories start from. For everybody who may read the
   * project, so nothing about any other repository, and not why one could not be read.
   */
  async ofProject(instanceId: string): Promise<ProjectDockerfiles> {
    const on = (await this.deps.settings.get()).mode !== "off";
    const rows = rowsOf(
      await this.deps.db.execute<Row<Pick<ListRow, "server_id" | "repo_id" | "path" | "state" | "branch" | "commit_sha" | "looked_at" | "images" | "php_asked"> & { link_state: string }>>(sql`
        SELECT pr.server_id, pr.repo_id, pr.path, pr.state AS link_state, k.state, k.branch, k.commit_sha, k.looked_at, k.php_asked,
               (SELECT json_agg(json_build_object('path', i.path, 'image', i.image, 'state', i.state, 'ships', i.ships, 'product', i.product, 'version', i.version)
                                ORDER BY length(i.path) - length(replace(i.path, '/', '')), i.path, i.position)
                  FROM repository_base_image i WHERE i.server_id = pr.server_id AND i.repo_id = pr.repo_id) AS images
          FROM project_instance a JOIN project_repository pr ON pr.project_id = a.project_id
          LEFT JOIN repository_look k ON k.server_id = pr.server_id AND k.repo_id = pr.repo_id
         WHERE a.id = ${instanceId}::uuid ORDER BY lower(pr.path)`),
    );
    return {
      repositories: rows
        .filter((r) => on || r.state !== null)
        .map((r) => ({
          serverId: r.server_id,
          repoId: Number(r.repo_id),
          path: r.path,
          branch: r.branch,
          commitSha: r.commit_sha,
          lookedAt: iso(r.looked_at),
          state: r.state === "read" || r.state === "empty" ? "read" : r.state === "incomplete" ? "incomplete" : r.state ? "not_read" : r.link_state === "archived" ? "archived" : "waiting",
          ...facts(r),
        })),
    };
  }
}

const PRODUCT_NAMES: Record<string, string> = { openjdk: "OpenJDK", corretto: "Amazon Corretto", ...Object.fromEntries(SUPPORT_CYCLES.map((c) => [c.product, c.label.slice(0, -c.cycle.length - 1)])) };

/** Stored facts as the screens show them. The support list is this release's, so it is applied here. */
function facts(r: Pick<ListRow, "images" | "php_asked">): { baseImages: BaseImage[]; php: PhpVersion[] } {
  const images = r.images ?? [];
  const baseImages = images.map((i): BaseImage => {
    const cycle = i.product ? findCycle(i.product, i.version) : null;
    const tag = i.image ? (/:([^:/@]+)(@|$)/.exec(i.image)?.[1] ?? null) : null;
    return {
      path: i.path,
      image: i.image,
      state: i.state,
      ships: i.ships,
      product: i.product && i.version ? `${PRODUCT_NAMES[i.product] ?? i.product} ${cycle?.cycle ?? i.version}` : null,
      support: cycle ? supportOf(cycle) : null,
      versionUnknown: i.state === "ok" && (i.product ? !i.version : !tag || !/\d/.test(tag)),
    };
  });
  const shipped = [...new Set(images.filter((i) => i.ships && i.product === "php" && i.version).map((i) => i.version!))];
  // What an image ships with is known; composer.json only says what the project asks for.
  const php: PhpVersion[] = shipped.length > 0 ? shipped.map((text) => ({ text, from: "dockerfile" })) : (r.php_asked ?? []).map((text) => ({ text, from: "composer" }));
  return { baseImages, php };
}
