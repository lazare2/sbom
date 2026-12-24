import { sql } from "drizzle-orm";
import {
  SOURCE_NEEDS_ATTENTION,
  sourceStates,
  type AcceptSuggestionsResult,
  type SourceAccessTest,
  type SourceAttentionRow,
  type SourceNotLinkedRow,
  type SourceOverview,
  type SourceState,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor } from "../admin/audit.service.js";
import { GitlabError } from "../repositories/gitlab-client.js";
import type { RepositoryLinksService } from "../repositories/links.service.js";
import type { RepositoryServersService } from "../repositories/repositories.service.js";
import type { SourceReader } from "./reader.service.js";
import type { SourceSettings } from "./settings.js";
import { SOURCE_COLUMNS, sourceStatusOf, type SourceRow } from "./status.js";

/** Administration > Repositories > Source Packages: how it stands over every project. Administrators only. */
export class SourceAdminService {
  constructor(
    private readonly deps: {
      db: Database;
      servers: RepositoryServersService;
      links: RepositoryLinksService;
      reader: SourceReader;
      settings: SourceSettings;
    },
  ) {}

  async overview(): Promise<SourceOverview> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ id: string; name: string; state: SourceState | null; n: number | string }>>(sql`
        SELECT e.id, e.name, coalesce(src.state, 'not_checked') AS state, count(a.id) AS n
          FROM environment e
          LEFT JOIN project_instance a ON a.environment_id = e.id AND a.status <> 'inactive' AND a.latest_scan_id IS NOT NULL
          LEFT JOIN scan_source src ON src.scan_id = a.latest_scan_id
         GROUP BY e.id, e.name, e.stage_order, 3 ORDER BY e.stage_order, e.name`),
    );
    const environments = new Map<string, SourceOverview["environments"][number]>();
    for (const r of rows) {
      let env = environments.get(r.id);
      if (!env) {
        env = { id: r.id, name: r.name, states: Object.fromEntries(sourceStates.map((s) => [s, 0])) as Record<SourceState, number> };
        environments.set(r.id, env);
      }
      if (r.state) env.states[r.state] = Number(r.n);
    }
    return { mode: await this.deps.settings.mode(), projects: await this.deps.settings.projects(), environments: [...environments.values()] };
  }

  /** Current builds somebody has to do something about. */
  async attention(): Promise<SourceAttentionRow[]> {
    const rows = rowsOf(
      await this.deps.db.execute<
        Row<SourceRow & { scan_id: string; project_id: string; name: string; environment_id: string; environment_name: string; build_number: string | null }>
      >(sql`
        SELECT s.id AS scan_id, a.project_id, a.name, e.id AS environment_id, e.name AS environment_name, s.build_number, ${SOURCE_COLUMNS}
          FROM project_instance a JOIN environment e ON e.id = a.environment_id
          JOIN scan s ON s.id = a.latest_scan_id JOIN scan_source src ON src.scan_id = s.id
         WHERE a.status <> 'inactive' AND src.state = ANY(${sql.param([...SOURCE_NEEDS_ATTENTION])}::text[])
         ORDER BY lower(a.name), e.stage_order`),
    );
    return rows.map((r) => ({
      scanId: r.scan_id,
      projectId: r.project_id,
      projectName: r.name,
      environmentId: r.environment_id,
      environmentName: r.environment_name,
      buildNumber: r.build_number,
      status: sourceStatusOf(r),
    }));
  }

  /** Projects with a build that are not read because no repository is linked, with the best proposal for each. */
  async notLinked(): Promise<SourceNotLinkedRow[]> {
    const rows = rowsOf(
      await this.deps.db.execute<Row<{ id: string; name: string; suggestion_id: string | null; path: string | null; reason: string | null; same_name: boolean | null }>>(sql`
        SELECT p.id, p.name, best.id AS suggestion_id, best.path, best.reason, best.same_name
          FROM project p
          LEFT JOIN LATERAL (
            SELECT rs.id, rs.path, rs.reason, coalesce(rs.match NOT IN ('contains', 'similar'), true) AS same_name FROM repository_link_suggestion rs WHERE rs.project_id = p.id AND rs.dismissed_at IS NULL
             ORDER BY CASE rs.reason WHEN 'ci' THEN 0 WHEN 'name_and_commit' THEN 1 ELSE 2 END,
                      CASE rs.match WHEN 'contains' THEN 1 WHEN 'similar' THEN 2 ELSE 0 END, length(rs.path), rs.path LIMIT 1) best ON true
         WHERE NOT EXISTS (SELECT 1 FROM project_repository pr WHERE pr.project_id = p.id)
           AND EXISTS (SELECT 1 FROM project_instance a WHERE a.project_id = p.id AND a.status <> 'inactive' AND a.latest_scan_id IS NOT NULL)
           AND ${await this.deps.settings.projectsOn(sql`p.id`)}
         ORDER BY (best.id IS NULL), lower(p.name)`),
    );
    return rows.map((r) => ({
      projectId: r.id,
      projectName: r.name,
      suggestion: r.suggestion_id ? { id: r.suggestion_id, path: r.path!, reason: r.reason!, sameName: r.same_name === true } : null,
    }));
  }

  /** Accepts many proposals, one after the other. One that fails does not stop the rest. */
  async acceptMany(ids: readonly string[], actor: Actor): Promise<AcceptSuggestionsResult> {
    const known = new Map((await this.deps.links.suggestions()).map((s) => [s.id, s.projectName]));
    const result: AcceptSuggestionsResult = { linked: 0, failed: [] };
    for (const id of new Set(ids)) {
      try {
        await this.deps.links.accept(id, actor);
        result.linked++;
      } catch (error) {
        result.failed.push({ id, project: known.get(id) ?? "", message: error instanceof Error ? error.message : String(error) });
        // GitLab is away or refuses: the others would only wait for the same answer.
        if (error instanceof GitlabError) break;
      }
    }
    return result;
  }

  /** Whether each server's token may list files and download one, tried on a linked repository. */
  async test(): Promise<SourceAccessTest[]> {
    const out: SourceAccessTest[] = [];
    for (const server of await this.deps.servers.rows()) {
      const link = rowsOf(
        await this.deps.db.execute<Row<{ repo_id: string; path: string }>>(sql`
          SELECT repo_id, path FROM project_repository WHERE server_id = ${server.id}::uuid AND state = 'ok' ORDER BY linked_at DESC LIMIT 1`),
      )[0];
      const base = { serverId: server.id, serverName: server.name, repository: link?.path ?? null };
      if (!link) {
        out.push({ ...base, canList: null, canDownload: null, message: "Link a repository on this server first: the test reads one file name and one file from it." });
        continue;
      }
      try {
        const detail = await this.deps.servers.repository(server.id, Number(link.repo_id));
        if (!detail) {
          out.push({ ...base, canList: false, canDownload: null, message: "GitLab does not show this repository to the token." });
          continue;
        }
        const { canList, canDownload } = await this.deps.reader.tryAccess(server.id, detail.id, detail.defaultBranch ?? "HEAD");
        out.push({
          ...base,
          canList,
          canDownload,
          message: !canList
            ? "The token may not list files. It needs the read_api or read_repository scope, and the Reporter role in the repository."
            : canDownload === false
              ? "The token may list files but not download them. It needs the read_api or read_repository scope."
              : canDownload === null
                ? "The token may list files. The top folder has no file to try a download with."
                : "The token may list and download files.",
        });
      } catch (error) {
        out.push({ ...base, canList: null, canDownload: null, message: error instanceof Error ? error.message : String(error) });
      }
    }
    return out;
  }
}
