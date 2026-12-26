import { sql, type SQL } from "drizzle-orm";
import {
  UNRESTRICTED_PROJECTS,
  type ProjectAccess,
  type Environment,
  type EnvironmentAccess,
  type EnvironmentComparison,
  type PromotionState,
  type ProjectMatrix,
  type ProjectMatrixCell,
  type ProjectMatrixRow,
  type MatrixSeverityCounts,
  type ProjectMatrixQuery,
  type CreateEnvironmentRequest,
  type UpdateEnvironmentRequest,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { UserRow } from "../../db/schema.js";
import { BadRequestError, ConflictError, ForbiddenError, NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import {
  visibleInstances,
  visibleGroups,
  visibleProjects,
} from "../access/project-access.service.js";
import { SQUAD_PROJECTS } from "../squads/reach.js";

/**
 * One estate, resolved and checked, together with how much of it the viewer may see.
 *
 * Services take this rather than a bare id string on purpose. A `string` parameter is easy
 * to satisfy with the wrong string - a request's raw query value, a project's id, an
 * empty default - and every one of those silently reads somebody else's estate. A nominal
 * type means the only way to obtain one is to go through `resolve` or `requireDefault`,
 * both of which check access first.
 *
 * ## Why the viewer's visibility rides along
 *
 * These are two different restrictions - which estate, and which projects within it -
 * and they were nearly modelled as two parameters. One value instead, because they have to
 * be applied at exactly the same forty-odd sites, and two parameters is an invitation to
 * apply one and forget the other. There is no way to filter by estate here without also
 * filtering by visibility, because they are the same value.
 *
 * It was called `EnvironmentScope` while it carried only the estate. The rename is the same
 * correction `instanceScopePredicate` needed: a name describing half of what a value does
 * hides the other half from everyone who reads a call site.
 */
export interface ReadScope {
  readonly id: string;
  readonly name: string;
  /** Which projects the viewer may see. Unrestricted for admins and for legacy callers. */
  readonly visibility: ProjectAccess;
  /** Present so the type is not structurally identical to any other {id, name} pair. */
  readonly __readScope: true;
}

function scopeOf(id: string, name: string, visibility: ProjectAccess): ReadScope {
  return { id, name, visibility, __readScope: true };
}

/**
 * Everything a caller may reach, for fetching one named thing by its id.
 *
 * The pair to `ReadScope`, and split from it for the reason described on `readableBy` below:
 * a single entity is fetched against the caller's whole readable set rather than the estate
 * currently selected, so that a valid link does not 404 because a dropdown was pointing
 * elsewhere. Both restrictions travel together here for the same reason they do there.
 */
export interface ReadAccess {
  readonly environments: EnvironmentAccess;
  readonly projects: ProjectAccess;
  readonly __readAccess: true;
}

export function readAccessOf(
  environments: EnvironmentAccess,
  projects: ProjectAccess,
): ReadAccess {
  return { environments, projects, __readAccess: true };
}

/**
 * Access that grants every estate.
 *
 * For paths where no user is being restricted: an administrator route that has already
 * passed requireAdmin, a background job, a seed script, or an ingest token which is trusted
 * for whatever estate it names. Written as a name rather than an inline `{ all: true }` so
 * that reading a call site tells you the restriction was considered and waived, not omitted.
 */
export const UNRESTRICTED_ACCESS: EnvironmentAccess = { all: true, environmentIds: [] };

/**
 * Both restrictions waived, for the same paths and the same reason.
 *
 * A background job, a seed script, an ingest token trusted for the estate it names, or an
 * administrator route that has already passed `requireAdmin`. Written as a name rather than
 * an inline literal so that reading a call site tells you the restriction was considered and
 * waived, not that somebody did not know it existed.
 */
export const UNRESTRICTED_READ: ReadAccess = readAccessOf(
  UNRESTRICTED_ACCESS,
  UNRESTRICTED_PROJECTS,
);

/**
 * The three scoping helpers, and why there are three rather than one.
 *
 * There used to be one `inScope(column, scope)` taking a column name - `a.environment_id`,
 * `g.environment_id`, `sup.environment_id`. That was fine while the only restriction was the
 * estate, because every one of those columns means the same thing. It stopped being fine the
 * moment a second restriction arrived that applies to *projects* and not to the other
 * two: a helper deriving an alias from `g.environment_id` would happily emit a predicate
 * comparing a group's id against granted project ids, which is not wrong in a way
 * anything would catch - it would simply return the wrong rows.
 *
 * So the kind of thing being scoped is now named by the function rather than implied by a
 * string, and each one takes a table alias. Choosing the wrong one is visible when reading
 * the call site, which is the only place it can be caught.
 *
 * Aliases are literals written at the call site, never user input.
 */

/**
 * A `project_instance` row: in this estate, and visible to this viewer.
 *
 * For lists, aggregates, and anything that produces a number - the cases where "never mixed"
 * is the whole promise, and now also the cases where one account's dashboard must not count
 * services it cannot open.
 */
/**
 * Whether a project takes part in its environment's counts.
 *
 * Projects are platform-wide, so every project is in every environment, but one with no scan
 * in an environment has nothing there to count: it is left out of that environment's totals,
 * rankings and stale lists, and listed as "no scan yet". The exception is a project with no scan
 * anywhere yet - a new one - which still counts as never scanned, so it is not lost.
 */
export function takesPart(alias: string): SQL {
  const a = sql.raw(alias);
  return sql`(${a}.scan_count > 0 OR NOT EXISTS (
    SELECT 1 FROM project_instance tp_o WHERE tp_o.project_id = ${a}.project_id AND tp_o.scan_count > 0
  ))`;
}

export function instanceInScope(alias: string, scope: ReadScope): SQL {
  return sql`${sql.raw(alias)}.environment_id = ${scope.id}::uuid
    AND ${visibleInstances(scope.visibility, alias)}`;
}

/**
 * A `project_instance` row in any of several estates, and visible to this viewer.
 *
 * For package search, the one view that deliberately spans environments. Spanning estates
 * must never widen what may be seen *inside* one: without the visibility half, this would be
 * the way to enumerate the names of projects an account was deliberately not granted -
 * ask which packages exist and read the project column.
 *
 * Every scope in the list is produced from one `readAccess` call, so they carry the same
 * visibility by construction and the first is representative. An empty list matches nothing,
 * which is the right answer for a caller who can reach no estate at all.
 */
export function instanceInAnyScope(alias: string, scopes: readonly ReadScope[]): SQL {
  const first = scopes[0];
  if (!first) return sql`FALSE`;
  return sql`${sql.raw(alias)}.environment_id = ANY(${sql.param(scopes.map((s) => s.id))}::uuid[])
    AND ${visibleInstances(first.visibility, alias)}`;
}

/**
 * An `project_group` row granted to this viewer.
 *
 * Groups are platform-wide sets of projects, so there is no estate to match: a group page in
 * an estate shows its members' instances there. The scope still travels so the call reads the
 * same as every other scoped read.
 */
export function groupInScope(alias: string, scope: ReadScope): SQL {
  return visibleGroups(scope.visibility, alias);
}

/**
 * A row that belongs to the estate itself rather than to a project.
 *
 * Suppressions, ingest tokens, report runs, saved package queries. They carry an
 * `environment_id` and no project, so the viewer's project visibility has nothing to
 * filter on. Named separately so that reaching for it is a decision a reader can see and
 * question, rather than the default that quietly skips a restriction.
 */
export function estateInScope(column: string, scope: ReadScope): SQL {
  return sql`${sql.raw(column)} = ${scope.id}::uuid`;
}

/**
 * A `project_instance` row the caller may read, in any estate they were granted.
 *
 * For fetching one named thing by its id, where filtering to the *currently selected*
 * environment would be wrong: opening a link to a project while the switcher happens
 * to sit on another estate would 404 on a perfectly valid URL. The caller is still confined
 * to what they are granted, so this is forgiving about which estate is selected, never about
 * who may look - and under project access, never about which projects either.
 *
 * An administrator matches everything, including estates created after this request.
 */
export function instanceReadableBy(alias: string, access: ReadAccess): SQL {
  const estate = access.environments.all
    ? sql`TRUE`
    : sql`${sql.raw(alias)}.environment_id = ANY(${sql.param(access.environments.environmentIds)}::uuid[])`;
  return sql`${estate} AND ${visibleInstances(access.projects, alias)}`;
}

/** An `project_group` row the caller may read. */
export function groupReadableBy(alias: string, access: ReadAccess): SQL {
  return visibleGroups(access.projects, alias);
}

interface EnvironmentRow {
  id: string;
  name: string;
  description: string | null;
  stage_order: number;
  is_production: boolean;
  project_count: number | string;
  scan_count: number | string;
  created_at: Date | string;
  updated_at: Date | string;
}

interface ComparisonRow {
  id: string;
  name: string;
  app_total: number | string;
  app_active: number | string;
  app_stale: number | string;
  app_never_scanned: number | string;
  scan_total: number | string;
  scan_7d: number | string;
  scan_latest_at: Date | string | null;
  packages_in_use: number | string;
  vuln_assessed: number | string;
  vuln_critical: number | string;
  vuln_high: number | string;
  vuln_app_findings: number | string;
  vuln_os_findings: number | string;
}

function toIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function toEnvironment(row: EnvironmentRow): Environment {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    stageOrder: Number(row.stage_order),
    isProduction: row.is_production === true,
    projectCount: Number(row.project_count),
    scanCount: Number(row.scan_count),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

export class EnvironmentService {
  constructor(private readonly deps: { db: Database }) {}

  /**
   * What this user may read: every estate.
   *
   * Access is granted per project, and a project's grant covers every environment it is
   * deployed to, so the estate itself is never what holds somebody back - the project
   * restriction in `ProjectAccess` is. `all` rather than an enumerated list, so an estate
   * created after the request began is reachable too.
   */
  async accessFor(_user: UserRow): Promise<EnvironmentAccess> {
    return { all: true, environmentIds: [] };
  }

  /**
   * True when this access grants the environment. The single place that decision is made.
   *
   * Takes the environment half alone, deliberately. This answers one question - may the
   * caller reach this estate - and handing it the whole `ReadAccess` would invite a later
   * edit to fold the project restriction in here, where it would silently become a
   * second, different answer to "can you see this environment".
   */
  private permits(access: EnvironmentAccess, environmentId: string): boolean {
    return access.all || access.environmentIds.includes(environmentId);
  }

  async list(access: ReadAccess): Promise<Environment[]> {
    /*
      A non-admin with no grants gets an empty list rather than every environment. The
      `= ANY(...)` form with an empty array yields no rows, which is the correct answer --
      but it is worth stating, because "no filter" and "a filter that matches nothing" look
      alike in SQL and differ by the whole estate.
    */
    const visible = access.environments.all
      ? sql`TRUE`
      : sql`e.id = ANY(${sql.param(access.environments.environmentIds)}::uuid[])`;

    const result = await this.deps.db.execute<Row<EnvironmentRow>>(sql`
      SELECT
        e.id, e.name, e.description, e.stage_order, e.is_production, e.created_at, e.updated_at,
        -- Counted as the dashboard counts: a build here, or no build anywhere yet.
        count(DISTINCT a.id) FILTER (WHERE ${takesPart("a")}) AS project_count,
        coalesce(sum(a.scan_count), 0) AS scan_count
      FROM environment e
      LEFT JOIN project_instance a ON a.environment_id = e.id
      WHERE ${visible}
      GROUP BY e.id
      -- Stage order first, so every list reads in the direction a build is promoted.
      ORDER BY e.stage_order ASC, e.created_at ASC
    `);
    return rowsOf(result).map(toEnvironment);
  }

  async get(id: string, access: ReadAccess): Promise<Environment> {
    const all = await this.list(access);
    const found = all.find((e) => e.id === id);
    if (!found) throw new NotFoundError("Environment");
    return found;
  }

  /**
   * Turns a request's `environment` value into a checked scope.
   *
   * Accepts an id or a name, because a pasted link reading `?environment=Production` is
   * worth more than one carrying a uuid, and CI configuration names the estate rather than
   * identifying it. Names are unique case-insensitively, so neither form is ambiguous.
   *
   * An environment that exists but is not granted returns **404, not 403**. A 403 confirms
   * the estate exists, which tells someone who should not know that there is a `production`
   * they cannot see.
   */
  async resolve(ref: string, access: ReadAccess): Promise<ReadScope> {
    const looksLikeUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
      ref,
    );

    const result = await this.deps.db.execute<Row<{ id: string; name: string }>>(
      looksLikeUuid
        ? sql`SELECT id, name FROM environment WHERE id = ${ref}::uuid`
        : sql`SELECT id, name FROM environment WHERE lower(name) = lower(${ref})`,
    );
    const row = rowsOf(result)[0];
    if (!row) throw new NotFoundError("Environment");
    if (!this.permits(access.environments, row.id)) throw new NotFoundError("Environment");
    return scopeOf(row.id, row.name, access.projects);
  }

  /**
   * The estate a request means when it does not say.
   *
   * The oldest one the caller can reach. Deterministic rather than clever: on every
   * deployment that existed before environments, the oldest is the migrated `Production`,
   * so an API client written against the old API keeps reading the same estate it always
   * did. The UI never relies on this -- it puts the environment in the URL -- so the default
   * only ever serves callers that predate the concept.
   */
  async requireDefault(access: ReadAccess): Promise<ReadScope> {
    // The oldest by creation, not the first by stage: lists sort by stage now, and old API
    // clients rely on the default being the estate they always read.
    const all = [...(await this.list(access))].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    const first = all[0];
    if (!first) {
      throw new ForbiddenError("You do not have access to any environment.");
    }
    return scopeOf(first.id, first.name, access.projects);
  }

  /** Every scope the caller may read, for the searches that deliberately span estates. */
  async scopesFor(access: ReadAccess): Promise<ReadScope[]> {
    const all = await this.list(access);
    return all.map((e) => scopeOf(e.id, e.name, access.projects));
  }

  /**
   * Narrows a span-everything search to the subset the caller asked for.
   *
   * An empty or absent selection means every environment they can reach, which is what the
   * search page opens on. A selection naming something they cannot reach is refused rather
   * than quietly dropped -- silently returning fewer estates than were asked for produces an
   * answer that looks complete and is not.
   */
  async scopesForSelection(
    refs: string[] | undefined,
    access: ReadAccess,
  ): Promise<ReadScope[]> {
    if (!refs || refs.length === 0) return this.scopesFor(access);
    const resolved: ReadScope[] = [];
    for (const ref of refs) {
      resolved.push(await this.resolve(ref, access));
    }
    // Deduplicate: the same estate named twice must not double its rows.
    const seen = new Set<string>();
    return resolved.filter((s) => (seen.has(s.id) ? false : (seen.add(s.id), true)));
  }

  // -- administration -------------------------------------------------------

  async create(input: CreateEnvironmentRequest): Promise<Environment> {
    const existing = await this.deps.db.execute<Row<{ id: string }>>(sql`
      SELECT id FROM environment WHERE lower(name) = lower(${input.name})
    `);
    if (rowsOf(existing).length > 0) {
      throw new ConflictError(`An environment named "${input.name}" already exists.`);
    }

    // A new estate goes after every existing one unless told otherwise.
    const result = await this.deps.db.execute<Row<{ id: string }>>(sql`
      INSERT INTO environment (name, description, stage_order, is_production)
      VALUES (
        ${input.name},
        ${input.description ?? null},
        COALESCE(
          ${input.stageOrder ?? null}::int,
          (SELECT coalesce(max(stage_order), 0) + 10 FROM environment)
        ),
        ${input.isProduction ?? false}
      )
      RETURNING id
    `);
    const id = rowsOf(result)[0]?.id;
    if (!id) throw new NotFoundError("Environment");

    /*
      Projects are platform-wide: every existing project is in the new environment from the
      start, with its own status and attributes (the same in every environment) and no scans.
      Its aliases come along, so a pipeline using an old name lands right here too.
    */
    await this.deps.db.execute(sql`
      INSERT INTO project_instance (environment_id, project_id, name, status, attributes, created_by_label)
      SELECT DISTINCT ON (i.project_id) ${id}::uuid, i.project_id, p.name, i.status, i.attributes, 'new environment'
        FROM project_instance i JOIN project p ON p.id = i.project_id
       ORDER BY i.project_id, i.created_at
      ON CONFLICT DO NOTHING
    `);
    await this.deps.db.execute(sql`
      INSERT INTO project_alias (environment_id, alias_name, instance_id, created_by_user_id, created_at)
      SELECT DISTINCT ON (lower(a.alias_name)) ${id}::uuid, a.alias_name, n.id, a.created_by_user_id, a.created_at
        FROM project_alias a
        JOIN project_instance src ON src.id = a.instance_id
        JOIN project_instance n ON n.project_id = src.project_id AND n.environment_id = ${id}::uuid
       ORDER BY lower(a.alias_name), a.created_at
      ON CONFLICT DO NOTHING
    `);
    return this.get(id, UNRESTRICTED_READ);
  }

  async update(id: string, input: UpdateEnvironmentRequest): Promise<Environment> {
    const current = await this.get(id, UNRESTRICTED_READ);

    if (input.name !== undefined && input.name.toLowerCase() !== current.name.toLowerCase()) {
      const clash = await this.deps.db.execute<Row<{ id: string }>>(sql`
        SELECT id FROM environment WHERE lower(name) = lower(${input.name}) AND id <> ${id}::uuid
      `);
      if (rowsOf(clash).length > 0) {
        throw new ConflictError(`An environment named "${input.name}" already exists.`);
      }
    }

    await this.deps.db.execute(sql`
      UPDATE environment
      SET name = ${input.name ?? current.name},
          description = ${
            input.description === undefined ? current.description : input.description || null
          },
          stage_order = ${input.stageOrder ?? current.stageOrder},
          is_production = ${input.isProduction ?? current.isProduction},
          updated_at = now()
      WHERE id = ${id}::uuid
    `);
    return this.get(id, UNRESTRICTED_READ);
  }

  /**
   * Destroys the environment and everything in it, by cascade: projects, builds, the
   * groups organising them, the suppressions applied to their findings, the reports about
   * them, and the ingest tokens bound to it.
   *
   * Raw SBOM blobs are removed by the same sweep that already handles a deleted project,
   * since scan rows are what reference them.
   *
   * Two guards, and neither is decoration. The typed name proves the caller knows which
   * estate they are on -- a dialog opened from the wrong row does not. Refusing the last
   * environment prevents a deployment with nowhere for an upload to land, which is not
   * recoverable through the UI because every screen needs an environment to render.
   */
  async remove(id: string, confirmName: string): Promise<{ name: string; projects: number }> {
    const target = await this.get(id, UNRESTRICTED_READ);

    if (confirmName.trim().toLowerCase() !== target.name.toLowerCase()) {
      throw new BadRequestError(
        `Type the environment's name exactly ("${target.name}") to confirm deletion.`,
      );
    }

    const total = await this.deps.db.execute<Row<{ count: number | string }>>(
      sql`SELECT count(*) AS count FROM environment`,
    );
    if (Number(rowsOf(total)[0]?.count ?? 0) <= 1) {
      throw new ConflictError(
        "This is the only environment. Create another before deleting this one - the platform needs somewhere for an upload to land.",
      );
    }

    await this.deps.db.transaction(async (tx) => {
      await tx.execute(sql`DELETE FROM environment WHERE id = ${id}::uuid`);
      // A project deployed only here has no instance left anywhere, so it goes too.
      await tx.execute(sql`
        DELETE FROM project p WHERE NOT EXISTS (SELECT 1 FROM project_instance a WHERE a.project_id = p.id)
      `);
    });
    return { name: target.name, projects: target.projectCount };
  }

  // -- comparison -----------------------------------------------------------

  /**
   * Every estate's figures side by side.
   *
   * The one screen that shows more than one environment at a time, and the reason it is
   * safe to is that it never combines them: each row is a complete set of figures for one
   * estate, there is no total, and the response carries no field that could become one.
   *
   * Correlated subqueries per environment rather than one grouped join. A join would
   * multiply project rows by their scans and inflate every count, and the distinct
   * package figure cannot be reached from a grouped join at all. There are between two and
   * a handful of environments, so the shape that is obviously correct is also fast enough.
   *
   * `staleInterval` is passed in rather than resolved here so this agrees with the
   * dashboard and the projects list about what stale means. Three definitions of it is
   * how the overview and the comparison end up disagreeing about the same estate.
   */
  async comparison(
    access: ReadAccess,
    staleInterval: SQL,
    includeVulnerabilities: boolean,
  ): Promise<EnvironmentComparison> {
    const visible = access.environments.all
      ? sql`TRUE`
      : sql`e.id = ANY(${sql.param(access.environments.environmentIds)}::uuid[])`;

    const result = await this.deps.db.execute<Row<ComparisonRow>>(sql`
      SELECT
        e.id, e.name,
        (SELECT count(*) FROM project_instance a
          WHERE a.environment_id = e.id AND ${takesPart("a")})::int AS app_total,
        (SELECT count(*) FROM project_instance a
          WHERE a.environment_id = e.id AND a.status = 'active' AND ${takesPart("a")})::int AS app_active,
        (SELECT count(*) FROM project_instance a
          WHERE a.environment_id = e.id
            AND a.status = 'active'
            AND a.last_scan_at IS NOT NULL
            AND a.last_scan_at < now() - ${staleInterval})::int AS app_stale,
        (SELECT count(*) FROM project_instance a
          WHERE a.environment_id = e.id AND a.latest_scan_id IS NULL AND ${takesPart("a")})::int AS app_never_scanned,
        (SELECT count(*) FROM scan s JOIN project_instance a ON a.id = s.instance_id
          WHERE a.environment_id = e.id)::int AS scan_total,
        (SELECT count(*) FROM scan s JOIN project_instance a ON a.id = s.instance_id
          WHERE a.environment_id = e.id
            AND s.created_at > now() - interval '7 days')::int AS scan_7d,
        (SELECT max(s.created_at) FROM scan s JOIN project_instance a ON a.id = s.instance_id
          WHERE a.environment_id = e.id) AS scan_latest_at,
        /*
          Packages in the current build of each project, not everything the estate has
          ever shipped. The component table is a shared catalogue with no estate of its own,
          so it is reached through the scans that reference it -- counting it directly would
          print the same number under every environment.
        */
        (SELECT count(DISTINCT sc.component_id)
           FROM scan_component sc
           JOIN project_instance a ON a.latest_scan_id = sc.scan_id
          WHERE a.environment_id = e.id)::int AS packages_in_use,
        /*
          Vulnerability figures come from the frozen per-scan summary of each project's
          current build, which is what the sweep writes and what every other panel reads.
          Recomputing them here from raw findings would let this page disagree with the
          dashboard about the same estate on the same day.
        */
        (SELECT count(*) FROM project_instance a
           JOIN scan_vuln_summary v ON v.scan_id = a.latest_scan_id
          WHERE a.environment_id = e.id)::int AS vuln_assessed,
        (SELECT coalesce(sum(v.app_critical + v.os_critical), 0) FROM project_instance a
           JOIN scan_vuln_summary v ON v.scan_id = a.latest_scan_id
          WHERE a.environment_id = e.id)::int AS vuln_critical,
        (SELECT coalesce(sum(v.app_high + v.os_high), 0) FROM project_instance a
           JOIN scan_vuln_summary v ON v.scan_id = a.latest_scan_id
          WHERE a.environment_id = e.id)::int AS vuln_high,
        (SELECT coalesce(sum(v.app_findings), 0) FROM project_instance a
           JOIN scan_vuln_summary v ON v.scan_id = a.latest_scan_id
          WHERE a.environment_id = e.id)::int AS vuln_app_findings,
        (SELECT coalesce(sum(v.os_findings), 0) FROM project_instance a
           JOIN scan_vuln_summary v ON v.scan_id = a.latest_scan_id
          WHERE a.environment_id = e.id)::int AS vuln_os_findings
      FROM environment e
      WHERE ${visible}
      ORDER BY e.stage_order ASC, e.created_at ASC
    `);

    return {
      vulnerabilityScanningEnabled: includeVulnerabilities,
      environments: rowsOf(result).map((r) => ({
        id: r.id,
        name: r.name,
        projects: {
          total: Number(r.app_total),
          active: Number(r.app_active),
          stale: Number(r.app_stale),
          neverScanned: Number(r.app_never_scanned),
        },
        scans: {
          total: Number(r.scan_total),
          last7d: Number(r.scan_7d),
          latestAt: r.scan_latest_at === null ? null : toIso(r.scan_latest_at),
        },
        packagesInUse: Number(r.packages_in_use),
        /*
          Null in two distinct situations that must not render as zero: scanning is switched
          off platform-wide, or it is on and this estate has nothing assessed yet. A column
          of zeroes beside production's real numbers would read as a clean test estate,
          which is a stronger claim than the truth and the one nobody would question.
        */
        vulnerabilities:
          includeVulnerabilities && Number(r.vuln_assessed) > 0
            ? {
                assessedProjects: Number(r.vuln_assessed),
                critical: Number(r.vuln_critical),
                high: Number(r.vuln_high),
                appFindings: Number(r.vuln_app_findings),
                baseImageFindings: Number(r.vuln_os_findings),
              }
            : null,
      })),
    };
  }

  // -- cross-environment overview ---------------------------------------------

  /**
   * Every project the viewer can see, with its current state in each estate.
   *
   * Nothing here is a total. Each cell is one estate's figures for one project, read from the
   * same frozen per-scan summary every other panel reads, so a cell never disagrees with that
   * estate's own pages. The only thing computed across estates is the promotion state, which
   * compares two builds and adds nothing up.
   */
  async projectMatrix(
    access: ReadAccess,
    staleInterval: SQL,
    includeVulnerabilities: boolean,
    query: ProjectMatrixQuery,
    /** One project only: the project page. */
    projectId?: string,
  ): Promise<ProjectMatrix> {
    const environments = await this.list(access);
    // strpos rather than ILIKE, so a % or _ typed into the box is matched literally.
    const search = sql`${query.q ? sql`AND strpos(lower(p.name), lower(${query.q})) > 0` : sql``}
      ${projectId ? sql`AND p.id = ${projectId}::uuid` : sql``}`;
    /*
      A squad filter matches the squads that reach the project - directly, through a tribe, or
      through a group the squad was granted - which is the same set the row label shows.
    */
    const reachingSquads = sql`(
      SELECT sp.project_id, s.name FROM ${SQUAD_PROJECTS} sp JOIN squad s ON s.id = sp.squad_id
      UNION
      SELECT gm.project_id, s.name
        FROM squad_group sg
        JOIN squad s ON s.id = sg.squad_id
        JOIN project_group_member gm ON gm.group_id = sg.group_id
    )`;
    const squadFilter = query.squad
      ? sql`AND EXISTS (SELECT 1 FROM ${reachingSquads} rs
                         WHERE rs.project_id = p.id AND lower(rs.name) = lower(${query.squad}))`
      : sql``;

    const result = await this.deps.db.execute<
      Row<{
        project_id: string;
        project_name: string;
        squads: string[] | null;
        tribes: string[] | null;
        attributes: Record<string, unknown> | null;
        environment_id: string;
        instance_id: string;
        status: string;
        last_scan_at: Date | string | null;
        stale: boolean;
        commit_sha: string | null;
        build_number: string | null;
        image_ref: string | null;
        branch: string | null;
        has_summary: boolean;
        app_critical: number | string | null;
        app_high: number | string | null;
        app_medium: number | string | null;
        app_low: number | string | null;
        os_critical: number | string | null;
        os_high: number | string | null;
        os_medium: number | string | null;
        os_low: number | string | null;
        malicious_open: number | string;
      }>
    >(sql`
      SELECT p.id AS project_id,
             p.name AS project_name,
             (SELECT array_agg(DISTINCT rs.name ORDER BY rs.name)
                FROM ${reachingSquads} rs WHERE rs.project_id = p.id) AS squads,
             (SELECT array_agg(DISTINCT t.name ORDER BY t.name)
                FROM tribe t
               WHERE EXISTS (SELECT 1 FROM tribe_project tp WHERE tp.tribe_id = t.id AND tp.project_id = p.id)
                  OR EXISTS (SELECT 1 FROM squad_tribe st JOIN squad s2 ON s2.id = st.squad_id
                              WHERE st.tribe_id = t.id
                                AND lower(s2.name) IN (SELECT lower(rs.name) FROM ${reachingSquads} rs WHERE rs.project_id = p.id))
             ) AS tribes,
             a.attributes,
             a.environment_id,
             a.id AS instance_id,
             a.status,
             a.last_scan_at,
             (a.last_scan_at IS NULL OR a.last_scan_at < now() - ${staleInterval}) AS stale,
             s.commit_sha, s.build_number, s.image_ref, s.branch,
             (v.scan_id IS NOT NULL) AS has_summary,
             coalesce((v.counts->'app'->>'critical')::int, 0) AS app_critical,
             coalesce((v.counts->'os'->>'critical')::int, 0) AS os_critical,
             coalesce((v.counts->'app'->>'high')::int, 0) AS app_high,
             coalesce((v.counts->'os'->>'high')::int, 0) AS os_high,
             coalesce((v.counts->'app'->>'medium')::int, 0) AS app_medium,
             coalesce((v.counts->'os'->>'medium')::int, 0) AS os_medium,
             coalesce((v.counts->'app'->>'low')::int, 0) AS app_low,
             coalesce((v.counts->'os'->>'low')::int, 0) AS os_low,
             (SELECT count(DISTINCT sc.component_id)
                FROM scan_component sc
                JOIN component_malicious cm ON cm.component_id = sc.component_id
               WHERE sc.scan_id = a.latest_scan_id
                 AND NOT EXISTS (
                   SELECT 1 FROM malicious_acknowledgement ack
                    WHERE ack.malicious_package_id = cm.malicious_package_id
                      AND (ack.project_id = p.id OR ack.project_id IS NULL)
                 ))::int
             + (SELECT count(*) FROM scan_build_malicious sm JOIN build_package bp ON bp.id = sm.package_id
                 WHERE sm.scan_id = a.latest_scan_id
                   AND EXISTS (SELECT 1 FROM build_package_malicious bm WHERE bm.package_id = sm.package_id AND NOT EXISTS (
                     SELECT 1 FROM malicious_acknowledgement ack
                      WHERE ack.malicious_package_id = bm.malicious_package_id AND (ack.project_id = p.id OR ack.project_id IS NULL)))
                   -- In the product too: counted above.
                   AND NOT EXISTS (SELECT 1 FROM scan_component sc JOIN component c ON c.id = sc.component_id
                      WHERE sc.scan_id = a.latest_scan_id AND c.ecosystem = bp.ecosystem AND c.name = bp.name AND c.version = bp.version)
               )::int AS malicious_open
        FROM project p
        JOIN project_instance a ON a.project_id = p.id
        LEFT JOIN scan s ON s.id = a.latest_scan_id
        LEFT JOIN scan_vuln_summary v ON v.scan_id = a.latest_scan_id
       WHERE ${visibleProjects(access.projects, "p")}
         ${search}
         ${squadFilter}
       ORDER BY lower(p.name) ASC
    `);

    const stage = new Map(environments.map((e, i) => [e.id, i]));
    const rows = new Map<string, ProjectMatrixRow>();
    for (const r of rowsOf(result)) {
      if (!stage.has(r.environment_id)) continue;
      let row = rows.get(r.project_id);
      if (!row) {
        row = { projectId: r.project_id, name: r.project_name, squads: r.squads ?? [], tribes: r.tribes ?? [], attributes: {}, cells: [] };
        rows.set(r.project_id, row);
      }
      for (const [key, value] of Object.entries(r.attributes ?? {})) {
        if (key === "squad" || key === "tribe" || value === null || value === undefined || value === "") continue;
        const text = typeof value === "string" ? value : JSON.stringify(value);
        const values = (row.attributes[key] ??= []);
        if (!values.includes(text)) values.push(text);
      }
      const reported = r.commit_sha || r.build_number || r.image_ref || r.branch;
      row.cells.push({
        environmentId: r.environment_id,
        instanceId: r.instance_id,
        status: r.status,
        lastScanAt: r.last_scan_at === null ? null : toIso(r.last_scan_at),
        stale: r.stale === true,
        build: reported
          ? {
              commitSha: r.commit_sha,
              buildNumber: r.build_number,
              imageRef: r.image_ref,
              branch: r.branch,
            }
          : null,
        vulnerabilities:
          includeVulnerabilities && r.has_summary
            ? withTotals(
                {
                  critical: Number(r.app_critical ?? 0),
                  high: Number(r.app_high ?? 0),
                  medium: Number(r.app_medium ?? 0),
                  low: Number(r.app_low ?? 0),
                },
                {
                  critical: Number(r.os_critical ?? 0),
                  high: Number(r.os_high ?? 0),
                  medium: Number(r.os_medium ?? 0),
                  low: Number(r.os_low ?? 0),
                },
              )
            : null,
        maliciousOpen: Number(r.malicious_open),
        promotion: "first",
        previousEnvironmentId: null,
      });
    }

    for (const row of rows.values()) {
      row.cells.sort((a, b) => (stage.get(a.environmentId) ?? 0) - (stage.get(b.environmentId) ?? 0));
      row.cells.forEach((cell, i) => {
        const prev = row.cells[i - 1];
        if (!prev) return;
        cell.previousEnvironmentId = prev.environmentId;
        cell.promotion = comparePromotion(prev, cell);
      });
    }

    return {
      environments: environments.map((e) => ({
        id: e.id,
        name: e.name,
        stageOrder: e.stageOrder,
        isProduction: e.isProduction,
      })),
      projects: [...rows.values()],
      vulnerabilityScanningEnabled: includeVulnerabilities,
    };
  }
}

/** Both halves of a build's findings, and their sum. */
function withTotals(app: MatrixSeverityCounts, image: MatrixSeverityCounts): NonNullable<ProjectMatrixCell["vulnerabilities"]> {
  return {
    critical: app.critical + image.critical,
    high: app.high + image.high,
    medium: app.medium + image.medium,
    low: app.low + image.low,
    app,
    image,
  };
}

/**
 * Whether a stage runs the same build as the stage before it.
 *
 * The commit is the strongest evidence, then the image reference (which is usually pinned to a
 * digest or a build tag). A build number alone is not compared: two pipelines can each be on
 * build 42.
 */
export function comparePromotion(
  previous: Pick<ProjectMatrixCell, "build">,
  current: Pick<ProjectMatrixCell, "build">,
): PromotionState {
  const a = previous.build;
  const b = current.build;
  if (a?.commitSha && b?.commitSha) {
    return a.commitSha.toLowerCase() === b.commitSha.toLowerCase() ? "same" : "different";
  }
  if (a?.imageRef && b?.imageRef) return a.imageRef === b.imageRef ? "same" : "different";
  return "unknown";
}
