import { createHash } from "node:crypto";
import { sql } from "drizzle-orm";
import { UNRESTRICTED_PROJECTS, type ProjectAccess } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { UserRow } from "../../db/schema.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { ProjectAccessService } from "../access/project-access.service.js";
import {
  instanceInScope,
  readAccessOf,
  UNRESTRICTED_ACCESS,
  type EnvironmentService,
  type ReadScope,
} from "../environments/environment.service.js";
import { SQUAD_PROJECTS } from "../squads/reach.js";

/**
 * Who receives an automatic email, and what each of them may see.
 *
 * Worked out when sending, never stored: somebody who lost access an hour ago is not sent what they
 * could still see when the email was set up. The access is the same `ProjectAccess` the pages use.
 */

export type Mode = "none" | "all" | "selected";

export interface RecipientSelection {
  usersMode: Mode;
  squadsMode: Mode;
  tribesMode: Mode;
  /** With "selected" the ones picked; with "all" the exceptions. */
  userIds: string[];
  squadIds: string[];
  tribeIds: string[];
  exceptUserIds: string[];
  exceptSquadIds: string[];
  exceptTribeIds: string[];
  addresses: string[];
}

export const SKIP_REASONS = {
  inactive: "The account is deactivated",
  no_address: "No notification email",
  no_team_address: "The team has no email address",
  no_projects: "No projects in this environment",
  opted_out: "Turned off the Daily Summary",
  duplicate: "The same email already goes to this address",
} as const;
export type SkipReason = keyof typeof SKIP_REASONS;

/** The same after a number, for one and for several. */
export const SKIP_WORDS: Record<SkipReason, readonly [string, string]> = {
  inactive: ["is deactivated", "are deactivated"],
  no_address: ["has no notification email", "have no notification email"],
  no_team_address: ["team has no email address", "teams have no email address"],
  no_projects: ["has no projects in this environment", "have no projects in this environment"],
  opted_out: ["turned off the Daily Summary", "turned off the Daily Summary"],
  duplicate: ["shares an address that already gets it", "share an address that already gets it"],
};

export interface ResolvedRecipient {
  key: string;
  kind: "user" | "squad" | "tribe" | "address";
  name: string;
  address: string | null;
  scope: ReadScope;
  /** Same key, same projects: the figures and the PDF are worked out once for all of them. */
  accessKey: string;
  /** The projects of this environment the recipient can see now. */
  projectIds: ReadonlySet<string>;
  skip: SkipReason | null;
}

interface Candidate {
  key: string;
  kind: ResolvedRecipient["kind"];
  name: string;
  address: string | null;
  skip: SkipReason | null;
  access: () => Promise<ProjectAccess>;
}

const uuids = (ids: readonly string[]) => sql`${sql.param([...ids])}::uuid[]`;

/** Everyone, or the picked ones. "All" includes people and teams added later. */
function picked(mode: Mode, ids: readonly string[], except: readonly string[]) {
  if (mode === "none") return sql`FALSE`;
  return mode === "all" ? sql`NOT (x.id = ANY(${uuids(except)}))` : sql`x.id = ANY(${uuids(ids)})`;
}

export class RecipientResolver {
  constructor(
    private readonly deps: { db: Database; projectAccess: ProjectAccessService; environments: EnvironmentService },
  ) {}

  async resolve(input: {
    selection: RecipientSelection;
    environmentId: string;
    dailySummary: boolean;
    /** Only this recipient, right before sending. Duplicates were settled when it was planned. */
    only?: string;
  }): Promise<ResolvedRecipient[]> {
    const everyone = await this.candidates(input.selection, input.dailySummary);
    const candidates = input.only === undefined ? everyone : everyone.filter((c) => c.key === input.only);
    const projectSets = new Map<string, Promise<{ key: string; ids: ReadonlySet<string> }>>();
    const sentTo = new Set<string>();
    const out: ResolvedRecipient[] = [];

    for (const c of candidates) {
      const access = await c.access();
      const scope = await this.deps.environments.resolve(input.environmentId, readAccessOf(UNRESTRICTED_ACCESS, access));
      const memo = access.unrestricted ? "all" : JSON.stringify([[...access.projectIds].sort(), [...access.groupIds].sort()]);
      let projects = projectSets.get(memo);
      if (!projects) projectSets.set(memo, (projects = this.visibleProjects(scope)));
      const { key: accessKey, ids } = await projects;

      let skip = c.skip ?? (ids.size === 0 ? "no_projects" : null);
      if (!skip && c.address) {
        const content = `${c.address.toLowerCase()}|${accessKey}`;
        if (sentTo.has(content)) skip = "duplicate";
        else sentTo.add(content);
      }
      out.push({ key: c.key, kind: c.kind, name: c.name, address: c.address, scope, accessKey, projectIds: ids, skip });
    }
    return out;
  }

  /** The projects a scope reaches, as a short key. An unrestricted reader also counts deleted projects' history. */
  private async visibleProjects(scope: ReadScope): Promise<{ key: string; ids: ReadonlySet<string> }> {
    const rows = await this.deps.db.execute<Row<{ project_id: string }>>(sql`
      SELECT a.project_id FROM project_instance a WHERE ${instanceInScope("a", scope)} ORDER BY a.project_id
    `);
    const ids = rowsOf(rows).map((r) => r.project_id);
    const key = scope.visibility.unrestricted ? "all" : createHash("sha256").update(ids.join(",")).digest("hex").slice(0, 32);
    return { key, ids: new Set(ids) };
  }

  private async candidates(s: RecipientSelection, dailySummary: boolean): Promise<Candidate[]> {
    const { db, projectAccess } = this.deps;
    const [users, squads, tribes] = await Promise.all([
      db.execute<
        Row<{
          id: string; email: string; name: string | null; role: UserRow["role"]; is_active: boolean;
          project_access_restricted: boolean; notification_email: string | null; daily_summary_opt_out: boolean;
        }>
      >(sql`
        SELECT x.id, x.email, nullif(trim(concat_ws(' ', x.first_name, x.last_name)), '') AS name, x.role, x.is_active,
               x.project_access_restricted, x.notification_email, x.daily_summary_opt_out
        FROM "user" x
        WHERE ${picked(s.usersMode, s.userIds, s.exceptUserIds)}
          -- "All" means everybody who can sign in; a deactivated account is only named when picked.
          AND (x.is_active OR ${s.usersMode === "selected"}::boolean)
        ORDER BY lower(x.email)
      `),
      db.execute<Row<{ id: string; name: string; email: string | null }>>(
        sql`SELECT x.id, x.name, x.email FROM squad x WHERE ${picked(s.squadsMode, s.squadIds, s.exceptSquadIds)} ORDER BY lower(x.name)`,
      ),
      db.execute<Row<{ id: string; name: string; email: string | null }>>(
        sql`SELECT x.id, x.name, x.email FROM tribe x WHERE ${picked(s.tribesMode, s.tribeIds, s.exceptTribeIds)} ORDER BY lower(x.name)`,
      ),
    ]);

    const clean = (v: string | null) => (v && v.trim() !== "" ? v.trim() : null);
    return [
      // First, so that a person or team sharing the address and the projects is the one left out.
      ...s.addresses.map(
        (address): Candidate => ({
          key: `address:${address.toLowerCase()}`, kind: "address", name: address, address, skip: null,
          access: async () => UNRESTRICTED_PROJECTS,
        }),
      ),
      ...rowsOf(squads).map((r): Candidate => {
        const address = clean(r.email);
        return {
          key: `squad:${r.id}`, kind: "squad", name: r.name, address, skip: address ? null : "no_team_address",
          access: async () => ({ unrestricted: false, ...(await projectAccess.squadGrants([r.id])) }),
        };
      }),
      ...rowsOf(tribes).map((r): Candidate => {
        const address = clean(r.email);
        return {
          key: `tribe:${r.id}`, kind: "tribe", name: r.name, address, skip: address ? null : "no_team_address",
          access: () => this.tribeAccess(r.id),
        };
      }),
      ...rowsOf(users).map((r): Candidate => {
        const address = clean(r.notification_email);
        const skip = !r.is_active ? "inactive" : !address ? "no_address" : dailySummary && r.daily_summary_opt_out ? "opted_out" : null;
        return {
          key: `user:${r.id}`, kind: "user", name: r.name ?? r.email, address, skip,
          access: () =>
            projectAccess.accessFor({ id: r.id, role: r.role, projectAccessRestricted: r.project_access_restricted } as UserRow),
        };
      }),
    ];
  }

  /** A tribe's projects: its own, and everything its squads are given. */
  private async tribeAccess(tribeId: string): Promise<ProjectAccess> {
    const rows = await this.deps.db.execute<Row<{ kind: string; id: string }>>(sql`
      SELECT 'project' AS kind, project_id AS id FROM tribe_project WHERE tribe_id = ${tribeId}::uuid
      UNION
      SELECT 'project', sp.project_id FROM squad_tribe st JOIN ${SQUAD_PROJECTS} sp ON sp.squad_id = st.squad_id
       WHERE st.tribe_id = ${tribeId}::uuid
      UNION
      SELECT 'group', sg.group_id FROM squad_tribe st JOIN squad_group sg ON sg.squad_id = st.squad_id
       WHERE st.tribe_id = ${tribeId}::uuid
    `);
    const of = (kind: string) => rowsOf(rows).filter((r) => r.kind === kind).map((r) => r.id);
    return { unrestricted: false, projectIds: of("project"), groupIds: of("group") };
  }
}
