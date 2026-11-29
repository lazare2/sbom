import type { EnvironmentService } from "../environments/environment.service.js";
import { eq, sql, type SQL } from "drizzle-orm";
import type {
  AuthProviderName,
  CreateUserRequest,
  ListUsersQuery,
  Paginated,
  ResetUserPasswordRequest,
  SetSignInMethod,
  UpdateUserRequest,
  UserCredentialResponse,
  UserSummary,
  SortDirection,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { user } from "../../db/schema.js";
import { generatePassword } from "../../lib/crypto.js";
import { BadRequestError, ConflictError, isPgError, NotFoundError, PG_UNIQUE_VIOLATION } from "../../lib/errors.js";
import { offsetOf, paginate, totalFromRows } from "../../lib/pagination.js";
import { direction, directionNullsLast, orderBy } from "../../lib/sorting.js";
import { hashPassword } from "../auth/password.js";
import type { SessionService } from "../auth/session.service.js";
import { rowsOf, toIso, type Row } from "../applications/applications.service.js";
import type { Actor, AuditService } from "./audit.service.js";
import { SQUAD_APPLICATIONS, SQUAD_PEOPLE } from "../squads/reach.js";

/**
 * Sort clause for the admin users table.
 *
 * `u.id` is the unique tail. Email is unique in the database, but only case-insensitively
 * via an index - `lower(u.email)` is not itself declared unique, so it is not safe to rely
 * on as a total order.
 */
function userOrderBy(sortBy: ListUsersQuery["sortBy"], dir: SortDirection): SQL {
  const dir_ = direction(dir);
  const byEmail = sql`lower(u.email) ASC`;

  switch (sortBy) {
    case "createdAt":
      return orderBy([sql`u.created_at ${dir_}`, byEmail], sql`u.id`);
    case "lastLoginAt":
      // NULLS LAST both ways: never-logged-in is the absence of a login, not the oldest one.
      return orderBy([sql`u.last_login_at ${directionNullsLast(dir)}`, byEmail], sql`u.id`);
    case "role":
      return orderBy([sql`u.role ${dir_}`, byEmail], sql`u.id`);
    case "isActive":
      return orderBy([sql`u.is_active ${dir_}`, byEmail], sql`u.id`);
    case "firstName":
      // NULLS LAST both ways: an account nobody has named is not alphabetically first.
      return orderBy([sql`lower(u.first_name) ${directionNullsLast(dir)}`, byEmail], sql`u.id`);
    case "lastName":
      return orderBy([sql`lower(u.last_name) ${directionNullsLast(dir)}`, byEmail], sql`u.id`);
    case "activeSessions":
      return orderBy(
        [sql`(SELECT count(*) FROM session s WHERE s.user_id = u.id AND s.expires_at > now()) ${dir_}`, byEmail],
        sql`u.id`,
      );
    case "email":
    default:
      return orderBy([sql`lower(u.email) ${dir_}`], sql`u.id`);
  }
}

/**
 * Admin user management.
 *
 * Two invariants are enforced here and nowhere else, both of them about not
 * being able to lock everyone out. With no self-service password reset - user
 * emails are identifiers, not mailboxes - an estate with zero usable admins has
 * no recovery path short of hand-editing the database, so the service refuses
 * to create that state:
 *
 *   1. The last *enabled* admin cannot be deactivated, demoted, or deleted.
 *   2. An admin cannot deactivate or delete their own account, even when
 *      another admin exists. That one is about accidents rather than lockout:
 *      it is the single most common misclick in a user table, and the actor is
 *      by definition mid-session when it happens.
 */
export class AdminUsersService {
  constructor(
    private readonly deps: {
      db: Database;
      sessions: SessionService;
      audit: AuditService;
      environments: EnvironmentService;
    },
  ) {}

  async list(query: ListUsersQuery): Promise<Paginated<UserSummary>> {
    const conditions: SQL[] = [sql`TRUE`];

    if (query.search) {
      // Names as well as the identifier: people look colleagues up by name, and an address
      // is the one thing about them they are least likely to remember exactly.
      const like = "%" + query.search + "%";
      conditions.push(sql`(
        u.email ILIKE ${like}
        OR u.first_name ILIKE ${like}
        OR u.last_name ILIKE ${like}
        OR (coalesce(u.first_name, '') || ' ' || coalesce(u.last_name, '')) ILIKE ${like}
      )`);
    }
    if (query.role) conditions.push(sql`u.role = ${query.role}`);
    if (query.holds === "tribe_manager") {
      conditions.push(sql`EXISTS (SELECT 1 FROM tribe_manager tm WHERE tm.user_id = u.id)`);
    }
    if (query.holds === "squad_lead") {
      conditions.push(sql`EXISTS (SELECT 1 FROM squad_member sm WHERE sm.user_id = u.id AND sm.is_lead)`);
    }
    if (query.isActive !== undefined) conditions.push(sql`u.is_active = ${query.isActive}`);
    if (query.access === "none") conditions.push(sql`NOT ${HAS_ACCESS}`);
    if (query.squad === "none") {
      conditions.push(sql`NOT EXISTS (SELECT 1 FROM squad_member sm WHERE sm.user_id = u.id)`);
    } else if (query.squad) {
      conditions.push(
        sql`EXISTS (SELECT 1 FROM squad_member sm WHERE sm.user_id = u.id AND sm.squad_id = ${query.squad}::uuid)`,
      );
    }

    const rows = await this.deps.db.execute<Row<UserQueryRow>>(sql`
      SELECT
        ${USER_COLUMNS},
        count(*) OVER () AS total
      FROM "user" u
      WHERE ${sql.join(conditions, sql` AND `)}
      ${userOrderBy(query.sortBy, query.sortDir)}
      LIMIT ${query.pageSize} OFFSET ${offsetOf(query)}
    `);

    return paginate(rowsOf(rows).map(toUserSummary), totalFromRows(rowsOf(rows)), query);
  }

  async getById(id: string): Promise<UserSummary> {
    const rows = await this.deps.db.execute<Row<UserQueryRow>>(sql`
      SELECT ${USER_COLUMNS}
      FROM "user" u
      WHERE u.id = ${id}::uuid
    `);
    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("User");
    return toUserSummary(row);
  }

  /**
   * Create an account and return its password exactly once.
   *
   * The plaintext is never stored. If the admin loses it before handing it over,
   * the fix is another reset - which is cheap, and far better than a system that
   * can show you a password it should not still know.
   */
  /**
   * Create an account.
   *
   * `environmentIds` is optional and omitting it grants every environment that exists today.
   * That is the documented default, and it is also the only behaviour that keeps a new
   * account usable: a user with no grants is refused every data route, which reads as the
   * platform being broken rather than as a permission that was never set.
   *
   * Rows are written for administrators too, even though the role already grants everything.
   * They cost nothing while the account is an admin and they are what stops a later demotion
   * to a read-only role from silently handing somebody the whole deployment.
   */
  async create(input: CreateUserRequest, actor: Actor): Promise<UserCredentialResponse> {
    /*
      A directory account is created with no password and no hash.

      Not an empty one, and not a generated one nobody is told: the credential lives at the
      provider, and a password here would be a second way into the account that no policy
      covers and nobody would ever rotate. `mustChangePassword` is forced off for the same
      reason -- there is nothing to change, and the flag would lock the account out of every
      route while offering a form that cannot help.
    */
    const directory = input.authProvider !== "local";
    const password = directory ? null : (input.password ?? generatePassword());
    const passwordHash = password === null ? null : await hashPassword(password);

    let created;
    try {
      [created] = await this.deps.db
        .insert(user)
        .values({
          email: input.email,
          firstName: input.firstName ?? null,
          lastName: input.lastName ?? null,
          role: input.role,
          authProvider: input.authProvider,
          passwordHash,
          mustChangePassword: directory ? false : input.mustChangePassword,
        })
        .returning();
    } catch (err) {
      // The case-insensitive unique index is the authority, not a prior SELECT:
      // two admins creating the same account concurrently must produce one
      // account and one clean 409, not two rows or a 500.
      if (isPgError(err, PG_UNIQUE_VIOLATION)) {
        throw new ConflictError(`An account already exists for "${input.email}".`);
      }
      throw err;
    }
    if (!created) throw new Error("insert returned no row");

    await this.deps.audit.record({
      actor,
      action: "user.create",
      targetType: "user",
      targetId: created.id,
      // Never the password, and never its hash.
      metadata: { email: created.email, role: created.role, mustChangePassword: created.mustChangePassword },
    });

    const granted = input.environmentIds ?? (await this.deps.environments.allIds());
    await this.deps.environments.setEnvironmentsForUser(created.id, granted);

    await this.deps.audit.record({
      actor,
      action: "user.environments_set",
      targetType: "user",
      targetId: created.id,
      // Counts and ids, not names: an environment can be renamed and the trail must still
      // say which one was granted.
      metadata: { environmentIds: granted, count: granted.length, atCreation: true },
    });

    /*
      No password comes back for a directory account, because none was made. The screen reads
      this to decide whether to show a credential to hand over, and a blank string there would
      render as an empty box somebody would try to copy.
    */
    return {
      user: await this.getById(created.id),
      temporaryPassword: password ?? undefined,
    };
  }

  async update(id: string, input: UpdateUserRequest, actor: Actor): Promise<UserSummary> {
    const existing = await this.requireUser(id);

    if (input.isActive === false || input.role === "user") {
      await this.assertNotLastAdmin(existing, actor, input);
    }

    const patch: Partial<typeof user.$inferInsert> = { updatedAt: new Date() };
    if (input.role !== undefined) patch.role = input.role;
    if (input.isActive !== undefined) patch.isActive = input.isActive;
    // Null clears a name; omitted leaves it alone. Editing one's own name is allowed -- the
    // self-protection above is about access, and a name grants nothing.
    if (input.firstName !== undefined) patch.firstName = input.firstName;
    if (input.lastName !== undefined) patch.lastName = input.lastName;

    const [updated] = await this.deps.db.update(user).set(patch).where(eq(user.id, id)).returning();
    if (!updated) throw new NotFoundError("User");

    // Deactivation must take effect now, not whenever the cookie happens to
    // expire. This is the reason sessions are server-side rather than JWTs.
    if (input.isActive === false) {
      await this.deps.sessions.revokeAllForUser(id);
    }

    await this.deps.audit.record({
      actor,
      action: "user.update",
      targetType: "user",
      targetId: id,
      metadata: {
        email: updated.email,
        before: {
          role: existing.role,
          isActive: existing.isActive,
          firstName: existing.firstName,
          lastName: existing.lastName,
        },
        after: {
          role: updated.role,
          isActive: updated.isActive,
          firstName: updated.firstName,
          lastName: updated.lastName,
        },
      },
    });

    return this.getById(id);
  }

  /**
   * Change how an existing account signs in.
   *
   * Both directions are destructive to a credential, which is why neither is folded into
   * `update`: converting to the directory discards the password hash, and converting away
   * from it has to issue a new password because the account would otherwise have no way in
   * at all.
   *
   * Sessions are revoked either way. The basis on which this person was authenticated has
   * just changed, and the common reason to convert an account to the directory is that its
   * local password should no longer work -- leaving live sessions open would defeat exactly
   * that.
   */
  async setSignInMethod(
    id: string,
    input: SetSignInMethod,
    actor: Actor,
  ): Promise<UserCredentialResponse> {
    const existing = await this.requireUser(id);
    const directory = input.method === "directory";
    const target: AuthProviderName = directory ? "oidc" : "local";

    if (existing.authProvider === target) {
      throw new ConflictError(
        directory
          ? `"${existing.email}" already signs in through the directory.`
          : `"${existing.email}" already signs in with a local password.`,
      );
    }

    if (directory) await this.assertNotLastLocalAdmin(existing);

    /*
      A generated password, not a null one, when coming back from the directory.

      An account with no hash and `auth_provider = 'local'` cannot be signed into by any
      route: the local provider has nothing to compare against, and there is no self-service
      recovery to fall back on. The only honest conversion is one that produces a credential
      to hand over, which is why this returns the same shape as a password reset.
    */
    const password = directory ? null : generatePassword();

    const [updated] = await this.deps.db
      .update(user)
      .set({
        authProvider: target,
        passwordHash: password === null ? null : await hashPassword(password),
        /*
          Cleared in both directions.

          Going to the directory it is already null, and setting it again costs nothing.
          Coming back from it, this is the part that is easy to miss: the row would otherwise
          keep asserting a directory identity that no longer applies to it, and the next
          account legitimately created for that person would be matched against a stale claim.
        */
        authSubject: null,
        // Nothing to change for a directory account, and the flag would refuse every
        // authenticated route while offering a form that cannot clear it.
        mustChangePassword: !directory,
        updatedAt: new Date(),
      })
      .where(eq(user.id, id))
      .returning();
    if (!updated) throw new NotFoundError("User");

    await this.deps.sessions.revokeAllForUser(id);

    await this.deps.audit.record({
      actor,
      action: "user.sign_in_method_set",
      targetType: "user",
      targetId: id,
      // The transition, never the credential that came out of it -- not even its length.
      metadata: {
        email: updated.email,
        from: existing.authProvider,
        to: updated.authProvider,
        passwordIssued: password !== null,
      },
    });

    return {
      user: await this.getById(id),
      temporaryPassword: password ?? undefined,
    };
  }

  /**
   * Refuses to leave the platform with no administrator holding a local password.
   *
   * The scenario this exists for happened during this platform's own rollout: the directory
   * became unreachable from the server, and every sign-in through it failed for reasons that
   * took three rounds of diagnosis to find. If every administrator had been directory-backed
   * by then, there would have been no way into the admin screens to read the diagnosis - the
   * one screen that could explain the outage would have been behind the outage.
   *
   * So one active administrator must always keep a password. It is the break-glass account,
   * and this is the check that stops it being converted away by accident.
   */
  private async assertNotLastLocalAdmin(target: {
    id: string;
    role: string;
    isActive: boolean;
    email: string;
    authProvider: AuthProviderName;
  }): Promise<void> {
    if (target.role !== "admin" || !target.isActive || target.authProvider !== "local") return;

    const rows = await this.deps.db.execute<Row<{ count: number | string }>>(sql`
      SELECT count(*)::int AS count FROM "user"
       WHERE role = 'admin'
         AND is_active = true
         AND auth_provider = 'local'
         AND id <> ${target.id}::uuid
    `);

    if (Number(rowsOf(rows)[0]?.count ?? 0) === 0) {
      throw new BadRequestError(
        `"${target.email}" is the only active administrator who can sign in with a password. ` +
          "Keep one, or an outage at the directory locks everybody out of the admin screens - " +
          "including the page that would explain the outage. Give another administrator a local " +
          "password first.",
      );
    }
  }

  /**
   * Issue a new password for someone else's account.
   *
   * Always revokes every session for that user: the reason to reset a password
   * is usually that the old one is compromised or forgotten, and leaving live
   * sessions open would defeat the first case entirely.
   */
  async resetPassword(
    id: string,
    input: ResetUserPasswordRequest,
    actor: Actor,
  ): Promise<UserCredentialResponse> {
    const existing = await this.requireUser(id);

    if (existing.authProvider !== "local") {
      throw new BadRequestError(
        `Passwords for ${existing.authProvider} accounts are managed by that directory, not here.`,
      );
    }

    const password = input.password ?? generatePassword();
    const passwordHash = await hashPassword(password);

    await this.deps.db
      .update(user)
      .set({ passwordHash, mustChangePassword: input.mustChangePassword, updatedAt: new Date() })
      .where(eq(user.id, id));

    const revoked = await this.deps.sessions.revokeAllForUser(id);

    await this.deps.audit.record({
      actor,
      action: "user.reset_password",
      targetType: "user",
      targetId: id,
      metadata: {
        email: existing.email,
        mustChangePassword: input.mustChangePassword,
        generated: input.password === undefined,
        sessionsRevoked: revoked,
      },
    });

    return { user: await this.getById(id), temporaryPassword: password };
  }

  async remove(id: string, actor: Actor): Promise<void> {
    const existing = await this.requireUser(id);
    await this.assertNotLastAdmin(existing, actor, { isActive: false });

    // Recorded before the delete so the actor's own row can still be referenced
    // if an admin ever deletes themselves through a future code path. The audit
    // table's actor FK is ON DELETE SET NULL and `actorEmail` is denormalised,
    // so the trail stays readable either way.
    await this.deps.audit.record({
      actor,
      action: "user.delete",
      targetType: "user",
      targetId: id,
      metadata: { email: existing.email, role: existing.role },
    });

    // `session` cascades on user delete; `audit_log.actor_user_id` nulls out.
    await this.deps.db.delete(user).where(eq(user.id, id));
  }

  // -------------------------------------------------------------------------

  private async requireUser(id: string) {
    const [row] = await this.deps.db.select().from(user).where(eq(user.id, id)).limit(1);
    if (!row) throw new NotFoundError("User");
    return row;
  }

  /**
   * Refuses any change that would leave the estate with no usable admin, and
   * any change an admin makes to their own account's access.
   */
  private async assertNotLastAdmin(
    target: { id: string; role: string; isActive: boolean; email: string },
    actor: Actor,
    change: { role?: "admin" | "user"; isActive?: boolean },
  ): Promise<void> {
    if (target.id === actor.id) {
      throw new BadRequestError(
        "You cannot deactivate, demote, or delete your own account. Ask another administrator.",
      );
    }

    if (target.role !== "admin" || !target.isActive) return;

    const losesAdmin = change.role === "user" || change.isActive === false;
    if (!losesAdmin) return;

    const rows = await this.deps.db.execute<Row<{ count: number | string }>>(sql`
      SELECT count(*)::int AS count FROM "user"
      WHERE role = 'admin' AND is_active = true AND id <> ${target.id}::uuid
    `);
    const remaining = Number(rowsOf(rows)[0]?.count ?? 0);

    if (remaining === 0) {
      throw new BadRequestError(
        `"${target.email}" is the only active administrator. Promote another account first - ` +
          "there is no self-service password recovery, so an estate with no admin cannot be recovered from the UI.",
      );
    }
  }
}

// ---------------------------------------------------------------------------

/**
 * Whether an account can reach anything, as one SQL expression over `u`.
 *
 * Coarse by design, and the comment on `UserSummary.hasAccess` says why: it finds accounts that
 * plainly reach nothing -- no estate, or narrowed to no grants, and on no squad that grants
 * anything -- rather than computing the exact intersection for every row of a list.
 */
const HAS_ACCESS: SQL = sql`(
  u.role = 'admin'
  OR EXISTS (SELECT 1 FROM tribe_manager tm JOIN tribe_application ta ON ta.tribe_id = tm.tribe_id WHERE tm.user_id = u.id)
  OR EXISTS (
    SELECT 1 FROM ${SQUAD_PEOPLE} sm
     WHERE sm.user_id = u.id
       AND (EXISTS (SELECT 1 FROM squad_group sg WHERE sg.squad_id = sm.squad_id)
            OR EXISTS (SELECT 1 FROM ${SQUAD_APPLICATIONS} sa WHERE sa.squad_id = sm.squad_id))
  )
  OR (
    EXISTS (SELECT 1 FROM user_environment ue WHERE ue.user_id = u.id)
    AND (
      NOT u.application_access_restricted
      OR EXISTS (SELECT 1 FROM user_group ug WHERE ug.user_id = u.id)
      OR EXISTS (SELECT 1 FROM user_application ua WHERE ua.user_id = u.id)
    )
  )
)`;

/** The columns every summary query selects, so the list and the single read cannot drift. */
const USER_COLUMNS: SQL = sql`
  u.id, u.email, u.first_name, u.last_name, u.role, u.auth_provider, u.is_active,
  u.must_change_password, u.application_access_restricted,
  u.last_login_at, u.created_at,
  (SELECT count(*) FROM session s WHERE s.user_id = u.id AND s.expires_at > now())::int
    AS active_sessions,
  COALESCE((
    SELECT json_agg(json_build_object('id', sq.id, 'name', sq.name, 'isLead', sm.is_lead) ORDER BY lower(sq.name))
      FROM squad_member sm JOIN squad sq ON sq.id = sm.squad_id
     WHERE sm.user_id = u.id
  ), '[]'::json) AS squads,
  COALESCE((
    SELECT json_agg(json_build_object('id', t.id, 'name', t.name) ORDER BY lower(t.name))
      FROM tribe_manager tm JOIN tribe t ON t.id = tm.tribe_id
     WHERE tm.user_id = u.id
  ), '[]'::json) AS managed_tribes,
  ${HAS_ACCESS} AS has_access`;

interface UserQueryRow {
  id: string;
  email: string;
  first_name: string | null;
  last_name: string | null;
  role: "admin" | "user";
  /*
    The shared union, not a copy of it. Spelling the providers out here meant adding one
    broke this file rather than widening with it, which is how a directory-backed account
    became a type error in a query row that only ever passes the value through.
  */
  auth_provider: AuthProviderName;
  is_active: boolean;
  must_change_password: boolean;
  application_access_restricted: boolean;
  last_login_at: Date | string | null;
  created_at: Date | string;
  active_sessions: number | string;
  squads: Array<{ id: string; name: string; isLead: boolean }> | null;
  managed_tribes: Array<{ id: string; name: string }> | null;
  has_access: boolean;
  total?: number | string;
}

function toUserSummary(row: UserQueryRow): UserSummary {
  return {
    id: row.id,
    email: row.email,
    firstName: row.first_name,
    lastName: row.last_name,
    role: row.role,
    authProvider: row.auth_provider,
    isActive: row.is_active,
    mustChangePassword: row.must_change_password,
    applicationAccessRestricted: row.application_access_restricted,
    squads: row.squads ?? [],
    managedTribes: row.managed_tribes ?? [],
    hasAccess: row.has_access === true,
    lastLoginAt: toIso(row.last_login_at),
    activeSessions: Number(row.active_sessions),
    createdAt: toIso(row.created_at)!,
  };
}
