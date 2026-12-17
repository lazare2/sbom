import { and, desc, eq } from "drizzle-orm";
import type { IngestTokenSummary } from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { environment, ingestToken } from "../../db/schema.js";
import { generateToken, safeCompareHex, sha256Hex, tokenSuffix } from "../../lib/crypto.js";

export interface VerifiedIngestToken {
  /** Named token that authenticated the request, recorded on the scan row. */
  name: string;
  source: "env" | "db";
  /**
   * The one estate this token may write to, or null for a token that may write to any.
   *
   * An unbound token is the deliberate escape hatch for a single deployment-wide CI
   * credential, and it is why the environment field on the upload exists at all. What it
   * costs is that a leak is no longer contained to one estate, which is exactly the
   * trade-off a bound token removes -- so the admin screen labels it plainly rather than
   * offering it as just another option.
   *
   * Tokens configured in INGEST_TOKENS are always null here: they have no database row to
   * carry a binding, so they upload to any environment and each upload must name one.
   */
  environmentId: string | null;
}

/** Throttle for `last_used_at`: one write per token per minute, not one per scan. */
const LAST_USED_THROTTLE_MS = 60_000;

/**
 * Bearer-token authentication for the CI/CD ingest endpoint.
 *
 * These tokens attest "a trusted CI system is calling", not which project is
 * being reported - project identity comes entirely from the `app_name` form
 * field, per the integration design. That means a leaked token can write a scan
 * for any project name, which is the accepted trade-off for a single
 * group-level CI variable; individually-named tokens exist so the blast radius
 * can be scoped and rotated per environment.
 */
export class IngestTokenService {
  /** Precomputed hashes of the env-configured tokens, so verification is a compare. */
  private readonly envTokenHashes: ReadonlyArray<{ name: string; hash: string }>;
  private readonly lastUsedWrites = new Map<string, number>();

  constructor(
    private readonly deps: { db: Database; config: Config },
  ) {
    this.envTokenHashes = deps.config.INGEST_TOKENS.map((t) => ({
      name: t.name,
      hash: sha256Hex(t.token),
    }));
  }

  /** True when no token is configured anywhere, which the server warns about at boot. */
  hasEnvTokens(): boolean {
    return this.envTokenHashes.length > 0;
  }

  /**
   * Extract a bearer token from an Authorization header.
   *
   * Returns null rather than throwing so the caller decides the status code;
   * a missing and a malformed header are the same 401 to the client.
   */
  static parseBearer(headerValue: string | undefined): string | null {
    if (!headerValue) return null;
    const match = /^Bearer\s+(.+)$/i.exec(headerValue.trim());
    return match?.[1]?.trim() || null;
  }

  async verify(token: string): Promise<VerifiedIngestToken | null> {
    const hash = sha256Hex(token);

    // Env tokens are compared in constant time. The DB path looks the token up
    // by its hash in a unique index instead, which reveals nothing through
    // timing because the hash is what is being matched, not the secret.
    for (const candidate of this.envTokenHashes) {
      if (safeCompareHex(candidate.hash, hash)) {
        return { name: candidate.name, source: "env", environmentId: null };
      }
    }

    const [row] = await this.deps.db
      .select({ id: ingestToken.id, name: ingestToken.name, environmentId: ingestToken.environmentId })
      .from(ingestToken)
      .where(and(eq(ingestToken.tokenHash, hash), eq(ingestToken.isActive, true)))
      .limit(1);

    if (!row) return null;

    void this.recordUsage(row.id);
    return { name: row.name, source: "db", environmentId: row.environmentId };
  }

  /**
   * Best-effort `last_used_at` bookkeeping, throttled and deliberately not
   * awaited by the caller: it is operational nice-to-have, and an ingest must
   * never fail because this write did.
   */
  private async recordUsage(tokenId: string): Promise<void> {
    const now = Date.now();
    const previous = this.lastUsedWrites.get(tokenId) ?? 0;
    if (now - previous < LAST_USED_THROTTLE_MS) return;
    this.lastUsedWrites.set(tokenId, now);
    try {
      await this.deps.db
        .update(ingestToken)
        .set({ lastUsedAt: new Date(now) })
        .where(eq(ingestToken.id, tokenId));
    } catch {
      // Ignored on purpose.
    }
  }

  /**
   * Every token the ingest endpoint would accept, database and environment
   * alike.
   *
   * Env tokens are included deliberately. Listing only the database rows would
   * tell an admin "there are no tokens" on a deployment where CI is
   * authenticating perfectly well through `INGEST_TOKENS`, and the natural next
   * step from that - minting a replacement - is exactly the wrong move.
   */
  async list(): Promise<IngestTokenSummary[]> {
    const rows = await this.deps.db
      .select({ token: ingestToken, environmentName: environment.name })
      .from(ingestToken)
      .leftJoin(environment, eq(environment.id, ingestToken.environmentId))
      .orderBy(desc(ingestToken.createdAt));

    const fromDb: IngestTokenSummary[] = rows.map(({ token: r, environmentName }) => ({
      id: r.id,
      name: r.name,
      description: r.description,
      tokenSuffix: r.tokenSuffix,
      isActive: r.isActive,
      source: "db",
      environmentId: r.environmentId,
      environmentName,
      lastUsedAt: r.lastUsedAt?.toISOString() ?? null,
      revokedAt: r.revokedAt?.toISOString() ?? null,
      createdAt: r.createdAt.toISOString(),
    }));

    const fromEnv: IngestTokenSummary[] = this.deps.config.INGEST_TOKENS.map((t) => ({
      id: null,
      name: t.name,
      description: null,
      tokenSuffix: tokenSuffix(t.token),
      isActive: true,
      source: "env",
      environmentId: null,
      environmentName: null,
      lastUsedAt: null,
      revokedAt: null,
      createdAt: null,
    }));

    return [...fromEnv, ...fromDb];
  }

  /**
   * Mint a new named token. The plaintext is returned exactly once - only its
   * hash is stored, so it cannot be recovered afterwards.
   */
  /**
   * Mint a token.
   *
   * `environmentId` is required rather than optional, and null has to be written out. A
   * token that may write to every estate is a different thing from one that may write to
   * one, and defaulting to the broader of the two because a caller left a field off is how
   * a deployment ends up with unrestricted credentials nobody chose.
   */
  async create(opts: {
    name: string;
    environmentId: string | null;
    description?: string | null;
    createdByUserId?: string | null;
  }): Promise<{ token: string; id: string }> {
    const token = generateToken(32);
    const [row] = await this.deps.db
      .insert(ingestToken)
      .values({
        name: opts.name,
        environmentId: opts.environmentId,
        description: opts.description ?? null,
        tokenHash: sha256Hex(token),
        tokenSuffix: tokenSuffix(token),
        createdByUserId: opts.createdByUserId ?? null,
      })
      .returning({ id: ingestToken.id });
    if (!row) throw new Error("failed to create ingest token");
    return { token, id: row.id };
  }

  /**
   * Renames a token, changes its environment (null: any environment) and/or its description; a field left
   * undefined is kept. The environment is read again on every upload, so a change applies from
   * the next one; the token's secret stays the same. Returns what it was before.
   */
  async update(
    id: string,
    patch: { name?: string; environmentId?: string | null; description?: string | null },
  ): Promise<{ name: string; environmentId: string | null; description: string | null } | null> {
    return this.deps.db.transaction(async (tx) => {
      const [before] = await tx
        .select({
          name: ingestToken.name,
          environmentId: ingestToken.environmentId,
          description: ingestToken.description,
        })
        .from(ingestToken)
        .where(eq(ingestToken.id, id))
        .for("update")
        .limit(1);
      if (!before) return null;
      const set: { name?: string; environmentId?: string | null; description?: string | null } = {};
      // Builds keep the name they were uploaded under (scan.ingest_token_name), so history stays true.
      if (patch.name !== undefined) set.name = patch.name;
      if (patch.environmentId !== undefined) set.environmentId = patch.environmentId;
      if (patch.description !== undefined) set.description = patch.description;
      if (Object.keys(set).length > 0) await tx.update(ingestToken).set(set).where(eq(ingestToken.id, id));
      return before;
    });
  }

  async revoke(id: string): Promise<boolean> {
    const rows = await this.deps.db
      .update(ingestToken)
      .set({ isActive: false, revokedAt: new Date() })
      .where(eq(ingestToken.id, id))
      .returning({ id: ingestToken.id });
    return rows.length > 0;
  }

  /**
   * Removes the row outright, active or not, and frees its name.
   *
   * Revoking keeps the row so a list of tokens stays a history -- and keeps its name taken,
   * because names are unique. That made "rotate the Jenkins token" mean inventing `jenkins-2`,
   * then `jenkins-3`. Deleting is the way to reuse a name.
   *
   * Nothing else points at this row: a scan records the token's *name* as text, not its id, so
   * every build it submitted keeps saying which token sent it after the row is gone.
   */
  async remove(id: string): Promise<{ name: string; wasActive: boolean } | null> {
    const rows = await this.deps.db
      .delete(ingestToken)
      .where(eq(ingestToken.id, id))
      .returning({ name: ingestToken.name, isActive: ingestToken.isActive });
    const row = rows[0];
    return row ? { name: row.name, wasActive: row.isActive } : null;
  }
}
