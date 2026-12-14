import { describe, expect, it, vi } from "vitest";
import { AuthService } from "../../src/modules/auth/auth.service.js";

/** Signing in with the AD password on the login form: who gets in, to which account, and the attempt limit. */

const PERSON = { id: "guid-alice", dn: "CN=Alice,DC=corp,DC=example", email: "alice@corp.example", name: "Alice Andersen", enabled: true, login: "alice" };

function harness(opts: {
  /** The row found by the typed name (email) at the start of login. */
  existing?: Record<string, unknown> | null;
  /** Rows answered in turn: by directory id, then by email. */
  lookups?: unknown[][];
  person?: typeof PERSON | null | "unavailable";
  check?: "ok" | "wrong" | "locked" | "expired" | "disabled" | "unavailable";
  working?: boolean;
  failures?: number;
  fromSquads?: { personId: string; squads: string[] } | null;
}) {
  const lookups = [opts.existing === undefined ? [] : opts.existing ? [opts.existing] : [], ...(opts.lookups ?? [])];
  let inserted: Record<string, unknown> | null = null;
  const updates: unknown[] = [];
  const db = {
    select: () => ({ from: () => ({ where: () => ({ limit: async () => lookups.shift() ?? [] }) }) }),
    insert: () => ({
      values: (v: Record<string, unknown>) => {
        inserted = v;
        return { onConflictDoNothing: () => ({ returning: async () => [{ id: "new-user", isActive: true, ...v }] }) };
      },
    }),
    update: () => ({ set: (v: unknown) => ({ where: async () => void updates.push(v) }) }),
    execute: async () => ({ rows: [] }),
  };
  const record = vi.fn(async () => {});
  const requestRecord = vi.fn(async () => true);
  const local = { name: "local", authenticate: vi.fn(async () => ({ ok: true, user: { id: "local-user" } })) };
  const ad = {
    working: async () => opts.working !== false,
    person: vi.fn(async () => (opts.person === undefined ? PERSON : opts.person)),
    check: vi.fn(async () => opts.check ?? "ok"),
  };
  const svc = new AuthService({
    db: db as never,
    config: {} as never,
    providers: { require: () => local, get: (n: string) => (n === "local" ? local : undefined), provisioningProviders: () => [] } as never,
    sessions: { create: async () => ({ token: "t", expiresAt: new Date() }) } as never,
    accessRequests: { record: requestRecord, resolveOnSignIn: async () => {} } as never,
    logger: { warn: vi.fn(), error: vi.fn() },
    audit: { record: vi.fn(async () => {}) },
    signInLog: { record, recentAdFailures: async () => opts.failures ?? 0 },
    directoryMembership: () => ({
      applyForSignIn: async () => "unchanged" as const,
      accountFromSquads: async () => (opts.fromSquads === undefined ? null : opts.fromSquads),
    }),
    directoryPassword: () => ad,
  });
  const login = (name = "alice", password = "Pw-1") => svc.login({ email: name, password }, { ipAddress: "10.0.0.9" });
  return { login, record, requestRecord, ad, local, inserted: () => inserted, updates };
}

const logged = (h: ReturnType<typeof harness>) => (h.record.mock.calls.at(-1) as unknown[] | undefined)?.[0] as Record<string, unknown>;

describe("AD password sign-in", () => {
  it("reaches the account tied to the AD person, and logs it as an AD sign-in", async () => {
    const h = harness({ lookups: [[{ id: "u-alice", isActive: true, authProvider: "oidc", directoryId: PERSON.id }]] });
    const out = await h.login("CORP\\alice");
    expect(out.user.id).toBe("u-alice");
    expect(h.ad.check).toHaveBeenCalledWith(PERSON, "Pw-1");
    expect(logged(h)).toMatchObject({ method: "ad", outcome: "ok", userId: "u-alice", directoryId: PERSON.id });
  });

  it("ties a single sign-on account found by email to the AD person, so both ways reach it", async () => {
    const h = harness({ lookups: [[], [{ id: "u-sso", isActive: true, authProvider: "oidc", directoryId: null, email: PERSON.email }]] });
    expect((await h.login()).user.id).toBe("u-sso");
    expect(h.updates).toContainEqual(expect.objectContaining({ directoryId: PERSON.id }));
  });

  it("creates the account of someone in a linked squad, with no single sign-on subject yet", async () => {
    const h = harness({ lookups: [[], []], fromSquads: { personId: PERSON.id, squads: ["Payments"] } });
    const out = await h.login();
    expect(out.user.id).toBe("new-user");
    expect(h.inserted()).toMatchObject({ email: PERSON.email, directoryId: PERSON.id, authSubject: null, projectAccessRestricted: true, firstName: "Alice", lastName: "Andersen" });
    expect(logged(h)).toMatchObject({ outcome: "ok", accountCreated: true });
  });

  it("puts someone in no linked squad on the waiting list", async () => {
    const h = harness({ lookups: [[], []], fromSquads: null });
    await expect(h.login()).rejects.toMatchObject({ statusCode: 403 });
    expect(h.requestRecord).toHaveBeenCalledWith(expect.objectContaining({ subject: PERSON.id, email: PERSON.email }), { provider: "ad", reason: "no_account" });
    expect(logged(h)).toMatchObject({ outcome: "no_account" });
  });

  it("refuses a wrong password, an unknown name and an unreachable AD with the right result", async () => {
    const wrong = harness({ check: "wrong" });
    await expect(wrong.login()).rejects.toMatchObject({ statusCode: 401 });
    expect(logged(wrong)).toMatchObject({ outcome: "wrong_password", directoryId: PERSON.id });

    const nobody = harness({ person: null });
    await expect(nobody.login("ghost")).rejects.toMatchObject({ statusCode: 401 });
    expect(logged(nobody)).toMatchObject({ outcome: "wrong_password", directoryId: null });
    expect(nobody.ad.check).not.toHaveBeenCalled();

    const down = harness({ person: "unavailable" });
    await expect(down.login()).rejects.toMatchObject({ statusCode: 401 });
    expect(logged(down)).toMatchObject({ outcome: "unavailable" });
  });

  it("says when AD locked the account or the password expired", async () => {
    const locked = harness({ check: "locked" });
    await expect(locked.login()).rejects.toThrow(/locked/);
    expect(logged(locked)).toMatchObject({ outcome: "ad_locked" });
    const expired = harness({ check: "expired" });
    await expect(expired.login()).rejects.toThrow(/expired/);
    expect(logged(expired)).toMatchObject({ outcome: "password_expired" });
  });

  it("pauses a person after five wrong passwords without asking AD, so AD's own lockout is not run down", async () => {
    const h = harness({ failures: 5 });
    await expect(h.login()).rejects.toThrow(/Too many wrong passwords/);
    expect(h.ad.check).not.toHaveBeenCalled();
    expect(logged(h)).toMatchObject({ outcome: "locked" });
    const four = harness({ failures: 4, lookups: [[{ id: "u-alice", isActive: true, authProvider: "oidc", directoryId: PERSON.id }]] });
    expect((await four.login()).user.id).toBe("u-alice");
  });

  it("leaves accounts with a platform password on that password", async () => {
    const h = harness({ existing: { id: "local-user", authProvider: "local" } });
    await h.login("admin@corp.example");
    expect(h.local.authenticate).toHaveBeenCalled();
    expect(h.ad.person).not.toHaveBeenCalled();
  });

  it("refuses an AD person whose address a platform-password account holds", async () => {
    const h = harness({ lookups: [[], [{ id: "u-local", authProvider: "local", email: PERSON.email }]] });
    await expect(h.login()).rejects.toThrow(/platform password/);
    expect(logged(h)).toMatchObject({ outcome: "local_account" });
  });

  it("is not used while switched off: a single sign-on account then gets the usual refusal, not an error", async () => {
    const h = harness({ working: false, existing: { id: "u-sso", authProvider: "oidc" } });
    await expect(h.login("alice@corp.example")).rejects.toMatchObject({ statusCode: 401 });
    expect(h.ad.person).not.toHaveBeenCalled();
  });
});
