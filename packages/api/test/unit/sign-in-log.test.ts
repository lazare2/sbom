import { describe, expect, it, vi } from "vitest";
import { AuthService } from "../../src/modules/auth/auth.service.js";
import { SignInLogService } from "../../src/modules/auth/sign-in-log.service.js";

/** Admin > Users > Sign-ins: what is written, how it is cut down, and that it never breaks a sign-in. */

function logWith(execute: (q: unknown) => Promise<unknown>) {
  const logger = { warn: vi.fn() };
  return { log: new SignInLogService({ db: { execute: vi.fn(execute) } as never, logger }), logger };
}

describe("the sign-in log", () => {
  it("stores the login in lower case, cuts long typed text, and drops rows past 90 days", async () => {
    const seen: string[] = [];
    const { log } = logWith(async (q) => void seen.push(JSON.stringify(q)));
    await log.record({ login: `  Someone@Corp.Example${"x".repeat(500)}`, method: "password", outcome: "wrong_password" }, { userAgent: "y".repeat(900) });
    expect(seen[0]).toContain("INSERT INTO sign_in_event");
    expect(seen[0]).toContain(`someone@corp.example${"x".repeat(180)}`);
    expect(seen[0]).not.toContain("x".repeat(181));
    expect(seen[0]).not.toContain("y".repeat(201));
    expect(seen[1]).toContain("DELETE FROM sign_in_event");
  });

  it("never fails a sign-in when it cannot be written", async () => {
    const { log, logger } = logWith(async () => {
      throw new Error("database gone");
    });
    await expect(log.record({ login: "a", method: "sso", outcome: "ok" }, {})).resolves.toBeUndefined();
    expect(logger.warn).toHaveBeenCalled();
  });
});

describe("password sign-ins in the log", () => {
  function service(result: { ok: true; user: { id: string } } | { ok: false; reason: string }, existing: unknown[] = [{ id: "u1", authProvider: "local" }]) {
    const record = vi.fn(async () => {});
    const provider = { name: "local", authenticate: async () => result };
    const svc = new AuthService({
      db: {
        select: () => ({ from: () => ({ where: () => ({ limit: async () => existing }) }) }),
        update: () => ({ set: () => ({ where: async () => [] }) }),
      } as never,
      config: {} as never,
      providers: { require: () => provider, get: () => provider, provisioningProviders: () => [] } as never,
      sessions: { create: async () => ({ token: "t", expiresAt: new Date() }) } as never,
      accessRequests: {} as never,
      logger: { warn: vi.fn(), error: vi.fn() },
      signInLog: { record },
    });
    return { svc, record };
  }

  it("records a success with its account", async () => {
    const { svc, record } = service({ ok: true, user: { id: "u1" } });
    await svc.login({ email: "ana@corp.example", password: "pw" }, { ipAddress: "10.1.1.1" });
    expect(record).toHaveBeenCalledWith({ userId: "u1", login: "ana@corp.example", method: "password", outcome: "ok" }, { ipAddress: "10.1.1.1" });
  });

  it("records a wrong password against the account, and an unknown name with none", async () => {
    const wrong = service({ ok: false, reason: "invalid_credentials" });
    await expect(wrong.svc.login({ email: "ana@corp.example", password: "bad" }, {})).rejects.toThrow();
    expect(wrong.record).toHaveBeenCalledWith(expect.objectContaining({ userId: "u1", outcome: "wrong_password" }), {});

    const unknown = service({ ok: false, reason: "invalid_credentials" }, []);
    await expect(unknown.svc.login({ email: "nobody@corp.example", password: "bad" }, {})).rejects.toThrow();
    expect(unknown.record).toHaveBeenCalledWith(expect.objectContaining({ userId: null, outcome: "wrong_password" }), {});
  });

  it("records a switched-off account as such", async () => {
    const { svc, record } = service({ ok: false, reason: "account_inactive" });
    await expect(svc.login({ email: "ana@corp.example", password: "pw" }, {})).rejects.toThrow();
    expect(record).toHaveBeenCalledWith(expect.objectContaining({ outcome: "inactive" }), {});
  });
});
