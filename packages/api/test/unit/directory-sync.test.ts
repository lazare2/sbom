import { describe, expect, it, vi } from "vitest";
import type { DirectoryPerson } from "@sbom/shared";
import { DirectoryError } from "../../src/modules/directory/connector.js";
import { DIRECTORY_SYNC_KEY, DirectorySyncService } from "../../src/modules/directory/sync.service.js";

/** The sync: linked squads made equal to their directory groups, with the safety rules. */

const G_PAY = "11111111-1111-1111-1111-111111111111";
const G_LED = "22222222-2222-2222-2222-222222222222";

interface Data {
  links: Array<{ squad_id: string; squad_name: string; group_id: string; group_name: string; group_dn: string; origin?: string; status?: string }>;
  users: Array<{ id: string; email: string; first_name?: string | null; last_name?: string | null; directory_id?: string | null; auth_provider?: string; role?: string; is_active?: boolean }>;
  members: Array<{ squad_id: string; user_id: string; source?: "directory" | "manual" }>;
  groups: Record<string, DirectoryPerson[] | "missing">;
  /** Group names by id, for groups other than the two squads'. */
  names?: Record<string, string>;
  /** What listGroups returns: every group the rule may test. */
  allGroups?: Array<{ id: string; name: string }>;
  /** Rows already in directory_group_candidate. */
  candidates?: Array<{ group_id: string; dismissed: boolean }>;
  settings?: Record<string, unknown>;
  applied?: boolean;
  failWith?: Error;
}

function setup(data: Data) {
  const stored = new Map<string, unknown>();
  if (data.applied || data.settings) {
    stored.set(DIRECTORY_SYNC_KEY, {
      ...(data.applied ? { lastAppliedAt: "2026-11-01T00:00:00Z" } : {}),
      ...(data.settings ? { settings: data.settings } : {}),
    });
  }
  const txStatements: string[] = [];
  const execute = vi.fn(async (q: unknown) => {
    const t = JSON.stringify(q);
    if (t.includes("FROM setting WHERE key")) return { rows: stored.has(DIRECTORY_SYNC_KEY) ? [{ value: stored.get(DIRECTORY_SYNC_KEY) }] : [] };
    if (t.includes("FROM squad_directory_link l JOIN squad s")) return { rows: data.links };
    if (t.includes('FROM \\"user\\"')) {
      return {
        rows: data.users.map((u) => ({
          first_name: null, last_name: null, directory_id: null, auth_provider: "oidc", role: "user", is_active: true, ...u,
        })),
      };
    }
    if (t.includes("FROM squad_member WHERE squad_id")) return { rows: data.members };
    if (t.includes("FROM directory_group_candidate")) return { rows: data.candidates ?? [] };
    return { rows: [] };
  });
  const db = {
    execute,
    insert: () => ({
      values: (v: { key: string; value: unknown }) => ({
        onConflictDoUpdate: async () => void stored.set(v.key, JSON.parse(JSON.stringify(v.value))),
      }),
    }),
    transaction: vi.fn(async (fn: (tx: unknown) => Promise<void>) =>
      fn({ execute: async (q: unknown) => void txStatements.push(JSON.stringify(q)) }),
    ),
  };
  const connector = {
    group: vi.fn(async (id: string) => {
      if (data.failWith) throw data.failWith;
      if (data.groups[id] === "missing") return null;
      const name = data.names?.[id] ?? (id === G_PAY ? "Squad Payments" : "Squad Ledger");
      return { id, name, dn: `CN=${id}`, description: null };
    }),
    listGroups: vi.fn(async (_o: { nameStartsWith?: string | null }) =>
      (data.allGroups ?? []).map((g) => ({ ...g, dn: `CN=${g.name}`, description: null })),
    ),
    members: vi.fn(async (id: string) => data.groups[id] as DirectoryPerson[]),
  };
  const audit = { record: vi.fn(async () => {}) };
  const sessions = { revokeAllForUser: vi.fn(async () => 0) };
  const svc = new DirectorySyncService({
    db: db as never,
    audit: audit as never,
    directory: { enabled: async () => true, connector: async () => connector } as never,
    sessions: sessions as never,
    logger: { warn: vi.fn() } as never,
  });
  return { svc, db, txStatements, sessions, audit, stored };
}

const admin = { id: "admin-1", email: "admin@sbom.local" };
const ad = (id: string, email: string | null, enabled = true): DirectoryPerson => ({ id, email, name: email, enabled });
const payments = { squad_id: "sq-pay", squad_name: "Payments", group_id: G_PAY, group_name: "Squad Payments", group_dn: "CN=pay" };
const ledger = { squad_id: "sq-led", squad_name: "Ledger", group_id: G_LED, group_name: "Squad Ledger", group_dn: "CN=led" };

describe("matching people", () => {
  it("matches by email the first time and keeps the directory id; others are listed, not created", async () => {
    const { svc } = setup({
      links: [payments],
      users: [{ id: "u-alice", email: "alice@corp.example" }],
      members: [],
      groups: { [G_PAY]: [ad("ad-alice", "alice@corp.example"), ad("ad-newbie", "new@corp.example"), ad("ad-dave", null)] },
    });
    const plan = await svc.preview();
    expect(plan.squads[0]!.add.map((p) => p.userId)).toEqual(["u-alice"]);
    expect(plan.newlyMatched).toBe(1);
    expect(plan.notInPlatform.map((p) => p.email)).toEqual(["new@corp.example"]);
    expect(plan.noEmail).toHaveLength(1);
  });

  it("follows a changed address by the stored id", async () => {
    const { svc } = setup({
      links: [payments],
      users: [{ id: "u-anna", email: "anna.smith@corp.example", directory_id: "ad-anna" }],
      members: [{ squad_id: "sq-pay", user_id: "u-anna" }],
      groups: { [G_PAY]: [ad("ad-anna", "anna.jones@corp.example")] },
      applied: true,
    });
    const plan = await svc.preview();
    expect(plan.emailUpdates).toEqual([{ userId: "u-anna", from: "anna.smith@corp.example", to: "anna.jones@corp.example" }]);
    expect(plan.squads[0]!.remove).toEqual([]);
  });

  it("refuses an address that now belongs to a different directory person", async () => {
    const { svc } = setup({
      links: [payments],
      users: [{ id: "u-old", email: "j.doe@corp.example", directory_id: "ad-old-john" }],
      members: [],
      groups: { [G_PAY]: [ad("ad-new-jane", "j.doe@corp.example")] },
      applied: true,
    });
    const plan = await svc.preview();
    expect(plan.squads[0]!.add).toEqual([]);
    expect(plan.conflicts[0]!.email).toBe("j.doe@corp.example");
  });
});

describe("people disabled in the directory", () => {
  it("leave their squads; only single sign-on accounts that are not admins are deactivated", async () => {
    const { svc } = setup({
      links: [payments],
      users: [
        { id: "u-carol", email: "carol@corp.example" },
        { id: "u-local", email: "local@corp.example", auth_provider: "local" },
        { id: "u-admin", email: "boss@corp.example", role: "admin" },
        { id: "u-bob", email: "bob@corp.example" },
      ],
      members: ["u-carol", "u-local", "u-admin", "u-bob"].map((user_id) => ({ squad_id: "sq-pay", user_id })),
      groups: {
        [G_PAY]: [
          ad("a1", "carol@corp.example", false),
          ad("a2", "local@corp.example", false),
          ad("a3", "boss@corp.example", false),
          ad("a4", "bob@corp.example"),
        ],
      },
      applied: true,
    });
    const plan = await svc.preview();
    expect(plan.squads[0]!.remove.map((p) => p.userId).sort()).toEqual(["u-admin", "u-carol", "u-local"]);
    expect(plan.deactivate.map((p) => p.userId)).toEqual(["u-carol"]);
  });
});

describe("waiting for an administrator", () => {
  const base = (over: Partial<Data> = {}): Data => ({
    links: [payments],
    users: Array.from({ length: 8 }, (_, i) => ({ id: `u${i}`, email: `p${i}@corp.example` })),
    members: Array.from({ length: 8 }, (_, i) => ({ squad_id: "sq-pay", user_id: `u${i}` })),
    groups: { [G_PAY]: Array.from({ length: 8 }, (_, i) => ad(`a${i}`, `p${i}@corp.example`)) },
    applied: true,
    ...over,
  });

  it("does not wait for a small change", async () => {
    const { svc } = setup(base({ groups: { [G_PAY]: Array.from({ length: 7 }, (_, i) => ad(`a${i}`, `p${i}@corp.example`)) } }));
    expect((await svc.preview()).holdReasons).toEqual([]);
  });

  it("waits on the first sync", async () => {
    const { svc } = setup(base({ applied: false }));
    expect((await svc.preview()).holdReasons[0]).toMatch(/first sync/);
  });

  it("waits when a squad would lose more than its share", async () => {
    const { svc } = setup(base({ groups: { [G_PAY]: Array.from({ length: 5 }, (_, i) => ad(`a${i}`, `p${i}@corp.example`)) } }));
    expect((await svc.preview()).holdReasons.join(" ")).toMatch(/3 of the 8 members of "Payments"/);
  });

  it("waits when a group comes back empty, and does not touch the squad", async () => {
    const { svc, txStatements } = setup(base({ groups: { [G_PAY]: [] } }));
    const run = await svc.run("scheduled", null);
    expect(run.status).toBe("held");
    expect(run.plan!.holdReasons.join(" ")).toMatch(/leave "Payments" with nobody/);
    // Only the group's name and mark are refreshed; no member changes.
    expect(txStatements.join(" ")).not.toContain("squad_member");
  });

  it("waits when more than the limit would leave across squads", async () => {
    const users = Array.from({ length: 30 }, (_, i) => ({ id: `u${i}`, email: `p${i}@corp.example` }));
    const { svc } = setup({
      links: [payments, ledger],
      users,
      members: users.map((u, i) => ({ squad_id: i < 15 ? "sq-pay" : "sq-led", user_id: u.id })),
      groups: {
        [G_PAY]: users.slice(0, 9).map((u, i) => ad(`a${i}`, u.email)),
        [G_LED]: users.slice(15, 24).map((u, i) => ad(`b${i}`, u.email)),
      },
      applied: true,
    });
    expect((await svc.preview()).holdReasons.join(" ")).toMatch(/remove 12 people/);
  });

  it("adds the people joining while removals wait for approval", async () => {
    // Five of the eight leave the group (held: over the share), and a ninth person joins it.
    const { svc, txStatements } = setup(
      base({
        users: [...Array.from({ length: 8 }, (_, i) => ({ id: `u${i}`, email: `p${i}@corp.example` })), { id: "u-new", email: "new@corp.example" }],
        groups: { [G_PAY]: [...Array.from({ length: 3 }, (_, i) => ad(`a${i}`, `p${i}@corp.example`)), ad("a-new", "new@corp.example")] },
      }),
    );
    const run = await svc.run("scheduled", null);
    expect(run.status).toBe("held");
    expect(run.addedWhileHeld).toBe(1);
    const writes = txStatements.join(" ");
    expect(writes).toContain("INSERT INTO squad_member");
    expect(writes).toContain("u-new");
    expect(writes).not.toContain("DELETE FROM squad_member");
    expect(writes).not.toContain("is_active = false");
  });

  it("applies a held plan once an administrator approves it", async () => {
    const { svc, txStatements, stored } = setup(base({ applied: false }));
    expect((await svc.run("manual", admin)).status).toBe("held");
    expect(txStatements.join(" ")).not.toContain("squad_member");
    // Approved: the eight people are matched for the first time, so their directory ids are stored.
    const run = await svc.run("manual", admin, true);
    expect(run.status).toBe("applied");
    expect(run.trigger).toBe("approval");
    expect(txStatements.join(" ")).toContain("SET directory_id");
    expect((stored.get(DIRECTORY_SYNC_KEY) as { lastAppliedAt: string | null }).lastAppliedAt).not.toBeNull();
  });
});

describe("applying", () => {
  it("adds, removes, stores ids and deactivates in one transaction, signs the deactivated out, keeps leads", async () => {
    const { svc, db, txStatements, sessions } = setup({
      links: [payments],
      users: [
        { id: "u-alice", email: "alice@corp.example" },
        { id: "u-carol", email: "carol@corp.example", directory_id: "ad-carol" },
        { id: "u-gone", email: "gone@corp.example", directory_id: "ad-gone" },
      ],
      members: [
        { squad_id: "sq-pay", user_id: "u-carol" },
        { squad_id: "sq-pay", user_id: "u-gone" },
      ],
      groups: { [G_PAY]: [ad("ad-alice", "alice@corp.example"), ad("ad-carol", "carol@corp.example", false)] },
      applied: true,
    });
    const run = await svc.run("manual", admin, true);
    expect(run.status).toBe("applied");
    // One transaction refreshes names and marks, one makes every change.
    expect(db.transaction).toHaveBeenCalledTimes(2);
    const all = txStatements.join("\n");
    expect(all).toContain("DELETE FROM squad_member");
    expect(all).toContain("INSERT INTO squad_member");
    expect(all).toContain("SET directory_id");
    expect(all).toContain("SET is_active = false");
    // Only the leavers' rows are deleted, so the lead mark of people who stay is untouched.
    expect(all).not.toMatch(/DELETE FROM squad_member\s+WHERE squad_id = [^A]*$/m);
    expect(sessions.revokeAllForUser).toHaveBeenCalledWith("u-carol");
  });

  it("leaves a squad as it is when its group is gone", async () => {
    const { svc } = setup({
      links: [payments],
      users: [{ id: "u1", email: "a@corp.example" }],
      members: [{ squad_id: "sq-pay", user_id: "u1" }],
      groups: { [G_PAY]: "missing" },
      applied: true,
    });
    const plan = await svc.preview();
    expect(plan.squads[0]!.skipped).toMatch(/no longer exists/);
    expect(plan.totals.remove).toBe(0);
  });

  it("changes nothing when the directory cannot be read", async () => {
    const { svc, db, audit } = setup({
      links: [payments],
      users: [],
      members: [],
      groups: {},
      failWith: new DirectoryError("unreachable", "The server could not be reached."),
      applied: true,
    });
    const run = await svc.run("scheduled", null);
    expect(run.status).toBe("failed");
    expect(run.error).toMatch(/could not be reached.*Nothing was changed/);
    expect(db.transaction).not.toHaveBeenCalled();
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: "directory.sync" }));
  });
});

describe("the scheduled run", () => {
  it("runs at once the first time, then every N hours", async () => {
    const { svc, stored } = setup({ links: [], users: [], members: [], groups: {}, applied: true, settings: { everyHours: 4 } });
    await svc.tick(new Date(2026, 10, 25, 9, 0));
    const first = (stored.get(DIRECTORY_SYNC_KEY) as { lastRun: { at: string; trigger: string } }).lastRun;
    expect(first.trigger).toBe("scheduled");
    await svc.tick(new Date(2026, 10, 25, 12, 59));
    expect((stored.get(DIRECTORY_SYNC_KEY) as { lastRun: { at: string } }).lastRun.at).toBe(first.at);
    await svc.tick(new Date(2026, 10, 25, 13, 0));
    expect((stored.get(DIRECTORY_SYNC_KEY) as { lastRun: { at: string } }).lastRun.at).not.toBe(first.at);
  });

  it("reads settings saved by 0.7.6 (a nightly hour) as every hour", async () => {
    const { svc } = setup({ links: [], users: [], members: [], groups: {}, settings: { hour: 3, maxRemovals: 5, maxSquadSharePct: 25 } });
    const state = await svc.state();
    expect(state.settings).toMatchObject({ everyHours: 1, maxRemovals: 5, groupPattern: null });
  });

  it("is next due N hours after the last, or within a minute if none ran", async () => {
    const { nextRun } = await import("../../src/modules/directory/sync.service.js");
    const now = new Date(2026, 10, 25, 10, 0);
    expect(nextRun(4, null, now)).toEqual(new Date(2026, 10, 25, 10, 1));
    expect(nextRun(4, new Date(2026, 10, 25, 9, 0).toISOString(), now)).toEqual(new Date(2026, 10, 25, 13, 0));
  });
});

describe("people added by hand", () => {
  it("stay on a linked squad whatever the group says, and are not added a second time", async () => {
    const { svc, txStatements } = setup({
      links: [payments],
      users: [
        { id: "u-alice", email: "alice@corp.example" },
        { id: "u-guest", email: "guest@partner.example" },
      ],
      members: [
        { squad_id: "sq-pay", user_id: "u-alice", source: "manual" },
        { squad_id: "sq-pay", user_id: "u-guest", source: "manual" },
      ],
      groups: { [G_PAY]: [ad("ad-alice", "alice@corp.example")] },
      applied: true,
    });
    const run = await svc.run("manual", admin);
    expect(run.plan!.totals).toEqual({ add: 0, remove: 0 });
    expect(txStatements.join(" ")).not.toContain("DELETE FROM squad_member");
  });

  it("only members who came through the group are removed", async () => {
    const { svc, txStatements } = setup({
      links: [payments],
      users: [{ id: "u-left", email: "left@corp.example" }],
      members: [{ squad_id: "sq-pay", user_id: "u-left", source: "directory" }, ...Array.from({ length: 9 }, (_, i) => ({ squad_id: "sq-pay", user_id: `m${i}`, source: "manual" as const }))],
      groups: { [G_PAY]: [] },
      applied: true,
    });
    const run = await svc.run("manual", admin);
    expect(run.status).toBe("applied");
    expect(run.plan!.squads[0]!.remove.map((p) => p.userId)).toEqual(["u-left"]);
    expect(txStatements.join(" ")).toMatch(/DELETE FROM squad_member.*source = 'directory'/);
  });
});

describe("the squad-group rule", () => {
  const rule = { groupPattern: "^adm", groupPatternIgnoreCase: true };
  const all = [
    { id: G_PAY, name: "adm-payments" },
    { id: "g-new", name: "ADM-Ledger" },
    { id: "g-admins", name: "Administrators" },
    { id: "g-other", name: "sales" },
  ];

  it("lists matching groups with no squad as waiting, reading only names that start with the fixed letters", async () => {
    const { svc } = setup({
      links: [{ ...payments, origin: "rule" }],
      users: [],
      members: [],
      groups: { [G_PAY]: [] },
      names: { [G_PAY]: "adm-payments" },
      allGroups: all,
      candidates: [{ group_id: "g-admins", dismissed: true }],
      settings: rule,
      applied: true,
    });
    const plan = await svc.preview();
    expect(plan.discovery).toEqual({ matched: 3, waiting: 1, newlyWaiting: ["ADM-Ledger"] });
  });

  it("puts new groups on the list and takes off those that stopped matching, also when the plan is held", async () => {
    const { svc, txStatements, audit } = setup({
      links: [],
      users: [],
      members: [],
      groups: {},
      allGroups: all,
      settings: rule,
    });
    const run = await svc.run("manual", admin);
    const sqlText = txStatements.join(" ");
    expect(sqlText).toContain("INSERT INTO directory_group_candidate");
    expect(sqlText).toContain("DELETE FROM directory_group_candidate");
    expect(sqlText).toContain("dismissed_at IS NULL");
    expect(run.plan!.discovery!.newlyWaiting).toEqual(["adm-payments", "ADM-Ledger", "Administrators"]);
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: "directory.groups_found" }));
  });

  it("leaves a squad approved from the rule as it is, marked, when its group stops matching", async () => {
    const { svc, txStatements } = setup({
      links: [{ ...payments, origin: "rule" }],
      users: [{ id: "u1", email: "a@corp.example" }],
      members: [{ squad_id: "sq-pay", user_id: "u1", source: "directory" }],
      groups: { [G_PAY]: [] },
      names: { [G_PAY]: "finance-payments" },
      allGroups: [],
      settings: rule,
      applied: true,
    });
    const run = await svc.run("manual", admin, true);
    expect(run.plan!.squads[0]!.skipped).toMatch(/no longer matches/);
    expect(run.plan!.totals.remove).toBe(0);
    expect(txStatements.join(" ")).toMatch(/UPDATE squad_directory_link.*unmatched/);
  });

  it("does not hold a squad linked by hand to the rule", async () => {
    const { svc } = setup({
      links: [payments],
      users: [],
      members: [],
      groups: { [G_PAY]: [] },
      names: { [G_PAY]: "finance-payments" },
      allGroups: [],
      settings: rule,
      applied: true,
    });
    expect((await svc.preview()).squads[0]!.skipped).toBeNull();
  });
});

describe("who is in each group", () => {
  it("is stored for every squad whose group was read, people without an account included", async () => {
    const { svc, txStatements } = setup({
      links: [payments, ledger],
      users: [],
      members: [],
      groups: { [G_PAY]: [ad("ad-new", "new@corp.example")], [G_LED]: "missing" },
      applied: true,
    });
    const run = await svc.run("manual", admin);
    expect(run.plan!.notInPlatform.map((p) => p.email)).toEqual(["new@corp.example"]);
    const all = txStatements.join(" ");
    expect(all).toContain("INSERT INTO squad_directory_member");
    // Replaced for Payments only: Ledger's group is gone, so what was last read stays.
    const deletes = txStatements.filter((t) => t.includes("DELETE FROM squad_directory_member"));
    expect(deletes).toHaveLength(1);
    expect(deletes[0]).toContain("sq-pay");
  });
});
