import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rootCertificates } from "node:tls";
import { describe, expect, it, vi } from "vitest";
import { StrongAuthRequiredError } from "ldapts";
import { defaultDirectoryPort, directoryConnectionInputSchema, type DirectoryDiagnosis } from "@sbom/shared";
import type { DirectoryConnector } from "../../src/modules/directory/connector.js";
import { DIRECTORY_SETTING_KEY, DirectoryService } from "../../src/modules/directory/directory.service.js";
import {
  escapeFilterValue,
  explain,
  guidToBytes,
  guidToString,
  hintFor,
  isDisabled,
  trustedCertificates,
} from "../../src/modules/directory/ldap-connector.js";

import { compileRule, literalPrefix } from "../../src/modules/directory/rule.js";
import { jsonSafe } from "../../src/lib/json-safe.js";

/** Reading squad membership from Active Directory: the connection, and linking squads. */

describe("the squad-group rule", () => {
  it("reads only groups starting with the pattern's fixed letters, when it has them", () => {
    expect(literalPrefix("^adm")).toBe("adm");
    expect(literalPrefix("^adm-")).toBe("adm-");
    expect(literalPrefix("^adm\\.team")).toBe("adm.team");
    expect(literalPrefix("^adm[-_]")).toBe("adm");
    expect(literalPrefix("^adm.*squad$")).toBe("adm");
  });

  it("gives no prefix when a match could start otherwise", () => {
    expect(literalPrefix("adm")).toBeNull(); // not anchored: adm anywhere in the name
    expect(literalPrefix("^adm|^ops")).toBeNull();
    expect(literalPrefix("^(adm|ops)")).toBeNull();
    expect(literalPrefix("^[a-z]")).toBeNull();
    expect(literalPrefix("^a?dm")).toBeNull();
  });

  it("drops a letter the pattern makes optional", () => {
    expect(literalPrefix("^adms?")).toBe("adm");
    expect(literalPrefix("^admx*")).toBe("adm");
    expect(literalPrefix("^admx{0,2}")).toBe("adm");
  });

  it("matches without case by default, as AD compares names", () => {
    expect(compileRule("^adm", true)("ADM-Payments")).toBe(true);
    expect(compileRule("^adm", false)("ADM-Payments")).toBe(false);
    expect(compileRule("^adm-[a-z]+$", true)("adm-payments-old2")).toBe(false);
  });
});

describe("LDAP filter safety", () => {
  it("escapes the five characters that change a filter (RFC 4515)", () => {
    expect(escapeFilterValue("a*b(c)d\\e\0")).toBe("a\\2ab\\28c\\29d\\5ce\\00");
    // A group name cannot widen or close the query.
    expect(escapeFilterValue("*)(objectClass=*")).toBe("\\2a\\29\\28objectClass=\\2a");
    expect(escapeFilterValue("Payments Squad")).toBe("Payments Squad");
  });
});

describe("AD objectGUID", () => {
  // Microsoft's own example: {3F2504E0-4F89-11D3-9A0C-0305E82C3301} is stored little-endian in
  // its first three parts.
  const bytes = Buffer.from("E004253F894FD3119A0C0305E82C3301", "hex");

  it("reads the stored bytes as the usual text", () => {
    expect(guidToString(bytes)).toBe("3f2504e0-4f89-11d3-9a0c-0305e82c3301");
  });

  it("writes the text back as the bytes AD stores (searched as bytes, never as filter text)", () => {
    expect(guidToBytes("3F2504E0-4F89-11D3-9A0C-0305E82C3301").equals(bytes)).toBe(true);
    expect(guidToString(guidToBytes("3f2504e0-4f89-11d3-9a0c-0305e82c3301"))).toBe("3f2504e0-4f89-11d3-9a0c-0305e82c3301");
  });

  it("refuses anything that is not an id, rather than searching with it", () => {
    expect(() => guidToBytes("*")).toThrow();
    expect(() => guidToString(Buffer.alloc(4))).toThrow();
  });
});

describe("disabled accounts", () => {
  it("reads AD's userAccountControl", () => {
    expect(isDisabled("514")).toBe(true); // normal account + disabled
    expect(isDisabled("66050")).toBe(true); // + password never expires
    expect(isDisabled("512")).toBe(false);
    expect(isDisabled(null)).toBe(false);
  });
});

describe("trusted certificates", () => {
  it("adds the installation's CA files and a pasted one to the public authorities, nothing else", () => {
    const dir = mkdtempSync(join(tmpdir(), "sbom-ca-"));
    const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    writeFileSync(join(dir, "corp-root.crt"), pem);
    writeFileSync(join(dir, "README.md"), "Put certificates here.");
    writeFileSync(join(dir, "notes.pem"), "not a certificate");
    const pasted = pem.replace("MIIB", "MIIC");
    const trusted = trustedCertificates(dir, pasted);
    expect(trusted.length).toBe(rootCertificates.length + 2);
    expect(trusted).toContain(pem);
    expect(trusted).toContain(pasted);
  });

  it("works without the folder", () => {
    expect(trustedCertificates(join(tmpdir(), "no-such-folder-sbom"), null).length).toBe(rootCertificates.length);
  });
});

describe("the connection settings", () => {
  it("default to LDAPS, and offer Active Directory as the one preset tested", () => {
    const parsed = directoryConnectionInputSchema.parse({
      servers: ["dc1.corp.example", "dc2.corp.example:3269"],
      baseDn: "DC=corp,DC=example",
      bindUser: "svc-sbom@corp.example",
    });
    expect(parsed.security).toBe("ldaps");
    expect(parsed.port).toBeUndefined();
    expect(parsed.allowUnencrypted).toBe(false);
    expect(parsed.preset).toBe("active-directory");
    expect(parsed.emailAttribute).toBe("mail");
    expect(directoryConnectionInputSchema.safeParse({ ...parsed, servers: ["ldap://dc1"] }).success).toBe(false);
    expect(directoryConnectionInputSchema.safeParse({ ...parsed, preset: "openldap" }).success).toBe(false);
    expect(directoryConnectionInputSchema.safeParse({ ...parsed, caCertificate: "hello" }).success).toBe(false);
    expect(directoryConnectionInputSchema.safeParse({ ...parsed, security: "ssl" }).success).toBe(false);
  });

  it("use 636 for LDAPS and 389 for StartTLS and plain when no port is given", () => {
    expect(defaultDirectoryPort("ldaps")).toBe(636);
    expect(defaultDirectoryPort("starttls")).toBe(389);
    expect(defaultDirectoryPort("plain")).toBe(389);
  });
});

describe("explaining a failure", () => {
  it("names a server that will not sign in without encryption, and says what to use", () => {
    const e = explain(new StrongAuthRequiredError("00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking"));
    expect(e.code).toBe("encryption_required");
    expect(hintFor(e.code, "plain")).toMatch(/StartTLS on 389 or LDAPS on 636/);
  });

  it("gives a TLS failure the advice that fits how the connection was made", () => {
    expect(hintFor("tls_failed", "ldaps")).toMatch(/StartTLS on 389/);
    expect(hintFor("tls_failed", "starttls")).toMatch(/no certificate/);
  });

  it("reads AD's referral as a base DN outside the domain, and says how to write it", () => {
    const e = explain(new Error("0000202B: RefErr: DSID-0310084A, data 0, 1 access points\n\tref 1: 'corp'\n\u0000"));
    expect(e.code).toBe("base_dn_not_found");
    expect(e.message).toBe("The base DN is not in this domain.");
    expect(hintFor(e.code, "ldaps")).toMatch(/DC=corp,DC=example,DC=com/);
    expect(hintFor(e.code, "ldaps")).toMatch(/Detect/);
  });
});

describe("text kept as jsonb", () => {
  it("drops the null character PostgreSQL refuses, everywhere in the value", () => {
    const at = new Date(0);
    expect(jsonSafe({ a: "x\u0000y", b: ["\u0000", 1, null], c: { d: "ok\u0000" }, at })).toEqual({ a: "xy", b: ["", 1, null], c: { d: "ok" }, at });
  });
});

/** A setting table of one row, enough for the service. */
function fakeDb() {
  const rows = new Map<string, unknown>();
  const db = {
    rows,
    execute: vi.fn(async () => ({ rows: rows.has(DIRECTORY_SETTING_KEY) ? [{ value: rows.get(DIRECTORY_SETTING_KEY) }] : [] })),
    insert: () => ({
      values: (v: { key: string; value: unknown }) => ({
        onConflictDoUpdate: async () => {
          rows.set(v.key, JSON.parse(JSON.stringify(v.value)));
        },
      }),
    }),
  };
  return db;
}

const KEY = "k".repeat(40);
const actor = { id: "admin-1", email: "admin@sbom.local" };
const input = directoryConnectionInputSchema.parse({
  servers: ["dc1.corp.example"],
  baseDn: "DC=corp,DC=example",
  bindUser: "svc-sbom@corp.example",
  bindPassword: "S3cret-password!",
});

function service(opts: { secretsKey?: string; connector?: DirectoryConnector } = {}) {
  const db = fakeDb();
  const audit = { record: vi.fn(async () => {}) };
  const svc = new DirectoryService({
    db: db as never,
    config: { SECRETS_KEY: opts.secretsKey, GRYPE_DB_CA_DIR: "/certs" } as never,
    audit: audit as never,
    ...(opts.connector ? { connectorFor: () => opts.connector! } : {}),
  });
  return { svc, db, audit };
}

describe("the directory service", () => {
  it("never stores or returns the password in the clear", async () => {
    const { svc, db, audit } = service({ secretsKey: KEY });
    const settings = await svc.save(input, actor);
    expect(JSON.stringify(db.rows.get(DIRECTORY_SETTING_KEY))).not.toContain("S3cret-password!");
    expect(JSON.stringify(settings)).not.toContain("S3cret-password!");
    expect(settings.connection?.passwordConfigured).toBe(true);
    expect(JSON.stringify(audit.record.mock.calls)).not.toContain("S3cret-password!");
  });

  it("keeps the stored password when a save leaves it out", async () => {
    const { svc, db } = service({ secretsKey: KEY });
    await svc.save(input, actor);
    const sealed = (db.rows.get(DIRECTORY_SETTING_KEY) as { passwordEnvelope: string }).passwordEnvelope;
    const { bindPassword: _omit, ...withoutPassword } = input;
    await svc.save({ ...withoutPassword, servers: ["dc2.corp.example"] }, actor);
    expect((db.rows.get(DIRECTORY_SETTING_KEY) as { passwordEnvelope: string }).passwordEnvelope).toBe(sealed);
  });

  it("refuses to store a password without SECRETS_KEY", async () => {
    const { svc } = service({});
    await expect(svc.save(input, actor)).rejects.toThrow(/SECRETS_KEY/);
  });

  it("is off until switched on, and cannot be switched on without a connection", async () => {
    const { svc, audit } = service({ secretsKey: KEY });
    expect(await svc.enabled()).toBe(false);
    await expect(svc.setEnabled(true, actor)).rejects.toThrow(/connection/);
    await svc.save(input, actor);
    await svc.setEnabled(true, actor);
    expect(await svc.enabled()).toBe(true);
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: "module.switch", targetId: "directory" }));
  });

  it("keeps the test result, and drops it when the connection changes", async () => {
    const result: DirectoryDiagnosis = {
      ok: true, code: "ok", summary: "Connected", hint: null, detail: null, server: "dc1", sampleGroups: 3, at: new Date().toISOString(),
    };
    const connector = { test: vi.fn(async () => result) } as unknown as DirectoryConnector;
    const { svc } = service({ secretsKey: KEY, connector });
    await svc.save(input, actor);
    expect((await svc.test()).ok).toBe(true);
    expect((await svc.settings()).lastTest?.summary).toBe("Connected");
    await svc.save({ ...input, bindPassword: undefined }, actor);
    expect((await svc.settings()).lastTest).toBeNull();
  });

  it("saves a plain connection only once the administrator accepts it is unencrypted", async () => {
    const { svc, db } = service({ secretsKey: KEY });
    const plain = { ...input, security: "plain" as const };
    await expect(svc.save(plain, actor)).rejects.toThrow(/unencrypted/);
    expect(db.rows.has(DIRECTORY_SETTING_KEY)).toBe(false);
    const saved = await svc.save({ ...plain, allowUnencrypted: true }, actor);
    expect(saved.connection).toMatchObject({ security: "plain", allowUnencrypted: true });
  });

  it("reads a connection saved by 0.7.6, which has no mode, as LDAPS", async () => {
    const { svc, db } = service({ secretsKey: KEY });
    await svc.save(input, actor);
    const stored = db.rows.get(DIRECTORY_SETTING_KEY) as { connection: Record<string, unknown> };
    delete stored.connection.security;
    delete stored.connection.allowUnencrypted;
    stored.connection.port = 636;
    expect((await svc.settings()).connection).toMatchObject({ security: "ldaps", allowUnencrypted: false, port: 636 });
  });

  it("tests the form before it is saved, with the saved password, and keeps nothing", async () => {
    const result: DirectoryDiagnosis = {
      ok: true, code: "ok", summary: "Connected", hint: null, detail: null, server: "dc1", sampleGroups: 3, at: new Date().toISOString(),
    };
    const seen: Array<{ servers: string[]; bindPassword: string; security: string }> = [];
    const connector = { test: vi.fn(async () => result) } as unknown as DirectoryConnector;
    const db = fakeDb();
    const svc = new DirectoryService({
      db: db as never,
      config: { SECRETS_KEY: KEY } as never,
      audit: { record: vi.fn(async () => {}) } as never,
      connectorFor: (conn) => {
        seen.push(conn as never);
        return connector;
      },
    });
    await svc.save(input, actor);
    const { bindPassword: _omit, ...form } = input;
    const draft = await svc.test({ ...form, servers: ["dc9.corp.example"], security: "starttls" });
    expect(draft).toMatchObject({ ok: true, saved: false });
    expect(seen[0]).toMatchObject({ servers: ["dc9.corp.example"], bindPassword: "S3cret-password!", security: "starttls" });
    expect((await svc.settings()).lastTest).toBeNull();
    expect((await svc.settings()).connection?.servers).toEqual(["dc1.corp.example"]);
  });

  it("refuses to test a plain form the administrator has not accepted", async () => {
    const { svc } = service({ secretsKey: KEY });
    const result = await svc.test({ ...input, security: "plain" });
    expect(result.ok).toBe(false);
    expect(result.summary).toMatch(/unencrypted/);
  });

  it("gives up on a server that never answers, with a result rather than silence", async () => {
    vi.useFakeTimers();
    try {
      const connector = { test: () => new Promise<DirectoryDiagnosis>(() => {}) } as unknown as DirectoryConnector;
      const { svc } = service({ secretsKey: KEY, connector });
      await svc.save(input, actor);
      const pending = svc.test();
      await vi.advanceTimersByTimeAsync(46_000);
      const result = await pending;
      expect(result.code).toBe("unreachable");
      expect(result.summary).toMatch(/No answer within 45 seconds/);
      expect((await svc.settings()).lastTest?.code).toBe("unreachable");
    } finally {
      vi.useRealTimers();
    }
  });

  it("saves a test result that quotes AD's message with a null character in it", async () => {
    const result: DirectoryDiagnosis = {
      ok: false, code: "base_dn_not_found", summary: "The base DN is not in this domain.", hint: null,
      detail: "0000202B: RefErr: DSID-0310084A, data 0\u0000", server: "dc1", sampleGroups: null, at: new Date().toISOString(),
    };
    const connector = { test: vi.fn(async () => result) } as unknown as DirectoryConnector;
    const { svc, db } = service({ secretsKey: KEY, connector });
    await svc.save(input, actor);
    await svc.test();
    expect(JSON.stringify(db.rows.get(DIRECTORY_SETTING_KEY))).not.toContain("\\u0000");
    expect((await svc.settings()).lastTest?.detail).toBe("0000202B: RefErr: DSID-0310084A, data 0");
  });

  it("detects the base DN from the typed form, with the saved password", async () => {
    const seen: Array<{ bindPassword: string; baseDn: string }> = [];
    const connector = { detectBaseDn: vi.fn(async () => ({ baseDn: "DC=corp,DC=example,DC=com", server: "dc1.corp.example" })) } as unknown as DirectoryConnector;
    const svc = new DirectoryService({
      db: fakeDb() as never,
      config: { SECRETS_KEY: KEY } as never,
      audit: { record: vi.fn(async () => {}) } as never,
      connectorFor: (conn) => {
        seen.push(conn as never);
        return connector;
      },
    });
    await svc.save(input, actor);
    const { bindPassword: _omit, ...form } = input;
    const found = await svc.detectBaseDn({ ...form, baseDn: "" });
    expect(found).toEqual({ ok: true, baseDn: "DC=corp,DC=example,DC=com", server: "dc1.corp.example", message: null, hint: null });
    expect(seen[0]).toMatchObject({ bindPassword: "S3cret-password!", baseDn: "" });
  });

  it("answers a failed detect with a message, never an error", async () => {
    const connector = { detectBaseDn: vi.fn(async () => { throw new Error("connect ECONNREFUSED"); }) } as unknown as DirectoryConnector;
    const { svc } = service({ secretsKey: KEY, connector });
    expect((await svc.detectBaseDn()).ok).toBe(false);
    await svc.save(input, actor);
    const failed = await svc.detectBaseDn();
    expect(failed).toMatchObject({ ok: false, baseDn: null });
    expect(failed.message).toBeTruthy();
  });

  it("explains a missing connection or key instead of failing", async () => {
    const { svc } = service({ secretsKey: KEY });
    expect((await svc.test()).code).toBe("not_configured");
    const withKey = service({ secretsKey: KEY });
    await withKey.svc.save(input, actor);
    const withoutKey = service({});
    withoutKey.db.rows.set(DIRECTORY_SETTING_KEY, withKey.db.rows.get(DIRECTORY_SETTING_KEY));
    expect((await withoutKey.svc.test()).code).toBe("secrets_key_missing");
  });
});

describe("approving a waiting group", () => {
  const group = { id: "3f2504e0-4f89-11d3-9a0c-0305e82c3301", name: "adm-payments", dn: "CN=adm-payments,DC=corp,DC=example", description: "Payments team" };

  async function approval(opts: { waiting?: boolean; squadNameTaken?: boolean; existingSquad?: boolean; linkStatus?: string } = {}) {
    const { DirectoryLinksService } = await import("../../src/modules/directory/links.service.js");
    const audit = { record: vi.fn(async () => {}) };
    const statements: string[] = [];
    const execute = vi.fn(async (query: unknown) => {
      const text = JSON.stringify(query);
      statements.push(text);
      if (text.includes("SELECT group_id FROM directory_group_candidate")) return { rows: opts.waiting === false ? [] : [{ group_id: group.id }] };
      if (text.includes("INSERT INTO squad (name")) {
        if (opts.squadNameTaken) throw { cause: { code: "23505" } };
        return { rows: [{ id: "new-squad" }] };
      }
      if (text.includes("SELECT squad_id FROM squad_directory_link WHERE")) return { rows: opts.linkStatus ? [{ squad_id: "s" }] : [] };
      if (text.includes("AS link_status")) {
        return { rows: opts.existingSquad === false ? [] : [{ name: "Payments", link_status: opts.linkStatus ?? null }] };
      }
      if (text.includes("FROM squad_directory_link l JOIN squad s")) {
        return { rows: [{ squad_id: "new-squad", squad_name: "adm-payments", member_count: 2, group_id: group.id, group_name: group.name, group_dn: group.dn, linked_at: new Date(), origin: "rule", status: "ok", status_since: null }] };
      }
      return { rows: [] };
    });
    const transaction = vi.fn(async (fn: (tx: unknown) => Promise<unknown>) => fn({ execute }));
    const sync = { fillSquad: vi.fn(async () => 2) };
    const directory = { enabled: async () => true, connector: async () => ({ group: async () => group }) };
    const svc = new DirectoryLinksService({ db: { execute, transaction } as never, audit: audit as never, directory: directory as never, sync: sync as never });
    return { svc, statements, sync, audit };
  }

  it("makes a new squad named after the group, links it from the rule and fills it at once", async () => {
    const { svc, statements, sync, audit } = await approval();
    const link = await svc.approve(group.id, {}, actor);
    expect(link.origin).toBe("rule");
    const all = statements.join(" ");
    expect(all).toContain("INSERT INTO squad (name, description)");
    expect(all).toContain("adm-payments");
    expect(all).toMatch(/INSERT INTO squad_directory_link.*rule/);
    expect(all).toContain("DELETE FROM directory_group_candidate");
    expect(sync.fillSquad).toHaveBeenCalledWith("new-squad", actor);
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: "directory.group_approved", metadata: expect.objectContaining({ membersAdded: 2 }) }));
  });

  it("uses the name the administrator gives", async () => {
    const { svc, statements } = await approval();
    await svc.approve(group.id, { name: "Payments Team" }, actor);
    expect(statements.find((t) => t.includes("INSERT INTO squad (name"))).toContain("Payments Team");
  });

  it("says so when a squad already has the name", async () => {
    const { svc } = await approval({ squadNameTaken: true });
    await expect(svc.approve(group.id, {}, actor)).rejects.toThrow(/A squad named "adm-payments" already exists/);
  });

  it("can hand an existing squad to the group instead", async () => {
    const { svc, statements } = await approval();
    await svc.approve(group.id, { squadId: "5d2c6a0e-0000-4000-8000-000000000001" }, actor);
    const all = statements.join(" ");
    expect(all).not.toContain("INSERT INTO squad (name");
    expect(all).toContain("SET source = 'directory'");
  });

  it("lets a squad whose group is gone take the waiting group, but not one whose group works", async () => {
    const gone = await approval({ linkStatus: "gone" });
    await gone.svc.approve(group.id, { squadId: "5d2c6a0e-0000-4000-8000-000000000001" }, actor);
    expect(gone.statements.join(" ")).toContain("ON CONFLICT (squad_id) DO UPDATE");
    // People added by hand stay so; only a first link hands everybody to the group.
    expect(gone.statements.join(" ")).not.toContain("SET source = 'directory'");
    const ok = await approval({ linkStatus: "ok" });
    await ok.svc.approve(group.id, { squadId: "5d2c6a0e-0000-4000-8000-000000000001" }, actor);
    expect(ok.statements.join(" ")).not.toContain("ON CONFLICT (squad_id) DO UPDATE");
  });

  it("refuses a group that is not waiting", async () => {
    const { svc } = await approval({ waiting: false });
    await expect(svc.approve(group.id, {}, actor)).rejects.toMatchObject({ statusCode: 404 });
  });
});

describe("searching the directory", () => {
  async function searching(users: Array<{ id: string; email: string; directory_id: string | null }>) {
    const { DirectoryLinksService } = await import("../../src/modules/directory/links.service.js");
    const execute = vi.fn(async (query: unknown) => {
      const text = JSON.stringify(query);
      if (text.includes('FROM \\"user\\"')) return { rows: users.map((u) => ({ ...u, last_login_at: null, is_active: true })) };
      if (text.includes("FROM squad_directory_link l JOIN squad s")) return { rows: [{ group_id: "g1", squad_id: "s1", name: "Payments", status: "ok" }] };
      if (text.includes("FROM directory_group_candidate")) return { rows: [{ group_id: "g2", dismissed: false }] };
      return { rows: [] };
    });
    const connector = {
      findPeople: async () => [
        { id: "ad-alice", email: "alice@corp.example", name: "Alice", enabled: true, login: "alice" },
        { id: "ad-bob", email: "bob@corp.example", name: "Bob", enabled: true, login: "bob" },
        { id: "ad-new", email: "new@corp.example", name: "New", enabled: true, login: "new" },
      ],
      findGroups: async () => [
        { id: "g1", name: "adm-payments", dn: "CN=adm-payments", description: null },
        { id: "g2", name: "adm-ledger", dn: "CN=adm-ledger", description: null },
      ],
    };
    const directory = { enabled: async () => true, connector: async () => connector };
    return new DirectoryLinksService({ db: { execute } as never, audit: {} as never, directory: directory as never, sync: {} as never });
  }

  it("matches people to accounts by directory id, else by an email nobody else holds", async () => {
    const svc = await searching([
      { id: "u-alice", email: "alice@corp.example", directory_id: "ad-alice" },
      // This address's account belongs to a different directory person: not Bob's.
      { id: "u-other", email: "bob@corp.example", directory_id: "ad-someone-else" },
    ]);
    const { items: people } = (await svc.search("corp")).people;
    expect(people.map((p) => [p.login, p.account?.id ?? null])).toEqual([
      ["alice", "u-alice"],
      ["bob", null],
      ["new", null],
    ]);
    expect(people.map((p) => p.addressTaken)).toEqual([false, true, false]);
  });

  it("gives each group its squad, or its place on the waiting list", async () => {
    const svc = await searching([]);
    const { items: groups } = (await svc.search("adm")).groups;
    expect(groups.map((g) => [g.name, g.squad?.name ?? null, g.waiting])).toEqual([
      ["adm-payments", "Payments", null],
      ["adm-ledger", null, "waiting"],
    ]);
  });

  it("pages the matches 20 at a time and asks the directory once per search", async () => {
    const { DirectoryLinksService } = await import("../../src/modules/directory/links.service.js");
    let reads = 0;
    const people = (n: number) =>
      Array.from({ length: n }, (_, i) => ({ id: `ad-${i}`, email: null, name: `P${String(i).padStart(4, "0")}`, enabled: true, login: `p${i}` }));
    let size = 60;
    const connector = {
      findPeople: async () => {
        reads++;
        return people(size);
      },
      findGroups: async () => [],
    };
    const svc = new DirectoryLinksService({
      db: { execute: async () => ({ rows: [] }) } as never,
      audit: {} as never,
      directory: { enabled: async () => true, connector: async () => connector } as never,
      sync: {} as never,
    });
    const first = (await svc.search("p")).people;
    expect([first.items.length, first.page, first.total, first.more]).toEqual([20, 1, 60, false]);
    const third = (await svc.search("P", { peoplePage: 3 })).people;
    expect([third.items.length, third.items[0]!.login, third.page]).toEqual([20, "p40", 3]);
    // Past the end: the last page.
    expect((await svc.search("p", { peoplePage: 99 })).people.page).toBe(3);
    expect(reads).toBe(1);

    size = 5001;
    const many = (await svc.search("big")).people;
    expect([many.total, many.more]).toEqual([5000, true]);
    expect((await svc.search("big", { peoplePage: 250 })).people.items.length).toBe(20);
  });
});

describe("linking squads to directory groups", () => {
  const group = { id: "3f2504e0-4f89-11d3-9a0c-0305e82c3301", name: "Squad Payments", dn: "CN=Squad Payments,DC=corp,DC=example", description: null };

  async function links(opts: { enabled?: boolean; squad?: boolean; found?: boolean; insertError?: unknown }) {
    const { DirectoryLinksService } = await import("../../src/modules/directory/links.service.js");
    const audit = { record: vi.fn(async () => {}) };
    const execute = vi.fn(async (query: unknown) => {
      const text = JSON.stringify(query);
      if (text.includes("SELECT name FROM squad WHERE")) return { rows: opts.squad === false ? [] : [{ name: "Payments" }] };
      if (text.includes("INSERT INTO squad_directory_link")) {
        if (opts.insertError) throw opts.insertError;
        return { rows: [] };
      }
      if (text.includes("WHERE l.group_id")) return { rows: [{ name: "Ledger", group_id: group.id }] };
      if (text.includes("FROM squad_directory_link l JOIN squad s")) {
        return { rows: [{ squad_id: "s1", squad_name: "Payments", member_count: 0, group_id: group.id, group_name: group.name, group_dn: group.dn, linked_at: new Date() }] };
      }
      return { rows: [] };
    });
    const directory = {
      enabled: async () => opts.enabled !== false,
      connector: async () => ({ group: async () => (opts.found === false ? null : group) }),
    };
    const transaction = vi.fn(async (fn: (tx: unknown) => Promise<unknown>) => fn({ execute }));
    const sync = { fillSquad: vi.fn(async () => 2) };
    return {
      svc: new DirectoryLinksService({ db: { execute, transaction } as never, audit: audit as never, directory: directory as never, sync: sync as never }),
      audit,
      execute,
      sync,
    };
  }

  it("links when the module is on and the group exists, and audits it", async () => {
    const { svc, audit, execute } = await links({});
    const link = await svc.link("s1", group.id, actor);
    expect(link.groupName).toBe("Squad Payments");
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: "squad.directory_link" }));
    const all = execute.mock.calls.map((c) => JSON.stringify(c[0])).join(" ");
    // The squad's members are handed to the group, and the group leaves the waiting list.
    expect(all).toContain("SET source = 'directory'");
    expect(all).toContain("DELETE FROM directory_group_candidate");
  });

  it("refuses while the module is off", async () => {
    const { svc } = await links({ enabled: false });
    await expect(svc.link("s1", group.id, actor)).rejects.toMatchObject({ statusCode: 409, code: "module_disabled" });
  });

  it("refuses a group the directory no longer has", async () => {
    const { svc } = await links({ found: false });
    await expect(svc.link("s1", group.id, actor)).rejects.toMatchObject({ statusCode: 404 });
  });

  it("names the squad that already takes its members from the group", async () => {
    const { svc } = await links({ insertError: { cause: { code: "23505" } } });
    await expect(svc.link("s1", group.id, actor)).rejects.toThrow(/already feeds the squad "Ledger"/);
  });
});

describe("signing in with the AD password: the switch", () => {
  it("is off by default, and works once on with the module on", async () => {
    const { svc, audit } = service({ secretsKey: KEY });
    await svc.save(input, actor);
    expect((await svc.settings()).passwordSignIn).toMatchObject({ enabled: false, working: false, blockedBy: null });
    const on = await svc.setPasswordSignIn({ enabled: true, plainConfirmed: false }, actor);
    expect(on.passwordSignIn).toMatchObject({ enabled: true, working: false, blockedBy: "module_off" });
    await svc.setEnabled(true, actor);
    expect(await svc.passwordSignInWorking()).toBe(true);
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: "directory.password_sign_in" }));
  });

  it("needs a saved connection", async () => {
    const { svc } = service({ secretsKey: KEY });
    await expect(svc.setPasswordSignIn({ enabled: true, plainConfirmed: false }, actor)).rejects.toThrow(/connection first/);
  });

  it("on a plain connection, needs the administrator to accept unencrypted passwords", async () => {
    const { svc } = service({ secretsKey: KEY });
    await svc.save({ ...input, security: "plain", allowUnencrypted: true }, actor);
    await svc.setEnabled(true, actor);
    await expect(svc.setPasswordSignIn({ enabled: true, plainConfirmed: false }, actor)).rejects.toThrow(/unencrypted/);
    await svc.setPasswordSignIn({ enabled: true, plainConfirmed: true }, actor);
    expect(await svc.passwordSignInWorking()).toBe(true);
  });

  it("stops working when the connection is later made plain without that consent", async () => {
    const { svc } = service({ secretsKey: KEY });
    await svc.save(input, actor);
    await svc.setEnabled(true, actor);
    await svc.setPasswordSignIn({ enabled: true, plainConfirmed: false }, actor);
    await svc.save({ ...input, security: "plain", allowUnencrypted: true }, actor);
    expect(await svc.passwordSignInWorking()).toBe(false);
    expect((await svc.settings()).passwordSignIn.blockedBy).toBe("plain_not_confirmed");
  });
});

