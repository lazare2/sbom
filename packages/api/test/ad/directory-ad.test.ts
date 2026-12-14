import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { directoryConnectionInputSchema } from "@sbom/shared";
import { LdapConnector } from "../../src/modules/directory/ldap-connector.js";

/**
 * The Active Directory connector against a real AD domain controller (Samba 4, scripts/samba-ad):
 * run by scripts/test-directory-ad.ps1, which starts it and sets AD_TEST_SERVER and
 * AD_TEST_CA_FILE. Skipped when they are not set, so `npm test` needs no directory.
 *
 * The test domain corp.example: alice and carol (disabled) in "Squad Payments", bob in "Squad
 * Ledger", dave (no mail) in "Squad (Legacy)", both first squads nested in "Dev Teams", and
 * 1,200 people in "Squad Big".
 */
const server = process.env.AD_TEST_SERVER;
const caFile = process.env.AD_TEST_CA_FILE;
/** The same domain controller's port 389, for StartTLS and plain. */
const plainServer = process.env.AD_TEST_PLAIN_SERVER;

describe.skipIf(!server || !caFile)("Active Directory connector, against a real domain controller", () => {
  let caDir: string;
  const base = () =>
    ({
      ...directoryConnectionInputSchema.parse({
        servers: [server!],
        baseDn: "DC=corp,DC=example",
        bindUser: "svc-sbom@corp.example",
      }),
      bindPassword: "Svc-pass-2026!",
    }) as const;
  const connector = (patch: Record<string, unknown> = {}, dir: string | null = caDir) =>
    new LdapConnector({ ...base(), ...patch } as never, dir);

  beforeAll(() => {
    caDir = mkdtempSync(join(tmpdir(), "sbom-ad-ca-"));
    writeFileSync(join(caDir, "test-ca.crt"), readFileSync(caFile!, "utf8"));
  });

  describe("the connection test names the step that failed", () => {
    it("passes with the right settings", async () => {
      const result = await connector().test();
      expect(result.code, result.detail ?? "").toBe("ok");
      expect(result.sampleGroups).toBeGreaterThan(4);
    });

    it("wrong password", async () => {
      expect((await connector({ bindPassword: "wrong" }).test()).code).toBe("bind_rejected");
    });

    it("wrong base DN", async () => {
      expect((await connector({ baseDn: "DC=nowhere,DC=example" }).test()).code).toBe("base_dn_not_found");
    });

    it("certificate from an authority nobody trusts", async () => {
      const result = await connector({}, null).test();
      expect(result.code).toBe("tls_untrusted");
      expect(result.hint).toMatch(/ca folder/);
    });

    it("the same CA pasted on the screen instead of the folder", async () => {
      expect((await connector({ caCertificate: readFileSync(caFile!, "utf8") }, null).test()).code).toBe("ok");
    });

    it("nothing listening", async () => {
      expect((await connector({ servers: ["localhost:1"] }).test()).code).toBe("unreachable");
    });

    it("tries the next server when the first cannot be reached", async () => {
      const result = await connector({ servers: ["localhost:1", server!] }).test();
      expect(result.code).toBe("ok");
      expect(result.server).toBe(server);
    });
  });

  describe.skipIf(!plainServer)("on port 389", () => {
    it("StartTLS switches to TLS before signing in, checking the certificate like LDAPS", async () => {
      const result = await connector({ servers: [plainServer!], security: "starttls" }).test();
      expect(result.code, result.detail ?? "").toBe("ok");
      expect(result.summary).toMatch(/with StartTLS/);
    });

    it("StartTLS with a certificate nobody trusts is refused, not downgraded", async () => {
      expect((await connector({ servers: [plainServer!], security: "starttls" }, null).test()).code).toBe("tls_untrusted");
    });

    it("plain signs in unencrypted and says so", async () => {
      const result = await connector({ servers: [plainServer!], security: "plain", allowUnencrypted: true }).test();
      expect(result.code, result.detail ?? "").toBe("ok");
      expect(result.summary).toMatch(/unencrypted/);
      expect((await connector({ servers: [plainServer!], security: "plain" }).findGroups("Squad")).length).toBeGreaterThan(3);
    });

    it("LDAPS against the plain port fails as a TLS problem, with advice", async () => {
      const result = await connector({ servers: [plainServer!], security: "ldaps" }).test();
      expect(["tls_failed", "unreachable"]).toContain(result.code);
      expect(result.hint).not.toBeNull();
    });
  });

  describe("groups", () => {
    it("are all listed, or only those starting with given letters whatever their case", async () => {
      const all = await connector().listGroups({});
      expect(all.length).toBeGreaterThan(40);
      const squads = (await connector().listGroups({ nameStartsWith: "squad" })).map((g) => g.name);
      expect(squads).toEqual(expect.arrayContaining(["Squad Payments", "Squad Ledger", "Squad (Legacy)", "Squad Big"]));
      expect(squads.every((n) => n.toLowerCase().startsWith("squad"))).toBe(true);
    });

    it("are listed under another base only from there", async () => {
      expect(await connector().listGroups({ searchBase: "CN=Builtin,DC=corp,DC=example", nameStartsWith: "Squad" })).toEqual([]);
      expect((await connector().listGroups({ searchBase: "CN=Builtin,DC=corp,DC=example" })).map((g) => g.name)).toContain("Administrators");
    });

    it("finds groups by part of their name", async () => {
      const names = (await connector().findGroups("Squad")).map((g) => g.name);
      expect(names).toEqual(expect.arrayContaining(["Squad Payments", "Squad Ledger", "Squad (Legacy)", "Squad Big"]));
    });

    it("searches for characters that mean something in a filter, and cannot be widened by them", async () => {
      expect((await connector().findGroups("(Legacy)")).map((g) => g.name)).toEqual(["Squad (Legacy)"]);
      expect(await connector().findGroups("*)(cn=*")).toEqual([]);
    });

    it("finds a group again by its permanent id", async () => {
      const [payments] = await connector().findGroups("Squad Payments");
      expect(payments!.id).toMatch(/^[0-9a-f-]{36}$/);
      expect((await connector().group(payments!.id))?.name).toBe("Squad Payments");
      expect(await connector().group("00000000-0000-0000-0000-000000000000")).toBeNull();
    });
  });

  describe("members", () => {
    it("include people in nested groups, with disabled ones marked", async () => {
      const [dev] = await connector().findGroups("Dev Teams");
      const people = await connector().members(dev!.id);
      expect(people.map((p) => p.email).sort()).toEqual(["alice@corp.example", "bob@corp.example", "carol@corp.example"]);
      expect(people.find((p) => p.email === "carol@corp.example")?.enabled).toBe(false);
      expect(people.find((p) => p.email === "alice@corp.example")?.enabled).toBe(true);
    });

    it("of a group past AD's 1,000-entry page are all read", async () => {
      const [big] = await connector().findGroups("Squad Big");
      expect((await connector().members(big!.id)).length).toBe(1200);
    });

    it("without an email address are kept, with no email", async () => {
      const [legacy] = await connector().findGroups("(Legacy)");
      const [dave] = await connector().members(legacy!.id);
      expect(dave?.email).toBeNull();
      expect(dave?.name).toMatch(/Dave/);
    });
  });

  describe("people", () => {
    it("are found by email whatever its case, and their groups include nested ones", async () => {
      const alice = await connector().personByEmail("ALICE@corp.example");
      expect(alice?.email).toBe("alice@corp.example");
      const groups = await connector().groupsOf(alice!.id);
      const [payments] = await connector().findGroups("Squad Payments");
      const [dev] = await connector().findGroups("Dev Teams");
      expect(groups).toEqual(expect.arrayContaining([payments!.id, dev!.id]));
    });

    it("are not guessed: an unknown address finds nobody", async () => {
      expect(await connector().personByEmail("nobody@corp.example")).toBeNull();
    });

    it("can be matched on the sign-in name instead of mail", async () => {
      const bob = await connector({ emailAttribute: "userPrincipalName" }).personByEmail("bob@corp.example");
      expect(bob).not.toBeNull();
    });

    it("are found by part of their name, email or sign-in name, with the sign-in name read", async () => {
      expect((await connector().findPeople("ali")).map((p) => p.login)).toContain("alice");
      expect((await connector().findPeople("Berg")).map((p) => p.login)).toContain("bob");
      expect((await connector().findPeople("dave")).map((p) => p.login)).toEqual(["dave"]);
      expect(await connector().findPeople("*)(objectClass=*")).toEqual([]);
      expect(await connector().findPeople("big", 25)).toHaveLength(25);
    });

    it("are read again by their permanent id, with every group they are in by name", async () => {
      const alice = await connector().personByEmail("alice@corp.example");
      const again = await connector().person(alice!.id);
      expect(again).toMatchObject({ id: alice!.id, login: "alice", enabled: true });
      const names = (await connector().memberOf(alice!.id)).map((g) => g.name);
      expect(names).toEqual(expect.arrayContaining(["Squad Payments", "Dev Teams"]));
      expect(await connector().person("00000000-0000-0000-0000-000000000000")).toBeNull();
    });
  });

  describe("signing in with the AD password", () => {
    it("finds one person by sign-in name, DOMAIN\\name, user principal name or email", async () => {
      const ids = await Promise.all(
        ["alice", "CORP\\alice", "alice@corp.example", "ALICE@corp.example"].map(async (n) => (await connector().personForSignIn(n))?.id),
      );
      expect(ids[0]).toMatch(/^[0-9a-f-]{36}$/);
      expect(new Set(ids).size).toBe(1);
      expect((await connector().personForSignIn("alice"))?.dn).toMatch(/^CN=alice/i);
      expect(await connector().personForSignIn("nobody")).toBeNull();
      expect(await connector().personForSignIn("*")).toBeNull();
      expect(await connector().personForSignIn("al*")).toBeNull();
    });

    it("accepts the right password only, and never an empty one", async () => {
      const alice = (await connector().personForSignIn("alice"))!;
      expect(await connector().checkPassword(alice.dn, "User-pass-2026!")).toBe("ok");
      expect(await connector().checkPassword(alice.dn, "wrong-password")).toBe("wrong");
      expect(await connector().checkPassword(alice.dn, "")).toBe("wrong");
    });

    it("does not let in someone switched off in AD", async () => {
      const carol = (await connector().personForSignIn("carol"))!;
      expect(carol.enabled).toBe(false);
      expect(await connector().checkPassword(carol.dn, "User-pass-2026!")).not.toBe("ok");
    });
  });
});
