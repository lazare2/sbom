import { describe, expect, it, vi } from "vitest";
import { namesMatch, XrayMaliciousService } from "../../src/modules/malicious/xray-malicious.service.js";
import { parseIssueRecord, XrayError } from "../../src/services/scanner/xray-client.js";

/**
 * Xray as a second source of malicious-package reports. The SQL is verified against a database
 * (the demo); what is pinned here is the decision: which issue counts as malicious, which
 * package it belongs to, and when the check runs at all.
 */

// Shaped like JFrog's documented example for XRAY-189057 (coa).
const COA = {
  id: "XRAY-189057",
  summary: "Malicious package coa",
  description: "The coa package versions 2.0.3 and later were hijacked and contain a password stealer.",
  severity: "Critical",
  package_type: "npm",
  issue_kind: 1,
  malicious_package: "True",
  components: [{ id: "coa", vulnerable_versions: ["[2.0.3,2.0.4]", "[2.1.1]"] }],
  sources: [{ source_id: "XUC-NPM-1113" }],
  references: ["https://github.com/veged/coa/issues/99"],
  created: "2021-11-05T10:00:00Z",
  modified: "2021-11-06T10:00:00Z",
};

describe("parseIssueRecord", () => {
  it("reads JFrog's flag and the package names", () => {
    const record = parseIssueRecord("XRAY-189057", COA);
    expect(record.malicious).toBe(true);
    expect(record.packageNames).toEqual(["coa"]);
    expect(record.vulnerableVersions).toEqual(["[2.0.3,2.0.4]", "[2.1.1]"]);
    expect(record.sourceIds).toEqual(["XUC-NPM-1113"]);
    expect(record.issueKind).toBe(1);
    expect(record.createdAt?.toISOString()).toBe("2021-11-05T10:00:00.000Z");
  });

  it("counts only the flag, never the words", () => {
    // A summary that says "malicious" is not JFrog's verdict.
    const words = parseIssueRecord("XRAY-1", { ...COA, malicious_package: "False" });
    expect(words.malicious).toBe(false);
    // Missing or odd values are not malicious either.
    expect(parseIssueRecord("XRAY-2", { ...COA, malicious_package: undefined }).malicious).toBe(false);
    expect(parseIssueRecord("XRAY-3", { ...COA, malicious_package: "true" }).malicious).toBe(false);
    expect(parseIssueRecord("XRAY-4", { ...COA, malicious_package: "yes" }).malicious).toBe(false);
  });

  it("tolerates an empty or broken body", () => {
    for (const body of [null, {}, "x", { components: "x", sources: 3, created: "not a date" }]) {
      const record = parseIssueRecord("XRAY-5", body);
      expect(record.id).toBe("XRAY-5");
      expect(record.malicious).toBe(false);
      expect(record.packageNames).toEqual([]);
      expect(record.createdAt).toBeNull();
    }
  });
});

describe("namesMatch", () => {
  it("matches the plain name, ignoring case", () => {
    expect(namesMatch(["coa"], { name: "coa", purl: "pkg:npm/coa@2.0.3" })).toBe(true);
    expect(namesMatch(["COA"], { name: "coa", purl: null })).toBe(true);
  });

  it("matches scoped, Maven and Go names through the purl", () => {
    expect(namesMatch(["@ctrl/tinycolor"], { name: "@ctrl/tinycolor", purl: "pkg:npm/%40ctrl/tinycolor@4.1.1" })).toBe(true);
    expect(
      namesMatch(["org.apache.logging.log4j:log4j-core"], {
        name: "log4j-core",
        purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      }),
    ).toBe(true);
    expect(
      namesMatch(["github.com/foo/bar"], { name: "github.com/foo/bar", purl: "pkg:golang/github.com/foo/bar@v1.0.0" }),
    ).toBe(true);
  });

  it("refuses a different package, and an issue that names none", () => {
    expect(namesMatch(["coa"], { name: "coax", purl: "pkg:npm/coax@1.0.0" })).toBe(false);
    expect(namesMatch(["rc"], { name: "src", purl: "pkg:npm/src@1.0.0" })).toBe(false);
    expect(namesMatch([], { name: "coa", purl: "pkg:npm/coa@2.0.3" })).toBe(false);
  });
});

/** Settings the service reads, with what a test changes. */
function fakeSettings(over: { enabled?: boolean; xray?: boolean; credentials?: boolean } = {}) {
  const o = { enabled: true, xray: true, credentials: true, ...over };
  return {
    getMaliciousSettings: vi.fn(async () => ({ enabled: o.enabled })),
    vulnScanners: vi.fn(async () => ({ grype: true, trivy: true, osv: true, xray: o.xray })),
    xrayCredentials: vi.fn(async () =>
      o.credentials ? { baseUrl: "https://xray.test", username: "u", token: "t", allowSelfSignedCertificate: false } : null,
    ),
    xrayParallelRequests: vi.fn(async () => 2),
  };
}

const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() };

describe("XrayMaliciousService gating", () => {
  it("asks Xray nothing while detection is off, or Xray is switched off as a scanner", async () => {
    for (const over of [{ enabled: false }, { xray: false }, { enabled: false, xray: false }]) {
      const settings = fakeSettings(over);
      const source = { issue: vi.fn() };
      const db = { execute: vi.fn(async () => ({ rows: [{ n: 0 }] })) };
      const service = new XrayMaliciousService({
        db: db as never,
        settings: settings as never,
        logger: logger as never,
        source: () => source,
      });
      expect(await service.tick()).toBe(false);
      expect(settings.xrayCredentials).not.toHaveBeenCalled();
      expect(source.issue).not.toHaveBeenCalled();
    }
  });

  it.each([[{ enabled: false }], [{ xray: false }]])("removes Xray's findings when switched off (%o)", async (over) => {
    const statements: string[] = [];
    const db = {
      execute: vi.fn(async (query: { queryChunks?: unknown[] }) => {
        statements.push(JSON.stringify(query.queryChunks ?? query));
        return { rows: [{ n: 3 }] };
      }),
      transaction: vi.fn(async (fn: (tx: unknown) => unknown) => fn(db)),
    };
    const service = new XrayMaliciousService({
      db: db as never,
      settings: fakeSettings(over) as never,
      logger: logger as never,
    });
    expect(await service.tick()).toBe(true);
    expect(statements.some((s) => s.includes("DELETE FROM component_malicious WHERE source = 'xray'"))).toBe(true);
    expect(statements.some((s) => s.includes("origin = 'xray' AND withdrawn_at IS NULL"))).toBe(true);
    expect(statements.join(" ")).not.toContain("'ossf'");
  });

  it("says why when Xray has no connection, keeps its findings, and asks Xray nothing", async () => {
    for (const [over, words] of [[{ credentials: false }, "No working Xray connection"]] as const) {
      const source = { issue: vi.fn() };
      const db = { execute: vi.fn(async () => ({ rows: [{ known: 0, flagged: 0, findings: 0 }] })) };
      const service = new XrayMaliciousService({
        db: db as never,
        settings: fakeSettings(over) as never,
        logger: logger as never,
        source: () => source,
      });
      await service.tick();
      expect(source.issue).not.toHaveBeenCalled();
      const status = await service.status();
      expect(status.blockedBy).toContain(words);
      expect(status.lastRun?.error).toContain(words);
    }
  });
});

describe("XrayMaliciousService lookups", () => {
  /**
   * A database that answers the waiting-ids query with `ids` once, records what is stored, and
   * answers everything else with nothing. Enough to drive the lookup loop; the SQL itself is
   * verified on a real database.
   */
  function fakeDb(ids: string[]) {
    const stored: string[] = [];
    const db = {
      execute: vi.fn(async (query: { queryChunks?: unknown[] }) => {
        const text = JSON.stringify(query.queryChunks ?? query);
        if (text.includes("INSERT INTO xray_issue")) {
          stored.push(text);
          return { rows: [] };
        }
        if (text.includes("fetched_at NULLS FIRST")) {
          return { rows: stored.length === 0 ? ids.map((issue_id) => ({ issue_id })) : [] };
        }
        return { rows: [{ n: 0 }] };
      }),
      transaction: vi.fn(async (fn: (tx: unknown) => unknown) => fn(db)),
    };
    return { db, stored };
  }

  it("retries what may pass, then stores the verdicts", async () => {
    const { db, stored } = fakeDb(["XRAY-189057", "XRAY-1"]);
    let calls = 0;
    const source = {
      issue: vi.fn(async (id: string) => {
        calls++;
        if (calls === 1) throw new XrayError("busy", "http_error", 429);
        return id === "XRAY-189057" ? parseIssueRecord(id, COA) : null;
      }),
    };
    const service = new XrayMaliciousService({
      db: db as never,
      settings: fakeSettings() as never,
      logger: logger as never,
      source: () => source,
      sleep: async () => {},
    });
    await service.run();
    expect(source.issue).toHaveBeenCalledTimes(3);
    expect(stored).toHaveLength(1);
    expect(stored[0]).toContain("not_found");
    const status = await service.status();
    expect(status.lastRun?.error).toBeNull();
    expect(status.lastRun?.looked).toBe(2);
  });

  it("stops on refused credentials and removes nothing", async () => {
    const { db, stored } = fakeDb(["XRAY-189057"]);
    const source = { issue: vi.fn(async () => Promise.reject(new XrayError("no", "unauthorized", 401))) };
    const service = new XrayMaliciousService({
      db: db as never,
      settings: fakeSettings() as never,
      logger: logger as never,
      source: () => source,
      sleep: async () => {},
    });
    await service.run();
    expect(source.issue).toHaveBeenCalledTimes(1);
    expect(stored).toHaveLength(0);
    expect(db.transaction).not.toHaveBeenCalled();
    expect((await service.status()).lastRun?.error).toContain("no");
  });
});

describe("XrayMaliciousService status", () => {
  it("says Xray is not switched on as a scanner", async () => {
    const db = { execute: vi.fn(async () => ({ rows: [{ known: 0, flagged: 0, findings: 0 }] })) };
    const service = new XrayMaliciousService({ db: db as never, settings: fakeSettings({ xray: false }) as never, logger: logger as never });
    expect((await service.status()).blockedBy).toContain("not switched on");
  });
});
