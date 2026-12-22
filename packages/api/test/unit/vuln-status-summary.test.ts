import { describe, expect, it } from "vitest";
import { VulnDbService } from "../../src/modules/vulnerabilities/vuln-db.service.js";
import type { VulnerabilityScanner } from "../../src/services/scanner/index.js";

/*
  Every page asks for this status, and asking the scanners starts their programs. A page load
  must therefore not wait for them once an answer is known, and must not be told about a
  database that has since been replaced.
*/
function setup() {
  let reads = 0;
  let version = "v1";
  let gate: Promise<void> = Promise.resolve();
  const scanner = {
    availability: async () => ({ available: true, version: "1", path: null, resolvedBy: null, attempts: [] }),
    listingUrl: async () => "https://example.org",
    dbStatus: async () => {
      reads += 1;
      const seen = version;
      await gate;
      return { present: true, builtAt: new Date("2026-12-01T00:00:00Z"), schemaVersion: seen, valid: true, error: null, path: null };
    },
  } as unknown as VulnerabilityScanner;
  const service = new VulnDbService({
    db: { execute: async () => ({ rows: [{ scanned: 3, pending: 1, never: 0, live: 0, started_at: "2026-12-01T00:00:00Z", finished_at: null, db_built_before: null, db_built_after: null }] }) } as never,
    config: {} as never,
    scanner,
    settings: {
      getVulnSettings: async () => ({ enabled: true, intervalHours: 3 }),
      vulnScanners: async () => ({ grype: true, trivy: true, osv: true, xray: false }),
    } as never,
  });
  return {
    service,
    reads: () => reads,
    install: (v: string) => void (version = v),
    hold: () => {
      let release = () => {};
      gate = new Promise<void>((r) => (release = r));
      return () => release();
    },
  };
}

describe("the vulnerability status every page reads", () => {
  it("starts the scanner programs once, not once per page load", async () => {
    const t = setup();
    await Promise.all([t.service.summary(), t.service.summary()]);
    const third = await t.service.summary();
    expect(t.reads()).toBe(1);
    expect(third.scannerAvailable).toBe(true);
    expect(third.database.schemaVersion).toBe("v1");
    expect(third.coverage).toMatchObject({ scanned: 3, pending: 1 });
  });

  it("asks again after the database or the scanners change", async () => {
    const t = setup();
    await t.service.summary();
    t.install("v2");
    t.service.forgetScannerState();
    expect((await t.service.summary()).database.schemaVersion).toBe("v2");
  });

  it("does not keep an answer that was already under way when the change happened", async () => {
    const t = setup();
    const release = t.hold();
    const early = t.service.summary();
    await Promise.resolve();
    t.install("v2");
    t.service.forgetScannerState();
    release();
    await early;
    expect((await t.service.summary()).database.schemaVersion).toBe("v2");
  });
});

describe("the scanning page", () => {
  it("opens with the last known state and reads it again behind that", async () => {
    const t = setup();
    expect((await t.service.status()).scannersRefreshing).toBe(false);
    t.install("v2");
    t.service.forgetScannerState();
    const release = t.hold();
    // The programs hang, as they do for seconds on a server that is scanning.
    const opened = await t.service.status();
    expect(opened.database.schemaVersion).toBe("v1");
    expect(opened.scannersRefreshing).toBe(true);
    release();
    expect((await t.service.status({ fresh: true })).database.schemaVersion).toBe("v2");
    const next = await t.service.status();
    expect([next.database.schemaVersion, next.scannersRefreshing]).toEqual(["v2", false]);
  });
});
