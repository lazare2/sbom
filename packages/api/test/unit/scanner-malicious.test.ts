import { describe, expect, it, vi } from "vitest";
import { reporterOf, ScannerMaliciousService } from "../../src/modules/malicious/scanner-malicious.service.js";

/**
 * Malware the vulnerability scanners report. The marker SQL is verified against a database
 * (the demo); what is pinned here is what is written: one row per package and report with every
 * advisory it came under, own reports only where no OpenSSF report covers it, and nothing kept
 * once detection is off.
 */

const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() };

function fakeDb(found: Array<Record<string, unknown>>) {
  const statements: Array<{ text: string; params: unknown[] }> = [];
  const db = {
    execute: vi.fn(async (query: { queryChunks?: unknown[] }) => {
      const text = JSON.stringify(query.queryChunks ?? query);
      const params = (query.queryChunks ?? []).filter((c) => typeof c === "object" && c !== null && "value" in (c as object));
      statements.push({ text, params });
      if (text.includes("WITH marked AS")) return { rows: found };
      if (text.includes("INSERT INTO component_malicious")) return { rows: [{ inserted: true }] };
      return { rows: [] };
    }),
    transaction: vi.fn(async (fn: (tx: unknown) => unknown) => fn(db)),
  };
  return { db, statements };
}

const settings = (enabled: boolean) => ({ getMaliciousSettings: vi.fn(async () => ({ enabled })) });

const row = (over: Record<string, unknown>) => ({
  component_id: 1, vulnerability_id: "GHSA-x", report_id: "GHSA-x", name: "coa", version: "2.0.3", ecosystem: "npm",
  summary: "Embedded malware in coa", description: null, data_source: null, aliases: [], own: true, ...over,
});

describe("ScannerMaliciousService", () => {
  it("names the advisory's publisher the way the feed does", () => {
    expect(reporterOf("GHSA-73qr-pfmq-6rp8")).toEqual(["ghsa-malware"]);
    expect(reporterOf("CVE-2024-3094")).toEqual(["nvd"]);
    expect(reporterOf("ALSA-1")).toEqual(["vulnerability-scanner"]);
  });

  it("removes every scanner finding when detection is off, and looks for none", async () => {
    const { db, statements } = fakeDb([row({})]);
    const service = new ScannerMaliciousService({ db: db as never, settings: settings(false) as never, logger: logger as never });
    await service.run();
    const all = statements.map((s) => s.text).join(" ");
    expect(all).toContain("DELETE FROM component_malicious WHERE source = 'scanner'");
    expect(all).not.toContain("WITH marked AS");
  });

  it("runs one at a time, and callers that come meanwhile share the next run", async () => {
    let running = 0;
    let most = 0;
    let reads = 0;
    const db = {
      execute: vi.fn(async () => {
        reads++;
        most = Math.max(most, ++running);
        await new Promise((r) => setTimeout(r, 10));
        running--;
        return { rows: [] };
      }),
      transaction: vi.fn(async () => ({ added: 0, removed: 0 })),
    };
    const service = new ScannerMaliciousService({ db: db as never, settings: settings(true) as never, logger: logger as never });
    const first = service.run();
    await new Promise((r) => setTimeout(r, 3));
    await Promise.all([first, service.run(), service.run(), service.run()]);
    expect({ most, reads }).toEqual({ most: 1, reads: 2 });
    // A failed run does not block the next.
    db.execute.mockRejectedValueOnce(new Error("database gone"));
    await expect(service.run()).rejects.toThrow("database gone");
    await expect(service.run()).resolves.toEqual({ added: 0, removed: 0 });
  });

  it("files one row per package and report, with both advisories of a report filed twice", async () => {
    // GitHub filed MAL-2026-11203 twice (GHSA-wgv7 and GHSA-xqj6): one row, both advisories.
    const { db, statements } = fakeDb([
      row({ component_id: 7, vulnerability_id: "GHSA-wgv7", report_id: "MAL-2026-11203", own: false }),
      row({ component_id: 7, vulnerability_id: "GHSA-xqj6", report_id: "MAL-2026-11203", own: false }),
    ]);
    const service = new ScannerMaliciousService({ db: db as never, settings: settings(true) as never, logger: logger as never });
    await service.run();
    const inserts = statements.filter((s) => s.text.includes("INSERT INTO component_malicious"));
    expect(inserts).toHaveLength(1);
    expect(inserts[0]!.text).toContain("GHSA-wgv7");
    expect(inserts[0]!.text).toContain("GHSA-xqj6");
    expect(inserts[0]!.text.match(/'scanner'/g)).toHaveLength(1);
    // Covered by an OpenSSF report: no report of its own.
    expect(statements.some((s) => s.text.includes("INSERT INTO malicious_package"))).toBe(false);
  });

  it("files its own report for an advisory no OpenSSF report covers", async () => {
    const { db, statements } = fakeDb([row({ vulnerability_id: "GHSA-73qr", report_id: "GHSA-73qr" })]);
    const service = new ScannerMaliciousService({ db: db as never, settings: settings(true) as never, logger: logger as never });
    await service.run();
    const report = statements.find((s) => s.text.includes("INSERT INTO malicious_package"));
    expect(report?.text).toContain("GHSA-73qr");
    expect(report?.text).toContain("ghsa-malware");
    expect(report?.text).toContain("WHERE malicious_package.origin = 'scanner'");
  });
});
