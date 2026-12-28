import { describe, expect, it, vi } from "vitest";
import type { Database } from "../../src/db/client.js";
import { FixAdvisorService } from "../../src/modules/vulnerabilities/fix-advisor.js";
import { VulnWorker } from "../../src/modules/vulnerabilities/vuln-worker.js";

const DB_DATE = new Date("2026-12-01T00:00:00Z");
const LODASH = { key: "npm:lodash", name: "lodash", ecosystem: "npm", purl: "pkg:npm/lodash@4.17.15", start: "4.17.19" };
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

/** A database holding only fix_candidate_check, and a scanner that answers when it is let go. */
function setup() {
  const stored = new Map<string, { findings: unknown[]; watermark: string }>();
  const db = {
    execute: async (query: { queryChunks: unknown[] }) => {
      const text = JSON.stringify(query.queryChunks);
      const params = query.queryChunks.filter((c) => !(c && typeof c === "object" && Array.isArray((c as { value?: unknown }).value) && !(c as { encoder?: unknown }).encoder));
      if (text.includes("INSERT INTO fix_candidate_check")) {
        stored.set(params[0] as string, { findings: JSON.parse(params[3] as string), watermark: params[2] as string });
        return { rows: [] };
      }
      return { rows: [...stored].map(([purl, v]) => ({ purl, ...v })) };
    },
  };
  const waiting: Array<() => void> = [];
  const asked: string[][] = [];
  const scanner = {
    watermark: async () => DB_DATE,
    match: async (packages: Array<{ componentId: number; version: string }>) => {
      asked.push(packages.map((p) => p.version));
      await new Promise<void>((r) => waiting.push(r));
      const affected = packages.filter((p) => p.version === "4.17.19");
      return {
        findings: affected.map((p) => ({ componentId: p.componentId, vulnerabilityId: "CVE-1", severity: "high", fixState: "fixed", fixVersions: ["4.17.21"] })),
        submittedComponentIds: packages.map((p) => p.componentId),
      };
    },
  };
  const advisor = new FixAdvisorService({
    db: db as unknown as Database,
    scanner: scanner as never,
    provider: async () => "grype",
    dbUpdating: () => false,
    logger: { warn: vi.fn() },
    lists: async () => null,
  });
  return { advisor, asked, release: async () => { while (waiting.length === 0) await tick(1); waiting.shift()!(); } };
}

describe("recommended versions without waiting for the scanner", () => {
  it("answers at once, then with the checked version, asking the scanner once per round", async () => {
    const { advisor, asked, release } = setup();
    const first = await advisor.walkSoon([LODASH]);
    expect(first.checking).toBe(true);
    expect(first.versions.get("npm:lodash")).toEqual({ version: "4.17.19", checked: false, left: null });

    // A second reader meanwhile does not start a second scan.
    expect((await advisor.walkSoon([LODASH])).checking).toBe(true);
    expect(asked).toEqual([["4.17.19"]]);

    await release();
    await release();
    await tick(10);
    const last = await advisor.walkSoon([LODASH]);
    expect(last.checking).toBe(false);
    expect(last.versions.get("npm:lodash")).toEqual({ version: "4.17.21", checked: true, left: new Set() });
    expect(asked).toEqual([["4.17.19"], ["4.17.21"]]);
  });

  it("does not ask again for what the run ahead of it in the queue has answered", async () => {
    const { advisor, asked, release } = setup();
    const both = Promise.all([advisor.walkMany([LODASH]), advisor.walkMany([LODASH])]);
    await release();
    await release();
    await both;
    expect(asked).toEqual([["4.17.19"], ["4.17.21"]]);
  });
});

describe("checking recommended versions ahead of time", () => {
  it("runs after the first sweep and after one that matched something, not on an idle heartbeat", async () => {
    let scanned = 0;
    const check = vi.fn(async () => undefined);
    const worker = new VulnWorker({
      settings: { vulnScanningEnabled: async () => true } as never,
      vulnDb: {} as never,
      sweep: { sweep: async () => ({ status: "completed", componentsScanned: scanned }) } as never,
      checkRecommendations: check,
      logger: { info: vi.fn(), warn: vi.fn() },
    });
    const sweep = async () => { worker.requestSweepAfterDbChange(); await tick(5); };
    await sweep();
    expect(check).toHaveBeenCalledTimes(1);
    await sweep();
    expect(check).toHaveBeenCalledTimes(1);
    scanned = 3;
    await sweep();
    expect(check).toHaveBeenCalledTimes(2);
  });
});
