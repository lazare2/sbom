import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { XrayLane } from "../../src/modules/vulnerabilities/xray-lane.js";
import { XrayError } from "../../src/services/scanner/xray-client.js";

/**
 * Xray's own pace. The queries are answered by a stand-in, told apart by what they ask for; what
 * is tested is when requests go out, how large they are, and that a failing Xray is left alone.
 */
const HOUR = 3_600_000;

function setup(options: { packages: number; fresh?: number; behind?: boolean }) {
  let fresh = options.fresh ?? 0;
  const asked: number[] = [];
  let failWith: Error | null = null;
  const row = (id: number) => ({ id, name: "p", version: "1", purl: null, ecosystem: "npm", cpe: null });
  const text = (query: unknown): string =>
    JSON.stringify(query, (_k, v: unknown) => (typeof v === "bigint" ? String(v) : v));
  const numbers = (query: { queryChunks: unknown[] }) => query.queryChunks.filter((c): c is number => typeof c === "number");
  const db = {
    execute: async (query: { queryChunks: unknown[] }) => {
      const q = text(query);
      if (q.includes("AS n FROM component_scan_result")) return { rows: [{ n: options.packages }] };
      const limit = numbers(query).at(-1)!;
      if (q.includes("WHERE NOT EXISTS")) return { rows: Array.from({ length: Math.min(limit, fresh) }, (_, i) => row(100_000 + i)) };
      return { rows: Array.from({ length: Math.min(limit, options.packages) }, (_, i) => ({ ...row(i), outdated: false, late: options.behind === true })) };
    },
  };
  const lane = new XrayLane({
    db: db as never,
    scanner: {
      askXray: async (packages: { componentId: number }[]) => {
        asked.push(packages.length);
        if (failWith) throw failWith;
        if (packages[0]!.componentId >= 100_000) fresh -= packages.length;
        return { changed: [] };
      },
      xrayAlone: async () => false,
    } as never,
    settings: {
      vulnScanningEnabled: async () => true,
      vulnScanners: async () => ({ grype: true, trivy: true, osv: true, xray: true }),
      xrayParallelRequests: async () => 2,
      xrayRoundHours: async () => 24,
      xrayAssessmentEpoch: async () => new Date(0),
    } as never,
    sweep: { storeXrayAnswers: async () => undefined } as never,
    logger: { info: vi.fn(), warn: vi.fn() } as never,
  });
  const beats = async (minutes: number) => {
    for (let i = 0; i < minutes; i++) {
      await lane.beat();
      vi.advanceTimersByTime(60_000);
    }
  };
  return { lane, asked, beats, fail: (e: Error | null) => void (failWith = e) };
}

describe("Xray at its own pace", () => {
  beforeEach(() => void vi.useFakeTimers({ toFake: ["Date"] }));
  afterEach(() => void vi.useRealTimers());

  it("asks about 40,000 packages once a day in small, evenly spread requests", async () => {
    const t = setup({ packages: 40_000 });
    await t.beats(24 * 60);
    expect(new Set(t.asked)).toEqual(new Set([250]));
    // 160 requests of 250 are one round; the one-minute heartbeat rounds each gap up a little.
    expect(t.asked.length).toBeGreaterThanOrEqual(143);
    expect(t.asked.length).toBeLessThanOrEqual(161);
  });

  it("speeds up when it is behind", async () => {
    const t = setup({ packages: 40_000, behind: true });
    await t.beats(60);
    expect(t.asked.length).toBeGreaterThan(18);
  });

  it("asks about new packages at once, all of them", async () => {
    const t = setup({ packages: 40_000, fresh: 4_300 });
    await t.lane.checkNew();
    expect(t.asked).toEqual([2_000, 2_000, 300]);
  });

  it("pauses longer after each failure, and never more than an hour", async () => {
    const t = setup({ packages: 40_000 });
    t.fail(new XrayError("Xray answered 503.", "http_503", 503, null));
    await t.beats(12 * 60);
    // 5, 10, 20, 40, then every 60 minutes.
    expect(t.asked.length).toBeGreaterThanOrEqual(14);
    expect(t.asked.length).toBeLessThanOrEqual(16);
    t.fail(null);
    vi.advanceTimersByTime(HOUR);
    await t.lane.beat();
    const before = t.asked.length;
    await t.beats(30);
    expect(t.asked.length).toBeGreaterThan(before + 1);
  });
});
