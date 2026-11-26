import { describe, expect, it, vi } from "vitest";
import { VulnHistoryService } from "../../src/modules/analytics/vuln-history.service.js";
import { addDays, localDate } from "../../src/modules/reports/period.js";

describe("history dates", () => {
  it("takes the local calendar date in the report time zone", () => {
    // 21:30 UTC on 31 Oct is already 1 Nov in Tbilisi (UTC+4).
    expect(localDate(new Date("2026-10-31T21:30:00Z"), "Asia/Tbilisi")).toBe("2026-11-01");
    expect(localDate(new Date("2026-10-31T21:30:00Z"), "UTC")).toBe("2026-10-31");
  });

  it("moves across month and year ends", () => {
    expect(addDays("2026-03-01", -1)).toBe("2026-02-28");
    expect(addDays("2028-03-01", -1)).toBe("2028-02-29");
    expect(addDays("2026-12-31", 1)).toBe("2027-01-01");
  });
});

function service(opts: { enabled?: boolean; anyHistory?: boolean; hasDay?: boolean }) {
  const rows = (has: boolean) => ({ rows: has ? [{ n: 1 }] : [] });
  const db = {
    execute: vi.fn(async (q: { queryChunks?: unknown[] }) => {
      const text = JSON.stringify(q.queryChunks ?? q);
      return rows(text.includes("snapshot_on >=") ? !!opts.hasDay : !!opts.anyHistory);
    }),
  };
  const settings = {
    getReportSettings: async () => ({ timeZone: "Asia/Tbilisi" }),
    vulnScanningEnabled: async () => opts.enabled ?? true,
  };
  const logger = { info: vi.fn(), warn: vi.fn() };
  const svc = new VulnHistoryService({ db, settings, logger } as never);
  const backfill = vi.spyOn(svc, "backfill").mockResolvedValue({ through: "", projects: 0, days: 0, spans: 0 });
  const record = vi.spyOn(svc, "record").mockResolvedValue({ day: "", projects: 0, opened: 0, closed: 0 });
  return { svc, backfill, record, logger };
}

// 01:00 on 26 Nov in Tbilisi: the day that has just ended is 25 Nov.
const NOW = new Date("2026-11-25T21:00:00Z");

describe("vulnerability history heartbeat", () => {
  it("does nothing with vulnerability scanning off", async () => {
    const { svc, backfill, record } = service({ enabled: false });
    await svc.tick(NOW);
    expect(backfill).not.toHaveBeenCalled();
    expect(record).not.toHaveBeenCalled();
  });

  it("rebuilds the past once, through yesterday, when there is no history", async () => {
    const { svc, backfill, record } = service({ anyHistory: false });
    await svc.tick(NOW);
    expect(backfill).toHaveBeenCalledWith("2026-11-25");
    expect(record).not.toHaveBeenCalled();
  });

  it("records yesterday when it is missing", async () => {
    const { svc, backfill, record } = service({ anyHistory: true, hasDay: false });
    await svc.tick(NOW);
    expect(backfill).not.toHaveBeenCalled();
    expect(record).toHaveBeenCalledWith("2026-11-25");
  });

  it("records nothing twice", async () => {
    const { svc, record } = service({ anyHistory: true, hasDay: true });
    await svc.tick(NOW);
    expect(record).not.toHaveBeenCalled();
  });

  it("never throws into the platform", async () => {
    const { svc, record, logger } = service({ anyHistory: true, hasDay: false });
    record.mockRejectedValueOnce(new Error("database gone"));
    await expect(svc.tick(NOW)).resolves.toBeUndefined();
    expect(logger.warn).toHaveBeenCalled();
  });
});
