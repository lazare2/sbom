import { describe, expect, it } from "vitest";
import { type SQL } from "drizzle-orm";
import { PgDialect } from "drizzle-orm/pg-core";
import { managementReportQuerySchema, reportPeriods, type ReportSquadFixes } from "@sbom/shared";
import type { ReadScope } from "../../src/modules/environments/environment.service.js";
import { ManagementReportService, rankFixes } from "../../src/modules/analytics/management-report.service.js";

const q = (input: Record<string, unknown>) => managementReportQuerySchema.parse(input);

describe("report periods", () => {
  it("defaults to the last full month and three months before it", () => {
    expect(reportPeriods(q({}), "2026-11-03")).toEqual([
      { from: "2026-07-01", to: "2026-07-31", kind: "month" },
      { from: "2026-08-01", to: "2026-08-31", kind: "month" },
      { from: "2026-09-01", to: "2026-09-30", kind: "month" },
      { from: "2026-10-01", to: "2026-10-31", kind: "month" },
    ]);
  });

  it("crosses the year end and knows February", () => {
    const p = reportPeriods(q({ history: 2 }), "2028-03-15");
    expect(p).toEqual([
      { from: "2028-01-01", to: "2028-01-31", kind: "month" },
      { from: "2028-02-01", to: "2028-02-29", kind: "month" },
    ]);
    expect(reportPeriods(q({ history: 1 }), "2027-01-02")[0]).toEqual({ from: "2026-12-01", to: "2026-12-31", kind: "month" });
  });

  it("ends day ranges yesterday, never today, and stacks earlier ones directly before", () => {
    expect(reportPeriods(q({ period: "last_2_weeks", history: 2 }), "2026-11-26")).toEqual([
      { from: "2026-10-29", to: "2026-11-11", kind: "range" },
      { from: "2026-11-12", to: "2026-11-25", kind: "range" },
    ]);
    const ninety = reportPeriods(q({ period: "last_90_days", history: 1 }), "2026-11-26")[0]!;
    expect(ninety).toEqual({ from: "2026-08-28", to: "2026-11-25", kind: "range" });
  });

  it("cuts a custom period at yesterday and repeats its length", () => {
    const p = reportPeriods(q({ period: "custom", from: "2026-11-01", to: "2026-12-31", history: 2 }), "2026-11-11");
    expect(p).toEqual([
      { from: "2026-10-22", to: "2026-10-31", kind: "range" },
      { from: "2026-11-01", to: "2026-11-10", kind: "range" },
    ]);
  });

  it("refuses a custom period without both dates, backwards, or longer than a year", () => {
    expect(managementReportQuerySchema.safeParse({ period: "custom", from: "2026-01-01" }).success).toBe(false);
    expect(managementReportQuerySchema.safeParse({ period: "custom", from: "2026-02-01", to: "2026-01-01" }).success).toBe(false);
    expect(managementReportQuerySchema.safeParse({ period: "custom", from: "2025-01-01", to: "2026-06-01" }).success).toBe(false);
    expect(managementReportQuerySchema.safeParse({ history: 13 }).success).toBe(false);
    expect(managementReportQuerySchema.safeParse({ period: "custom", from: "2026-1-1", to: "2026-01-02" }).success).toBe(false);
  });
});

describe("most and fewest fixes", () => {
  const s = (name: string, fixed: number, openAtStart: number): ReportSquadFixes => ({ name, fixed, openAtStart });

  it("ranks by fixes, leaves squads with nothing to fix out of the fewest, and never lists a squad twice", () => {
    const all = [
      s("A", 30, 100), s("B", 20, 40), s("C", 0, 50), s("D", 0, 0), s("E", 5, 200),
      s("F", 12, 60), s("G", 9, 20), s("H", 1, 10), s("I", 4, 80),
    ];
    const { most, fewest } = rankFixes(all);
    expect(most.map((x) => x.name)).toEqual(["A", "B", "F", "G", "E"]);
    expect(fewest.map((x) => x.name)).toEqual(["C", "H", "I"]);
    expect(fewest.some((x) => x.name === "D")).toBe(false);
  });

  it("breaks a tie in fixes by the share fixed", () => {
    const { most } = rankFixes([s("big", 2, 200), s("small", 2, 4)]);
    expect(most.map((x) => x.name)).toEqual(["small", "big"]);
    const { fewest } = rankFixes([s("big", 0, 200), s("small", 0, 4), s("none", 0, 0)]);
    expect(fewest.map((x) => x.name)).toEqual(["big", "small"]);
  });
});

// ---------------------------------------------------------------------------
// Visibility: rendered without a database.
// ---------------------------------------------------------------------------

const ENV_ID = "11111111-1111-4111-8111-111111111111";
const APP_ID = "22222222-2222-4222-8222-222222222222";
const scope = (unrestricted: boolean) =>
  ({
    id: ENV_ID,
    name: "Production",
    visibility: unrestricted
      ? { unrestricted: true }
      : { unrestricted: false, wholeEnvironmentIds: [], groupIds: [], applicationIds: [APP_ID] },
    __readScope: true,
  }) as unknown as ReadScope;

const dialect = new PgDialect();
async function render(readScope: ReadScope, filter: Record<string, unknown> = {}) {
  const queries: Array<{ sql: string; params: unknown[] }> = [];
  const db = {
    execute: async (query: SQL) => {
      queries.push(dialect.sqlToQuery(query));
      return { rows: [] };
    },
  };
  const settings = { getReportSettings: async () => ({ timeZone: "UTC" }), vulnScanningEnabled: async () => true };
  const svc = new ManagementReportService({ db: db as never, settings: settings as never });
  await svc.report({ query: q(filter), scope: readScope, generatedBy: null, now: new Date("2026-11-26T10:00:00Z") });
  return queries;
}

const DELETED_CLAUSE = "OR NOT EXISTS (SELECT 1 FROM application a WHERE a.id = d.application_id)";

describe("management report visibility", () => {
  it("narrows every project list to what a restricted reader may see, deleted projects included", async () => {
    const queries = await render(scope(false));
    const projectReads = queries.filter((x) => x.sql.includes("FROM vuln_snapshot_day d"));
    expect(projectReads.length).toBeGreaterThan(5);
    for (const x of projectReads) {
      expect(x.params).toContainEqual([APP_ID]);
      expect(x.sql).not.toContain(DELETED_CLAUSE);
    }
  });

  it("reads findings only through the visible project lists", async () => {
    const queries = await render(scope(false));
    for (const x of queries.filter((y) => y.sql.includes("FROM vuln_finding_span s"))) {
      expect(x.sql).toContain("FROM vuln_snapshot_day d");
    }
  });

  it("counts deleted projects for an unrestricted reader, but not once a team filter applies", async () => {
    const open = await render(scope(true));
    expect(open.some((x) => x.sql.includes(DELETED_CLAUSE))).toBe(true);
    const filtered = await render(scope(true), { squad: ["payments"] });
    expect(filtered.some((x) => x.sql.includes(DELETED_CLAUSE))).toBe(false);
  });
});
