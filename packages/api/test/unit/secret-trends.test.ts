import { describe, expect, it } from "vitest";
import { buildTrends, trendMonths, type TrendRepository } from "../../src/modules/secrets/trends.js";

const months = ["2026-11", "2026-12"];
function repo(id: string, projects: TrendRepository["projects"], m: Record<string, [number, number, number]>): TrendRepository {
  return { id, projects, months: new Map(Object.entries(m).map(([k, [found, firstScan, closed]]) => [k, { found, firstScan, closed }])) };
}
const repos = [
  repo("a", [{ squads: ["Blue", "Green"], tribes: ["North"] }], { "": [2, 10, 4], "2026-11": [3, 0, 5], "2026-12": [1, 0, 0] }),
  repo("b", [{ squads: ["Blue"], tribes: ["South"] }, { squads: ["Red"], tribes: ["North"] }], { "2026-12": [0, 6, 1] }),
  repo("c", [], { "2026-11": [1, 0, 0] }),
];

describe("secret trends", () => {
  it("lists months across a new year", () => {
    expect(trendMonths("2027-02", 4)).toEqual(["2026-11", "2026-12", "2027-01", "2027-02"]);
  });

  it("opens each month where the last one ended, starting from everything before the period", () => {
    const t = buildTrends(repos, months, {});
    expect(t.totals).toEqual({ openAtStart: 8, open: 13, found: 5, firstScan: 6, closed: 6 });
    expect(t.months.map((m) => m.open)).toEqual([7, 13]);
    expect(t.totals.openAtStart + t.totals.found + t.totals.firstScan - t.totals.closed).toBe(t.totals.open);
  });

  it("counts a repository once in the totals and once per squad, and keeps those without a squad", () => {
    const t = buildTrends(repos, months, {});
    expect(t.squads.map((r) => [r.name, r.open])).toEqual([["Blue", 12], ["Green", 7], ["Red", 5], [null, 1]]);
    expect(t.tribes.map((r) => [r.name, r.open])).toEqual([["North", 12], ["South", 5], [null, 1]]);
  });

  it("filters by one project matching both the squad and the tribe, and still offers every name", () => {
    expect(buildTrends(repos, months, { squad: "Blue", tribe: "North" }).totals.open).toBe(7);
    const red = buildTrends(repos, months, { squad: "Red" });
    expect(red.squads.map((r) => r.name)).toEqual(["Red"]);
    expect(red.tribes.map((r) => r.name)).toEqual(["North"]);
    expect(red.options.squads).toEqual(["Blue", "Green", "Red"]);
  });
});
