import { describe, expect, it, vi } from "vitest";
import { TeamsService } from "../../src/modules/developer/teams.service.js";

/** The squads query's rows, as the database would return them (counts as strings). */
const ROWS = [
  { id: "s-ops", name: "ops", led: false, project_count: "4" },
  { id: "s-api", name: "API", led: true, project_count: "2" },
  { id: "s-billing", name: "billing", led: false, project_count: "0" },
  { id: "s-zeta", name: "zeta", led: true, project_count: "7" },
];

function service() {
  const execute = vi.fn(async () => ({ rows: ROWS }));
  return new TeamsService({ db: { execute } } as never);
}

const scope = { id: "env", name: "Production", visibility: { kind: "all" }, __readScope: true } as never;

describe("My Teams squads", () => {
  it("are every squad for an administrator, the ones they lead first", async () => {
    const { squads, viewAs } = await service().squads({ id: "u", role: "admin" }, scope);
    expect(viewAs).toBe("admin");
    expect(squads.map((s) => [s.name, s.led, s.projectCount])).toEqual([
      ["API", true, 2],
      ["zeta", true, 7],
      ["billing", false, 0],
      ["ops", false, 4],
    ]);
  });

  it("are only the squads a lead leads", async () => {
    const { squads, viewAs } = await service().squads({ id: "u", role: "user" }, scope);
    expect(viewAs).toBe("lead");
    expect(squads.map((s) => s.name)).toEqual(["API", "zeta"]);
  });

  it("refuse a report on a squad the caller does not lead", async () => {
    await expect(service().squadReport({ id: "u", role: "user" }, "s-ops", scope, {} as never)).rejects.toMatchObject({ statusCode: 404 });
  });
});
