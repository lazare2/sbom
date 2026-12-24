import { sql } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { commit, Lab, npmProject, SERVER, type Build } from "./source-lab.js";

vi.setConfig({ testTimeout: 60_000 });

/**
 * Every address that takes a project's or a build's id, asked by somebody who may open another project
 * only. The list comes from the server, so a new address is asked too, without anybody adding it here.
 */
const lab = new Lab();
const REPO = 21;
const TAKES_AN_ID = /\/(projects|scans|project-instances)\/:id(\/|$)|\/links\/:projectId$/;

/** Refused to everybody but administrators, whatever the id: this says nothing about the project. */
const forAdministrators = (address: string) => address.includes("/admin/") || address === "POST /api/v1/secrets/projects/:id/scan";

/** What an address needs besides the id, to be refused for the id and not for the rest. */
const BODIES: Record<string, object> = {
  "PUT /api/v1/projects/:id/environments/:environment/source/choice": { imageOnly: true },
  "POST /api/v1/projects/:id/accepted-risks": { vulnerabilityId: "CVE-2026-1001", reason: "Test", expiresAt: "2099-01-01T00:00:00Z", vexStatus: "affected" },
};

describe.skipIf(!SERVER)("a project somebody may not open", () => {
  let mine: Build;
  let hidden: Build;
  let person: Record<string, string>;
  let secondEnvironment: string;

  beforeAll(async () => {
    await lab.open();
    lab.known = { express: { id: "CVE-2026-1001", severity: "high", fix: "4.0.1" } };
    lab.gitlab.repository(REPO, "example/hidden");
    lab.gitlab.push(REPO, commit(1), npmProject({ express: "4.0.0", react: "18.2.0" }));
    await lab.build("example-mine", { express: "4.0.0" });
    mine = await lab.build("example-mine", { express: "4.0.0", lodash: "4.17.21" });
    hidden = await lab.build("example-hidden", { express: "4.0.0" });
    await lab.link(hidden.projectId, REPO);
    await lab.switchTo("all");
    secondEnvironment = (await lab.one(sql`INSERT INTO environment (name, stage_order) VALUES ('Second', 2) RETURNING id`)).id;
    hidden = await lab.build("example-hidden", { express: "4.0.0" }, { commit_sha: commit(1) });
    // Switched off, the secrets addresses refuse everybody before they look at the project.
    await lab.db.execute(sql`INSERT INTO setting (key, value) VALUES ('secrets.enabled', 'true'::jsonb)`);
    person = await lab.signIn("person@example.com", "viewer");
    await lab.db.execute(sql`UPDATE "user" SET project_access_restricted = true WHERE email = 'person@example.com'`);
    await lab.db.execute(sql`INSERT INTO user_project (user_id, project_id) SELECT id, ${mine.projectId}::uuid FROM "user" WHERE email = 'person@example.com'`);
  }, 60_000);
  afterAll(() => lab.close(), 60_000);

  const addresses = () =>
    lab.app.routeTable.list().map(({ method, url }) => `${method} ${url}`).filter((a) => TAKES_AN_ID.test(a) && !a.startsWith("HEAD"));

  const ask = async (address: string, build: Build, cookies = person) => {
    const [method, url] = address.split(" ") as [string, string];
    const instance = await lab.one(sql`SELECT instance_id FROM scan WHERE id = ${build.scanId}::uuid`);
    const id = url.includes("/scans/:id") ? build.scanId : url.includes("/project-instances/") ? instance.instance_id : build.projectId;
    const path = url.replace(":projectId", id).replace(":id", id).replace(":environment", build.environmentId).replace(":aliasName", "other");
    const query = url.endsWith("/deploy-diff") ? `?from=${build.environmentId}&to=${secondEnvironment}` : "";
    return lab.app.inject({ method: method as "GET", url: path + query, cookies, ...(method === "GET" || method === "DELETE" ? {} : { payload: BODIES[address] ?? {} }) });
  };

  it("is not found at every address that takes its id or a build's id", async () => {
    const answers = [];
    for (const address of addresses()) {
      const res = await ask(address, hidden);
      answers.push(`${address}: ${res.statusCode}`);
      expect(res.body, address).not.toMatch(/example-hidden|CVE-2026-1001|package-lock/);
    }
    expect(answers.length).toBeGreaterThan(40);
    expect(answers).toEqual(addresses().map((a) => `${a}: ${forAdministrators(a) ? 403 : 404}`));
  });

  it("does not stop the project they may open, nor an administrator", async () => {
    const reading = addresses().filter((a) => a.startsWith("GET") && !forAdministrators(a) && !a.endsWith("/deploy-diff"));
    for (const address of reading) {
      expect((await ask(address, mine)).statusCode, address).toBe(200);
      expect((await ask(address, hidden, lab.cookies)).statusCode, address).toBe(200);
    }
    const findings = await ask("GET /api/v1/scans/:id/vulnerabilities", mine);
    expect(findings.json()).toMatchObject({ total: 1, breakdown: { app: { high: 1 } } });
  });

  it("does not come in as the other build of a comparison", async () => {
    const compare = (query: string) => lab.send("GET", `/projects/${mine.projectId}/environments/${mine.environmentId}/diff?${query}`, undefined, person);
    expect((await compare(`fromScanId=${hidden.scanId}`)).statusCode).toBe(404);
    expect((await compare(`toScanId=${hidden.scanId}`)).statusCode).toBe(404);
  });

  it("answers an unknown build in the same words", async () => {
    const at = (id: string) => lab.send("GET", `/scans/${id}/vulnerabilities`, undefined, person);
    const unknown = await at("00000000-0000-4000-8000-000000000000");
    expect((await at(hidden.scanId)).json()).toEqual(unknown.json());
  });
});
