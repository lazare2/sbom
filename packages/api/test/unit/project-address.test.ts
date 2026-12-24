import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildApp } from "../../src/app.js";
import type { Database } from "../../src/db/client.js";
import { loadConfig } from "../../src/config.js";
import { addProjectIds, inProjectTerms } from "../../src/modules/projects/project-address.js";
import { pipelineAnswer } from "../../src/modules/ingestion/ingestion.routes.js";
import { currentFieldNames } from "../../src/modules/reports/stored-report.js";
import { currentName, formerName } from "../../src/modules/admin/audit.service.js";

const APP = "11111111-1111-4111-8111-111111111111";
const PROJECT = "22222222-2222-4222-8222-222222222222";
const ENV = "33333333-3333-4333-8333-333333333333";

/** Answers the one lookup with a row for APP, and counts how often it was asked. */
function fakeDb() {
  const db = {
    asked: 0,
    execute: async () => {
      db.asked++;
      return { rows: [{ id: APP, project_id: PROJECT, environment_id: ENV }] };
    },
  };
  return db;
}

describe("adding project ids to an answer", () => {
  it("adds them beside every instanceId, however deep, and changes nothing else", async () => {
    const db = fakeDb();
    const at = new Date(0);
    const body = { total: 1, items: [{ instanceId: APP, projectName: "shop", at }], nested: { instanceId: APP } };
    await addProjectIds(db as unknown as Database, body);
    expect(body).toEqual({
      total: 1,
      items: [{ instanceId: APP, projectName: "shop", at, projectId: PROJECT, environmentId: ENV }],
      nested: { instanceId: APP, projectId: PROJECT, environmentId: ENV },
    });
    expect(db.asked).toBe(1);
  });

  it("asks nothing when no instance is named, and leaves an audit record's own metadata alone", async () => {
    const db = fakeDb();
    const entry = { action: "x", metadata: { instanceId: APP } };
    await addProjectIds(db as unknown as Database, { items: [entry], instanceId: null });
    expect(entry.metadata).toEqual({ instanceId: APP });
    expect(db.asked).toBe(0);
  });

  it("leaves a deleted project as it was", async () => {
    const gone = { instanceId: "44444444-4444-4444-8444-444444444444" };
    await addProjectIds(fakeDb() as unknown as Database, gone);
    expect(gone).toEqual({ instanceId: "44444444-4444-4444-8444-444444444444" });
  });
});

describe("the answer of a project address", () => {
  it("gives a project its own id", () => {
    const row = { id: APP, projectId: PROJECT, environment: { id: ENV, name: "test" }, name: "shop", latestScanId: null };
    expect(inProjectTerms({ items: [row], total: 1 })).toEqual({
      items: [{ id: PROJECT, environment: { id: ENV, name: "test" }, name: "shop", latestScanId: null }],
      total: 1,
    });
    expect(row.id).toBe(APP);
  });

  it("leaves the instance id out, keeps other ids, and does not touch dates", () => {
    const createdAt = new Date(0);
    expect(inProjectTerms({ id: "scan", instanceId: APP, projectId: PROJECT, projectName: "shop", createdAt })).toEqual({
      id: "scan",
      projectId: PROJECT,
      projectName: "shop",
      createdAt,
    });
  });
});

describe("addresses", () => {
  let app: FastifyInstance;
  beforeAll(async () => {
    app = await buildApp({
      config: loadConfig({
        NODE_ENV: "test",
        DATABASE_URL: "postgres://sbom:sbom@127.0.0.1:1/sbom",
        SESSION_SECRET: "x".repeat(48),
        LOG_LEVEL: "silent",
        PUBLIC_URL: "http://localhost:5173",
      }),
    });
    await app.ready();
  }, 30_000);
  afterAll(() => app.close());

  it("names no address after an application", () => {
    const served = app.routeTable.list().map((r) => `${r.method} ${r.url}`);
    expect(served.length).toBeGreaterThan(150);
    expect(served.filter((a) => /application/i.test(a))).toEqual([]);
    expect(served).toContain("POST /api/v1/scans");
  });
});

describe("what an upload answers a pipeline", () => {
  it("keeps the field names of 0.7.6, so no pipeline has to change", () => {
    const answer = pipelineAnswer({
      scanId: "s", instanceId: APP, projectId: PROJECT, environmentId: ENV, projectName: "shop", projectStatus: "active",
      projectCreated: false, redirectedFrom: null, componentCount: 3, skippedComponents: 2, skippedByReason: { files: 1, missingName: 1, invalid: 0 },
    });
    expect(answer).toEqual({
      scanId: "s", applicationId: APP, projectId: PROJECT, environmentId: ENV, applicationName: "shop", applicationStatus: "active",
      applicationCreated: false, redirectedFrom: null, componentCount: 3, skippedComponents: 2, skippedByReason: { files: 1, missingName: 1, invalid: 0 },
    });
  });
});

describe("what was recorded under the former names", () => {
  it("opens an old report under today's, without touching one that has both", () => {
    const old = { totals: { applications: 4 }, top: [{ applicationId: APP, applicationName: "shop", vulnerableApplications: 2 }], at: null };
    expect(currentFieldNames(old)).toEqual({ totals: { projects: 4 }, top: [{ instanceId: APP, projectName: "shop", vulnerableProjects: 2 }], at: null });
    expect(currentFieldNames({ applications: 1, projects: [2] })).toEqual({ applications: 1, projects: [2] });
  });

  it("reads old audit entries under today's, and finds both with one filter", () => {
    expect(currentName("application.merge_once")).toBe("project_instance.merge_once");
    expect(currentName("application_group")).toBe("project_group");
    expect(currentName("user.application_access_set")).toBe("user.project_access_set");
    for (const same of ["project.update", "user.create", "scan"]) expect(currentName(same)).toBe(same);
    expect(formerName("project_instance.create")).toBe("application.create");
    expect(formerName("project.update")).toBe("project.update");
  });
});
