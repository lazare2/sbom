import { describe, expect, it } from "vitest";
import { createIngestTokenRequestSchema, updateIngestTokenRequestSchema, updateProjectRequestSchema } from "@sbom/shared";
import { resolveIngestScope } from "../../src/modules/ingestion/ingestion.routes.js";
import { NotFoundError } from "../../src/lib/errors.js";
import type { EnvironmentService } from "../../src/modules/environments/environment.service.js";
import type { VerifiedIngestToken } from "../../src/modules/ingestion/ingest-token.service.js";

/**
 * Pipeline tokens and the environment of an upload.
 *
 * Platform-wide things never ask for an environment: making or renaming a token, changing a
 * project. An upload always lands in exactly one, and the token decides or checks which:
 *
 *   tied token, nothing named        -> its environment
 *   tied token, its own named        -> its environment
 *   tied token, another named        -> refused, saying which one it is tied to
 *   any-environment token, nothing   -> refused, asking for environment=
 *   any-environment token, one named -> that one
 *   a name that matches nothing      -> refused, saying which names exist
 */

const ENVIRONMENTS = [
  { id: "00000000-0000-4000-8000-000000000001", name: "test" },
  { id: "00000000-0000-4000-8000-000000000002", name: "preprod" },
  { id: "00000000-0000-4000-8000-000000000003", name: "Production" },
];

/** The two calls the upload makes, matching by id or case-insensitive name as the real one does. */
const environments = {
  async resolve(ref: string) {
    const env = ENVIRONMENTS.find((e) => e.id === ref || e.name.toLowerCase() === ref.toLowerCase());
    if (!env) throw new NotFoundError("Environment");
    return { id: env.id, name: env.name, visibility: { unrestricted: true }, __readScope: true };
  },
  async list() {
    return ENVIRONMENTS;
  },
} as unknown as EnvironmentService;

const tiedToTest: VerifiedIngestToken = { name: "jenkins-test", source: "db", environmentId: ENVIRONMENTS[0]!.id } as VerifiedIngestToken;
const anyEnvironment: VerifiedIngestToken = { name: "jenkins", source: "db", environmentId: null } as VerifiedIngestToken;

async function refusal(promise: Promise<unknown>): Promise<{ statusCode: number; message: string }> {
  try {
    await promise;
  } catch (err) {
    const e = err as { statusCode: number; message: string };
    return { statusCode: e.statusCode, message: e.message };
  }
  throw new Error("expected the upload to be refused");
}

describe("where an upload goes", () => {
  it("a tied token without environment= uploads to its own environment", async () => {
    expect((await resolveIngestScope(environments, tiedToTest, null)).name).toBe("test");
  });

  it("a tied token naming its own environment, in any case, uploads there", async () => {
    expect((await resolveIngestScope(environments, tiedToTest, "TEST")).name).toBe("test");
  });

  it("a tied token naming another environment is refused, and told which one it is tied to", async () => {
    const r = await refusal(resolveIngestScope(environments, tiedToTest, "Production"));
    expect(r.statusCode).toBe(403);
    expect(r.message).toContain('may only upload to "test"');
    expect(r.message).toContain('"Production"');
  });

  it("an any-environment token without environment= is refused, asking for one", async () => {
    const r = await refusal(resolveIngestScope(environments, anyEnvironment, null));
    expect(r.statusCode).toBe(400);
    expect(r.message).toContain("environment");
  });

  it("an any-environment token uploads where environment= says", async () => {
    expect((await resolveIngestScope(environments, anyEnvironment, "production")).name).toBe("Production");
  });

  it("a misspelled environment says which environments exist", async () => {
    const r = await refusal(resolveIngestScope(environments, anyEnvironment, "prod"));
    expect(r.statusCode).toBe(404);
    expect(r.message).toBe('There is no environment named "prod". Environments: test, preprod, Production.');
  });

  it("a tied token with a misspelled environment is told only its own, not the others", async () => {
    const r = await refusal(resolveIngestScope(environments, tiedToTest, "prod"));
    expect(r.statusCode).toBe(404);
    expect(r.message).toBe('There is no environment named "prod". This token uploads to "test".');
    expect(r.message).not.toContain("Production");
  });
});

describe("making a pipeline token", () => {
  const ENV = ENVIRONMENTS[2]!.id;

  it("takes one environment", () => {
    expect(createIngestTokenRequestSchema.safeParse({ name: "jenkins", environmentId: ENV }).success).toBe(true);
  });

  it("takes any environment, asked for explicitly", () => {
    expect(createIngestTokenRequestSchema.safeParse({ name: "jenkins", unrestricted: true }).success).toBe(true);
  });

  it("refuses a token whose environment nobody chose, rather than making the broader one", () => {
    const r = createIngestTokenRequestSchema.safeParse({ name: "jenkins" });
    expect(r.success).toBe(false);
    expect(r.error?.issues[0]?.message).toContain("Choose the token's environment");
  });

  it("refuses one environment and any environment at once", () => {
    expect(createIngestTokenRequestSchema.safeParse({ name: "jenkins", environmentId: ENV, unrestricted: true }).success).toBe(false);
  });
});

describe("changing a pipeline token", () => {
  it("can rename it alone", () => {
    expect(updateIngestTokenRequestSchema.parse({ name: "gitlab-prod" })).toEqual({ name: "gitlab-prod" });
  });

  it("refuses a name with spaces or slashes, as when it was made", () => {
    expect(updateIngestTokenRequestSchema.safeParse({ name: "gitlab prod" }).success).toBe(false);
    expect(updateIngestTokenRequestSchema.safeParse({ name: "gitlab/prod" }).success).toBe(false);
  });

  it("refuses an empty change", () => {
    expect(updateIngestTokenRequestSchema.safeParse({}).success).toBe(false);
  });
});

describe("changing a project, with no environment", () => {
  it("takes status and attributes beside name, squads and tribes", () => {
    const parsed = updateProjectRequestSchema.parse({ status: "inactive", attributes: { owner: "Ana", tier: null } });
    expect(parsed).toEqual({ status: "inactive", attributes: { owner: "Ana", tier: null } });
  });

  it("refuses a status it does not know, such as one only a build can set", () => {
    expect(updateProjectRequestSchema.safeParse({ status: "pending_confirmation" }).success).toBe(false);
  });
});

describe("a personal token's rename", () => {
  it("takes any readable name and trims it", async () => {
    const { renameApiTokenSchema } = await import("@sbom/shared");
    expect(renameApiTokenSchema.parse({ name: "  laptop script  " }).name).toBe("laptop script");
  });

  it("refuses an empty name or control characters", async () => {
    const { renameApiTokenSchema } = await import("@sbom/shared");
    expect(renameApiTokenSchema.safeParse({ name: "   " }).success).toBe(false);
    expect(renameApiTokenSchema.safeParse({ name: "a\u0007b" }).success).toBe(false);
  });
});
