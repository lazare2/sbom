import { describe, expect, it } from "vitest";
import type { Environment } from "@sbom/shared";
import { defaultEnvironment, environmentFromLink } from "./choose.ts";

const env = (id: string, name: string, projectCount: number, isProduction = false) => ({ id, name, projectCount, isProduction }) as Environment;
const ESTATE_CHECK = env("e0", "Estate check 1796034325027", 0);
const TEST = env("e1", "test", 12);
const PROD = env("e3", "Production", 29, true);

describe("the environment shown first", () => {
  it("is production when it has projects, never an empty one that sorts first", () => {
    expect(defaultEnvironment([ESTATE_CHECK, TEST, PROD])?.name).toBe("Production");
  });
  it("is the first with projects when production has none", () => {
    expect(defaultEnvironment([ESTATE_CHECK, TEST, env("e3", "Production", 0, true)])?.name).toBe("test");
  });
  it("is the first when none has projects, and nothing when there are none", () => {
    expect(defaultEnvironment([ESTATE_CHECK])?.name).toBe(ESTATE_CHECK.name);
    expect(defaultEnvironment([])).toBeNull();
  });
});

describe("the environment a link names", () => {
  it("is found by id or by name in any case", () => {
    expect(environmentFromLink([TEST, PROD], "e3")).toBe(PROD);
    expect(environmentFromLink([TEST, PROD], "production")).toBe(PROD);
    expect(environmentFromLink([TEST, PROD], " Production ")).toBe(PROD);
  });
  it("is none for an unknown or missing value, so the usual choice stands", () => {
    expect(environmentFromLink([TEST, PROD], "staging")).toBeNull();
    expect(environmentFromLink([TEST, PROD], null)).toBeNull();
  });
});
