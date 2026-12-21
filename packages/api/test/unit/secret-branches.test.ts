import { describe, expect, it } from "vitest";
import { DEFAULT_SECRET_SCANNING_CONFIG, listedBranches, secretBranchNameSchema, secretScanningConfigSchema } from "@sbom/shared";
import { branchesToScan, parseLsRemote } from "../../src/modules/secrets/git-scan.js";

const sha = (c: string) => c.repeat(40);

describe("branches per environment", () => {
  it("reads each branch's newest commit and the branch HEAD points to", () => {
    const out = [
      "ref: refs/heads/main\tHEAD",
      `${sha("a")}\tHEAD`,
      `${sha("a")}\trefs/heads/main`,
      `${sha("b")}\trefs/heads/dev`,
      `${sha("c")}\trefs/heads/feature/login`,
      "",
    ].join("\n");
    const r = parseLsRemote(out);
    expect(r.headBranch).toBe("main");
    expect(r.head).toBe(sha("a"));
    expect([...r.heads.keys()]).toEqual(["main", "dev", "feature/login"]);
  });

  it("scans the default branch first, then each listed branch the repository has, once", () => {
    const heads = new Map([
      ["main", sha("a")],
      ["dev", sha("b")],
      ["test", sha("c")],
    ]);
    expect(branchesToScan("main", ["main", "master", "test", "dev", "test"], heads)).toEqual(["main", "test", "dev"]);
    // Not every branch: one listed nowhere is left out.
    expect(branchesToScan("main", [], heads)).toEqual(["main"]);
  });

  it("takes only names that cannot be read as a git option or range", () => {
    for (const ok of ["main", "master", "release/2.4", "dev_1", "v1.2.3"]) expect(secretBranchNameSchema.safeParse(ok).success, ok).toBe(true);
    for (const bad of ["-main", "--upload-pack=x", ".hidden", "a..b", "a//b", "a/", "x.lock", "a b", "a:b", "a~1", "a^", "", "*"]) {
      expect(secretBranchNameSchema.safeParse(bad).success, bad).toBe(false);
    }
  });

  it("keeps settings saved before branch lists existed, with no lists", () => {
    const { environmentBranches: _, ...before } = DEFAULT_SECRET_SCANNING_CONFIG;
    const parsed = secretScanningConfigSchema.parse(before);
    expect(parsed.environmentBranches).toEqual({});
  });

  it("lists every branch named for any environment once", () => {
    const a = "11111111-1111-4111-8111-111111111111";
    const b = "22222222-2222-4222-8222-222222222222";
    expect(listedBranches({ [a]: ["main", "master"], [b]: ["test", "main", "dev"] })).toEqual(["main", "master", "test", "dev"]);
  });
});
