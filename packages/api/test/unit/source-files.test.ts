import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/** Git leaves ignored files out without a word: all tests pass here, and a fresh copy does not build. */
const root = fileURLToPath(new URL("../../../../", import.meta.url));
const git = (args: string[], input?: string) => {
  const { status, stdout, stderr } = spawnSync("git", args, { cwd: root, input, encoding: "utf8" });
  return { status, out: stdout.trim(), problem: stderr.trim() };
};

describe("source files and .gitignore", () => {
  it("no name of a folder leaves source code out", () => {
    const names = ["build", "data", "storage", "var", "dist", "coverage", "dist-offline", "test-results", "playwright-report"];
    const paths = ["api", "web", "shared"].flatMap((p) => ["src", "src/a/b", "test", "test/a"].flatMap((d) => names.map((n) => `packages/${p}/${d}/${n}/c/file.ts`)));
    // Prints the paths that would be left out; 1 means none.
    expect(git(["check-ignore", "--no-index", "--stdin"], paths.join("\n"))).toEqual({ status: 1, out: "", problem: "" });
  });
  it("no source file is left out now", () => {
    expect(git(["ls-files", "--others", "--ignored", "--exclude-standard", "--", "packages/*/src", "packages/*/test", "packages/api/drizzle", "docs", "ci-templates"])).toEqual({ status: 0, out: "", problem: "" });
  });
});
