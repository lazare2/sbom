import { describe, expect, it } from "vitest";
import { DEFAULT_SECRET_RULES, GITLEAKS_PINNED_VERSION, SECRET_TEST_PATH_PATTERN, secretRulesSchema } from "@sbom/shared";
import { parseGitleaksVersion } from "../../src/modules/secrets/secrets.service.js";
import { PLATFORM_MODULES } from "../../src/modules/platform/index.js";
import {
  cleanError,
  cloneUrl,
  earliestPerKey,
  explainGitFailure,
  gitEnv,
  ignoreEntryFor,
  linesCarryAllow,
  maskSecret,
  parseGitleaksReport,
  parseIgnoreFile,
  rulesToml,
  secretHash,
  splitBatch,
} from "../../src/modules/secrets/git-scan.js";
import { lineUrl } from "../../src/modules/secrets/secrets-read.service.js";
import { inWindow, nextScheduled } from "../../src/modules/secrets/secrets.service.js";

// A made-up token, put together at run time so that no token-shaped text sits in the code
// (secret scanners such as GitHub's push protection would rightly flag it).
const FAKE_TOKEN = ["glpat", "aB3dE5fG7hJ9kL1mN2pQ"].join("-");

const REPORT = JSON.stringify([
  {
    RuleID: "gitlab-pat",
    Description: "GitLab token",
    StartLine: 2,
    EndLine: 2,
    StartColumn: 11,
    EndColumn: 36,
    Match: FAKE_TOKEN,
    Secret: FAKE_TOKEN,
    File: "ci/publish.sh",
    Commit: "e7f621471d295a9aa386b2524e95dfb5ec3cd5a3",
    Entropy: 4.5,
    Author: "Ann Dev",
    Email: "ann@corp.example",
    Date: "2026-12-18T15:37:14Z",
    Message: "add publish\n\nlong body",
  },
]);

describe("secret scanning", () => {
  it("reads the version gitleaks prints", () => {
    expect(parseGitleaksVersion("v8.30.1\n")).toBe("8.30.1");
    expect(parseGitleaksVersion("8.30.1")).toBe("8.30.1");
    expect(parseGitleaksVersion("")).toBeNull();
    expect(parseGitleaksVersion("unknown")).toBeNull();
  });

  it("is a switchable module, pointing at its own settings page", () => {
    const module = PLATFORM_MODULES.find((m) => m.id === "secrets");
    expect(module?.toggle?.settingsPath).toBe("/admin/scanners/secrets");
  });

  it("never keeps the secret: a hash and a masked hint only", () => {
    const [f] = parseGitleaksReport(REPORT, null);
    expect(f).toBeDefined();
    expect(JSON.stringify(f)).not.toContain("aB3dE5fG7hJ9kL1mN2pQ");
    expect(f?.secretHash).toBe(secretHash(FAKE_TOKEN));
    expect(f?.hint).toBe("glpa••••••••N2pQ");
    expect(f?.commitMessage).toBe("add publish");
    expect(f?.file).toBe("ci/publish.sh");
  });

  it("shows 4 + 4 characters of a long secret, 2 of a medium one, none of a short one", () => {
    expect(maskSecret("abc")).toBe("••••••••");
    expect(maskSecret("abcdefg")).toBe("••••••••");
    expect(maskSecret("password1")).toBe("pa••••••••");
    expect(maskSecret("abcdefghijklmno")).toBe("ab••••••••");
    expect(maskSecret("abcdefghijklmnop")).toBe("abcd••••••••mnop");
    expect(maskSecret("AKIAIOSFODNN7EXAMPLEKEY123")).toBe("AKIA••••••••Y123");
    // Never more than half of a secret, whatever its length.
    for (let n = 1; n <= 64; n++) {
      const s = "x".repeat(n);
      expect(maskSecret(s).replace(/•/g, "").length).toBeLessThanOrEqual(Math.floor(n / 2));
    }
  });

  it("makes paths of the current files relative to the download folder", () => {
    const root = process.platform === "win32" ? "C:\\tmp\\w" : "/tmp/w";
    const file = process.platform === "win32" ? "C:\\tmp\\w\\config\\a.yml" : "/tmp/w/config/a.yml";
    const report = JSON.stringify([{ RuleID: "aws-access-token", File: file, Secret: "AKIAIOSFODNN7EXAMPLQ", StartLine: 1 }]);
    expect(parseGitleaksReport(report, root)[0]?.file).toBe("config/a.yml");
  });

  it("keeps the earliest commit of the same secret, and the allow mark of any copy", () => {
    const [a] = parseGitleaksReport(REPORT, null);
    const later = { ...a!, commit: "b", committedAt: "2026-12-19T00:00:00Z", allowedInCode: true };
    const kept = earliestPerKey([later, a!]);
    expect(kept).toHaveLength(1);
    expect(kept[0]?.commit).toBe(a?.commit);
    expect(kept[0]?.allowedInCode).toBe(true);
    // Who added the allow: the later commit that carried it, not the one that added the secret.
    expect(kept[0]?.allowedFrom?.commit).toBe("b");
  });

  it("finds gitleaks:allow on the lines of a finding only", () => {
    const content = "a\nkey = x # gitleaks:allow\nb";
    expect(linesCarryAllow(content, 2, 2)).toBe(true);
    expect(linesCarryAllow(content, 3, 3)).toBe(false);
    expect(linesCarryAllow(content, 1, 2)).toBe(true);
  });

  it("splits git cat-file --batch output, missing objects included", () => {
    const out = Buffer.from("abc blob 5\nhello\nx:y missing\ndef blob 3\nhi!\n");
    const map = splitBatch(out, ["a:f", "x:y", "d:g"]);
    expect(map.get("a:f")).toBe("hello");
    expect(map.has("x:y")).toBe(false);
    expect(map.get("d:g")).toBe("hi!");
  });

  it("gives git the token in its environment, never in the address", () => {
    const env = gitEnv("glpat-secret-token", null);
    const header = Object.entries(env).find(([k, v]) => k.startsWith("GIT_CONFIG_VALUE_") && String(v).startsWith("Authorization"));
    expect(header?.[1]).toBe(`Authorization: Basic ${Buffer.from("oauth2:glpat-secret-token").toString("base64")}`);
    expect(env.GIT_TERMINAL_PROMPT).toBe("0");
    expect(cloneUrl("https://gitlab.corp.example/", "team/my repo")).toBe("https://gitlab.corp.example/team/my%20repo.git");
  });

  it("removes credentials from git's error lines and explains them", () => {
    expect(cleanError("fatal: unable to access 'https://oauth2:glpat-x@gitlab/a.git/': 403")).not.toContain("glpat-x");
    expect(explainGitFailure("remote: HTTP Basic: Access denied")).toMatch(/read_repository/);
    expect(explainGitFailure("fatal: repository 'x' not found")).toMatch(/no longer finds/);
  });

  it("starts scheduled scans only inside the window, which may cross midnight", () => {
    const at = (h: number) => new Date(2026, 11, 18, h, 30);
    expect(inWindow({ windowStartHour: null, windowEndHour: null }, at(12))).toBe(true);
    expect(inWindow({ windowStartHour: 20, windowEndHour: 6 }, at(23))).toBe(true);
    expect(inWindow({ windowStartHour: 20, windowEndHour: 6 }, at(3))).toBe(true);
    expect(inWindow({ windowStartHour: 20, windowEndHour: 6 }, at(12))).toBe(false);
    expect(inWindow({ windowStartHour: 1, windowEndHour: 5 }, at(5))).toBe(false);
  });

  it("schedules the next round from the last one", () => {
    const now = new Date("2026-12-18T12:00:00Z");
    expect(nextScheduled(24, null, now)).toEqual(now);
    expect(nextScheduled(6, "2026-12-18T10:00:00Z", now).toISOString()).toBe("2026-12-18T16:00:00.000Z");
  });

  it("links to the line at the commit, with each part of the path encoded", () => {
    expect(lineUrl("https://g/a/b", "abc", "src/my file.ts", 3, 3)).toBe("https://g/a/b/-/blob/abc/src/my%20file.ts#L3");
    expect(lineUrl("https://g/a/b", "main", "x.pem", 1, 5)).toBe("https://g/a/b/-/blob/main/x.pem#L1-5");
  });

  it("pins the same gitleaks version the server image installs", async () => {
    const { readFile } = await import("node:fs/promises");
    const dockerfile = await readFile(new URL("../../Dockerfile", import.meta.url), "utf8");
    expect(dockerfile).toContain(`--branch v${GITLEAKS_PINNED_VERSION} https://github.com/gitleaks/gitleaks`);
    expect(dockerfile).toContain(`gitleaks/v8/version.Version=${GITLEAKS_PINNED_VERSION}`);
  });
});

describe("a repository's own gitleaks files", () => {
  const entries = parseIgnoreFile(
    "# reviewed\n\nabc123:src/a.ts:github-pat:4\nrepo/config/b.yml:generic-api-key:2\nnot an entry\nc.py:jwt:x\n",
  );

  it("reads history and folder fingerprints, skipping comments and broken lines", () => {
    expect(entries.map((e) => [e.where, e.ruleId, e.line])).toEqual([
      ["abc123:src/a.ts", "github-pat", 4],
      ["repo/config/b.yml", "generic-api-key", 2],
    ]);
  });

  it("matches a finding by commit and file, or by a path ending in the file", () => {
    expect(ignoreEntryFor({ ruleId: "github-pat", file: "src/a.ts", startLine: 4, commit: "abc123" }, entries)?.raw).toBe("abc123:src/a.ts:github-pat:4");
    expect(ignoreEntryFor({ ruleId: "github-pat", file: "src/a.ts", startLine: 4, commit: "fff999" }, entries)).toBeNull();
    expect(ignoreEntryFor({ ruleId: "generic-api-key", file: "config/b.yml", startLine: 2, commit: null }, entries)).not.toBeNull();
    expect(ignoreEntryFor({ ruleId: "generic-api-key", file: "config/b.yml", startLine: 3, commit: null }, entries)).toBeNull();
  });
});

describe("the platform's rules file", () => {
  it("extends gitleaks' built-in rules and adds placeholder words as stopwords", () => {
    const toml = rulesToml(["dummy", "changeme"]);
    expect(toml).toContain("[extend]\nuseDefault = true");
    expect(toml).toContain("stopwords = ['dummy', 'changeme']");
  });

  it("leaves out anything that is not a plain word", () => {
    expect(rulesToml(["ok-word", "bad']\n[[rules]]"])).not.toContain("[[rules]]");
    expect(rulesToml([])).not.toContain("allowlists");
  });

  it("refuses words and rule names that could break the file", () => {
    expect(secretRulesSchema.safeParse({ placeholderWords: ["a'b"] }).success).toBe(false);
    expect(secretRulesSchema.safeParse({ disabledRules: ["x y"] }).success).toBe(false);
    expect(secretRulesSchema.safeParse(DEFAULT_SECRET_RULES).success).toBe(true);
  });

  it("knows a test folder or test file, and not a file that only sounds like one", () => {
    const test = new RegExp(SECRET_TEST_PATH_PATTERN, "i");
    for (const yes of ["test/a.py", "src/__tests__/x.ts", "spec/fixtures/k.json", "a/testdata/k", "app.test.js", "svc_test.go", "pkg/test_auth.py", "src/Login.spec.tsx"]) {
      expect(test.test(yes), yes).toBe(true);
    }
    for (const no of ["src/latest.ts", "contest/app.py", "attestation.go", "src/testing-utils.ts", "README.md"]) {
      expect(test.test(no), no).toBe(false);
    }
  });

  it("skips vendored code, minified files and lock files by default", () => {
    const skip = (file: string) => DEFAULT_SECRET_RULES.skipPaths.some((p) => new RegExp(p, "i").test(file));
    for (const yes of ["node_modules/x/index.js", "web/vendor/lib.php", "dist/app.min.js", "app.js.map", "package-lock.json", "svc/go.sum"]) {
      expect(skip(yes), yes).toBe(true);
    }
    for (const no of ["src/config.ts", ".env.example", "deploy/vendors.yml"]) expect(skip(no), no).toBe(false);
  });
});
