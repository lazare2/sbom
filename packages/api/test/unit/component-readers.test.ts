import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

/**
 * Packages of repositories no project checks are in `component` like all others, and must not show in
 * any figure about projects. A query is safe when it goes through a build (`scan_component`) or leaves
 * them out (`ofBuilds`). The others are listed here, looked at one by one. A new one fails this test:
 * go through a build, use `ofBuilds`, or say here why neither is needed.
 */
const LOOKED_AT: Record<string, [count: number, why: string]> = {
  "analytics/management-report.service.ts": [3, "packages of the report's builds, by id"],
  "components/bulk-search.service.ts": [1, "ids found by the guarded search"],
  "components/package-search.service.ts": [2, "packages of the builds found"],
  "developer/teams.service.ts": [1, "accepted risks, by id"],
  "inventory/inventory.service.ts": [1, "packages of current builds"],
  "malicious/malicious-match.service.ts": [4, "stores matches, by id"],
  "malicious/malicious-plan.ts": [1, "who found a package of a build, by id"],
  "malicious/malicious.service.ts": [1, "a part of a query over builds"],
  "malicious/scanner-malicious.service.ts": [3, "stores matches"],
  "malicious/xray-malicious.service.ts": [5, "stores matches; Xray names the report itself"],
  "package-versions/package-versions.service.ts": [1, "which packages have a fix to check, the same findings as fix-answers.ts"],
  "repositories/packages/only.ts": [4, "this feature"],
  "repositories/packages/packages.service.ts": [11, "this feature"],
  "source/source.service.ts": [1, "adds a build's packages"],
  "vulnerabilities/fix-answers.ts": [2, "works stored findings out again, all of them like the scanners do"],
  "vulnerabilities/package-fixes.ts": [1, "packages of the lists' and an advisory's builds, by id"],
  "vulnerabilities/scan-results.ts": [2, "answers of the scanners, by id"],
  "vulnerabilities/scope.ts": [1, "asks about one package"],
  "vulnerabilities/services.ts": [2, "one package per kind to download databases, and versions by id"],
  "vulnerabilities/sweep.service.ts": [6, "claims and stores, by id; which ones is guarded where it is chosen"],
  "vulnerabilities/vulnerability.service.ts": [1, "accepted risks, by id"],
  "vulnerabilities/xray-lane.ts": [3, "claims; new ones are guarded, the round is for all"],
};

/** The sql`...` templates of a file, with what is nested in them. */
function statements(text: string): string[] {
  const out: string[] = [];
  const start = /\bsql(<[^`]*>)?`/g;
  for (let m = start.exec(text); m; m = start.exec(text)) {
    const stack = ["`"];
    let at = m.index + m[0].length;
    for (; stack.length > 0 && at < text.length; at++) {
      const c = text[at];
      if (c === "\\") at++;
      else if (stack.at(-1) === "`") {
        if (c === "`") stack.pop();
        else if (c === "$" && text[at + 1] === "{") {
          stack.push("{");
          at++;
        }
      } else if (c === "`" || c === "{") stack.push(c);
      else if (c === "}") stack.pop();
    }
    out.push(text.slice(m.index, at));
    start.lastIndex = at;
  }
  return out;
}

it("every query that reads packages without a build was looked at", () => {
  const root = fileURLToPath(new URL("../../src/modules", import.meta.url));
  const found: Record<string, number> = {};
  for (const file of readdirSync(root, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"))) {
    const n = statements(readFileSync(path.join(root, file), "utf8")).filter(
      (q) =>
        /\b(FROM|JOIN|UPDATE|INTO)\s+(component|component_vulnerability|component_malicious|component_scan_result)\b/.test(q) &&
        !/scan_component|ofBuilds|onlyInRepositories|packagesOf\(/.test(q),
    ).length;
    if (n > 0) found[file.replaceAll("\\", "/")] = n;
  }
  expect(found).toEqual(Object.fromEntries(Object.entries(LOOKED_AT).map(([file, [n]]) => [file, n])));
});
