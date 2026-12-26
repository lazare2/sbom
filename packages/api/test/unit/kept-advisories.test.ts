import { describe, expect, it } from "vitest";
import type { VulnScanner } from "@sbom/shared";
import { advisoryRecord, byName, type AdvisoryRecord, type AdvisoryStore } from "../../src/services/scanner/advisories.js";
import { CompositeScanner, type StoredScanResult } from "../../src/services/scanner/composite.js";
import { decideFix, NO_SOURCES } from "../../src/services/scanner/decide-fix.js";
import type { ParsedFinding } from "../../src/services/scanner/grype-output.js";

/** OSV's advisories beside the stored answers of the scanners: which package may use which. */
const OLD = new Date("2026-12-01T00:00:00Z");
const NEW = new Date("2026-12-20T00:00:00Z");
const ADVISORY = advisoryRecord({
  id: "GHSA-aaaa-bbbb-cccc", aliases: ["CVE-2099-1"], published: "2026-11-01T00:00:00Z",
  affected: [
    { package: { ecosystem: "npm", name: "@acme/one" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { last_affected: "1.5.0" }] }] },
    { package: { ecosystem: "npm", name: "@acme/two" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] },
  ],
})!;

function setup() {
  const log: string[] = [];
  const answers = new Map<string, StoredScanResult>();
  const kept = new Map<string, AdvisoryRecord & { osvBuiltAt: Date }>();
  const store: AdvisoryStore = {
    write: async (list, osvBuiltAt) => { log.push("advisories"); for (const a of list) kept.set(a.id, { ...a, osvBuiltAt }); },
    read: async () => byName(kept.values()),
  };
  const built = { osv: OLD };
  const on = { grype: true, trivy: false, osv: true, xray: true };
  let broken = false;
  const pkg = (componentId: number) => ({ componentId, name: "@acme/one", version: "1.4.0", purl: "pkg:npm/%40acme/one@1.4.0", ecosystem: "npm" });
  const member = (name: VulnScanner) => ({
    name,
    scanner: {
      name,
      availability: async () => ({ available: true, version: "1", path: name, resolvedBy: "test", supportedDbSchema: null, attempts: [] }),
      dbStatus: async () => ({ present: true, builtAt: name === "osv" ? built.osv : OLD, schemaVersion: null, valid: true, error: null, path: null }),
      match: async (packages: Array<{ componentId: number }>) => {
        if (name === "osv" && broken) throw new Error("osv answered with an error");
        return {
          findings: name === "trivy" ? [] : packages.map((p): ParsedFinding => ({
            componentId: p.componentId, vulnerabilityId: name === "osv" ? ADVISORY.id : "CVE-2099-1", aliases: name === "osv" ? ["CVE-2099-1"] : [], severity: "high",
            cvssBaseScore: null, cvssVector: null, epssScore: null, epssPercentile: null, knownExploited: false, description: null, summary: null, cwes: [],
            dataSource: null, namespace: null, urls: [], fixState: "not-fixed", fixVersions: [], matchType: null, source: name, affectedRange: null,
          })),
          grypeVersion: null, dbBuiltAt: name === "osv" ? built.osv : OLD, unmappedFindings: 0, submittedComponentIds: packages.map((p) => p.componentId),
          ...(name === "osv" ? { advisories: [ADVISORY] } : {}),
        };
      },
    } as never,
  });
  const make = () => new CompositeScanner({
    members: async () => (["grype", "osv"] as const).filter((n) => on[n]).map(member),
    settings: async () => on,
    watermarkStore: { read: async () => null, write: async () => undefined },
    results: {
      read: async (ids, scanners) => [...answers.values()].filter((r) => ids.includes(r.componentId) && scanners.includes(r.scanner)),
      write: async (rows) => { log.push(...rows.map((r) => r.scanner)); for (const r of rows) answers.set(`${r.scanner}:${r.componentId}`, r); },
    },
    advisories: store,
    knownAdvisories: async () => new Map(),
    acceptedAdvisories: async () => new Set(),
    installed: async (ids) => new Map(ids.map((id) => [id, pkg(id)])),
    updateSources: { grype: async () => null, trivy: async () => null, osv: async () => null, xray: async () => null },
    logger: { info: () => undefined, warn: () => undefined } as never,
  });
  /** What a finding of this package may use, and what it would say with the switch on. */
  const answer = (findings: ParsedFinding[], id: number) => {
    const inputs = findings.filter((f) => f.componentId === id).map((f) => f.fixInput!);
    return inputs.map((i) => decideFix(i, { ...NO_SOURCES, otherPackages: true }).answer);
  };
  return { make, pkg, answer, answers, kept, log, on, built, breaks: () => (broken = true) };
}

describe("which advisories a package may use", () => {
  it("writes them before the answers that rely on them", async () => {
    const s = setup();
    expect(s.answer((await s.make().match([s.pkg(1)])).findings, 1)).toEqual(["possible"]);
    expect(s.log.indexOf("advisories")).toBeLessThan(s.log.indexOf("osv"));
  });

  it("keeps the answers of packages not asked again yet when OSV has new data", async () => {
    const s = setup();
    await s.make().match([s.pkg(1), s.pkg(2)]);
    s.built.osv = NEW;
    // Package 1 is checked with the new data; package 2 still has yesterday's answer.
    await s.make().match([s.pkg(1)]);
    const merged = await s.make().merge([1, 2]);
    expect([s.answer(merged, 1), s.answer(merged, 2)]).toEqual([["possible"], ["possible"]]);
  });

  it("does not use one that is older than what OSV said about this package", async () => {
    const s = setup();
    await s.make().match([s.pkg(1)]);
    s.answers.get("osv:1")!.dbBuiltAt = NEW;
    expect(s.answer(await s.make().merge([1]), 1)).toEqual([null]);
  });

  it("still counts them while OSV sits out after an error, and not when it is switched off", async () => {
    const s = setup();
    await s.make().match([s.pkg(1)]);
    s.breaks();
    s.built.osv = NEW;
    const scanner = s.make();
    const paused = await scanner.match([s.pkg(1)]).catch(() => null);
    expect(s.answer(paused?.findings ?? (await scanner.merge([1])), 1)).toEqual(["possible"]);
    expect(s.answer(await scanner.merge([1]), 1)).toEqual(["possible"]);
    s.on.osv = false;
    expect(s.answer(await s.make().merge([1]), 1)).toEqual([null]);
  });

  it("uses none for an answer OSV gave before they were kept, and hides nobody's findings", async () => {
    const s = setup();
    await s.make().match([s.pkg(1)]);
    // As a server before 0.18.0 stored it, with Xray's answer beside it.
    const osv = s.answers.get("osv:1")!;
    osv.rules = osv.rules.replace(/ advisories@\d+/, "");
    const merged = await s.make().merge([1]);
    expect(merged).toHaveLength(1);
    expect([merged[0]!.foundBy, s.answer(merged, 1)]).toEqual([["grype", "osv"], [null]]);
  });
});
