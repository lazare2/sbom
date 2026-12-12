import { describe, expect, it } from "vitest";
import {
  assemblePackageDetail,
  compareVersionsDesc,
  type DetailFinding,
  type DetailPair,
} from "../../src/modules/components/package-search.service.js";

/**
 * The package drill-down: which projects use a package, at which versions, and what the
 * vulnerability database says about the versions in current use.
 *
 * Every rule here is one a reader would otherwise have to guess at, and each one gets a wrong
 * answer silently - an upgrade read as a removal, a dropped version counted as exposure, an
 * unassessed version shown as clean.
 */

let scan = 0;
function pair(over: Partial<DetailPair>): DetailPair {
  scan += 1;
  return {
    componentId: "1",
    version: "1.0.0",
    assessed: true,
    instanceId: "app-a",
    projectName: "alpha",
    projectStatus: "active",
    inLatest: true,
    lastSeenScanId: `scan-${scan}`,
    lastSeenAt: "2026-10-01T00:00:00.000Z",
    lastSeenBuildNumber: "1",
    ...over,
  };
}

function finding(over: Partial<DetailFinding>): DetailFinding {
  return {
    instanceId: "app-a",
    version: "1.0.0",
    vulnerabilityId: "CVE-1",
    displayId: over.vulnerabilityId ?? "CVE-1",
    severity: "high",
    knownExploited: false,
    ...over,
  };
}

describe("package detail", () => {
  it("treats an upgrade as current use, and the old version as removed", () => {
    const { projects, versions } = assemblePackageDetail(
      [
        pair({ version: "1.0.0", inLatest: false, lastSeenAt: "2026-09-01T00:00:00.000Z" }),
        pair({ version: "1.1.0", inLatest: true }),
      ],
      [],
      true,
    );

    expect(projects).toHaveLength(1);
    expect(projects[0]).toMatchObject({ usage: "current", versions: ["1.1.0"] });
    expect(versions.map((v) => [v.version, v.currentProjects, v.historicalProjects])).toEqual([
      ["1.1.0", 1, 0],
      ["1.0.0", 0, 1],
    ]);
  });

  it("reports a dropped package by the versions in the last build that shipped it", () => {
    const { projects } = assemblePackageDetail(
      [
        pair({ version: "1.0.0", inLatest: false, lastSeenScanId: "old", lastSeenAt: "2026-08-01T00:00:00.000Z" }),
        pair({ version: "2.0.0", inLatest: false, lastSeenScanId: "newer", lastSeenAt: "2026-09-01T00:00:00.000Z" }),
      ],
      [],
      true,
    );
    expect(projects[0]).toMatchObject({ usage: "historical", versions: ["2.0.0"], lastSeenScanId: "newer" });
    expect(projects[0]!.vulnerabilities).toBeNull();
  });

  it("counts distinct advisories, not findings", () => {
    const { projects, versions } = assemblePackageDetail(
      [
        pair({ instanceId: "app-a", projectName: "alpha" }),
        pair({ instanceId: "app-b", projectName: "beta" }),
      ],
      [
        finding({ instanceId: "app-a", vulnerabilityId: "CVE-1", severity: "critical", knownExploited: true }),
        finding({ instanceId: "app-b", vulnerabilityId: "CVE-1", severity: "critical", knownExploited: true }),
        finding({ instanceId: "app-b", vulnerabilityId: "CVE-2", severity: "high" }),
      ],
      true,
    );

    // One version, two projects, CVE-1 in both: two advisories, not three findings.
    expect(versions[0]!.vulnerabilities).toEqual({ advisories: 2, critical: 1, high: 1, medium: 0, low: 0, knownExploited: 1 });
    expect(projects.find((a) => a.instanceId === "app-a")!.vulnerabilities).toEqual({
      advisories: 1, critical: 1, high: 0, medium: 0, low: 0, knownExploited: 1,
    });
    expect(projects.find((a) => a.instanceId === "app-b")!.vulnerabilities!.advisories).toBe(2);
  });

  it("lists each project's advisories most severe first, one entry per shown id", () => {
    const { projects } = assemblePackageDetail(
      [pair({ instanceId: "app-a" })],
      [
        finding({ instanceId: "app-a", vulnerabilityId: "CVE-9", severity: "medium" }),
        // One flaw a scanner reported under both its ids: one entry, the worse severity.
        finding({ instanceId: "app-a", vulnerabilityId: "CVE-1", severity: "high", knownExploited: true }),
        finding({ instanceId: "app-a", vulnerabilityId: "GHSA-1", displayId: "CVE-1", severity: "critical" }),
      ],
      true,
    );
    expect(projects[0]!.advisoryList).toEqual([
      { id: "GHSA-1", display: "CVE-1", severity: "critical", knownExploited: true },
      { id: "CVE-9", display: "CVE-9", severity: "medium", knownExploited: false },
    ]);
  });

  it("shows a project with no findings as clean - it is still listed", () => {
    const { projects } = assemblePackageDetail([pair({})], [], true);
    expect(projects[0]!.vulnerabilities).toEqual({ advisories: 0, critical: 0, high: 0, medium: 0, low: 0, knownExploited: 0 });
  });

  it("never reports an unassessed version as clean", () => {
    const { projects, versions } = assemblePackageDetail([pair({ assessed: false })], [], true);
    expect(projects[0]!.vulnerabilities).toBeNull();
    expect(versions[0]).toMatchObject({ assessed: false, vulnerabilities: null });
  });

  it("carries no vulnerability figures at all with scanning switched off", () => {
    const { projects, versions } = assemblePackageDetail([pair({})], [finding({})], false);
    expect(projects[0]!.vulnerabilities).toBeNull();
    expect(versions[0]!.vulnerabilities).toBeNull();
  });

  it("lists current users before past ones, then by name", () => {
    const { projects } = assemblePackageDetail(
      [
        pair({ instanceId: "z", projectName: "zulu", inLatest: false }),
        pair({ instanceId: "b", projectName: "bravo" }),
        pair({ instanceId: "a", projectName: "Alpha" }),
      ],
      [],
      true,
    );
    expect(projects.map((a) => a.projectName)).toEqual(["Alpha", "bravo", "zulu"]);
  });

  it("orders versions newest first, numerically, with an unknown version last", () => {
    const sorted = ["1.9.0", null, "1.10.0", "1.2.0"].sort(compareVersionsDesc);
    expect(sorted).toEqual(["1.10.0", "1.9.0", "1.2.0", null]);
  });
});
