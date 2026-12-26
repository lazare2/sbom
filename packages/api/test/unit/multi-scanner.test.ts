import { describe, expect, it } from "vitest";
import type { VulnScanner } from "@sbom/shared";
import type { ParsedFinding } from "../../src/services/scanner/grype-output.js";
import { compareVersions, upgradeFixes } from "../../src/services/scanner/versions.js";
import { buildTrivyDocuments, parseDistro, parseTrivyReport, sourcePackage, trivyFixState } from "../../src/services/scanner/trivy-output.js";
import { buildOsvDocument, osvFix, osvPurl, parseOsvReport, purlIdentity } from "../../src/services/scanner/osv-output.js";
import { linkNames, mergeFindings } from "../../src/services/scanner/merge.js";
import { CompositeScanner, type ScannerMember, type StoredScanResult } from "../../src/services/scanner/composite.js";
import type { VulnerabilityScanner } from "../../src/services/scanner/types.js";
import { XrayScanner } from "../../src/services/scanner/xray.js";
import type { AdvisoryStore } from "../../src/services/scanner/advisories.js";
import type { XrayClient } from "../../src/services/scanner/xray-client.js";

/**
 * Tests for merging several scanners' findings.
 *
 * The fixtures are cut down from real output - Trivy 0.76.1 and osv-scanner 2.7.0 against
 * spring-webflux 6.2.0, jackson-databind 2.9.10 and Debian's openssl - because the cases that
 * matter are the ones those produced: a fix on a later release line, fix lists spanning
 * several lines, and Debian bulletins that alias every CVE they fix.
 */

function finding(over: Partial<ParsedFinding> & { source: VulnScanner; vulnerabilityId: string }): ParsedFinding {
  return {
    componentId: 101,
    severity: "high",
    aliases: [],
    cvssBaseScore: null,
    cvssVector: null,
    epssScore: null,
    epssPercentile: null,
    knownExploited: false,
    description: null,
    summary: null,
    cwes: [],
    dataSource: null,
    namespace: null,
    urls: [],
    fixState: "unknown",
    fixVersions: [],
    matchType: null,
    affectedRange: null,
    ...over,
  };
}

describe("compareVersions", () => {
  it("orders the common shapes", () => {
    expect(compareVersions("6.2.19", "6.2.20")).toBeLessThan(0);
    expect(compareVersions("7.0.9", "6.2.20")).toBeGreaterThan(0);
    expect(compareVersions("2.9.10.1", "2.9.10")).toBeGreaterThan(0);
    expect(compareVersions("1.0.0-rc1", "1.0.0")).toBeLessThan(0);
    expect(compareVersions("3.0.11-1~deb12u2", "3.0.11-1")).toBeLessThan(0);
    expect(compareVersions("3.0.13-1~deb12u1", "3.0.11-1~deb12u1")).toBeGreaterThan(0);
    expect(compareVersions("1:2.0", "3.0")).toBeGreaterThan(0);
    expect(compareVersions("v0.23.0", "0.17.0")).toBeGreaterThan(0);
    expect(compareVersions("5.2.26.RELEASE", "5.2.25.RELEASE")).toBeGreaterThan(0);
    expect(compareVersions("1.2.3", "1.2.3")).toBe(0);
  });

  it("offers only fixes newer than what is installed, lowest first", () => {
    // Trivy lists every line's fix for jackson-databind; only one is an upgrade from 2.9.10.
    expect(upgradeFixes(["2.9.10.1", "2.8.11.5", "2.6.7.3"], "2.9.10")).toEqual(["2.9.10.1"]);
    expect(upgradeFixes(["7.0.9", "6.2.19", "6.2.19"], "6.2.0")).toEqual(["6.2.19", "7.0.9"]);
  });
});

describe("Trivy input", () => {
  const packages = [
    { componentId: 1, name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20", ecosystem: "npm" },
    {
      componentId: 2,
      name: "libssl3",
      version: "3.0.11-1~deb12u1",
      purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12.11&upstream=openssl",
      ecosystem: "deb",
    },
    { componentId: 3, name: "musl", version: "1.2.4-r2", purl: "pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.19.0", ecosystem: "apk" },
    { componentId: 4, name: "orphan", version: "1", purl: "pkg:deb/debian/orphan@1", ecosystem: "deb" },
    { componentId: 5, name: "nopurl", version: "1", purl: null, ecosystem: "unknown" },
  ];

  it("splits a batch into one document per distribution, because Trivy refuses mixed OS types", () => {
    const docs = buildTrivyDocuments(packages);
    expect(docs.map((d) => [d.label, d.componentIds])).toEqual([
      ["language", [1]],
      ["debian 12.11", [2]],
      ["alpine 3.19.0", [3]],
    ]);
  });

  it("leaves kernel header packages out, as Grype does, because a container runs the host's kernel", () => {
    const headers = [
      { componentId: 8, name: "linux-libc-dev", version: "6.12.111-1", purl: "pkg:deb/debian/linux-libc-dev@6.12.111-1?distro=debian-13.7&upstream=linux", ecosystem: "deb" },
      { componentId: 9, name: "linux-headers", version: "6.6.0-r0", purl: "pkg:apk/alpine/linux-headers@6.6.0-r0?distro=alpine-3.19.0", ecosystem: "apk" },
    ];
    expect(buildTrivyDocuments(headers)).toEqual([]);
    expect(buildOsvDocument(headers).byPurl.size).toBe(0);
  });

  it("names the distribution and each package's source, which Debian matching needs", () => {
    const deb = JSON.parse(buildTrivyDocuments(packages)[1]!.json) as {
      components: Array<{ type: string; name: string; version?: string; properties?: Array<{ name: string; value: string }> }>;
    };
    expect(deb.components[0]).toMatchObject({ type: "operating-system", name: "debian", version: "12.11" });
    expect(deb.components[1]!.properties).toEqual([
      { name: "aquasecurity:trivy:SrcName", value: "openssl" },
      { name: "aquasecurity:trivy:SrcVersion", value: "3.0.11-1~deb12u1" },
    ]);
  });

  it("reads Syft's distro and upstream qualifiers", () => {
    expect(parseDistro("debian-12.11")).toEqual({ family: "debian", version: "12.11" });
    expect(parseDistro("rhel-9.4")).toEqual({ family: "redhat", version: "9.4" });
    expect(sourcePackage("deb", "libgav1@0.18.0-1", "0.18.0-1+b1")).toEqual({ name: "libgav1", version: "0.18.0-1" });
    expect(sourcePackage("rpm", "openssl-3.0.7-24.el9.src.rpm", "3.0.7-24.el9")).toEqual({ name: "openssl", version: "3.0.7-24.el9" });
  });
});

describe("Trivy output", () => {
  const report = JSON.stringify({
    Results: [
      {
        Target: "Java",
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-2026-47892",
            VendorIDs: ["GHSA-9qf2-26p9-2q2q"],
            PkgIdentifier: { BOMRef: "101" },
            InstalledVersion: "6.2.0",
            FixedVersion: "7.0.9",
            Status: "fixed",
            SeveritySource: "ghsa",
            Title: "Spring Framework: Header Predicate Bypass in WebFlux Functional Endpoints",
            Description: "A WebFlux application using functional endpoints may be vulnerable to a header predicate bypass.",
            Severity: "CRITICAL",
            CweIDs: ["CWE-863"],
            CVSS: { ghsa: { V3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", V3Score: 9.8 }, redhat: { V3Score: 6.5 } },
            References: ["https://spring.io/security/cve-2026-47892"],
            DataSource: { ID: "ghsa", URL: "https://github.com/advisories" },
          },
          {
            VulnerabilityID: "CVE-2019-16942",
            PkgIdentifier: { BOMRef: "103" },
            InstalledVersion: "2.9.10",
            FixedVersion: "2.9.10.1, 2.8.11.5, 2.6.7.3",
            Status: "fixed",
            Severity: "CRITICAL",
          },
          { VulnerabilityID: "CVE-2000-0001", PkgIdentifier: { BOMRef: "999" }, Severity: "LOW" },
        ],
      },
    ],
  });

  it("maps each finding back through its BOMRef and reports a fix on a later line", () => {
    const parsed = parseTrivyReport(report, new Set([101, 103]));
    const webflux = parsed.findings.find((f) => f.componentId === 101)!;
    expect(webflux).toMatchObject({
      vulnerabilityId: "CVE-2026-47892",
      aliases: ["GHSA-9qf2-26p9-2q2q"],
      severity: "critical",
      fixState: "fixed",
      fixVersions: ["7.0.9"],
      cvssBaseScore: 9.8,
      cwes: ["CWE-863"],
      source: "trivy",
    });
    expect(webflux.summary).toMatch(/Header Predicate Bypass/);
  });

  it("drops fix versions older than the installed one", () => {
    const parsed = parseTrivyReport(report, new Set([101, 103]));
    expect(parsed.findings.find((f) => f.componentId === 103)!.fixVersions).toEqual(["2.9.10.1"]);
  });

  it("counts a BOMRef outside the batch as unmapped rather than guessing", () => {
    expect(parseTrivyReport(report, new Set([101, 103])).unmappedFindings).toBe(1);
  });

  it("maps Trivy's statuses", () => {
    expect(trivyFixState("affected", [])).toBe("not-fixed");
    expect(trivyFixState("will_not_fix", [])).toBe("wont-fix");
    expect(trivyFixState("fixed", [])).toBe("not-fixed");
    expect(trivyFixState("fixed", ["1.0"])).toBe("fixed");
  });
});

describe("OSV input and output", () => {
  it("rewrites a Debian package to its source, which is what OSV matches", () => {
    expect(
      osvPurl({
        componentId: 1,
        name: "libssl3",
        version: "3.0.11-1~deb12u1",
        purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl",
        ecosystem: "deb",
      }),
    ).toBe("pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12");
    expect(osvPurl({ componentId: 2, name: "x", version: "1", purl: "pkg:generic/x@1", ecosystem: "generic" })).toBeNull();
  });

  it("leaves out the distributions it is told to skip, and nothing else", () => {
    const doc = buildOsvDocument(
      [
        { componentId: 1, name: "acl", version: "2.3.2", purl: "pkg:deb/ubuntu/acl@2.3.2?distro=ubuntu-24.04", ecosystem: "deb" },
        { componentId: 2, name: "acl", version: "2.3.1", purl: "pkg:deb/debian/acl@2.3.1?distro=debian-12", ecosystem: "deb" },
        { componentId: 3, name: "ubuntu", version: "1.0.0", purl: "pkg:npm/ubuntu@1.0.0", ecosystem: "npm" },
      ],
      ["ubuntu"],
    );
    expect([...doc.byPurl.values()]).toEqual([[2], [3]]);
  });

  it("sends two binaries of one source once and maps the result back to both", () => {
    const doc = buildOsvDocument([
      { componentId: 1, name: "libssl3", version: "3.0.11-1", purl: "pkg:deb/debian/libssl3@3.0.11-1?distro=debian-12&upstream=openssl", ecosystem: "deb" },
      { componentId: 2, name: "openssl", version: "3.0.11-1", purl: "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12&upstream=openssl", ecosystem: "deb" },
    ]);
    expect([...doc.byPurl.values()]).toEqual([[1, 2]]);
  });

  const spring = {
    package: {
      name: "org.springframework:spring-webflux",
      version: "6.2.0",
      ecosystem: "Maven",
      purl: "pkg:maven/org.springframework/spring-webflux@6.2.0",
    },
    vulnerabilities: [
      {
        id: "GHSA-9qf2-26p9-2q2q",
        aliases: ["CVE-2026-47892"],
        summary: "Spring Framework Header Predicate Bypass in WebFlux Functional Endpoints",
        details: "A WebFlux application using functional endpoints may be vulnerable to a header predicate bypass in a pre-flight request.",
        severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        database_specific: { severity: "CRITICAL", cwe_ids: ["CWE-863"] },
        affected: [
          {
            package: { ecosystem: "Maven", name: "org.springframework:spring-webflux" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "6.2.0" }, { last_affected: "6.2.19" }] }],
          },
          {
            package: { ecosystem: "Maven", name: "org.springframework:spring-webflux" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "7.0.0" }, { fixed: "7.0.9" }] }],
          },
        ],
      },
    ],
    groups: [{ ids: ["GHSA-9qf2-26p9-2q2q"], aliases: ["CVE-2026-47892", "GHSA-9qf2-26p9-2q2q"], max_severity: "9.8" }],
  };

  it("reads the affected range and the fix on a later line from OSV's ranges", () => {
    const fix = osvFix(spring.vulnerabilities as never, spring.package, "6.2.0");
    expect(fix).toEqual({ fixState: "fixed", fixVersions: ["7.0.9"], affectedRange: ">=6.2.0,<=6.2.19" });
  });

  it("produces one finding per flaw with title, description, score and CWE", () => {
    const byPurl = new Map([[spring.package.purl, [101]]]);
    const parsed = parseOsvReport(JSON.stringify({ results: [{ packages: [spring] }] }), byPurl);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0]).toMatchObject({
      componentId: 101,
      vulnerabilityId: "GHSA-9qf2-26p9-2q2q",
      aliases: ["CVE-2026-47892"],
      severity: "critical",
      cvssBaseScore: 9.8,
      cwes: ["CWE-863"],
      summary: "Spring Framework Header Predicate Bypass in WebFlux Functional Endpoints",
      source: "osv",
    });
  });

  it("keeps per-CVE Debian records apart even though a bulletin aliases them all", () => {
    const record = (id: string, cve: string, fixed: string) => ({
      id,
      upstream: [cve],
      affected: [{ package: { ecosystem: "Debian:12", name: "openssl" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] }] }],
    });
    const pkg = {
      package: { name: "openssl", version: "3.0.11-1~deb12u1", ecosystem: "Debian:12", purl: "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=debian-12" },
      vulnerabilities: [
        record("DEBIAN-CVE-2025-9230", "CVE-2025-9230", "3.0.17-1~deb12u3"),
        record("DEBIAN-CVE-2025-9232", "CVE-2025-9232", "3.0.17-1~deb12u3"),
        { ...record("DSA-6015-1", "CVE-2025-9230", "3.0.17-1~deb12u3"), upstream: ["CVE-2025-9230", "CVE-2025-9232"] },
      ],
      // osv-scanner's own grouping joins all three through the bulletin.
      groups: [{ ids: ["DEBIAN-CVE-2025-9230", "DEBIAN-CVE-2025-9232", "DSA-6015-1"], max_severity: "7.5" }],
    };
    const parsed = parseOsvReport(JSON.stringify({ results: [{ packages: [pkg] }] }), new Map([[pkg.package.purl, [7]]]));
    expect(parsed.findings.map((f) => [f.vulnerabilityId, f.aliases])).toEqual([
      ["DEBIAN-CVE-2025-9230", ["CVE-2025-9230"]],
      ["DEBIAN-CVE-2025-9232", ["CVE-2025-9232"]],
    ]);
  });
});

describe("mergeFindings", () => {
  const grype = finding({
    source: "grype",
    vulnerabilityId: "GHSA-9qf2-26p9-2q2q",
    aliases: ["CVE-2026-47892"],
    severity: "critical",
    fixState: "not-fixed",
    affectedRange: ">=6.2.0,<=6.2.19",
    summary: "Header Predicate Bypass",
    description: "Header Predicate Bypass in WebFlux.",
  });
  const trivy = finding({
    source: "trivy",
    vulnerabilityId: "CVE-2026-47892",
    aliases: ["GHSA-9qf2-26p9-2q2q"],
    severity: "critical",
    fixState: "fixed",
    fixVersions: ["7.0.9"],
    cvssBaseScore: 9.8,
    description: "A WebFlux application using functional endpoints may be vulnerable to a header predicate bypass in a pre-flight request.",
  });
  const osv = finding({ source: "osv", vulnerabilityId: "GHSA-9qf2-26p9-2q2q", aliases: ["CVE-2026-47892"], severity: "critical", fixState: "fixed", fixVersions: ["7.0.9"] });

  it("merges the same flaw from three scanners into one finding that knows the fix", () => {
    const [merged, ...rest] = mergeFindings([trivy, osv, grype]);
    expect(rest).toHaveLength(0);
    expect(merged).toMatchObject({
      vulnerabilityId: "GHSA-9qf2-26p9-2q2q",
      aliases: ["CVE-2026-47892"],
      fixState: "fixed",
      fixVersions: ["7.0.9"],
      foundBy: ["grype", "trivy", "osv"],
      cvssBaseScore: 9.8,
      affectedRange: ">=6.2.0,<=6.2.19",
    });
    expect(merged!.description).toMatch(/^A WebFlux application/);
    expect(merged!.sources!.map((s) => [s.scanner, s.advisoryId, s.fixState])).toEqual([
      ["grype", "GHSA-9qf2-26p9-2q2q", "not-fixed"],
      ["trivy", "CVE-2026-47892", "fixed"],
      ["osv", "GHSA-9qf2-26p9-2q2q", "fixed"],
    ]);
  });

  it("keeps the id the platform already stores, so accepted risks still apply", () => {
    const known = new Map([["CVE-2026-47892", "CVE-2026-47892"]]);
    expect(mergeFindings([trivy, osv], known)[0]!.vulnerabilityId).toBe("CVE-2026-47892");
    expect(mergeFindings([trivy, osv])[0]!.vulnerabilityId).toBe("GHSA-9qf2-26p9-2q2q");
  });

  it("reports the highest severity any scanner gave", () => {
    const merged = mergeFindings([
      { ...grype, severity: "high" },
      { ...trivy, severity: "critical" },
    ]);
    expect(merged[0]!.severity).toBe("critical");
  });

  it("keeps a finding only one scanner reported, attributed to it", () => {
    const merged = mergeFindings([grype, finding({ source: "trivy", vulnerabilityId: "CVE-2099-0001" })]);
    expect(merged.map((f) => [f.vulnerabilityId, f.foundBy])).toEqual([
      ["GHSA-9qf2-26p9-2q2q", ["grype"]],
      ["CVE-2099-0001", ["trivy"]],
    ]);
  });

  it("never merges two advisories from the same scanner, even when they share a CVE", () => {
    const merged = mergeFindings([
      finding({ source: "grype", vulnerabilityId: "GHSA-aaaa", aliases: ["CVE-2024-1"] }),
      finding({ source: "grype", vulnerabilityId: "GHSA-bbbb", aliases: ["CVE-2024-1"] }),
    ]);
    expect(merged).toHaveLength(2);
  });

  describe("one scanner reporting one flaw under its CVE and its advisory", () => {
    const cve = finding({ source: "grype", vulnerabilityId: "CVE-2024-1", severity: "high", fixState: "fixed", fixVersions: ["3.2"] });
    const ghsa = finding({ source: "grype", vulnerabilityId: "GHSA-aaaa", aliases: ["CVE-2024-1"], severity: "medium", fixState: "fixed", fixVersions: ["3.2", "4.1"] });
    const ids = (list: ReturnType<typeof mergeFindings>) => list.map((f) => f.vulnerabilityId).sort();

    it("is one finding, whichever came first, keeping what both said", () => {
      for (const input of [[cve, ghsa], [ghsa, cve]]) {
        const merged = mergeFindings(input);
        expect(merged).toHaveLength(1);
        expect(merged[0]).toMatchObject({
          vulnerabilityId: "GHSA-aaaa", aliases: ["CVE-2024-1"], severity: "high", fixVersions: ["3.2", "4.1"], foundBy: ["grype"],
        });
        expect(merged[0]!.sources!.map((s) => s.advisoryId)).toEqual(["GHSA-aaaa", "CVE-2024-1"]);
      }
    });

    it("joins the other scanners' reports of it too", () => {
      const merged = mergeFindings([
        cve, ghsa,
        finding({ source: "trivy", vulnerabilityId: "CVE-2024-1" }),
        finding({ source: "osv", vulnerabilityId: "GHSA-aaaa", aliases: ["CVE-2024-1"] }),
      ]);
      expect(merged.map((f) => f.foundBy)).toEqual([["grype", "trivy", "osv"]]);
    });

    it("stays apart when the advisory covers another CVE as well", () => {
      expect(mergeFindings([cve, { ...ghsa, aliases: ["CVE-2024-1", "CVE-2024-2"] }])).toHaveLength(2);
    });

    it("stays apart when the CVE record lists another CVE", () => {
      expect(mergeFindings([{ ...cve, aliases: ["CVE-2024-2"] }, ghsa])).toHaveLength(2);
    });

    it("stays apart when two advisories claim the CVE, even if only the CVE is stored", () => {
      const other = finding({ source: "grype", vulnerabilityId: "GHSA-bbbb", aliases: ["CVE-2024-1"] });
      const known = new Map([["CVE-2024-1", "CVE-2024-1"]]);
      expect(ids(mergeFindings([cve, ghsa, other]))).toEqual(["CVE-2024-1", "GHSA-aaaa", "GHSA-bbbb"]);
      expect(ids(mergeFindings([cve, ghsa, other], known))).toEqual(["CVE-2024-1", "GHSA-aaaa", "GHSA-bbbb"]);
    });

    it("stays apart across packages and for different CVEs", () => {
      expect(mergeFindings([cve, { ...ghsa, componentId: 202 }])).toHaveLength(2);
      expect(mergeFindings([cve, { ...ghsa, aliases: ["CVE-2024-2"] }])).toHaveLength(2);
    });

    it("keeps the id whose risk was accepted", () => {
      const known = new Map([["GHSA-AAAA", "GHSA-aaaa"], ["CVE-2024-1", "CVE-2024-1"]]);
      expect(mergeFindings([cve, ghsa], known)[0]!.vulnerabilityId).toBe("GHSA-aaaa");
      expect(mergeFindings([cve, ghsa], known, new Set(["CVE-2024-1"]))[0]!.vulnerabilityId).toBe("CVE-2024-1");
    });
  });

  it("links an advisory naming several CVEs by none of them", () => {
    expect(linkNames("CVE-2026-28387", ["CVE-2026-28388", "GHSA-x"])).toEqual(["GHSA-x"]);
    expect(linkNames("GHSA-x", ["CVE-2026-28388"])).toEqual(["GHSA-x", "CVE-2026-28388"]);
  });

  it("does not let a multi-CVE advisory chain unrelated findings together", () => {
    const merged = mergeFindings([
      finding({ source: "grype", vulnerabilityId: "CVE-2025-1" }),
      finding({ source: "trivy", vulnerabilityId: "CVE-2025-2" }),
      finding({ source: "osv", vulnerabilityId: "DSA-1", aliases: ["CVE-2025-1", "CVE-2025-2"] }),
    ]);
    expect(merged).toHaveLength(3);
  });

  it("never merges across components", () => {
    expect(mergeFindings([grype, { ...trivy, componentId: 202 }])).toHaveLength(2);
  });
});

describe("OSV purls echoed back rewritten", () => {
  it("ties a Debian source package OSV re-wrote back to the packages sent", () => {
    // Seen with zlib: sent with the epoch encoded and a point release, echoed without either.
    const sent = "pkg:deb/debian/zlib@1%3A1.2.11.dfsg-2%2Bdeb11u1?arch=amd64&distro=debian-11.3";
    const echoed = "pkg:deb/debian/zlib@1:1.2.11.dfsg-2%2Bdeb11u1?arch=amd64&distro=debian-11";
    expect(purlIdentity(echoed)).toBe(purlIdentity(sent));
    expect(purlIdentity("pkg:deb/debian/zlib@1:1.2.13.dfsg-1?distro=debian-12")).not.toBe(purlIdentity(sent));
    const report = JSON.stringify({
      results: [{ packages: [{ package: { purl: echoed }, vulnerabilities: [{ id: "DSA-5218-1", aliases: ["CVE-2022-37434"] }] }] }],
    });
    const parsed = parseOsvReport(report, new Map([[sent, [7, 8]]]));
    expect(parsed.unmappedFindings).toBe(0);
    expect(parsed.findings.map((f) => f.componentId).sort()).toEqual([7, 8]);
  });
});

describe("CompositeScanner", () => {
  function fake(name: string, builtAt: Date | null, findings: ParsedFinding[] = []): VulnerabilityScanner {
    return {
      name,
      availability: async () => ({ available: true, version: "1", path: name, resolvedBy: "test", supportedDbSchema: null, attempts: [] }),
      dbStatus: async () => ({ present: builtAt !== null, builtAt, schemaVersion: null, valid: builtAt !== null, error: builtAt ? null : "none", path: null }),
      watermark: async () => builtAt,
      listingUrl: async () => name,
      checkReachable: async () => ({ reachable: true, url: name, message: null }),
      updateDb: async () => ({ outcome: "already-current", message: "ok", builtBefore: builtAt, builtAfter: builtAt, schemaVersion: null, sourceUrl: name }),
      importDb: async () => ({ outcome: "failed", message: "no", builtBefore: null, builtAfter: null, schemaVersion: null, sourceUrl: null }),
      match: async (packages) => ({ findings, grypeVersion: null, dbBuiltAt: builtAt, unmappedFindings: 0, submittedComponentIds: packages.map((p) => p.componentId) }),
    };
  }

  function composite(
    members: () => ScannerMember[],
    initial: { fingerprint: string; at: Date } | null = null,
    answers: Map<string, StoredScanResult> = new Map(),
    installed: Map<number, { version: string | null; purl: string | null }> = new Map(),
    advisories: AdvisoryStore = { read: async () => new Map(), write: async () => undefined },
  ) {
    let stored: { fingerprint: string; at: Date } | null = initial;
    const scanner = new CompositeScanner({
      members: async () => members(),
      settings: async () => ({ grype: true, trivy: true, osv: true, xray: false }),
      watermarkStore: { read: async () => stored, write: async (v) => void (stored = v) },
      results: {
        read: async (ids, scanners) =>
          [...answers.values()].filter((r) => ids.includes(r.componentId) && scanners.includes(r.scanner)),
        write: async (rows) => {
          for (const r of rows) answers.set(`${r.scanner}:${r.componentId}`, r);
        },
      },
      knownAdvisories: async () => new Map(),
      acceptedAdvisories: async () => new Set(),
      installed: async () => installed,
      advisories,
      updateSources: { grype: async () => null, trivy: async () => null, osv: async () => null, xray: async () => null },
      logger: { info: () => undefined, warn: () => undefined } as never,
    });
    return scanner;
  }

  it("moves the watermark only when the scanner set or a database changes", async () => {
    let trivyDb: Date | null = null;
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date("2026-11-01T00:00:00Z")) },
      { name: "trivy", scanner: fake("trivy", trivyDb) },
    ]);
    const first = await scanner.watermark();
    scanner.invalidate();
    expect(await scanner.watermark()).toEqual(first);

    // Trivy's database arrives: the usable set changed, so the estate is re-queued.
    await new Promise((r) => setTimeout(r, 5));
    trivyDb = new Date("2026-11-02T00:00:00Z");
    scanner.invalidate();
    const second = await scanner.watermark();
    expect(second!.getTime()).toBeGreaterThan(first!.getTime());
  });

  it("matches everything again with Xray after Xray's names change", async () => {
    // The fingerprint a 0.8.0 server stored, before the names were corrected.
    const built = new Date("2026-11-01T00:00:00Z");
    const before = { fingerprint: `grype@${built.toISOString()}|merge@2|xray@${built.toISOString()}`, at: built };
    const withXray = composite(
      () => [
        { name: "grype", scanner: fake("grype", built) },
        { name: "xray", scanner: fake("xray", built) },
      ],
      before,
    );
    expect((await withXray.watermark())!.getTime()).toBeGreaterThan(built.getTime());

    // Without Xray nothing is re-queued.
    const grypeOnly = composite(() => [{ name: "grype", scanner: fake("grype", built) }], {
      fingerprint: `grype@${built.toISOString()}@1|merge@4`,
      at: built,
    });
    expect(await grypeOnly.watermark()).toEqual(built);
  });

  it("runs again only the scanner whose database changed, and merges the others' stored answers", async () => {
    const found = (id: string, componentId: number, source: VulnScanner): ParsedFinding =>
      finding({ componentId, vulnerabilityId: id, source });
    const counting = (name: string, builtAt: () => Date, id: string) => {
      const asked: number[][] = [];
      const scanner = fake(name, builtAt());
      scanner.dbStatus = async () => ({ present: true, builtAt: builtAt(), schemaVersion: null, valid: true, error: null, path: null });
      scanner.match = async (packages) => {
        asked.push(packages.map((p) => p.componentId));
        return {
          findings: packages.map((p) => found(id, p.componentId, name as VulnScanner)),
          grypeVersion: null,
          dbBuiltAt: builtAt(),
          unmappedFindings: 0,
          submittedComponentIds: packages.map((p) => p.componentId),
        };
      };
      return { scanner, asked };
    };
    let trivyBuilt = new Date("2026-11-01T00:00:00Z");
    const grype = counting("grype", () => new Date("2026-11-01T00:00:00Z"), "CVE-2026-1");
    const trivy = counting("trivy", () => trivyBuilt, "CVE-2026-2");
    const answers = new Map<string, StoredScanResult>();
    const members = () => [
      { name: "grype" as const, scanner: grype.scanner },
      { name: "trivy" as const, scanner: trivy.scanner },
    ];
    const pkgs = [1, 2].map((componentId) => ({ componentId, name: "p", version: "1", purl: null, ecosystem: "npm" }));

    const first = await composite(members, null, answers).match(pkgs);
    expect(grype.asked).toEqual([[1, 2]]);
    expect(trivy.asked).toEqual([[1, 2]]);
    expect(first.findings).toHaveLength(4);

    // A new Trivy database: Trivy runs, Grype's stored answer is merged in.
    trivyBuilt = new Date("2026-11-02T00:00:00Z");
    const second = await composite(members, null, answers).match(pkgs);
    expect(grype.asked).toHaveLength(1);
    expect(trivy.asked).toEqual([[1, 2], [1, 2]]);
    expect(second.findings.map((f) => f.vulnerabilityId).sort()).toEqual(["CVE-2026-1", "CVE-2026-1", "CVE-2026-2", "CVE-2026-2"]);
    expect(second.findings.find((f) => f.vulnerabilityId === "CVE-2026-1")?.foundBy ?? ["grype"]).toEqual(["grype"]);

    // A package that must be checked afresh is asked of every scanner.
    await composite(members, null, answers).match([{ ...pkgs[0]!, recheckAll: true }]);
    expect(grype.asked.at(-1)).toEqual([1]);
    expect(trivy.asked.at(-1)).toEqual([1]);

    /*
      A recommended version checked on the side carries an id that only means something in its
      own call. 0.11.0 read and wrote stored answers by that id: a candidate got the answer of
      whatever stored package had the same number, and overwrote it with its own.
    */
    const before = JSON.stringify([...answers.entries()]);
    const askedBefore = [grype.asked.length, trivy.asked.length];
    const candidate = await composite(members, null, answers).match([{ ...pkgs[0]!, version: "9", transient: true }]);
    expect([grype.asked.length, trivy.asked.length]).toEqual([askedBefore[0]! + 1, askedBefore[1]! + 1]);
    expect(candidate.findings).toHaveLength(2);
    expect(JSON.stringify([...answers.entries()])).toBe(before);
  });

  it("takes the fix from Xray's text when Xray states none, and for 11.0.30 reports nothing", async () => {
    // As a live Xray answered in December 2026 for Tomcat 11.0.29: the flaw, no fixed_versions.
    const vulnerable = "gav://org.apache.tomcat.embed:tomcat-embed-core:11.0.29";
    const client = {
      version: async () => "3.150.36",
      scanGraph: async (coordinates: readonly string[]) => ({
        status: "completed",
        vulnerabilities: coordinates.includes(vulnerable)
          ? [{
              issue_id: "XRAY-2",
              severity: "Critical",
              summary: "This issue affects Apache Tomcat: 11.0.28-11.0.29, 10.1.62, 9.0.124. Users are recommended to switch to TLS 1.2 and TLS-PSK or upgrade to version 11.0.30, 10.1.63 or 9.0.125 (when released), which fix the issue.",
              cves: [{ cve: "CVE-2026-133325" }],
              components: { [vulnerable]: { fixed_versions: [] } },
            }]
          : [],
      }),
    } as unknown as XrayClient;
    const xray = new XrayScanner(
      { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
      { logger: { info: () => undefined, warn: () => undefined, debug: () => undefined } as never, client, assessmentEpoch: new Date("2026-12-22T08:00:00Z") },
    );
    const tomcat = (componentId: number, version: string) => ({
      componentId, name: "tomcat-embed-core", version, ecosystem: "maven", purl: `pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@${version}`,
    });
    const scanner = composite(
      () => [{ name: "grype", scanner: fake("grype", new Date()) }, { name: "xray", scanner: xray }],
      null, new Map(), new Map([[1, tomcat(1, "11.0.29")]]),
    );
    await scanner.askXray([tomcat(1, "11.0.29")]);
    expect((await scanner.merge([1])).map((f) => [f.vulnerabilityId, f.fixState, f.fixVersions, f.sources?.[0]?.fixState])).toEqual([
      ["CVE-2026-133325", "fixed", ["11.0.30"], "unknown"],
    ]);
    // The recommended version is put to Xray too, before it is recommended.
    expect((await scanner.match([{ ...tomcat(2, "11.0.30"), transient: true }])).findings).toEqual([]);
    expect((await scanner.match([{ ...tomcat(3, "11.0.29"), transient: true }])).findings[0]?.fixVersions).toEqual(["11.0.30"]);
  });

  it("asks the real Xray scanner, not only a stand-in with a database date", async () => {
    /*
      The stand-ins above report a build date. The real Xray scanner reported none, so the
      merging scanner took it for a scanner with no database: Xray passed its connection test
      on a live server and was then left out of every match, finding nothing for months.
      Only the network is faked here.
    */
    const asked: string[][] = [];
    const answers = new Map<string, StoredScanResult>();
    const client = {
      version: async () => "3.150.36",
      scanGraph: async (coordinates: readonly string[]) => {
        asked.push([...coordinates]);
        return {
          status: "completed",
          vulnerabilities: [
            {
              issue_id: "XRAY-1",
              severity: "High",
              cves: [{ cve: "CVE-2020-8203" }],
              components: { "npm://lodash:4.17.15": { fixed_versions: ["4.17.19"] } },
            },
          ],
        };
      },
    } as unknown as XrayClient;
    const xray = new XrayScanner(
      { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
      { logger: { info: () => undefined, warn: () => undefined, debug: () => undefined } as never, client, assessmentEpoch: new Date("2026-12-16T08:00:00Z") },
    );
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date()) },
      { name: "xray", scanner: xray },
    ], null, answers);

    const status = (await scanner.memberStatuses()).find((s) => s.name === "xray");
    expect(status?.problem).toBeNull();
    expect(status?.database.builtAt).toBe("2026-12-16T08:00:00.000Z");

    const lodash = { componentId: 101, name: "lodash", version: "4.17.15", purl: "pkg:npm/lodash@4.17.15", ecosystem: "npm" };
    const unnamed = { componentId: 102, name: "thing", version: "1", purl: null, ecosystem: "unknown" };
    // The local scanners never ask Xray, so its answer is not there until its own lane fetches it.
    expect((await scanner.match([lodash])).findings).toEqual([]);
    expect(asked).toEqual([]);
    expect((await scanner.askXray([lodash, unnamed])).changed).toEqual([101]);
    // A package Xray has no name for is stored as not asked, never as "nothing found".
    expect([answers.get("xray:101")!.skipped, answers.get("xray:102")!.skipped]).toEqual([false, true]);
    const result = await scanner.match([lodash]);
    // The same answer again changes nothing, so nothing is merged again.
    expect((await scanner.askXray([lodash])).changed).toEqual([]);
    asked.pop();
    expect(asked).toEqual([["npm://lodash:4.17.15"]]);
    expect(result.findings.map((f) => [f.vulnerabilityId, f.foundBy])).toEqual([["CVE-2020-8203", ["xray"]]]);
  });

  const failing = (name: string): VulnerabilityScanner => ({
    ...fake(name, new Date()),
    match: async () => {
      throw new Error(`${name} answered 503.`);
    },
  });
  const one = { componentId: 1, name: "p", version: "1", purl: "pkg:npm/p@1", ecosystem: "npm" };

  it("never asks Xray, or waits for it, when the local scanners match", async () => {
    let xrayAsked = 0;
    const never: VulnerabilityScanner = {
      ...fake("xray", new Date()),
      // An Xray that hangs: not even its state may be waited for.
      availability: () => new Promise(() => undefined),
      match: async () => {
        xrayAsked++;
        return new Promise(() => undefined);
      },
    };
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date("2026-11-01T00:00:00Z")) },
      { name: "xray", scanner: never },
    ]);
    expect((await scanner.availability()).available).toBe(true);
    expect((await scanner.dbStatus()).schemaVersion).toBe("grype+xray");
    expect((await scanner.match([one])).submittedComponentIds).toEqual([1]);
    expect(xrayAsked).toBe(0);
  });

  it("does not re-queue the estate when Xray's connection date moves or it stops answering", async () => {
    let xray = fake("xray", new Date("2026-11-01T00:00:00Z"));
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date("2026-11-01T00:00:00Z")) },
      { name: "xray", scanner: xray },
    ]);
    const first = await scanner.watermark();
    await new Promise((r) => setTimeout(r, 5));
    for (const next of [new Date("2026-11-02T00:00:00Z"), null]) {
      xray = fake("xray", next);
      scanner.invalidate();
      expect(await scanner.watermark()).toEqual(first);
    }
  });

  it("asks Xray too about a recommended version, which has no stored answer", async () => {
    const seen: string[] = [];
    const noting = (name: string): VulnerabilityScanner => ({
      ...fake(name, new Date()),
      match: async (packages) => {
        seen.push(name);
        return { findings: [], grypeVersion: null, dbBuiltAt: null, unmappedFindings: 0, submittedComponentIds: packages.map((p) => p.componentId) };
      },
    });
    const scanner = composite(() => [
      { name: "grype", scanner: noting("grype") },
      { name: "xray", scanner: noting("xray") },
    ]);
    await scanner.match([{ ...one, transient: true }]);
    expect(seen.sort()).toEqual(["grype", "xray"]);
    // Each scanner's time is kept for the Scanners card.
    const statuses = await scanner.memberStatuses();
    expect(statuses.find((s) => s.name === "xray")?.timing?.batches).toBe(1);
    expect(statuses.find((s) => s.name === "osv")?.timing).toBeNull();
  });

  it("leaves a failing scanner out of somebody's version check without suspending it", async () => {
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date()) },
      { name: "osv", scanner: failing("osv") },
    ]);
    const result = await scanner.checkOnce([{ ...one, transient: true }]);
    expect(result.answeredBy).toEqual(["grype"]);
    expect(result.submittedComponentIds).toEqual([one.componentId]);
    expect((await scanner.memberStatuses()).find((s) => s.name === "osv")?.problem).toBeNull();
  });

  it("does not call a version checked when no scanner answered", async () => {
    const result = await composite(() => [{ name: "osv", scanner: failing("osv") }]).checkOnce([{ ...one, transient: true }]);
    expect(result.submittedComponentIds).toEqual([]);
    expect(result.answeredBy).toEqual([]);
  });

  it("abandons the batch and suspends only the local scanner that failed", async () => {
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date()) },
      { name: "trivy", scanner: failing("trivy") },
    ]);
    await expect(scanner.match([one])).rejects.toThrow("Trivy failed while matching: trivy answered 503.");
    const statuses = await scanner.memberStatuses();
    expect(statuses.find((s) => s.name === "trivy")?.problem).toContain("sits out");
    expect(statuses.find((s) => s.name === "grype")?.problem).toBeNull();
  });

  it("keeps Xray's stored answer when Xray fails", async () => {
    const answers = new Map<string, StoredScanResult>();
    const found = finding({ componentId: 1, source: "xray", vulnerabilityId: "CVE-2026-9" });
    let xray = fake("xray", new Date("2026-11-01T00:00:00Z"), [found]);
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date("2026-11-01T00:00:00Z")) },
      { name: "xray", scanner: xray },
    ], null, answers);
    expect((await scanner.askXray([one])).changed).toEqual([1]);
    xray = failing("xray");
    await expect(scanner.askXray([one])).rejects.toThrow("503");
    expect((await scanner.match([one])).findings.map((f) => f.vulnerabilityId)).toEqual(["CVE-2026-9"]);
  });

  it("runs only the usable scanners and merges what they found", async () => {
    const scanner = composite(() => [
      { name: "grype", scanner: fake("grype", new Date(), [finding({ source: "grype", vulnerabilityId: "GHSA-x", aliases: ["CVE-1"] })]) },
      { name: "trivy", scanner: fake("trivy", new Date(), [finding({ source: "trivy", vulnerabilityId: "CVE-1" })]) },
      { name: "osv", scanner: fake("osv", null, [finding({ source: "osv", vulnerabilityId: "GHSA-unseen" })]) },
    ]);
    const result = await scanner.match([{ componentId: 101, name: "p", version: "1", purl: "pkg:npm/p@1", ecosystem: "npm" }]);
    expect(result.findings.map((f) => [f.vulnerabilityId, f.foundBy])).toEqual([["GHSA-x", ["grype", "trivy"]]]);
    const availability = await scanner.availability();
    expect(availability.attempts.map((a) => a.strategy)).toEqual(["osv"]);
  });
});
