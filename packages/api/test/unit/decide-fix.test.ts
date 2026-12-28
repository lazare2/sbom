import { describe, expect, it } from "vitest";
import { describeFixDetails, stepOf, stepGroup, type AffectedRange } from "@sbom/shared";
import { advisoryRecord, packageNameKey, type AdvisoryRecord } from "../../src/services/scanner/advisories.js";
import { decideFix, NO_SOURCES, type FixInput, type FixSources } from "../../src/services/scanner/decide-fix.js";
import { cveRecord, type CveRecord } from "../../src/services/scanner/cve-records.js";
import { osvFix } from "../../src/services/scanner/osv-output.js";
import { describeTarget, goneIn, nearestTarget } from "../../src/modules/vulnerabilities/fix-target.js";

/** Small copies of public advisories: "1.0..<2.0" ends before 2.0, "1.0..2.0" with it, "1.0.." never. */
function advisory(id: string, ecosystem: string, packages: Array<[name: string, ...ranges: string[]]>, more: object = {}) {
  return {
    id, aliases: ["CVE-2099-1"], published: "2026-12-01T00:00:00Z",
    affected: packages.flatMap(([name, ...ranges]) =>
      ranges.map((r) => {
        const [from, to] = r.split("..") as [string, string];
        return { package: { ecosystem, name }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: from || "0" }, ...(to === "" ? [] : [to.startsWith("<") ? { fixed: to.slice(1) } : { last_affected: to }])] }] };
      })),
    ...more,
  };
}
const record = (raw: object) => advisoryRecord(raw)!;

const ON: FixSources = { ...NO_SOURCES, otherPackages: true };
const input = (purl: string, advisories: AdvisoryRecord[], more: Partial<FixInput> = {}): FixInput => ({
  base: { state: "not-fixed", versions: [] }, described: null, installed: decodeURIComponent(purl.slice(purl.lastIndexOf("@") + 1)), purl, advisories, ...more,
});
/** Answer, versions offered, and the words of the details. */
const say = (i: FixInput, s: FixSources = ON) => {
  const d = decideFix(i, s);
  return [d.answer, d.versions, describeFixDetails(d.answer, d.details)];
};
const NOTHING = [null, [], []];
/** A public list with these versions, and no repository of one's own. */
const listed = (...versions: string[]) => () => ({ public: { versions: versions.map((v) => ({ v })), askedFor: null }, own: null, ownConnected: false });

const G = "org.springframework.boot";
const SPRING = record(advisory("GHSA-qrf8-rpgm-gx6r", "Maven", [
  [`${G}:spring-boot-autoconfigure`, "..2.7.18", "3.4.0..3.4.13", "3.5.0..3.5.16"],
  [`${G}:spring-boot-actuator-autoconfigure`, "..2.7.18", "3.4.0..3.4.13", "3.5.0..3.5.16"],
  [`${G}:spring-boot-security`, "4.0.0..<4.0.10", "4.1.0..<4.1.3"],
], { aliases: ["CVE-2026-59414"] }));
const auto = (version: string) => `pkg:maven/${G}/spring-boot-autoconfigure@${version}`;
/** A record of one product: "3.5.0..<3.5.18". */
const vendor = (cve: string, ranges: string[], more: object = {}): CveRecord => cveRecord({
  id: cve, state: "PUBLISHED", published: "2026-12-02T07:12:07Z", updated: "2026-12-02T07:12:07Z", issuer: "example",
  affected: [{ vendor: "Example", product: "Example Product", ...more, versions: ranges.map((r) => {
    const [from, to] = r.split("..<") as [string, string];
    return { version: from || "0", lessThan: to, status: "affected", versionType: "semver" };
  }) }],
})!;
const records = (...list: CveRecord[]) => new Map(list.map((r) => [r.id, r]));
/** As VMware published it, with a line for paying customers and one for the public. */
const SPRING_RECORD = vendor("CVE-2026-59414", ["4.1.0..<4.1.2.1", "4.0.0..<4.0.9.1", "3.5.0..<3.5.18", "3.0.0..<3.4.19", "0..<2.7.36", "4.1.0..<4.1.3", "4.0.0..<4.0.10"], { vendor: "Spring", product: "Spring Boot" });
const PART2: FixSources = { ...NO_SOURCES, records: records(SPRING_RECORD) };

describe("the example: spring-boot-autoconfigure", () => {
  it("says nothing new with everything off", () => expect(say(input(auto("3.5.14"), [SPRING]), NO_SOURCES)).toEqual(NOTHING));
  it.each(["3.5.14", "3.4.13", "2.7.18"])("names a possible fix for %s, and offers none", (v) => {
    const d = decideFix(input(auto(v), [SPRING]), ON);
    expect(d).toMatchObject({ answer: "possible", state: "not-fixed", versions: [] });
    expect(describeFixDetails(d.answer, d.details)).toEqual([`The same advisory is fixed in ${G}:spring-boot-security 4.0.10 and 4.1.3. Not confirmed for this package.`]);
    expect(stepGroup(stepOf({ knownExploited: false, fixState: d.state, sources: [], fixAnswer: d.answer }, { distribution: null } as never))).toBe("decision");
  });
  it("is confirmed only when the vendor names it and this package is published in it", () => {
    const all = { ...ON, records: records(SPRING_RECORD), lists: listed("3.5.14", "4.0.0", "4.0.10", "4.1.3") };
    expect(decideFix(input(auto("3.5.14"), [SPRING]), all)).toMatchObject({ answer: "confirmed", state: "fixed", versions: ["4.0.10", "4.1.3"] });
    for (const less of [{ ...all, records: "not-checked" }, { ...all, lists: "not-checked" }, { ...all, lists: listed() }, { ...all, records: records(vendor("CVE-2026-59414", ["3.5.0..<3.5.18"])) }] as FixSources[]) {
      expect(decideFix(input(auto("3.5.14"), [SPRING]), less).answer).toBe("possible");
    }
  });
  it.each([["3.5.14", "3.5.18"], ["3.4.13", "3.4.19"], ["2.7.18", "2.7.36"]])("%s with the vendor's record alone: possible, %s", (v, named) => {
    const line = `The vendor's CVE record names ${named} (record of December 2, 2026).`;
    expect(say(input(auto(v), [SPRING]), PART2)).toEqual(["possible", [], [`${line} Not confirmed for this package.`]]);
    expect(say(input(auto(v), [SPRING]), { ...PART2, otherPackages: true })).toEqual(["possible", [], [
      `The same advisory is fixed in ${G}:spring-boot-security 4.0.10 and 4.1.3. Not confirmed for this package.`, line]]);
  });
  it("says nothing without an advisory, or when it is withdrawn or about two CVEs", () => {
    expect(say(input(auto("3.5.14"), []), PART2)).toEqual(NOTHING);
    expect(say(input(auto("3.5.14"), [{ ...SPRING, withdrawnAt: "2026-12-03T00:00:00Z" }]), PART2)).toEqual(NOTHING);
    expect(say(input(auto("3.5.14"), [{ ...SPRING, cves: [...SPRING.cves, "CVE-2026-1"] }]), PART2)).toEqual(NOTHING);
  });
  it("stays possible even when the named version is published", () =>
    expect(decideFix(input(auto("3.5.14"), [SPRING]), { ...PART2, published: () => true })).toMatchObject({ answer: "possible", versions: [], state: "not-fixed" }));
  it("a scanner's fix keeps its version, and gets the record's ranges and versions as limits", () => {
    const i = input(auto("3.4.10"), [SPRING], { base: { state: "fixed", versions: ["3.4.19"] } });
    const off = decideFix(i, NO_SOURCES), on = decideFix(i, PART2);
    expect([on.answer, on.versions, on.details]).toEqual(["scanner", ["3.4.19"], null]);
    expect(on.boundaries).toEqual(["3.4.19", "3.5.18", "4.0.9.1", "4.0.10", "4.1.2.1", "4.1.3"]);
    const target = (d: typeof on) => nearestTarget([{ fixState: "fixed", fixVersions: d.versions, fixBoundaries: d.boundaries, fixRanges: d.ranges }, { fixState: "fixed", fixVersions: ["3.5.17"] }], "3.4.10");
    // 3.5.17 fixes the other one, and is still affected by this one.
    expect([target(off), target(on)]).toEqual([null, null]);
    expect(on.ranges!.record).toHaveLength(7);
    expect(off.ranges!.record).toBeUndefined();
  });
});

describe("what a new version leaves open", () => {
  const second = { "3.5.17": 1, "4.0.5": 1, "4.0.10": 0 };
  it.each(Object.entries(second))("%s leaves %i open, also when no scanner reports it there", (version, open) => {
    for (const sources of [NO_SOURCES, ON, PART2]) {
      const d = decideFix(input(auto("3.5.14"), [SPRING]), sources);
      const f = { vulnerabilityId: "CVE-2026-59414", fixState: d.state, fixVersions: d.versions, fixRanges: d.ranges };
      expect([f].filter((x) => !goneIn(x, version, new Set())).length).toBe(open);
      // Not checked, or still reported: it stays.
      expect(goneIn(f, version, null)).toBe(false);
      expect(goneIn(f, version, new Set(["CVE-2026-59414"]))).toBe(false);
    }
  });
  it("3.5.18 is known to hold it only with the vendor's record", () => {
    const f = (s: FixSources) => ({ vulnerabilityId: "CVE-2026-59414", fixState: "not-fixed", fixVersions: [], fixRanges: decideFix(input(auto("3.5.14"), [SPRING]), s).ranges });
    expect([goneIn(f(NO_SOURCES), "3.5.18", new Set()), goneIn(f(PART2), "3.5.18", new Set())]).toEqual([false, true]);
  });
  it("nothing is known to be gone without the ranges", () => {
    expect(goneIn({ vulnerabilityId: "CVE-2099-1", fixState: "unknown", fixVersions: [], fixRanges: null }, "9.0", new Set())).toBe(false);
    expect(decideFix(input(auto("3.5.14"), [{ ...SPRING, complete: false }]), NO_SOURCES).ranges).toBeNull();
  });
});

describe("a description's version that belongs to another package", () => {
  const LZ4 = record(advisory("GHSA-cmp6-m4wj-q63q", "Maven", [["at.yawk.lz4:lz4-java", "..<1.10.1"], ["org.lz4:lz4-java", "..1.8.1"], ["org.lz4:lz4-pure-java", "..1.8.1"], ["net.jpountz.lz4:lz4", "..1.8.1"]]));
  const ARTEMIS = record(advisory("GHSA-fw88-pf9m-p947", "Maven", [["org.apache.activemq:artemis-server", "2.11.0..2.44.0"], ["org.apache.artemis:artemis-server", "2.50.0..<2.52.0"]]));
  const cases = [
    ["lz4-java", input("pkg:maven/org.lz4/lz4-java@1.8.0", [LZ4], { described: "1.10.1" }), "The description names 1.10.1. The advisory gives it to at.yawk.lz4:lz4-java.", "at.yawk.lz4:lz4-java 1.10.1"],
    ["artemis-server", input("pkg:maven/org.apache.activemq/artemis-server@2.40.0", [ARTEMIS], { described: "2.52.0" }), "The description names 2.52.0. The advisory gives it to org.apache.artemis:artemis-server.", "org.apache.artemis:artemis-server 2.52.0"],
  ] as const;
  it.each(cases)("%s: no fix with the switch off, and the details say why", (_n, i, line) => expect(say(i, NO_SOURCES)).toEqual([null, [], [line]]));
  it.each(cases)("%s: fixed in another package with it on", (_n, i, line, other) =>
    expect(say(i)).toEqual(["other-package", [], [`The advisory names ${other} as fixed. This is a different package. Check who publishes it before you switch.`, line]]));
  it("lz4-java: the vendor's record does not give 1.10.1 to it either", () => {
    const github = cveRecord({ id: "CVE-2099-1", state: "PUBLISHED", affected: [{ vendor: "yawkat", product: "lz4-java", versions: [{ version: "< 1.10.1", status: "affected" }] }] })!;
    const only: FixSources = { ...NO_SOURCES, records: records(github) };
    expect(say(cases[0][1], only)).toEqual([null, [], [cases[0][2]]]);
    expect(say({ ...cases[0][1], described: null }, only)).toEqual(NOTHING);
    // The package that does have it: named, had the scanners not known it.
    expect(say(input("pkg:maven/at.yawk.lz4/lz4-java@1.8.1", [record(advisory("GHSA-o", "Maven", [["at.yawk.lz4:lz4-java", "..1.10.0"]]))]), only)[2][0]).toContain("names 1.10.1");
  });
  it("keeps it when OSV's advisory is not known, or gives it to this package too", () => {
    expect(say({ ...cases[0][1], advisories: [] }, NO_SOURCES)).toEqual(["description", ["1.10.1"], []]);
    const both = record(advisory("GHSA-x", "Maven", [["org.lz4:lz4-java", "..<1.10.1"], ["at.yawk.lz4:lz4-java", "..<1.10.1"]]));
    expect(say({ ...cases[0][1], advisories: [both] }, NO_SOURCES)[0]).toBe("description");
  });
  it("keeps a version no package of the advisory is given", () => expect(say({ ...cases[0][1], described: "1.8.2" }, NO_SOURCES)[0]).toBe("description"));
});

describe("what kind of other package it is", () => {
  it("another major version of the same Go module", () => {
    const a = record(advisory("GO-2024-0001", "Go", [["github.com/argoproj/argo-cd", "0.."], ["github.com/argoproj/argo-cd/v2", "2.0.0..<2.12.10"]]));
    expect(say(input("pkg:golang/github.com/argoproj/argo-cd@v1.8.7", [a]))).toEqual([
      "other-package", [], ["Fixed under the new module path github.com/argoproj/argo-cd/v2, version 2.12.10. The import path changes."]]);
  });
  it("a renamed npm package", () => {
    const a = record(advisory("GHSA-crh6-fp67-6883", "npm", [["xmldom", "..0.6.0"], ["@xmldom/xmldom", "..<0.7.7", "0.8.0..<0.8.4", "0.9.0-beta.1..<0.9.0-beta.4"]]));
    expect(say(input("pkg:npm/xmldom@0.6.0", [a]))).toEqual([
      "other-package", [], ["The advisory names @xmldom/xmldom 0.7.7 and 0.8.4 as fixed. This is a different package. Check who publishes it before you switch."]]);
  });
  it.each([
    ["npm", "lodash.update", "pkg:npm/lodash.update@4.10.2", "lodash", "4.17.21"],
    ["PyPI", "pypdf2", "pkg:pypi/pypdf2@3.0.1", "pypdf", "3.9.0"],
  ])("%s %s: only a line in the details", (ecosystem, own, purl, other, version) => {
    const a = record(advisory("GHSA-y", ecosystem, [[own, "0.."], [other, `0..<${version}`]]));
    expect(say(input(purl, [a]))).toEqual([null, [], [`The advisory gives a fix only to other packages: ${other} ${version}.`]]);
    expect(say(input(purl, [a]), NO_SOURCES)).toEqual(NOTHING);
  });
  it("counts a long list", () => {
    const a = record(advisory("GHSA-z", "npm", [["mine", "0.."], ...Array.from({ length: 19 }, (_, i): [string, string] => [`other-${String(i).padStart(2, "0")}`, "0..<2.0.0"])]));
    expect(say(input("pkg:npm/mine@1.0.0", [a]))[2]).toEqual([expect.stringMatching(/other-04 2\.0\.0 and 14 more packages\.$/)]);
  });
});

/** Everything a later part can say: named by the vendor. Only the publication stops these. */
const VENDOR_AGREES = (fixed: string[], versions: string[]): FixSources => ({ ...ON, records: records(vendor("CVE-2099-1", fixed.map((v) => `0..<${v}`))), lists: listed(...versions) });

describe("same owner, not the same numbering: never confirmed", () => {
  it.each([
    ["org.bouncycastle:bcprov-jdk15on", "1.70", "org.bouncycastle:bcprov-jdk18on", "1.78"],
    ["com.liferay.portal:release.portal.bom", "7.4.0", "com.liferay.portal:release.dxp.bom", "2024.1.1"],
    ["org.apache.kafka:kafka_2.11", "2.4.1", "org.apache.kafka:kafka_2.13", "3.7.2"],
    ["org.jdom:jdom", "1.1.3", "org.jdom:jdom2", "2.0.6.1"],
  ])("%s and %s", (own, installed, other, version) => {
    const a = record(advisory("GHSA-n", "Maven", [[own, `0..${installed}`], [other, `0..<${version}`]]));
    const purl = `pkg:maven/${own.replace(":", "/")}@${installed}`;
    expect(decideFix(input(purl, [a]), VENDOR_AGREES([version], [installed]))).toMatchObject({ answer: "no-release", versions: [], state: "not-fixed" });
  });
  it("magento", () => {
    const a = record(advisory("GHSA-m", "Packagist", [["magento/project-community-edition", "0..2.0.2"], ["magento/community-edition", "0..<2.4.7"]]));
    expect(decideFix(input("pkg:composer/magento/project-community-edition@2.0.2", [a]), VENDOR_AGREES(["2.4.7"], ["2.4.7"])).versions).toEqual([]);
  });

  // GHSA-574f-3g2m-x479, the hardest.
  const lines: Array<[string, ...string[]]> = [
    ["org.bouncycastle:bcprov-jdk14", "1.59..1.80.1", "1.82..<1.84"],
    ["org.bouncycastle:bcprov-jdk15to18", "1.59..1.80.1", "1.82..<1.84"],
    ["org.bouncycastle:bcprov-jdk18on", "1.59..<1.80.2", "1.81.0..<1.81.1", "1.82..<1.84"],
  ];
  const purl = "pkg:maven/org.bouncycastle/bcprov-jdk14@1.80";
  it("Bouncy Castle's bcprov-jdk14 gets its own 1.84", () => {
    const raw = advisory("GHSA-574f-3g2m-x479", "Maven", lines);
    const own = osvFix([raw as never], { ecosystem: "Maven", name: "org.bouncycastle:bcprov-jdk14" }, "1.80");
    expect(own).toMatchObject({ fixVersions: ["1.84"] });
    expect(decideFix(input(purl, [record(raw)], { base: { state: "fixed", versions: ["1.84"] } }), ON)).toMatchObject({ answer: "scanner", versions: ["1.84"] });
  });
  it("and without that line 1.84 only, never 1.80.2 or 1.81.1, which it was not published in", () => {
    const hidden = record(advisory("GHSA-574f-3g2m-x479", "Maven", [["org.bouncycastle:bcprov-jdk14", "1.59..1.80.1"], ...lines.slice(1)]));
    // jdk14 was published as 1.80, 1.81, 1.82, 1.83 and 1.84.
    const said = vendor("CVE-2099-1", ["1.59..<1.80.2", "1.81..<1.81.1", "1.82..<1.84"], { product: "BC-JAVA" });
    const d = decideFix(input(purl, [hidden]), { ...ON, records: records(said), lists: listed("1.80", "1.81", "1.82", "1.83", "1.84") });
    expect([d.answer, d.state, d.versions]).toEqual(["confirmed", "fixed", ["1.84"]]);
  });
});

describe("the weaker answer", () => {
  it("only a line when every version of this package is affected, and its owner fixed another", () => {
    const a = record(advisory("GHSA-3hw2-h67c-wq66", "Maven", [["com.typesafe.akka:akka-http-core_2.11", "10.1.0.."], ["com.typesafe.akka:akka-http-core_2.13", "10.1.0..<10.1.15"]]));
    const d = decideFix(input("pkg:maven/com.typesafe.akka/akka-http-core_2.11@10.1.4", [a]), VENDOR_AGREES(["10.1.15"], ["10.1.15"]));
    expect([d.answer, d.state, d.versions]).toEqual([null, "not-fixed", []]);
    expect(describeFixDetails(d.answer, d.details)).toEqual(["The advisory gives a fix only to other packages: com.typesafe.akka:akka-http-core_2.13 10.1.15."]);
  });
  const other = (more: object = {}, versions = "0..<2.0.0") => record(advisory("GHSA-w", "npm", [["@acme/one", "0..1.5.0"], ["@acme/two", versions]], more));
  const mine = (a: AdvisoryRecord) => input("pkg:npm/%40acme/one@1.4.0", [a]);
  it("possible for the same scope", () => expect(decideFix(mine(other()), ON).answer).toBe("possible"));
  it("nothing from a withdrawn advisory", () => expect(decideFix(mine(other({ withdrawn: "2026-12-02T00:00:00Z" })), ON)).toMatchObject({ answer: null, details: null }));
  it("nothing from one that names too many packages", () => expect(decideFix(mine({ ...other(), complete: false }), ON).answer).toBeNull());
  it("no pre-release", () => expect(decideFix(mine(other({}, "0..<2.0.0-rc.1")), ON).answer).toBeNull());
  it("no version that is not newer, or inside this package's own range", () => {
    expect(decideFix(mine(other({}, "0..<1.3.0")), ON).answer).toBeNull();
    expect(decideFix(mine(other({}, "0..<1.5.0")), ON).answer).toBeNull();
  });
  it("no package on the malicious list", () => {
    const malicious = new Set([packageNameKey({ ecosystem: "npm", name: "@acme/two" })]);
    expect(decideFix(mine(other()), { ...ON, malicious })).toMatchObject({ answer: null, details: null });
  });
  it("nothing when the installed version is unknown", () => expect(decideFix({ ...mine(other()), installed: null }, ON).answer).toBeNull());
  it("leaves won't fix, operating system packages and a scanner's fix as they are", () => {
    expect(decideFix({ ...mine(other()), base: { state: "wont-fix", versions: [] } }, ON)).toMatchObject({ answer: null, state: "wont-fix", versions: [], details: null });
    expect(decideFix(input("pkg:deb/debian/openssl@3.0.1", [other()]), ON)).toMatchObject({ answer: null, state: "not-fixed", details: null });
    expect(decideFix({ ...mine(other()), base: { state: "fixed", versions: ["1.6.0"] } }, ON)).toMatchObject({ answer: "scanner", versions: ["1.6.0"], state: "fixed" });
  });
});

describe("reading an advisory", () => {
  it("keeps application packages only, and stops at 200", () => {
    expect(advisoryRecord(advisory("DSA-1", "Debian:12", [["openssl", "0..<3.0.2"]]))).toBeNull();
    const big = record(advisory("GHSA-big", "npm", Array.from({ length: 250 }, (_, i): [string, string] => [`p${i}`, "0..<2.0.0"])));
    expect([big.affected.length, big.complete]).toEqual([200, false]);
  });
  it("survives what is not an advisory", () => {
    expect(advisoryRecord({ id: "a\u0000b", affected: [] })).toBeNull();
    expect(advisoryRecord({ id: "GHSA-1", affected: [{ package: { ecosystem: "npm", name: "x\u0000" } }, { package: null }, null] as never })).toBeNull();
    expect(record({ id: "GHSA-2", affected: [{ package: { ecosystem: "npm", name: "<b>=x" }, ranges: "none" }] }).affected).toEqual([{ ecosystem: "npm", name: "<b>=x", ranges: [] }]);
  });
});

describe("recommendations clear everything", () => {
  const own: AffectedRange[] = [{ from: null, last: "2.7.18" }, { from: "3.4.0", last: "3.4.13" }, { from: "3.5.0", last: "3.5.16" }];
  const owner: AffectedRange[] = [{ from: "4.0.0", fixed: "4.0.10" }, { from: "4.1.0", fixed: "4.1.3" }];
  it("one fixed in 4.0.10 and 4.1.3, another in 4.1.0: 4.1.3", () => {
    const all = [{ fixState: "fixed", fixVersions: ["4.0.10", "4.1.3"] }, { fixState: "fixed", fixVersions: ["4.1.0"] }];
    expect(nearestTarget(all, "3.5.14")).toBe("4.1.3");
  });
  it("a scanner that names only 3.5.18 never leads to 4.0.0", () => {
    const only = decideFix(input(auto("3.5.14"), [SPRING], { base: { state: "fixed", versions: ["3.5.18"] } }), NO_SOURCES);
    expect(only.boundaries).toEqual(["3.5.18", "4.0.10", "4.1.3"]);
    const finding = { fixState: "fixed", fixVersions: only.versions, fixBoundaries: only.boundaries, fixRanges: only.ranges };
    expect(nearestTarget([finding], "3.5.14")).toBe("3.5.18");
    // Another finding needs 4.0.0: nothing that is offered clears both.
    const both = [finding, { fixState: "fixed", fixVersions: ["4.0.0"] }];
    expect(nearestTarget(both, "3.5.14")).toBeNull();
    expect(describeTarget(both, "3.5.14", null)).toMatchObject({ version: null, noCommon: true });
    expect(nearestTarget([finding, { fixState: "fixed", fixVersions: ["4.0.12"] }], "3.5.14")).toBe("4.0.12");
  });
  it("a release line whose range only has a last affected version is unknown above it", () => {
    const f = { fixState: "fixed", fixVersions: ["3.5.18"], fixRanges: { own, owner } };
    expect(nearestTarget([f, { fixState: "fixed", fixVersions: ["3.6.0"] }], "3.4.10")).toBe("3.6.0");
    expect(nearestTarget([{ ...f, fixVersions: ["3.4.12"] }, { fixState: "fixed", fixVersions: ["3.5.17"] }], "3.4.10")).toBeNull();
  });
});
