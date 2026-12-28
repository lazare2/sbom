import { describe, expect, it } from "vitest";
import { describeFixDetails, describeStep, FIX_ANSWER_LABELS, OTHER_REPOSITORIES, stepGroup, stepOf, type FixAnswer, type FixDetails } from "@sbom/shared";
import { advisoryRecord, type AdvisoryRecord } from "../../src/services/scanner/advisories.js";
import { cveRecord, type CveRecord } from "../../src/services/scanner/cve-records.js";
import { decideFix, NO_SOURCES, versionsToCheck, type FixInput, type FixSources } from "../../src/services/scanner/decide-fix.js";
import { publishedVersions, type PackageLists, type VersionList } from "../../src/services/scanner/published.js";
import { describeTarget, nearestTarget } from "../../src/modules/vulnerabilities/fix-target.js";

const TODAY = new Date("2026-12-10T12:00:00Z");
const LATELY = "2026-12-01T00:00:00Z";
const LONG_AGO = "2025-05-09T00:00:00Z";

function advisory(ecosystem: string, packages: Array<[name: string, ...ranges: string[]]>, more: object = {}): AdvisoryRecord {
  return advisoryRecord({
    id: "GHSA-1", aliases: ["CVE-2099-1"], published: LATELY,
    affected: packages.flatMap(([name, ...ranges]) => ranges.map((r) => {
      const [from, to] = r.split("..") as [string, string];
      return { package: { ecosystem, name }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: from || "0" }, ...(to === "" ? [] : [to.startsWith("<") ? { fixed: to.slice(1) } : { last_affected: to }])] }] };
    })),
    ...more,
  })!;
}
const vendor = (product: string, ranges: string[], published = LATELY): CveRecord => cveRecord({
  id: "CVE-2099-1", state: "PUBLISHED", published, updated: published, issuer: "example",
  affected: [{ vendor: "Example", product, versions: ranges.map((r) => {
    const [from, to] = r.split("..<") as [string, string];
    return { version: from || "0", lessThan: to, status: "affected", versionType: "semver" };
  }) }],
})!;
const list = (...versions: string[]): VersionList => ({ askedFor: null, versions: versions.map((v) => (v.startsWith("-") ? { v: v.slice(1), flag: "withdrawn" as const } : v.startsWith("~") ? { v: v.slice(1), flag: "unlisted" as const } : { v })) });
const lists = (pub: VersionList | null, own: VersionList | null = null, ownConnected = own !== null) => (): PackageLists => ({ public: pub, own, ownConnected });

const input = (purl: string, advisories: AdvisoryRecord[], scanner?: string[]): FixInput => ({
  base: scanner ? { state: "fixed", versions: scanner } : { state: "not-fixed", versions: [] },
  described: null, installed: decodeURIComponent(purl.slice(purl.lastIndexOf("@") + 1)), purl, advisories,
});
const OFF: FixSources = { ...NO_SOURCES, today: TODAY };
const lines = (i: FixInput, s: FixSources) => {
  const d = decideFix(i, s);
  return describeFixDetails(d.answer, d.details);
};
const step = (answer: FixAnswer | null, state: string, knownExploited = false) =>
  stepOf({ place: "app", fixState: state as never, knownExploited, sources: [], distribution: null, fixAnswer: answer });

const G = "org.springframework.boot";
const BOOT = advisory("Maven", [
  [`${G}:spring-boot-autoconfigure`, "..2.7.18", "3.4.0..3.4.13", "3.5.0..3.5.16"],
  [`${G}:spring-boot-security`, "4.0.0..<4.0.10", "4.1.0..<4.1.3"],
]);
const boot = (scanner?: string[]) => input(`pkg:maven/${G}/spring-boot-autoconfigure@3.5.14`, [BOOT], scanner);
const BOOT_RECORD = new Map([["CVE-2099-1", vendor("Spring Boot", ["4.1.0..<4.1.3", "4.0.0..<4.0.10", "3.5.0..<3.5.18", "3.0.0..<3.4.19", "0..<2.7.36"])]]);
const CENTRAL = list("3.5.14", "3.5.15", "3.5.16", "4.0.0", "4.0.9", "4.0.10", "4.0.11", "4.1.0", "4.1.2", "4.1.3", "4.2.0-M1");

describe("the example, by what is switched on", () => {
  const part1 = { ...OFF, otherPackages: true };
  const part2 = { ...OFF, records: BOOT_RECORD };
  const all = { ...part1, ...part2, otherPackages: true };
  it("parts 1 and 3: possible, both public", () => {
    const d = decideFix(boot(), { ...part1, lists: lists(CENTRAL) });
    expect(d).toMatchObject({ answer: "possible", state: "not-fixed", versions: [], details: { availability: [{ version: "4.0.10", state: "public" }, { version: "4.1.3", state: "public" }] } });
    expect(d.details).not.toHaveProperty("instead");
  });
  it("parts 2 and 3: possible, and the next versions", () => {
    const s = { ...part2, lists: lists(CENTRAL) };
    expect(decideFix(boot(), s)).toMatchObject({ answer: "possible", versions: [] });
    expect(lines(boot(), s)).toContain("3.5.18 is not published. 4.0.10 and 4.1.3 are the next versions with the fix.");
  });
  it("part 3 alone: nothing names a version", () => expect(decideFix(boot(), { ...OFF, lists: lists(CENTRAL) })).toMatchObject({ answer: null, details: null, state: "not-fixed" }));
  it("all: confirmed", () => {
    const s = { ...all, lists: lists(CENTRAL) };
    expect(decideFix(boot(), s)).toMatchObject({ answer: "confirmed", state: "fixed", versions: ["4.0.10", "4.1.3"] });
    expect(lines(boot(), s)).toContain("3.5.18 also fixes it, but is not in the public repository.");
  });
  it("all, and the own repository has 3.5.18", () => {
    const s = { ...all, lists: lists(CENTRAL, list("3.5.14", "3.5.18", "4.0.10")) };
    expect(decideFix(boot(), s)).toMatchObject({ answer: "confirmed", versions: ["4.0.10", "4.1.3"], details: { availability: [{ version: "4.0.10", state: "own" }, { version: "4.1.3", state: "public-not-own" }, { version: "3.5.18", state: "own" }] } });
    expect(lines(boot(), s)).toContain("3.5.18: possible fix, available in your repository.");
  });
  it("all, but the public source gives an error", () => {
    const d = decideFix(boot(), { ...all, lists: lists(null) });
    expect([d.answer, new Set(d.details!.availability!.map((a) => a.state))]).toEqual(["possible", new Set(["not-checked"])]);
  });
  it("a scanner that names only 3.5.18: 4.0.10 and 4.1.3 instead, never 4.0.0", () => {
    for (const s of [{ ...all, lists: lists(CENTRAL) }, { ...OFF, lists: lists(CENTRAL) }]) {
      const d = decideFix(boot(["3.5.18"]), s);
      expect(d).toMatchObject({ answer: "scanner", state: "fixed", versions: ["4.0.10", "4.1.3"], boundaries: ["3.5.18", "4.0.10", "4.1.3"] });
      expect(nearestTarget([{ fixState: d.state, fixVersions: d.versions, fixBoundaries: d.boundaries, fixRanges: d.ranges }], "3.5.14")).toBe("4.0.10");
    }
  });
  it("and without the ranges: row 5", () => {
    const i = { ...boot(["3.5.18"]), advisories: [] };
    const s = { ...OFF, lists: lists(CENTRAL) };
    expect(decideFix(i, s)).toMatchObject({ answer: "not-public", state: "not-fixed", versions: [] });
    expect(lines(i, s)).toEqual([
      "3.5.18 is not in the public repository. It may not be released yet, or only for paying customers.",
      "Newer versions exist, but it is not known whether they have the fix.",
    ]);
  });
});

/** One package per row of Step 3.5: with a scanner's fix, and with a version somebody else names. */
interface Case {
  name: string;
  list: string[];
  scanner: [FixInput, FixAnswer, string[], string | null];
  possible: [FixInput, FixAnswer, string | null] | null;
  records?: CveRecord;
}
const one = (name: string, ...ranges: string[]) => advisory("Maven", [[name, ...ranges]]);
const INFINISPAN = "org.infinispan:infinispan-core";
const CASES: Case[] = [
  {
    name: "1: another spelling", list: ["15.1.4.Final", "15.1.5.Final"],
    scanner: [input("pkg:maven/org.infinispan/infinispan-core@15.1.4.Final", [one(INFINISPAN, "0..<15.1.5")], ["15.1.5"]), "scanner", ["15.1.5.Final"], null],
    possible: [input("pkg:maven/org.infinispan/infinispan-core@15.1.4.Final", [advisory("Maven", [[INFINISPAN, "0..15.1.4"], ["org.infinispan:other", "0..<15.1.5"]])]), "possible", null],
  },
  {
    name: "2: a later one has it", list: ["32.1.0", "32.2.0", "33.0.0", "33.0.0.rc1"],
    scanner: [input("pkg:pypi/nova@32.1.0", [advisory("PyPI", [["nova", "0..<32.1.1"]])], ["32.1.1"]), "scanner", ["32.2.0"], "32.1.1 is not published. 32.2.0 is the next version with the fix."],
    possible: [input("pkg:pypi/nova@32.1.0", [advisory("PyPI", [["nova", "0..32.1.0"]])]), "possible", "32.1.1 is not published. 32.2.0 is the next version with the fix."],
    records: vendor("nova", ["0..<32.1.1"]),
  },
  {
    name: "3: not released yet", list: ["12.0.0", "13.0.0"],
    scanner: [input("pkg:pypi/pillow@12.0.0", [advisory("PyPI", [["pillow", "0..<13.1.0"]])], ["13.1.0"]), "not-released", [], "Fixed in 13.1.0, which does not seem to be released yet."],
    possible: [input("pkg:pypi/pillow@12.0.0", [advisory("PyPI", [["pillow", "0..13.0.0"]])]), "not-released", "Fixed in 13.1.0, which does not seem to be released yet."],
    records: vendor("pillow", ["0..<13.1.0"]),
  },
  {
    name: "4: no release has it", list: ["1.9", "1.10", "20041012.002804"],
    scanner: [input("pkg:maven/commons-configuration/commons-configuration@1.9", [{ ...one("commons-configuration:commons-configuration", "1.0..<2.0.0"), publishedAt: LONG_AGO }], ["2.0.0"]), "no-release", [], "No public release with the fix was found. It may have stopped or moved to another name."],
    possible: [input("pkg:maven/org.apache.kafka/kafka_2.11@2.4.1", [advisory("Maven", [["org.apache.kafka:kafka_2.11", "0..2.4.1"], ["org.apache.kafka:kafka_2.13", "0..<3.7.2"]])]), "no-release", "No public release with the fix was found. The advisory names org.apache.kafka:kafka_2.13 3.7.2."],
  },
  {
    name: "5: nobody knows", list: ["3.5.14", "3.5.16", "4.0.0"],
    scanner: [boot(["3.5.18"]), "not-public", [], "3.5.18 is not in the public repository. It may not be released yet, or only for paying customers."],
    possible: [boot(), "not-public", "3.5.18 is not in the public repository. It may not be released yet, or only for paying customers."],
    records: BOOT_RECORD.get("CVE-2099-1")!,
  },
];

describe.each(CASES)("row $name", (c) => {
  const versions = c.list;
  const sources = (l: FixSources["lists"], part1 = c.records === undefined): FixSources => ({ ...OFF, otherPackages: part1, ...(c.records ? { records: new Map([["CVE-2099-1", c.records]]) } : {}), lists: l });
  const group = c.name.startsWith("3") ? "waiting" : "decision";

  it.each([["not connected", null], ["connected, without it", list(versions[0]!)]] as const)("the own repository %s", (_n, own) => {
    const s = sources(lists(list(...versions), own));
    const [i, answer, offered, line] = c.scanner;
    const d = decideFix(i, { ...s, records: "not-checked" });
    expect([d.answer, d.versions]).toEqual([answer, offered]);
    if (line) expect(lines(i, { ...s, records: "not-checked" })).toContain(line);
    expect(stepGroup(step(d.answer, d.state))).toBe(offered.length > 0 ? "fixable" : group);
    if (offered.length === 0) {
      expect(d.state).toBe("not-fixed");
      expect(step(d.answer, d.state, true)).toBe("limit-access");
    }
    if (c.possible) {
      const s = sources(lists(list(...(c.name.startsWith("4") ? ["2.4.0", "2.4.1"] : versions)), own));
      const p = decideFix(c.possible[0], s);
      expect([p.answer, p.versions, p.state]).toEqual([c.possible[1], [], "not-fixed"]);
      if (c.possible[2]) expect(lines(c.possible[0], s)).toContain(c.possible[2]);
    }
  });

  it("changes nothing while the own repository fails, or the public list could not be read", () => {
    for (const l of [lists(list(...versions), null, true), lists(null), lists(null, list(versions[0]!)), lists(null, null, true)]) {
      for (const i of [c.scanner[0], ...(c.possible ? [c.possible[0]] : [])]) {
        const before = decideFix(i, sources("not-checked"));
        const now = decideFix(i, sources(l));
        // Row 1 needs no "missing": one list that has it is enough.
        if (c.name.startsWith("1") && l().public !== null) continue;
        expect([now.answer, now.state, now.versions]).toEqual([before.answer, before.state, before.versions]);
      }
    }
  });

  it("changes nothing when the own repository has it", () => {
    const named = versionsToCheck(c.scanner[0], sources("not-checked"));
    const d = decideFix(c.scanner[0], sources(lists(list(...versions), list(...named))));
    expect([d.answer, d.versions, d.details!.availability![0]!.state]).toEqual(["scanner", c.scanner[0].base.versions, "own"]);
  });
});

describe("no fix in the installed major version", () => {
  const text = (...details: Array<FixDetails | null>) => {
    const findings = details.map((fixDetails) => ({ fixState: "fixed", fixVersions: ["4.0.10"], fixDetails }));
    const target = describeTarget(findings, "3.5.14", "4.0.10");
    return describeStep({ kind: "upgrade", place: "app", distribution: null, target, knownExploited: false, broughtInBy: [], lockFileOnly: false, tool: null, name: "x" }).text;
  };
  const named = (state: string, version = "3.5.18"): FixDetails => ({ availability: [{ version: "4.0.10", state: "public" }, { version, state: state as never }] });
  const REST = "Check for breaking changes and test.";
  it("a version of that line is named and known to be not public", () => {
    expect(text(named("not-public"))).toBe(`No public fix exists in 3.x. ${REST}`);
    expect(text(named("withdrawn"))).toBe(`No public fix exists in 3.x. ${REST}`);
    const d = decideFix(boot(), { ...OFF, otherPackages: true, records: BOOT_RECORD, lists: lists(CENTRAL) });
    expect(text(d.details)).toBe(`No public fix exists in 3.x. ${REST}`);
  });
  it("nothing is named in that line", () => {
    expect(text(null)).toBe(`No fix exists in 3.x. ${REST}`);
    // Of another line, or not newer than the installed one.
    expect(text(named("not-public", "2.7.36"))).toBe(`No fix exists in 3.x. ${REST}`);
    expect(text(named("not-public", "3.5.2"))).toBe(`No fix exists in 3.x. ${REST}`);
  });
  it("the own repository has it", () => {
    expect(text(named("own"))).toBe(REST);
    expect(text(named("not-public"), named("own"))).toBe(REST);
    const d = decideFix(boot(), { ...OFF, otherPackages: true, records: BOOT_RECORD, lists: lists(CENTRAL, list("3.5.14", "3.5.18", "4.0.10")) });
    expect(text(d.details)).toBe(REST);
  });
  it("not checked: never says public", () => {
    for (const state of ["not-checked", "not-concluded", "not-in-own"]) expect(text(named(state))).toBe(`No fix is confirmed in 3.x. ${REST}`);
    expect(text({ record: { cve: "CVE-2099-1", versions: ["3.5.18"], at: null } })).toBe(`No fix is confirmed in 3.x. ${REST}`);
    expect(text(named("not-public"), named("not-checked"))).toBe(`No fix is confirmed in 3.x. ${REST}`);
  });
});

describe("no public release found", () => {
  const details: FixDetails = { instead: [{ version: "2.0.0", why: "missing", next: [] }] };
  it("never says that none exists, and names other repositories for Maven only", () => {
    expect(FIX_ANSWER_LABELS["no-release"]).toBe("No public release found");
    expect(describeFixDetails("no-release", details, "maven").join(" ")).toBe(`No public release with the fix was found. It may have stopped or moved to another name. ${OTHER_REPOSITORIES}`);
    for (const e of ["npm", "golang", undefined]) expect(describeFixDetails("no-release", details, e)).toHaveLength(1);
  });
  it("the step says the same", () => {
    const say = (ecosystem: string, kind: "no-release" | "limit-access", elsewhere: string[]) => describeStep({
      kind, place: "app", distribution: null, target: { version: null, major: false, noFixIn: null, newestLine: null, partial: null, belowOne: false },
      knownExploited: kind === "limit-access", broughtInBy: [], lockFileOnly: false, tool: null, name: "x", ecosystem, elsewhere, fixAnswer: "no-release",
    });
    expect(say("maven", "no-release", ["a", "b"])).toMatchObject({ title: "Replace the package", group: "decision", fixedIn: "No public release found", text: `No public release with the fixes was found. ${OTHER_REPOSITORIES} Open a vulnerability to see what is named.` });
    expect(say("npm", "no-release", []).text).toBe("No public release with the fixes was found. Open a vulnerability to see what is named.");
    expect(say("npm", "limit-access", []).text).toContain("KEV, and no public fix was found.");
  });
});

describe("the 30 days", () => {
  const pillow = (published: string | null) => input("pkg:pypi/pillow@12.0.0", [{ ...advisory("PyPI", [["pillow", "0..<13.1.0"]]), publishedAt: published }], ["13.1.0"]);
  const at = (published: string | null, today: string) => decideFix(pillow(published), { ...OFF, today: new Date(today), lists: lists(list("12.0.0", "13.0.0")) }).answer;
  it("waits until they are over", () => {
    expect(at("2026-11-27T00:00:00Z", "2026-12-26T23:59:00Z")).toBe("not-released");
    expect(at("2026-11-27T00:00:00Z", "2026-12-27T00:00:00Z")).toBe("no-release");
    expect(at(null, "2026-12-27T00:00:00Z")).toBe("no-release");
  });
  it("takes the earlier of the advisory's and the record's date", () => {
    const s = { ...OFF, lists: lists(list("12.0.0", "13.0.0")), records: new Map([["CVE-2099-1", vendor("pillow", ["0..<13.1.0"], LONG_AGO)]]) };
    expect(decideFix(pillow(LATELY), s).answer).toBe("no-release");
  });
  it("a possible fix once it is published", () => {
    const i = input("pkg:pypi/pillow@12.0.0", [advisory("PyPI", [["pillow", "0..13.0.0"]])]);
    const s = { ...OFF, records: new Map([["CVE-2099-1", vendor("pillow", ["0..<13.1.0"])]]), lists: lists(list("12.0.0", "13.0.0", "13.1.0")) };
    expect(decideFix(i, s)).toMatchObject({ answer: "possible", details: { availability: [{ version: "13.1.0", state: "public" }] } });
  });
});

describe("what a list may say", () => {
  const nova = (installed = "32.1.0") => input(`pkg:pypi/nova@${installed}`, [advisory("PyPI", [["nova", "0..<32.1.1"]])], ["32.1.1"]);
  const state = (l: PackageLists, i = nova()) => {
    const d = decideFix(i, { ...OFF, lists: () => l });
    return [d.answer, d.versions, d.details!.availability![0]!.state];
  };
  const kept = (s: string) => ["scanner", ["32.1.1"], s];
  it("nothing when it does not have the installed version either", () => {
    expect(state(lists(list("32.2.0"))())).toEqual(kept("not-concluded"));
    // Withdrawn is in the list.
    expect(state(lists(list("-32.1.0", "32.2.0"))())).toEqual(["scanner", ["32.2.0"], "not-public"]);
  });
  it("nothing about a version named after it was read, or when it is old", () => {
    expect(state(lists({ ...list("32.1.0", "32.2.0"), askedFor: ["32.0.9"] })())).toEqual(kept("not-checked"));
    expect(state(lists({ ...list("32.1.0", "32.2.0"), old: true })())).toEqual(kept("not-checked"));
    expect(state(lists({ ...list("32.1.0", "32.1.1"), old: true })())).toEqual(kept("public"));
  });
  it("public or own alone", () => {
    expect(state(lists(null, list("32.1.0"))())).toEqual(kept("not-in-own"));
    expect(state(lists(list("32.1.0", "32.1.1"), list("32.1.0"))())).toEqual(kept("public-not-own"));
    expect(state(lists(list("32.1.0"), null, true)())).toEqual(kept("not-public"));
  });
  it("a withdrawn version is missing, and withdrawn or unlisted ones are never the next", () => {
    expect(state(lists(list("32.1.0", "-32.1.1", "-32.2.0", "~32.2.1", "32.3.0"))())).toEqual(["scanner", ["32.3.0"], "withdrawn"]);
    const only = decideFix(nova(), { ...OFF, lists: lists(list("32.1.0", "-32.1.1")) });
    expect([only.answer, describeFixDetails(only.answer, only.details)]).toEqual(["no-release", ["No public release with the fix was found.", "32.1.1 was withdrawn by the publisher."]]);
  });
  it("an unlisted version can still be downloaded", () => expect(state(lists(list("32.1.0", "~32.1.1"))())).toEqual(kept("public")));
  it("no pre-release, and no file name of an old list, is ever the next", () => {
    const next = (e: string, l: string[], from: string) => publishedVersions({ ecosystem: e, name: "x" }, lists(list(...l))(), l[0]!).later(from, [{ from: null, fixed: from }], [from]);
    expect(next("npm", ["8.0.0", "8.1.1-canary.1", "8.1.1-next.0", "8.1.1"], "8.1.0")).toEqual(["8.1.1"]);
    expect(next("PyPI", ["0.1.0", "0.1.1-py2.5", "0.1.2"], "0.1.1")).toEqual(["0.1.2"]);
    expect(next("NuGet", ["6.0.1", "6.0.3-mauipre.1.22054.8", "6.0.10"], "6.0.2")).toEqual(["6.0.10"]);
    expect(next("Packagist", ["1.0.0", "1.0.1-RC1", "1.0.1-p3"], "1.0.0.1")).toEqual(["1.0.1-p3"]);
    expect(next("Maven", ["31.0-jre", "32.0.0-android", "32.0.0-jre"], "31.5")).toEqual(["32.0.0-jre"]);
  });
  it("several named versions: the missing one is left out", () => {
    const i = input("pkg:pypi/nova@31.0.0", [advisory("PyPI", [["nova", "0..<31.0.2", "32.0.0..<32.0.1"]])], ["31.0.2", "32.0.1"]);
    const d = decideFix(i, { ...OFF, lists: lists(list("31.0.0", "32.0.0", "32.0.1")) });
    expect([d.answer, d.versions, d.boundaries]).toEqual(["scanner", ["32.0.1"], ["31.0.2", "32.0.1"]]);
  });
});

describe("a state of the source code (Go)", () => {
  const STATE = "0.58.1-0.20261009181718-2f1f834330b2";
  const crypto = (installed: string) => input(`pkg:golang/golang.org/x/crypto@${installed}`, [advisory("Go", [["golang.org/x/crypto", `0..<${STATE}`]])], [STATE]);
  it("gives way to the release after it", () => {
    const s = { ...OFF, lists: lists(list("v0.57.0", "v0.58.0", "v0.59.0", "v0.60.0")) };
    expect(decideFix(crypto("v0.57.0"), s)).toMatchObject({ answer: "scanner", versions: ["0.59.0"], boundaries: [STATE, "0.59.0"] });
    expect(lines(crypto("v0.57.0"), s)).toEqual([`${STATE} is not a release, but a state of the source code. 0.59.0 is the next version with the fix.`]);
  });
  it("stays when there is none, and is never called missing", () => {
    for (const l of [list("v0.57.0", "v0.58.0"), list("v0.50.0")]) {
      expect(decideFix(crypto("v0.57.0"), { ...OFF, lists: lists(l) })).toMatchObject({ answer: "scanner", versions: [STATE], details: { availability: [{ version: STATE, state: "source-state" }] } });
    }
  });
  it("an installed state need not be in the list", () => {
    const i = input("pkg:golang/example.org/lib@v0.0.0-20210220113218-6d2fbf2eea42", [advisory("Go", [["example.org/lib", "0..<1.3.1"]])], ["1.3.1"]);
    expect(decideFix(i, { ...OFF, lists: lists(list("v1.3.0", "v1.4.0")) })).toMatchObject({ answer: "scanner", versions: ["1.4.0"] });
  });
});

describe("versions of Jenkins plugins, which advisories cut at the first underscore", () => {
  const plugin = "org.example.plugins:notes";
  const answer = (named: string, ...published: string[]) => {
    const d = decideFix(input("pkg:maven/org.example.plugins/notes@1.8", [advisory("Maven", [[plugin, `..<${named}`]])], [named]), { ...OFF, lists: lists(list("1.8", ...published)) });
    return [d.answer, d.state, d.versions.join()];
  };
  it("the one published version that begins like it is named", () => {
    expect(answer("183.va", "183.va_de8f1dd5a_2b_", "183.vf8c6fa4c6567")).toEqual(["scanner", "fixed", "183.va_de8f1dd5a_2b_"]);
    expect(answer("1967.1970", "1967.1969.v205fd594c821", "1967.1970.vd86979736546")).toEqual(["scanner", "fixed", "1967.1970.vd86979736546"]);
  });
  it("nothing is said when two begin like it, and another version is not taken for it", () => {
    expect(answer("183.va", "183.va_11111111", "183.va_22222222")).toEqual(["scanner", "fixed", "183.va"]);
    expect(answer("1.9", "1.9.1.v8")[2]).not.toBe("1.9.1.v8");
  });
});

it("asks only about versions somebody would be sent to", () => {
  expect(versionsToCheck(boot(["3.5.13", "3.5.18"]), OFF)).toEqual(["3.5.18"]);
  expect(versionsToCheck(boot(), { ...OFF, otherPackages: true, records: BOOT_RECORD })).toEqual(["3.5.18", "4.0.10", "4.1.3"]);
  expect(versionsToCheck(boot(), OFF)).toEqual([]);
  expect(versionsToCheck(input("pkg:deb/debian/openssl@3.0.1", [], ["3.0.2"]), OFF)).toEqual(["3.0.2"]);
});
