import { describe, expect, it } from "vitest";
import { distributionOf, smallerStepsText, staysOpenShort, staysOpenText, toolFolderOf, type FixReason, type FixState, type VulnScanner, type VulnSeverity } from "@sbom/shared";
import { buildRows, findingKey, groupPackages, scannersDiffer, type RowFinding } from "../../src/modules/vulnerabilities/package-rows.js";
import { clears, describeTarget, nearestTarget, smallerStep } from "../../src/modules/vulnerabilities/fix-target.js";
import { otherLineFromText } from "../../src/services/scanner/fix-versions.js";
import { packageIdentity } from "../../src/services/scanner/trivy-output.js";
import { planPackages } from "../../src/modules/vulnerabilities/fix-advisor.js";

/** What to do about a finding, and how findings become rows. All names and numbers are made up. */
const TODAY = new Date("2026-12-24T12:00:00Z");
let nextId = 1;

type Said = [VulnScanner, FixState, FixReason?];
interface Make extends Partial<RowFinding> { said?: Said[] }
const finding = ({ said, ...f }: Make): RowFinding => ({
  componentId: nextId++, name: "lib", version: "1.0.0", ecosystem: "npm", purl: null, side: "app", inImage: true, inSource: false,
  paths: ["/app/node_modules/lib/package.json"], pathCount: 1, pulledInBy: [], vulnerabilityId: "CVE-2099-1000", severity: "medium" as VulnSeverity,
  knownExploited: false, fixState: "not-fixed", fixVersions: [], accepted: false, matches: true,
  sources: (said ?? []).map(([scanner, fixState, fixReason]) => ({ scanner, fixState, ...(fixReason ? { fixReason } : {}) })),
  ...f,
});
const deb = (name: string, version: string, distro: string, upstream: string | null, rest: Make): RowFinding =>
  finding({
    name, version, ecosystem: "deb", side: "os", paths: null, pathCount: null,
    purl: `pkg:deb/${distro.split("-")[0]}/${name}@${encodeURIComponent(version)}?arch=amd64&distro=${distro}${upstream ? `&upstream=${encodeURIComponent(upstream)}` : ""}`, ...rest,
  });
const rowsOf = (findings: RowFinding[], os: [string, string] | null = null, checked = new Map<string, string>(), show: Parameters<typeof buildRows>[2] = "all") =>
  buildRows(groupPackages(findings, os ? distributionOf(os[0], os[1], TODAY) : null, TODAY), checked, show);
const one = (f: Make, os: [string, string] | null = null) => rowsOf([finding(f)], os).rows[0]!;
const osOne = (distro: string, rest: Make) => rowsOf([deb("libdemo", "1.0-1", distro, null, rest)]).rows[0]!.step;

/** The owner's example: 14 findings that are 4 things to do. */
export function example(): RowFinding[] {
  const v = "2.39.3-9ubuntu6";
  const refused = { fixState: "wont-fix" as const, said: [["grype", "wont-fix"]] as Said[] };
  return [
    ...["libblkid1", "libmount1", "libsmartcols1", "libuuid1", "mount"].map((n) => deb(n, v, "ubuntu-24.04", "util-linux", refused)),
    deb("util-linux", v, "ubuntu-24.04", null, refused),
    deb("bsdutils", `1:${v}`, "ubuntu-24.04", `util-linux@${v}`, refused),
    ...["CVE-2099-2001", "CVE-2099-2002"].map((vulnerabilityId) => deb("libacl1", "2.3.2-1", "ubuntu-24.04", "acl", { ...refused, vulnerabilityId, componentId: 9001 })),
    ...["libc6", "libc-bin"].flatMap((n, i) => ["CVE-2099-3001", "CVE-2099-3002"].map((vulnerabilityId, j) =>
      deb(n, "2.39-0ubuntu8.3", "ubuntu-24.04", "glibc", { vulnerabilityId, componentId: 9100 + i, severity: "high", fixState: "fixed", fixVersions: [`2.39-0ubuntu8.${4 + j}`] }))),
    finding({ name: "search-client", version: "6.8.0", ecosystem: "maven", severity: "high", fixState: "fixed", fixVersions: ["5.7.1", "7.7.3", "8.19.2"] }),
  ];
}

describe("the example", () => {
  const { rows, shows } = rowsOf(example(), ["ubuntu", "24.04"]);
  const byName = Object.fromEntries(rows.map((r) => [r.name, r]));

  it("is 4 rows and 14 findings", () => {
    expect(rows.map((r) => [r.side, r.name, r.findings, r.vulnerabilities, r.packageCount])).toEqual([
      ["os", "glibc", 4, 2, 2],
      ["app", "search-client", 1, 1, 1],
      ["os", "acl", 2, 2, 1],
      ["os", "util-linux", 7, 1, 7],
    ]);
    expect(rows.reduce((n, r) => n + r.findings, 0)).toBe(14);
    expect(shows).toEqual({
      app: { all: 1, fixable: 1, major: 1, decision: 0, waiting: 0 },
      os: { all: 13, fixable: 4, major: 0, decision: 9, waiting: 0 },
    });
  });

  it("says what to do", () => {
    expect(byName["util-linux"]!.step).toMatchObject({
      title: "Cannot be upgraded here", fixedIn: "Ubuntu will not fix",
      text: "Ubuntu decided not to fix this. Newer versions may exist elsewhere, but not for Ubuntu 24.04. Use another image, remove it, or accept the risk.",
    });
    expect(byName["glibc"]!).toMatchObject({ target: { version: "2.39-0ubuntu8.5", major: false }, step: { title: "Rebuild on the newest image", text: "Same Ubuntu 24.04. No code change.", fixedIn: "Fixed by Ubuntu" } });
    expect(byName["search-client"]!).toMatchObject({
      target: { version: "7.7.3", newestLine: "8.19.2", major: true, noFixIn: "6.x" },
      step: { title: "Upgrade the package", text: "No fix exists in 6.x. Check for breaking changes and test." },
    });
    const { covers: _covers, ...shown } = byName["search-client"]!;
    expect(JSON.stringify(shown)).not.toContain("5.7.1");
  });
});

describe("won't fix, by distribution", () => {
  const onlyGrype: Make = { fixState: "wont-fix", said: [["grype", "wont-fix"]] };
  const trivy = (reason?: FixReason): Make => ({ fixState: "wont-fix", said: [["grype", "not-fixed"], ["trivy", "wont-fix", reason]] });

  it.each([
    ["ubuntu-24.04", onlyGrype, "will-not-fix", "Ubuntu will not fix"],
    ["debian-12", onlyGrype, "none-planned", "Debian plans no separate security update"],
    ["debian-12", trivy("will_not_fix"), "will-not-fix", "Debian will not fix"],
    ["debian-12", trivy("end_of_life"), "package-ended", "No longer maintained in Debian 12"],
    ["debian-12", trivy(), "none-planned", "Debian plans no separate security update"],
    ["rhel-9.4", onlyGrype, "none-planned", "No fix planned by Red Hat"],
    ["rhel-9.4", trivy("will_not_fix"), "will-not-fix", "Red Hat will not fix"],
    ["alpine-3.23.1", onlyGrype, "none-planned", "No fix planned by Alpine"],
    ["rocky-9.4", onlyGrype, "none-planned", "No fix planned by Rocky Linux"],
  ])("%s %#", (distro, f, kind, fixedIn) => {
    expect(osOne(distro, f)).toMatchObject({ kind, fixedIn, group: "decision" });
  });

  it("softer words say a fix may still come", () => {
    expect(osOne("debian-12", onlyGrype).text).toContain("A fix may still come with a regular update.");
  });
});

describe("every situation", () => {
  const four: Array<[string, string, string]> = [["debian-12.11", "Debian", "Debian 12"], ["ubuntu-24.04", "Ubuntu", "Ubuntu 24.04"], ["alpine-3.23.1", "Alpine", "Alpine 3.23"], ["rhel-9.4", "Red Hat", "Red Hat 9"]];
  it.each(four)("%s", (distro, name, release) => {
    expect(osOne(distro, { fixState: "fixed", fixVersions: ["1.0-2"] })).toMatchObject({ kind: "rebuild", fixedIn: `Fixed by ${name}`, text: `Same ${release}. No code change.` });
    expect(osOne(distro, {})).toMatchObject({ kind: "wait", title: `Wait for ${name}`, fixedIn: `No fix from ${name} yet`, group: "waiting" });
    expect(osOne(distro, { fixState: "unknown" })).toMatchObject({ kind: "check-advisory", fixedIn: "Fix unknown", group: "waiting" });
    expect(osOne(distro, { knownExploited: true })).toMatchObject({ kind: "limit-access", group: "decision", text: "KEV, and no fix is known. Limit access, replace it, or accept the risk." });
  });

  it("no known distribution", () => {
    const step = (rest: Make) => rowsOf([finding({ name: "libdemo", ecosystem: "deb", side: "os", purl: null, ...rest })]).rows[0]!.step;
    expect(step({}).title).toBe("Wait for the distribution");
    expect(step({ fixState: "fixed", fixVersions: ["2"] }).fixedIn).toBe("Fixed by the distribution");
    expect(step({ fixState: "wont-fix", said: [["trivy", "wont-fix", "will_not_fix"]] })).toMatchObject({ fixedIn: "The distribution will not fix" });
  });

  it("support has ended", () => {
    for (const fixState of ["not-fixed", "wont-fix", "unknown"] as const) {
      expect(osOne("ubuntu-20.04", { fixState })).toMatchObject({ kind: "support-ended", title: "Move to a supported release", text: "Ubuntu 20.04 gets no more free updates since 2025-05-31.", group: "decision" });
    }
    expect(osOne("ubuntu-20.04", { fixState: "fixed", fixVersions: ["1.0-2"] })).toMatchObject({
      kind: "rebuild", group: "fixable", text: "Same Ubuntu 20.04. No code change. Ubuntu 20.04 gets no more free updates since 2025-05-31. Plan the move to a supported release.",
    });
    // Not in the list of dates: never claimed.
    expect(osOne("rocky-8.4", {}).kind).toBe("wait");
  });

  it("application packages", () => {
    const fixed = { fixState: "fixed" as const, version: "2.3.0", fixVersions: ["2.4.1"] };
    expect(one(fixed).step).toMatchObject({ title: "Upgrade the package", text: "To 2.4.1 or later." });
    expect(one({ ...fixed, pulledInBy: ["web-kit"] }).step).toMatchObject({ title: "Upgrade the package that brings it in", text: "Brought in by web-kit." });
    expect(one({ ...fixed, inImage: false, inSource: true, paths: null })).toMatchObject({ fromSource: true, step: { title: "Upgrade the package, or the one that brings it in" } });
    expect(one({}).step).toMatchObject({ title: "Wait for a fix", text: "Or limit how it can be reached, or replace the package." });
    expect(one({ fixState: "unknown" }).step.title).toBe("Check the advisory");
    expect(one({ fixState: "wont-fix" }).step).toMatchObject({ title: "Replace the package", group: "decision" });
  });

  it("programs found as files", () => {
    const node = { name: "node", version: "22.1.0", ecosystem: "generic", side: "os" as const, paths: ["/usr/local/bin/node"] };
    expect(one({ ...node, fixState: "fixed", fixVersions: ["22.4.1"] }, ["debian", "12"]).step).toMatchObject({ title: "Use a newer image", text: "One that contains node 22.4.1 or later." });
    expect(one({ ...node, fixState: "wont-fix" }, ["ubuntu", "20.04"]).step.title).toBe("Replace the program");
  });

  it("packages inside npm's own folder", () => {
    const tar = { name: "tar", version: "6.1.0", fixState: "fixed" as const, fixVersions: ["7.5.3"], paths: ["/usr/local/lib/node_modules/npm/node_modules/tar/package.json"] };
    expect(one(tar)).toMatchObject({ side: "app", target: { major: false }, step: { title: "Rebuild on the newest image", text: "The image brings its own npm, which contains this. Or remove npm from the final image." } });
    // In a lock file too, or also in the application: it is the application's.
    expect(one({ ...tar, inSource: true }).step.kind).toBe("upgrade");
    expect(one({ ...tar, paths: [...tar.paths, "/app/node_modules/tar/package.json"], pathCount: 2 }).step.kind).toBe("upgrade");
  });
});

describe("certain folders", () => {
  it.each([
    ["/usr/local/lib/node_modules/npm/node_modules/tar/package.json", "npm"],
    ["/opt/yarn-v1.22.19/package.json", "yarn"],
    ["/usr/local/lib/python3.12/site-packages/pip-24.0.dist-info/METADATA", "pip"],
    ["/usr/local/lib/python3.12/site-packages/flask-3.0.dist-info/METADATA", null],
    ["/usr/local/lib/node_modules/our-tool/package.json", null],
    ["/app/node_modules/npm/node_modules/tar/package.json", null],
    ["/usr/local/bin/our-service", null],
  ])("%s", (path, tool) => expect(toolFolderOf([path], 1)).toBe(tool));
  it("not when some places were not stored", () => expect(toolFolderOf(["/opt/yarn-v1.22.19/package.json"], 5)).toBeNull());
});

describe("the version", () => {
  const f = (...fixVersions: string[]) => ({ fixState: "fixed", fixVersions });

  it("has to hold the fix on its own line", () => {
    expect(clears("8.0.0", ["7.7.3", "8.19.2"])).toBe(false);
    expect(clears("7.9.0", ["7.7.3", "8.19.2"])).toBe(true);
    expect(clears("6.2.0", ["6.1.20", "6.2.8"])).toBe(false);
    expect(clears("9.0.0", ["7.7.3", "8.19.2"])).toBe(true);
    expect(nearestTarget([f("7.7.3", "8.19.2"), f("8.0.0")], "6.8.0")).toBe("8.19.2");
  });

  it("says when a smaller upgrade clears a part", () => {
    const all = [f("6.9.1"), f("6.9.0"), f("6.8.5"), f("7.7.3"), f("7.2.0")];
    const target = describeTarget(all, "6.8.0", nearestTarget(all, "6.8.0"));
    expect(target).toMatchObject({ version: "7.7.3", major: true, noFixIn: null, partial: { version: "6.9.1", clears: 3, of: 5 } });
    // 2.4.0 before 2.4.1 is the same kind of step: not worth a sentence.
    expect(describeTarget([f("2.4.1"), f("2.4.0")], "2.3.0", "2.4.1").partial).toBeNull();
  });

  it("says how many stay open: 1.8.1 fixes 1 of 8", () => {
    const eight = [finding({ fixState: "fixed", fixVersions: ["1.8.1"], componentId: 1, version: "1.8.0", vulnerabilityId: "CVE-2099-1" }),
      ...[2, 3, 4, 5, 6, 7, 8].map((i) => finding({ componentId: 1, version: "1.8.0", vulnerabilityId: `CVE-2099-${i}`, fixAnswer: i === 2 ? "other-package" : null }))];
    const upgrade = (rows: ReturnType<typeof rowsOf>) => rows.rows.find((r) => r.step.kind === "upgrade")!;
    const row = upgrade(rowsOf(eight));
    expect([row.target.version, row.target.staysOpen]).toEqual(["1.8.1", 7]);
    expect(row.step.text).toBe("To 1.8.1 or later. 7 more have no fix in this package and stay open.");
    // Asked about 1.8.1, the scanners still report five of them.
    const [group] = groupPackages(eight, null, TODAY);
    const ask = (g: typeof group) => upgrade(buildRows([g!], new Map([[g!.key, "1.8.1"]]), "all", new Map([[g!.key, new Set([4, 5, 6, 7, 8].map((i) => `CVE-2099-${i}`))]]))).target.staysOpen;
    // Not reporting a finding is no proof: it is gone when 1.8.1 is known to be outside its ranges too.
    expect(ask(group)).toBe(7);
    const until = (fixed: string) => ({ own: [{ from: null, last: "1.8.0" }], owner: [{ from: null, fixed }] });
    const known = (id: string) => (id === "CVE-2099-2" ? until("1.8.1") : id === "CVE-2099-3" ? until("1.8.2") : null);
    expect(ask({ ...group!, findings: group!.findings.map((x) => ({ ...x, fixRanges: known(x.vulnerabilityId) })) })).toBe(6);
    // An accepted risk is not open, and nothing is said when nothing is left.
    expect(upgrade(rowsOf(eight.map((x, i) => ({ ...x, accepted: i > 1 })))).target.staysOpen).toBe(1);
    expect(upgrade(rowsOf(eight.slice(0, 1))).target).not.toHaveProperty("staysOpen");
    expect([staysOpenShort(1), staysOpenShort(7), staysOpenShort(0), staysOpenText(1)]).toEqual(["1 stays open", "7 stay open", null, "1 more has no fix in this package and stays open."]);
  });

  it("a rebuild says it too", () => {
    const list = [{ fixState: "fixed" as const, fixVersions: ["1.0-2"] }, { fixState: "not-fixed" as const }].map((x, i) => ({ ...deb("libdemo", "1.0-1", "ubuntu-24.04", null, x), componentId: 1, vulnerabilityId: `CVE-2099-${i}` }));
    const { target, step } = rowsOf(list).rows.find((r) => r.step.kind === "rebuild")!;
    expect(target.staysOpen).toBe(1);
    expect(step.text).toContain("1 more has no fix in this package and stays open.");
  });

  it.each(["possible", "other-package"] as const)("a KEV keeps limiting access with the answer %s", (fixAnswer) => {
    const row = one({ fixState: "not-fixed", knownExploited: true, fixAnswer });
    expect([row.step.kind, row.step.group, row.target.version]).toEqual(["limit-access", "decision", null]);
  });

  it("counts it for the row, and for each package the row covers", () => {
    const of = (componentId: number, name: string) => [
      { ...deb(name, "1.0-1", "ubuntu-24.04", "demo", { fixState: "fixed", fixVersions: ["1.0-2"] }), componentId, vulnerabilityId: "CVE-2099-1" },
      { ...deb(name, "1.0-1", "ubuntu-24.04", "demo", { fixState: "not-fixed" }), componentId, vulnerabilityId: "CVE-2099-2" },
    ];
    const { rows, staysOpen } = rowsOf([...of(1, "libdemo"), ...of(2, "libdemo-bin")]);
    expect(rows.find((r) => r.step.kind === "rebuild")!.target.staysOpen).toBe(2);
    expect([...staysOpen]).toEqual([[1, 1], [2, 1]]);
  });

  it("names a smaller step that clears every critical, high and KEV one", () => {
    const all = [{ ...f("4.2.9"), bad: true }, { ...f("4.2.5"), bad: true }, { ...f("5.0.1"), bad: false }];
    expect(smallerStep(all, "4.2.1", "5.0.1", (x) => x.bad)).toEqual({ from: "4.2.1", version: "4.2.9", clears: 2, of: 3 });
    // Within one major version too: 2.17.0 is a much smaller step than 2.25.4.
    expect(smallerStep([{ ...f("2.17.0"), bad: true }, { ...f("2.25.4"), bad: false }], "2.14.1", "2.25.4", (x) => x.bad)).toEqual({ from: "2.14.1", version: "2.17.0", clears: 1, of: 2 });
    // Not when a high one needs the big step as well, nor when only the last number differs.
    expect(smallerStep([...all, { ...f("5.0.0"), bad: true }], "4.2.1", "5.0.1", (x) => x.bad)).toBeNull();
    expect(smallerStep([{ ...f("4.2.5"), bad: true }, { ...f("4.2.9"), bad: false }], "4.2.1", "4.2.9", (x) => x.bad)).toBeNull();
    expect(smallerStepsText([{ from: "4.2.1", version: "4.2.9", clears: 2, of: 3 }])).toBe("Smaller step: 4.2.9 clears 2 of 3, with every critical, high and KEV one that has a fix.");
  });

  it("below 1.0", () => {
    expect(describeTarget([f("0.30.0")], "0.21.1", "0.30.0")).toMatchObject({ major: false, belowOne: true });
    expect(describeTarget([f("0.21.2")], "0.21.1", "0.21.2")).toMatchObject({ major: false, belowOne: false });
    expect(one({ version: "0.21.1", fixState: "fixed", fixVersions: ["0.30.0"] }).step.text).toBe("To 0.30.0 or later. Versions below 1.0 can break things in any update. Test it.");
  });

  it("two installed versions are two rows, each with its own nearest fix", () => {
    const { rows } = rowsOf(["5.7.1", "7.5.1"].map((version) => finding({ name: "semver", version, fixState: "fixed", fixVersions: ["5.7.2", "7.5.2"] })));
    expect(rows.map((r) => [r.version, r.target.version, r.target.major])).toEqual([["5.7.1", "5.7.2", false], ["7.5.1", "7.5.2", false]]);
  });

  it("takes the scanner's checked version, and never one older than installed", () => {
    const findings = [finding({ name: "x", version: "1.0.0", fixState: "fixed", fixVersions: ["1.0.5"] })];
    expect(rowsOf(findings, null, new Map([["app|npm|x|1.0.0", "2.0.1"]])).rows[0]).toMatchObject({ target: { version: "2.0.1", major: true, noFixIn: null } });
    expect(one({ version: "3.0.0", fixState: "fixed", fixVersions: ["2.0.0"] })).toMatchObject({ target: { version: null }, step: { fixedIn: "Version not named", group: "fixable" } });
  });
});

describe("rows", () => {
  it("one source package with different answers is several rows", () => {
    const { rows } = rowsOf([
      deb("libssl3", "3.0.1-1", "debian-12", "openssl", { vulnerabilityId: "CVE-1", fixState: "fixed", fixVersions: ["3.0.1-2"] }),
      deb("openssl", "3.0.1-1", "debian-12", null, { vulnerabilityId: "CVE-2" }),
      deb("openssl", "3.0.1-1+b1", "debian-12", "openssl@3.0.1-1", { vulnerabilityId: "CVE-3", fixState: "unknown" }),
    ]);
    expect(rows.map((r) => [r.name, r.step.kind])).toEqual([["openssl", "rebuild"], ["openssl", "check-advisory"], ["openssl", "wait"]]);
  });

  it("an accepted risk does not raise the version, and is left out unless asked for", () => {
    const pair = (matches: boolean) => [
      finding({ componentId: 7, vulnerabilityId: "CVE-1", fixState: "fixed", fixVersions: ["1.0.1"] }),
      finding({ componentId: 7, vulnerabilityId: "CVE-2", fixState: "fixed", fixVersions: ["9.0.0"], accepted: true, matches }),
    ];
    expect(rowsOf(pair(false)).rows[0]).toMatchObject({ findings: 1, target: { version: "1.0.1" } });
    expect(rowsOf(pair(true)).rows[0]).toMatchObject({ findings: 2, accepted: 1, target: { version: "1.0.1" } });
  });

  it("a filter hides findings, but the version still clears everything", () => {
    const { rows } = rowsOf([
      finding({ componentId: 8, vulnerabilityId: "CVE-1", severity: "high", fixState: "fixed", fixVersions: ["1.0.1"] }),
      finding({ componentId: 8, vulnerabilityId: "CVE-2", severity: "low", fixState: "fixed", fixVersions: ["1.4.0"], matches: false }),
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ findings: 1, target: { version: "1.4.0" } });
  });

  it("the numbers of the filters are the findings their rows hold", () => {
    const all = example();
    const { shows, steps } = rowsOf(all);
    for (const show of ["all", "fixable", "major", "decision", "waiting"] as const) {
      const { rows } = rowsOf(all, null, new Map(), show);
      expect(rows.reduce((n, r) => n + r.findings, 0)).toBe(shows.app[show] + shows.os[show]);
    }
    expect(shows.os.all).toBe(shows.os.fixable + shows.os.decision + shows.os.waiting);
    expect(all.every((f) => steps.has(findingKey(f.componentId, f.vulnerabilityId)))).toBe(true);
  });

  it("KEV first, then severity, then what can be fixed now, then the name", () => {
    const { rows } = rowsOf([
      finding({ name: "b-high-waits", severity: "high" }),
      finding({ name: "z-high-fixed", severity: "high", fixState: "fixed", fixVersions: ["1.1.0"] }),
      finding({ name: "a-critical", severity: "critical" }),
      finding({ name: "c-low-kev", severity: "low", knownExploited: true }),
    ]);
    expect(rows.map((r) => r.name)).toEqual(["c-low-kev", "a-critical", "z-high-fixed", "b-high-waits"]);
  });
});

it("a version of another major line in the description is only a mention", () => {
  expect(otherLineFromText("Users should upgrade to version 8.0.0 or later.", "6.8.0")).toBe("8.0.0");
  expect(otherLineFromText("Users should upgrade to version 6.9.0.", "6.8.0")).toBeNull();
  expect(otherLineFromText("Users should upgrade to version 5.0.0.", "6.8.0")).toBeNull();
});

describe("scanners that differ", () => {
  const differ = (a: string[], b: string[], fixState: FixState = "fixed") =>
    scannersDiffer({ fixState, version: "3.2.0", sources: [{ scanner: "grype", fixState, fixVersions: a }, { scanner: "trivy", fixState, fixVersions: b }] });

  it("only counts the nearest fix, not the fixes of other release lines", () => {
    expect(differ(["3.2.20"], ["3.2.20", "4.1.10"])).toBe(false);
    expect(differ(["3.2.20"], ["2.9.9", "3.2.20"])).toBe(false);
    expect(differ(["3.2.20"], ["3.2.21", "4.1.10"])).toBe(true);
  });

  it("says nothing where one scanner names no version, or nothing is fixed", () => {
    expect(differ(["3.2.20"], [])).toBe(false);
    expect(differ(["3.2.20"], ["3.2.21"], "wont-fix")).toBe(false);
    expect(one({ fixState: "fixed", fixVersions: ["1.0.1"] }).scannersDiffer).toBe(false);
  });
});

describe("packages with the same name", () => {
  const maven = (group: string, fix: string) =>
    finding({ name: "core", version: "1.0", ecosystem: "maven", purl: `pkg:maven/${group}/core@1.0`, fixState: "fixed", fixVersions: [fix] });
  const two = [maven("org.first", "1.1"), maven("org.second", "3.0")];

  it("are two rows when their Maven groups differ, each with its own fix", () => {
    expect(rowsOf(two).rows.map((r) => [r.mavenGroup, r.target.version]).sort()).toEqual([["org.first", "1.1"], ["org.second", "3.0"]]);
    expect(rowsOf([maven("org.first", "1.1"), maven("org.first", "1.2")]).rows).toHaveLength(1);
  });

  it("are two recommendations as well", () => {
    const plans = planPackages(two.map((f) => ({ ...f, origin: "app" as const })), packageIdentity);
    expect(plans.map((p) => p.minimumVersion).sort()).toEqual(["1.1", "3.0"]);
    expect(packageIdentity({ ecosystem: "npm", name: "Lodash", purl: "pkg:npm/lodash@4.17.20" })).toBe("npm:lodash");
  });

  it("keep system packages of one source together", () => {
    const apk = (name: string) => finding({ name, version: "1.36.1-r0", ecosystem: "apk", side: "os", purl: `pkg:apk/alpine/${name}@1.36.1-r0?distro=alpine-3.18.2${name === "busybox" ? "" : "&upstream=busybox"}`, fixState: "fixed", fixVersions: ["1.36.1-r7"] });
    const [row, ...rest] = rowsOf([apk("busybox"), apk("ssl_client")]).rows;
    expect(rest).toEqual([]);
    expect(row!.packages).toEqual(["busybox", "ssl_client"]);
  });
});
