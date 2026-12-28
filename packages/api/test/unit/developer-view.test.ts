import { describe, expect, it, vi } from "vitest";
import { DEFAULT_TARGET_DATES, findingUrgency, PROJECT_STATUS_RANK, projectStatus, projectStatuses, targetFor, type ProjectInstanceSummary, type ProjectUrgencyCounts } from "@sbom/shared";
import {
  buildActionPlan,
  changeSize,
  dueOf,
  upgradeLine,
  urgencyCounts,
  type PlanFinding,
} from "../../src/modules/vulnerabilities/action-plan.js";

// The first test pays for loading everything: slow on a busy computer.
vi.setConfig({ testTimeout: 60_000 });

/** Step 4: the developer view's rules - urgency, status, and one line per thing to do. */

const REMOTE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H";

let id = 0;
function finding(over: Partial<PlanFinding>): PlanFinding {
  id += 1;
  return {
    componentId: 1,
    name: "lodash",
    version: "4.17.15",
    ecosystem: "npm",
    purl: "pkg:npm/lodash@4.17.15",
    origin: "app",
    vulnerabilityId: `CVE-2026-${id}`,
    severity: "high",
    knownExploited: false,
    fixState: "fixed",
    fixVersions: ["4.17.21"],
    cvssVector: LOCAL,
    paths: ["package-lock.json"],
    pulledInBy: [],
    startedAt: "2026-10-01T00:00:00.000Z",
    ...over,
  };
}

describe("urgency of one vulnerability", () => {
  it.each([
    [{ fixable: true, usedInAttacks: true, severity: "low", remote: false }, "now"],
    [{ fixable: true, usedInAttacks: false, severity: "critical", remote: true }, "now"],
    [{ fixable: true, usedInAttacks: false, severity: "critical", remote: false }, "soon"],
    [{ fixable: true, usedInAttacks: false, severity: "high", remote: true }, "soon"],
    [{ fixable: true, usedInAttacks: false, severity: "medium", remote: true }, "later"],
    [{ fixable: false, usedInAttacks: true, severity: "critical", remote: true }, "none"],
  ] as const)("%o is %s", (input, expected) => {
    expect(findingUrgency(input)).toBe(expected);
  });
});

describe("project status", () => {
  const counts = (over: Partial<ProjectUrgencyCounts>): ProjectUrgencyCounts => ({
    total: 0, now: 0, nowUsedInAttacks: 0, soon: 0, later: 0, none: 0, noneSerious: 0, late: 0, newSinceVisit: 0, ...over,
  });
  const base = { hasBuild: true, stale: false, daysSinceBuild: 3, scanningOff: false };

  it("fix now names what makes it urgent", () => {
    expect(projectStatus({ ...base, counts: counts({ total: 5, now: 3, nowUsedInAttacks: 1 }) })).toEqual({
      status: "fix-now",
      reason: "1 KEV vulnerability and 2 critical that can be attacked remotely, with a fix available.",
    });
  });

  it("fix soon for critical or high with a fix", () => {
    expect(projectStatus({ ...base, counts: counts({ total: 4, soon: 4 }) }).status).toBe("fix-soon");
  });

  it("an urgent fix outranks an old build, and the reason says both", () => {
    const r = projectStatus({ ...base, stale: true, daysSinceBuild: 45, counts: counts({ total: 1, now: 1 }) });
    expect(r.status).toBe("fix-now");
    expect(r.reason).toContain("No recent build: last build 45 days ago.");
  });

  it("no recent build when nothing urgent and the build is old, or there is none", () => {
    expect(projectStatus({ ...base, stale: true, daysSinceBuild: 45, counts: counts({ total: 2, later: 2 }) }))
      .toEqual({ status: "no-recent-build", reason: "No recent build: last build 45 days ago (2 lower-severity fixes available)." });
    expect(projectStatus({ ...base, hasBuild: false, daysSinceBuild: null, counts: counts({}) }).status).toBe("no-recent-build");
  });

  it("nothing to do still mentions what is waiting on a fix", () => {
    expect(projectStatus({ ...base, counts: counts({ total: 3, none: 3, noneSerious: 1 }) })).toEqual({
      status: "nothing-to-do",
      reason: "No critical or high vulnerability with a fix (1 critical or high without a fix yet).",
    });
    expect(projectStatus({ ...base, counts: counts({}) }).reason).toBe("No known vulnerabilities.");
  });

  it("says so when scanning is off rather than claiming the project is clean", () => {
    expect(projectStatus({ ...base, scanningOff: true, counts: counts({}) }).reason).toContain("switched off");
  });
});

describe("project status without a fix", () => {
  const counts = (over: Partial<ProjectUrgencyCounts>): ProjectUrgencyCounts => ({
    total: 0, now: 0, nowUsedInAttacks: 0, soon: 0, later: 0, none: 0, noneSerious: 0, late: 0, newSinceVisit: 0, ...over,
  });
  const base = { hasBuild: true, stale: false, daysSinceBuild: 3, scanningOff: false };

  it("a KEV without a known fix comes after Fix now and before Fix soon", () => {
    const kev = { none: 1, noneSerious: 1, decision: 1, kevWithoutFix: 1 };
    expect(projectStatus({ ...base, counts: counts({ total: 1, ...kev }) })).toEqual({
      status: "kev-without-fix",
      reason: "1 KEV vulnerability without a known fix: limit access, replace the package, or accept the risk.",
    });
    const both = projectStatus({ ...base, counts: counts({ total: 3, soon: 2, ...kev }) });
    expect(both.status).toBe("kev-without-fix");
    expect(both.reason).toContain("Also 2 critical or high with a fix available.");
    expect(projectStatus({ ...base, counts: counts({ total: 2, now: 1, ...kev }) }).status).toBe("fix-now");
    expect([...projectStatuses].sort((a, b) => PROJECT_STATUS_RANK[a] - PROJECT_STATUS_RANK[b])).toEqual([...projectStatuses]);
  });

  it("nothing to do says how many need a decision", () => {
    expect(projectStatus({ ...base, counts: counts({ total: 5, none: 5, noneSerious: 3, decision: 4, waitingSerious: 1 }) })).toEqual({
      status: "nothing-to-do",
      reason: "No critical or high vulnerability with a fix (4 vulnerabilities need a decision; 1 critical or high without a fix yet).",
    });
  });
});

describe("the action plan", () => {
  it("parts what has no fix: KEV, needs a decision, waiting", () => {
    const rows = [
      finding({ name: "gate", fixState: "not-fixed", fixVersions: [], knownExploited: true }),
      finding({ name: "acl", ecosystem: "deb", origin: "os", fixState: "wont-fix", fixVersions: [] }),
      finding({ name: "acl", ecosystem: "deb", origin: "os", fixState: "wont-fix", fixVersions: [], knownExploited: true }),
      finding({ name: "slow", fixState: "not-fixed", fixVersions: [] }),
      finding({ name: "quiet", fixState: "unknown", fixVersions: [] }),
      finding({ name: "lodash", knownExploited: true }),
      finding({ name: "other" }),
    ];
    const plan = buildActionPlan(rows, { osPretty: null, imageRef: null }).sort((a, b) => a.priority - b.priority);
    expect(plan.map((i) => [i.kind, Object.values(i.counts).reduce((a, n) => a + n, 0)])).toEqual([
      ["upgrade", 1], ["kev-no-fix", 2], ["upgrade", 1], ["decision", 1], ["no-fix", 2],
    ]);
    // No date is promised for what has no fix.
    expect(plan.filter((i) => i.urgency === "none").every((i) => i.dueAt === undefined && i.clears === 0)).toBe(true);
    expect(urgencyCounts(rows)).toMatchObject({ none: 5, decision: 3, kevWithoutFix: 2, waitingSerious: 2 });
  });

  it("keeps a package in the image's own npm apart from the application's", () => {
    const plan = buildActionPlan([finding({ name: "tar", tool: "npm" }), finding({ name: "tar" })], { osPretty: null, imageRef: null });
    expect(plan.map((i) => i.key).sort()).toEqual(["image-tool:npm", "upgrade:npm:tar"]);
    expect(plan.find((i) => i.key === "image-tool:npm")!.title).toBe("Rebuild on the newest image, or remove npm from the final image");
  });

  const findings: PlanFinding[] = [
    // lodash: three advisories, one upgrade.
    finding({ fixVersions: ["4.17.19"] }),
    finding({ fixVersions: ["4.17.21"], severity: "critical", cvssVector: REMOTE }),
    finding({ fixVersions: ["4.17.20"], severity: "medium" }),
    // jackson: one advisory, transitive.
    finding({
      name: "jackson-databind", version: "2.17.3", ecosystem: "maven",
      purl: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.3",
      fixVersions: ["2.18.0"], pulledInBy: ["spring-boot-starter-web"],
    }),
    // base image: openssl and zlib, used in real attacks once - one rebuild.
    finding({ name: "openssl", version: "3.0.13-1", ecosystem: "deb", origin: "os", fixVersions: ["3.0.15-1"], knownExploited: true }),
    finding({ name: "openssl", version: "3.0.13-1", ecosystem: "deb", origin: "os", fixVersions: ["3.0.15-1"] }),
    finding({ name: "zlib1g", version: "1.2.13", ecosystem: "deb", origin: "os", fixVersions: ["1.2.13.dfsg-1"] }),
    // no fix yet
    finding({ name: "glibc", ecosystem: "deb", origin: "os", fixState: "not-fixed", fixVersions: [], severity: "critical" }),
    finding({ name: "lodash", fixState: "not-fixed", fixVersions: [], severity: "low" }),
  ];
  const plan = buildActionPlan(findings, { osPretty: "Debian GNU/Linux 12 (bookworm)", imageRef: "registry/payments:1.4" });

  it("is one line per thing to do, not per vulnerability", () => {
    expect(plan.map((i) => i.key).sort()).toEqual(["base-image", "no-fix", "upgrade:maven:com.fasterxml.jackson.core/jackson-databind", "upgrade:npm:lodash"]);
  });

  it("puts every vulnerability in exactly one line, so it adds up to the list", () => {
    const fixLines = plan.filter((i) => i.kind !== "no-fix").reduce((n, i) => n + i.clears, 0);
    const noFix = plan.find((i) => i.kind === "no-fix")!;
    const waiting = Object.values(noFix.counts).reduce((n, x) => n + x, 0);
    expect(fixLines + waiting).toBe(findings.length);
    const counts = urgencyCounts(findings);
    expect(counts.total).toBe(findings.length);
    expect(counts.none).toBe(waiting);
  });

  it("upgrades a package once, to the version that clears all its advisories", () => {
    const lodash = plan.find((i) => i.key === "upgrade:npm:lodash")!;
    expect(lodash.title).toBe("Require lodash 4.17.21 in the application (now 4.17.15)");
    expect(lodash.clears).toBe(3);
    expect(lodash.urgency).toBe("now"); // critical and remote
    expect(lodash.size).toBe("patch");
    expect(lodash.copyLine).toBe("npm install lodash@4.17.21");
    expect(lodash.where).toBe("Found at package-lock.json. Change the version in the application's dependency file, not in the running container.");
  });

  it("says which direct dependency brings a transitive one in", () => {
    const jackson = plan.find((i) => i.key === "upgrade:maven:com.fasterxml.jackson.core/jackson-databind")!;
    expect(jackson.where).toContain("Brought in by spring-boot-starter-web");
    expect(jackson.size).toBe("minor");
    expect(jackson.copyLine).toContain("<artifactId>jackson-databind</artifactId><version>2.18.0</version>");
  });

  it("treats the base image as one rebuild", () => {
    const base = plan.find((i) => i.key === "base-image")!;
    expect(base.clears).toBe(3);
    expect(base.title).toBe("Move to a newer release of the runtime image (Debian GNU/Linux 12 (bookworm))");
    expect(base.urgency).toBe("now"); // used in real attacks
    expect(base.where).toContain("registry/payments:1.4");
    // Only distribution packages here: no program version to name.
    expect(base.reason).not.toContain("or newer");
  });

  it("names the version a compiled-in program must reach in the new image", () => {
    // PHP compiled into php:8.3-apache, as Grype reports it by CPE: fixes on every PHP line.
    const php = (fixVersions: string[], name = "php-cli") =>
      finding({ name, version: "8.3.35", ecosystem: "generic", purl: `pkg:generic/${name}@8.3.35`, origin: "os", fixVersions });
    const rows = [
      php(["8.3.37", "8.4.28", "8.5.13"]),
      php(["8.3.36", "8.4.27"]),
      php(["8.3.37"], "libphp"),
      finding({ name: "openssl", version: "3.0.13-1", ecosystem: "deb", origin: "os", fixVersions: ["3.0.15-1"] }),
    ];
    const base = buildActionPlan(rows, { osPretty: "Debian GNU/Linux 12 (bookworm)", imageRef: null }).find((i) => i.key === "base-image")!;
    expect(base.clears).toBe(4);
    expect(base.reason).toContain("The new image must have PHP 8.3.37 (now 8.3.35) or newer.");
  });

  it("ends with what has no fix yet, which is never urgent", () => {
    const noFix = plan.find((i) => i.kind === "no-fix")!;
    expect(noFix.urgency).toBe("none");
    expect(noFix.clears).toBe(0);
    expect(Math.max(...plan.map((i) => i.priority))).toBe(noFix.priority);
  });
});

describe("helpers", () => {
  it.each([
    ["1.2.3", "1.2.9", "patch"],
    ["1.2.3", "1.4.0", "minor"],
    ["1.2.3", "2.0.0", "major"],
    ["v1.2.3", "v1.2.4", "patch"],
    [null, "1.0.0", "unknown"],
  ] as const)("%s -> %s is %s", (from, to, size) => {
    expect(changeSize(from, to)).toBe(size);
  });

  it("writes the upgrade in each package manager's words", () => {
    expect(upgradeLine("pypi", "django", "4.2.16", null)).toBe("django>=4.2.16");
    expect(upgradeLine("golang", "golang.org/x/net", "0.33.0", null)).toBe("go get golang.org/x/net@v0.33.0");
    expect(upgradeLine("nuget", "Newtonsoft.Json", "13.0.1", null)).toBe("dotnet add package Newtonsoft.Json --version 13.0.1");
    expect(upgradeLine("unknown-eco", "x", "1", null)).toBeNull();
  });
});

describe("target dates (step 5)", () => {
  const t = DEFAULT_TARGET_DATES;

  it("start at 7, 30 and 60 days, and only with a fix", () => {
    expect(targetFor({ fixable: true, usedInAttacks: true, severity: "low" }, t)?.days).toBe(7);
    expect(targetFor({ fixable: true, usedInAttacks: false, severity: "critical" }, t)?.days).toBe(30);
    expect(targetFor({ fixable: true, usedInAttacks: false, severity: "high" }, t)?.days).toBe(60);
    expect(targetFor({ fixable: true, usedInAttacks: false, severity: "medium" }, t)).toBeNull();
    expect(targetFor({ fixable: false, usedInAttacks: true, severity: "critical" }, t)).toBeNull();
  });

  it("take the shorter rule when two apply, and say which", () => {
    expect(targetFor({ fixable: true, usedInAttacks: true, severity: "critical" }, t)).toEqual({
      days: 7,
      rule: "KEV, fix available: 7 days",
    });
  });

  it("follow a changed value", () => {
    expect(targetFor({ fixable: true, usedInAttacks: false, severity: "high" }, { ...t, highDays: 14 })?.days).toBe(14);
  });

  it("count from when the vulnerability was first seen in the project", () => {
    const due = dueOf(finding({ severity: "critical", startedAt: "2026-11-01T00:00:00.000Z" }), t)!;
    expect(due.dueAt.toISOString()).toBe("2026-12-01T00:00:00.000Z");
  });

  it("mark an action late, with its date and rule, and new since the last visit", () => {
    const rows = [
      finding({ name: "a", severity: "critical", startedAt: "2026-09-01T00:00:00.000Z" }),
      finding({ name: "b", severity: "high", startedAt: "2026-11-15T00:00:00.000Z" }),
    ];
    const timing = { targets: t, since: new Date("2026-11-10T00:00:00.000Z"), now: new Date("2026-11-17T00:00:00.000Z") };
    const plan = buildActionPlan(rows, { osPretty: null, imageRef: null }, timing);
    const a = plan.find((i) => i.packageName === "a")!;
    const b = plan.find((i) => i.packageName === "b")!;
    expect(a).toMatchObject({ late: true, dueAt: "2026-10-01T00:00:00.000Z", dueRule: "critical, fix available: 30 days" });
    expect(a.isNew).toBeUndefined();
    expect(b).toMatchObject({ late: false, isNew: true });
    const counts = urgencyCounts(rows, timing);
    expect(counts.late).toBe(1);
    expect(counts.newSinceVisit).toBe(1);
  });

  it("put the late count in the project's reason", () => {
    const counts: ProjectUrgencyCounts = {
      total: 2, now: 0, nowUsedInAttacks: 0, soon: 2, later: 0, none: 0, noneSerious: 0, late: 1, newSinceVisit: 0,
    };
    expect(projectStatus({ counts, hasBuild: true, stale: false, daysSinceBuild: 1, scanningOff: false }).reason).toBe(
      "2 critical or high vulnerabilities with a fix available. 1 is past the target date.",
    );
  });
});

describe("My teams PDF (step 6)", () => {
  const side = (critical: number, high: number) => ({ critical, high, medium: 4, low: 1 });
  const row = (name: string, checked: boolean) =>
    ({
      id: name,
      projectId: `p-${name}`,
      environment: { id: "e1", name: "Production" },
      name,
      squads: ["Payments"],
      tribes: ["Money"],
      lastScanAt: "2026-11-16T00:00:00.000Z",
      latestScanId: "s1",
      vulnerabilities: checked
        ? {
            total: 20, app: 5, os: 15, critical: 3, high: 9, medium: 8, low: 2,
            bySide: { app: side(1, 2), os: side(2, 7) },
            exploited: { app: 0, os: 1 },
            packages: { app: 12, os: 140 },
          }
        : null,
    }) as unknown as ProjectInstanceSummary;

  it("adds up each half over the checked projects, never the two halves together", async () => {
    const { teamTotals } = await import("../../src/modules/developer/teams.service.js");
    const totals = teamTotals([row("a", true), row("b", true), row("c", false)]);
    expect(totals.app).toEqual({ critical: 2, high: 4, medium: 8, low: 2 });
    expect(totals.os).toEqual({ critical: 4, high: 14, medium: 8, low: 2 });
    expect(totals.notChecked).toBe(1);
    // Nothing checked is not zero findings.
    expect(teamTotals([row("c", false)])).toEqual({ app: null, os: null, notChecked: 1 });
  });

  it("renders the squads with the page's cards, projects table, accepted risks and trend", async () => {
    const { renderTeamsPdf } = await import("../../src/modules/developer/teams-pdf.js");
    const { teamTotals } = await import("../../src/modules/developer/teams.service.js");
    const rows = [row("payments-api", true), row("payments-worker", false)];
    for (const severities of [["critical", "high"], ["critical", "high", "medium", "low"]] as const) {
      const pdf = await renderTeamsPdf({
        viewAs: "lead",
        severities: [...severities],
        generatedAt: "2026-11-17T12:00:00.000Z",
        teams: [
          {
            squadId: "s1",
            name: "Payments",
            projectRows: rows,
            totals: teamTotals(rows),
            acceptedRisks: [{ id: "r1", vulnerabilityId: "CVE-2026-1", aliases: [], instanceId: "a1", projectName: "payments-api", packageLabel: "openssl 3.0", reason: "not reached", expiresAt: "2026-11-20T00:00:00.000Z", endingSoon: true, acceptedBy: "lead@example.test", acceptedAt: "2026-11-01T00:00:00.000Z" }],
            trend: [{ weekEnding: "2026-11-17T00:00:00.000Z", critical: 2, high: 5, projectsCounted: 1 }],
          },
        ],
      });
      expect(pdf.subarray(0, 5).toString()).toBe("%PDF-");
      expect(pdf.length).toBeGreaterThan(2000);
    }
  });
});
