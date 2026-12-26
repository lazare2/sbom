import { describe, expect, it } from "vitest";
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import type { ManagementReport, ReportPeriodFlow, SeverityFour } from "@sbom/shared";
import { renderManagementPdf } from "../../src/modules/reports/management-pdf.js";
import {
  isManagementReport,
  managementQueryFor,
  managementTotalsOf,
  placeholdersFor,
} from "../../src/modules/reports/report.service.js";

async function pagesOf(pdf: Buffer): Promise<string[]> {
  const doc = await getDocument({ data: new Uint8Array(pdf), useSystemFonts: false, verbosity: 0 }).promise;
  const out: string[] = [];
  for (let p = 1; p <= doc.numPages; p++) {
    const content = await (await doc.getPage(p)).getTextContent();
    out.push(content.items.map((i) => ("str" in i ? i.str : "")).join(" "));
  }
  return out;
}

const s4 = (critical: number, high: number, medium = 0, low = 0): SeverityFour => ({ critical, high, medium, low });

function flow(from: string, to: string, over: Partial<ReportPeriodFlow> = {}): ReportPeriodFlow {
  return {
    period: { from, to, kind: "month" },
    hasData: true,
    projectsAtStart: 40,
    projectsAtEnd: 42,
    start: s4(10, 50, 100, 20),
    added: s4(2, 5, 9, 1),
    fixed: s4(4, 9, 3, 0),
    fixedBreakdown: { fixed: 14, accepted: 2, withdrawn: 0 },
    newProjects: s4(1, 3, 4, 0),
    removedProjects: s4(0, 1, 0, 0),
    end: s4(9, 48, 110, 21),
    ...over,
  };
}

function report(over: Partial<ManagementReport> = {}): ManagementReport {
  const periods = [
    flow("2026-07-01", "2026-07-31", { hasData: false }),
    flow("2026-08-01", "2026-08-31"),
    flow("2026-09-01", "2026-09-30"),
    flow("2026-10-01", "2026-10-31"),
  ];
  return {
    meta: {
      generatedAt: "2026-11-03T03:00:00.000Z",
      generatedBy: null,
      environmentName: "Production",
      filter: { squad: [], tribe: [], group: [] },
      filterLabel: null,
      preset: "last_month",
      timeZone: "Asia/Tbilisi",
      vulnScanningEnabled: true,
      historyFrom: "2026-08-01",
      backfilledThrough: "2026-09-15",
      dbBuiltAt: "2026-11-02T00:00:00.000Z",
    },
    period: periods[3]!,
    periods,
    newProjects: [{ instanceId: "a1", name: "risk-api", squads: ["Fraud"] }],
    removedProjects: [{ instanceId: "a2", name: "old-statements", squads: [] }],
    exploited: { findings: 12, vulnerabilities: 2, projects: 9 },
    topProjects: [
      { instanceId: "a3", name: "signup-api", squads: ["Onboarding"], tribes: ["Customer"], critical: 5, high: 18, exploited: 2 },
    ],
    exploitedProjects: [
      { instanceId: "a3", name: "signup-api", squads: ["Onboarding"], tribes: ["Customer"], exploited: 2, vulnerabilities: ["CVE-2026-19007"] },
    ],
    topPackages: [
      { name: "openssl", ecosystem: "deb", packages: ["libssl3", "openssl"], versions: 3, critical: 2, high: 14, exploited: 0, projects: 21, fixVersions: ["3.0.15"] },
      { name: "org.acme:zip", ecosystem: "maven", packages: ["org.acme:zip"], versions: 2, critical: 1, high: 2, exploited: 0, projects: 3, fixVersions: ["1.8.1", "2.0.1"], majorUpgrade: true, staysOpen: 7,
        smallerSteps: [{ from: "1.7.0", version: "1.7.9", clears: 3, of: 5 }] },
      { name: "org.acme:mini", ecosystem: "maven", packages: ["org.acme:mini"], versions: 1, critical: 1, high: 0, exploited: 0, projects: 2, fixVersions: [], noFix: "No common version" },
    ],
    topVulnerabilities: [
      { id: "CVE-2026-21841", vulnerabilityId: "CVE-2026-21841", severity: "critical", exploited: true, packages: ["openssl"], projects: 21, fixAvailable: true },
    ],
    topSquads: [{ name: "Payments", tribes: ["Money"], projects: 6, projectsWithCriticalHigh: 5, critical: 6, high: 30 }],
    tribes: [{ name: "Money", squads: 3, projects: 15, critical: 13, high: 70 }],
    fixes: { most: [{ name: "Payments", fixed: 34, openAtStart: 105 }], fewest: [{ name: "Support", fixed: 4, openAtStart: 30 }] },
    ...over,
  };
}

describe("source packages", () => {
  it("have rows of their own, a mark and a note, only when there is something to say", async () => {
    const plain = (await pagesOf(await renderManagementPdf(report()))).join(" ");
    expect(plain).not.toMatch(/source packages|source not checked/i);
    const r = report();
    Object.assign(r.periods.at(-1)!, { newlyVisible: s4(1, 2), notChecked: s4(3, 4), sourceNotChecked: 2 });
    if (r.period !== r.periods.at(-1)) Object.assign(r.period, { newlyVisible: s4(1, 2), notChecked: s4(3, 4), sourceNotChecked: 2 });
    const marked = (await pagesOf(await renderManagementPdf(r))).join(" ");
    expect(marked).toContain("Newly visible: source packages checked");
    expect(marked).toContain("Out of sight: source not checked");
    expect(marked).toMatch(/2 projects/);
  });
});

describe("management report PDF", () => {
  it("is four pages: overview, projects, packages and CVEs, teams", async () => {
    const pages = await pagesOf(await renderManagementPdf(report()));
    expect(pages).toHaveLength(4);
    expect(pages[0]).toContain("Vulnerability report, October 2026");
    expect(pages[0]).toContain("What changed in October 2026");
    expect(pages[0]).toContain("Came with 1 new project");
    // New and removed project names are left out of the generated report since 0.7.4.
    expect(pages[0]).not.toContain("risk-api (Fraud)");
    expect(pages[1]).toContain("signup-api");
    expect(pages[2]).toContain("openssl (libssl3, openssl)");
    expect(pages[2]).toContain("CVE-2026-21841");
    // What a version leaves open, and a smaller step, are in the PDF as on the page.
    expect(pages[2]).toContain("1.8.1, 2.0.1 (Major upgrade)");
    expect(pages[2]).toContain("7 more have no fix in this package and stay open.");
    expect(pages[2]).toContain("1.7.9 clears 3 of 5");
    expect(pages[2]).toContain("No common version");
    expect(pages[3]).toContain("Payments");
    expect(pages[3]).toContain("All tribes");
    for (const [i, text] of pages.entries()) expect(text).toContain(`Page ${i + 1} of 4`);
  });

  it("says when history is rebuilt or missing, and still renders an empty report", async () => {
    const pages = await pagesOf(await renderManagementPdf(report()));
    expect(pages[0]).toContain("rebuilt from each project's builds");
    expect(pages[0]).toContain("no data");

    const empty = report({
      topProjects: [], exploitedProjects: [], topPackages: [], topVulnerabilities: [], topSquads: [], tribes: [],
      newProjects: [], removedProjects: [], fixes: { most: [], fewest: [] },
      meta: { ...report().meta, historyFrom: null, backfilledThrough: null },
    });
    const emptyPages = await pagesOf(await renderManagementPdf(empty));
    expect(emptyPages).toHaveLength(4);
    expect(emptyPages[0]).toContain("No history has been recorded yet");
  });
});

describe("monthly report on the management report", () => {
  it("asks for the finished month, or the month so far for an ad-hoc run", () => {
    const now = new Date("2026-11-12T08:00:00Z");
    expect(managementQueryFor("monthly", now, "Asia/Tbilisi")).toMatchObject({ period: "last_month", history: 4 });
    expect(managementQueryFor("adhoc", now, "Asia/Tbilisi")).toMatchObject({ period: "custom", from: "2026-11-01", to: "2026-11-11" });
    // On the 1st there is no month so far yet.
    expect(managementQueryFor("adhoc", new Date("2026-11-01T08:00:00Z"), "Asia/Tbilisi")).toMatchObject({ period: "last_month" });
  });

  it("files the period's figures and fills the new placeholders", () => {
    const totals = managementTotalsOf(report());
    expect(totals).toMatchObject({ projects: 42, fixed: 16, introduced: 17, openFindings: 188, openCritical: 9, openHigh: 48, exploited: 12, newProjects: 1 });
    const run = { periodLabel: "2026-10", generatedAt: "2026-11-03T03:00:00.000Z" } as never;
    const values = placeholdersFor(run, totals);
    expect(values).toMatchObject({ exploited: "12", newProjects: "1", net: "+1", attention: "n/a" });
  });

  it("tells the two stored payloads apart", () => {
    expect(isManagementReport(report())).toBe(true);
    expect(isManagementReport({ meta: {}, progress: { projects: [] } } as never)).toBe(false);
  });
});
