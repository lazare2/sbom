import type { ReactElement } from "react";
import { MemoryRouter } from "react-router";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { EMPTY_SEVERITY_COUNTS, NO_TARGET, SOURCE_NOT_CHECKED, sourceKnown, sourceStates, type PackageRow, type PackageRowsReport } from "@sbom/shared";
import { coversText, PackageRowsTable, showOptions, SourceBadge } from "./PackageRows.tsx";

const none = { all: 0, fixable: 0, major: 0, decision: 0, waiting: 0 };
const section = (side: "app" | "os") => ({ side, findings: 0, counts: EMPTY_SEVERITY_COUNTS, rows: { items: [], page: 1, pageSize: 50, total: 0, totalPages: 0 } });
const report: PackageRowsReport = { distribution: null, shows: { app: none, os: none }, sections: [section("app"), section("os")], checking: false };
const text = (el: ReactElement) => renderToStaticMarkup(el).replace(/<[^>]*>/g, "|").replace(/\|+/g, "|");
const skip = () => undefined;
const runtimeImageOf = (shown: string) => shown.split("|Runtime image|")[1];

const table = (state: (typeof sourceStates)[number], filtered = false) => (
  <PackageRowsTable
    report={report} isLoading={false} isFetching={false} error={null} onRetry={skip} path="" params={{}} filtered={filtered}
    source={{ ...SOURCE_NOT_CHECKED, state }} projectId={undefined} canAccept={false} onPage={skip} onOpenFinding={skip}
  />
);

describe("an empty table", () => {
  it.each(sourceStates)("does not look like a clean project when the source is not known: %s", (state) => {
    const shown = text(table(state));
    const line = text(<SourceBadge status={{ ...SOURCE_NOT_CHECKED, state }} />);
    expect(runtimeImageOf(shown)).not.toContain("Source not checked");
    const [application, runtimeImage] = shown.split("|Runtime image|") as [string, string];
    expect(runtimeImage).toContain("No known vulnerabilities.");
    if (sourceKnown(state)) {
      expect(application).toContain("No known vulnerabilities.");
      expect(line).toBe("");
    } else {
      expect(application).toContain("this is not the whole answer");
      expect(application).not.toContain("No known vulnerabilities.");
      expect(line).toContain("are missing here");
      expect(application).toContain("Source not checked");
    }
  });

  it("says so when a filter leaves nothing", () => {
    expect(text(table("read", true))).not.toContain("No known vulnerabilities.");
  });
});

describe("the numbers of the filters", () => {
  const shows = { app: { ...none, all: 5, fixable: 5 }, os: { ...none, all: 33, waiting: 10 } };

  it("name both sides and are never one sum", () => {
    const options = showOptions(shows, "all", "all");
    expect(options.find((o) => o.value === "all")).toEqual({ value: "all", label: "Show all", hint: "Application 5 · Runtime image 33" });
    expect(JSON.stringify(options)).not.toMatch(/5 \+ 33|38/);
  });

  it("are one number when one side is shown", () => {
    expect(showOptions(shows, "os", "all")[0]!.hint).toBe("Runtime image 33");
  });

  it("are left out while they are not known", () => {
    expect(showOptions(undefined, "all", "all")[0]).toEqual({ value: "all", label: "Show all" });
  });
});

describe("a row", () => {
  const row: PackageRow = {
    key: "k", side: "app", name: "demo-lib", version: "1.0.0", ecosystem: "npm", mavenGroup: null, packages: ["demo-lib"], packageCount: 1, vulnerabilities: 4, findings: 4,
    accepted: 0, counts: { ...EMPTY_SEVERITY_COUNTS, critical: 1, high: 3 }, highestSeverity: "critical", knownExploited: 1,
    target: { ...NO_TARGET, version: "2.1.0", major: true }, scannersDiffer: false, fromSource: false,
    step: { kind: "upgrade", group: "fixable", title: "Upgrade the package", text: "Check for breaking changes and test.", help: null, fixedIn: null },
  };
  const shown = (patch: Partial<PackageRow>) =>
    text(
      <MemoryRouter>
        <PackageRowsTable
          report={{ ...report, sections: [{ ...section("app"), findings: 4, counts: row.counts, rows: { items: [{ ...row, ...patch }], page: 1, pageSize: 25, total: 1, totalPages: 1 } }] }}
          isLoading={false} isFetching={false} error={null} onRetry={skip} path="" params={{}} filtered={false}
          source={null} projectId={undefined} canAccept={false} onPage={skip} onOpenFinding={skip}
        />
      </MemoryRouter>,
    );

  it("says how bad, which package, how many and the fix, and leaves the sentence for the details", () => {
    const line = shown({});
    for (const part of ["Critical", "KEV", "demo-lib", "1.0.0", "4", "2.1.0", "Major upgrade"]) expect(line).toContain(part);
    expect(line).not.toContain("breaking changes");
    expect(line).not.toMatch(/Grype|Trivy|scanners differ/);
  });

  it("names every package it covers", () => {
    const several = { ...row, name: "demo-box", packages: ["demo-box", "demo-box-sh", "demo_client"], packageCount: 3 };
    expect(coversText(several)).toBe("Covers demo-box, demo-box-sh and demo_client, all built from demo-box. A rebuild updates all of them. By hand, update each one.");
    expect(coversText({ ...several, packages: ["a", "b"], packageCount: 2, step: { ...row.step, group: "waiting" } })).toBe("Covers a and b, both built from demo-box.");
    const many = Array.from({ length: 20 }, (_, i) => `p${i}`);
    expect(coversText({ ...several, packages: many, packageCount: 20 })).toContain("p11 and 8 more, all");
  });

  it("shows a name with HTML as text, and how many findings stay open", () => {
    const strange = "=1+1<img src=x onerror=alert(1)>";
    const line = shown({ name: strange, packages: [strange], target: { ...row.target, staysOpen: 7 } });
    expect(line).toContain("=1+1&lt;img src=x onerror=alert(1)&gt;");
    expect(line).toContain("7 stay open");
  });

  it("says when the scanners differ, and why there is no version", () => {
    expect(shown({ scannersDiffer: true })).toContain("scanners differ");
    const none = shown({ target: NO_TARGET, step: { ...row.step, kind: "wait", group: "waiting", fixedIn: "No fix yet" } });
    expect(none).toContain("No fix yet");
    expect(none).not.toContain("Fixed in");
  });
});
