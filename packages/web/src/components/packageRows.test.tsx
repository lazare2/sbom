import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SOURCE_NOT_CHECKED, sourceKnown, sourceStates, type PackageRowsReport } from "@sbom/shared";
import { PackageRowsTable, ShowFilters, SourceStateLine } from "./PackageRows.tsx";

const none = { all: 0, fixable: 0, major: 0, decision: 0, waiting: 0 };
const section = (side: "app" | "os") => ({ side, findings: 0, rows: { items: [], page: 1, pageSize: 50, total: 0, totalPages: 0 } });
const report: PackageRowsReport = { distribution: null, shows: { app: none, os: none }, sections: [section("app"), section("os")], checking: false };
const text = (el: ReactElement) => renderToStaticMarkup(el).replace(/<[^>]*>/g, "|").replace(/\|+/g, "|");
const skip = () => undefined;

const table = (state: (typeof sourceStates)[number], filtered = false) => (
  <PackageRowsTable
    report={report} isLoading={false} isFetching={false} error={null} onRetry={skip} path="" params={{}} filtered={filtered}
    source={{ ...SOURCE_NOT_CHECKED, state }} projectId={undefined} canAccept={false} onPage={skip} onOpenFinding={skip}
  />
);

describe("an empty table", () => {
  it.each(sourceStates)("does not look like a clean project when the source is not known: %s", (state) => {
    const shown = text(table(state));
    const line = text(<SourceStateLine status={{ ...SOURCE_NOT_CHECKED, state }} />);
    const [application, runtimeImage] = shown.split("|Runtime image|") as [string, string];
    expect(runtimeImage).toContain("No known vulnerabilities.");
    if (sourceKnown(state)) {
      expect(application).toContain("No known vulnerabilities.");
      expect(line).toBe("");
    } else {
      expect(application).toContain("this is not the whole answer");
      expect(application).not.toContain("No known vulnerabilities.");
      expect(line).toContain("are missing here");
    }
  });

  it("says so when a filter leaves nothing", () => {
    expect(text(table("read", true))).not.toContain("No known vulnerabilities.");
  });
});

describe("the numbers of the filters", () => {
  const shows = { app: { ...none, all: 5, fixable: 5 }, os: { ...none, all: 33, waiting: 10 } };

  it("name both sides and are never one sum", () => {
    const html = renderToStaticMarkup(<ShowFilters shows={shows} scope="all" value="all" onChange={skip} />);
    expect(html).toContain("Application 5 · Runtime image 33");
    expect(html).not.toMatch(/5 \+ 33|38/);
    // The short form of a narrow screen is read out in full, and explained by the tooltip.
    expect(html).toMatch(/aria-hidden="true"[^>]*>5 · 33</);
    expect(html).toMatch(/sr-only[^>]*>Application 5, Runtime image 33</);
    expect(html).toMatch(/title="[^"]*Application 5, Runtime image 33/);
  });

  it("are one number when one side is shown", () => {
    expect(text(<ShowFilters shows={shows} scope="os" value="all" onChange={skip} />)).toContain("All|33|");
  });
});
