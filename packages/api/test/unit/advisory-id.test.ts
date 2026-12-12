import { describe, expect, it } from "vitest";
import { otherIds, shownId } from "@sbom/shared";
import { planPackages } from "../../src/modules/vulnerabilities/fix-advisor.js";

describe("the id an advisory is shown under", () => {
  it("is the CVE, with the stored id among the others", () => {
    const a = { vulnerabilityId: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"] };
    expect(shownId(a)).toBe("CVE-2021-44228");
    expect(otherIds(a)).toEqual(["GHSA-jfh8-c2jp-5v3q"]);
  });

  it("keeps an advisory's own CVE even when it lists others", () => {
    const a = { vulnerabilityId: "CVE-2026-28387", aliases: ["CVE-2026-28388"] };
    expect(shownId(a)).toBe("CVE-2026-28387");
    expect(otherIds(a)).toEqual(["CVE-2026-28388"]);
  });

  it("is its own id when no CVE is known", () => {
    expect(shownId({ vulnerabilityId: "GHSA-aaaa", aliases: [] })).toBe("GHSA-aaaa");
    expect(shownId({ vulnerabilityId: "GHSA-aaaa" })).toBe("GHSA-aaaa");
  });

  it("travels with a fix recommendation's advisories", () => {
    const [plan] = planPackages([
      {
        componentId: 1, name: "log4j-core", version: "2.14.0", ecosystem: "maven", purl: null, origin: "app",
        vulnerabilityId: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"], severity: "critical",
        knownExploited: true, fixState: "fixed", fixVersions: ["2.15.0"],
      },
    ]);
    expect(shownId(plan!.advisories[0]!)).toBe("CVE-2021-44228");
  });
});
