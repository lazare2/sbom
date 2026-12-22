import { describe, expect, it } from "vitest";
import { completeFromText, fixFromText, forInstalled } from "../../src/services/scanner/fix-versions.js";
import type { ParsedFinding } from "../../src/services/scanner/grype-output.js";

const finding = (over: Partial<ParsedFinding>) => ({ fixState: "fixed", fixVersions: [], description: null, ...over }) as ParsedFinding;
const fixes = (versions: string[], installed: string | null, purl = "pkg:maven/a/b") => {
  const f = forInstalled(finding({ fixVersions: versions }), installed, purl);
  return [f.fixState, ...f.fixVersions];
};

describe("fixes for the installed version", () => {
  it("never offers an older release line", () => {
    expect(fixes(["9.0.125", "10.1.63", "11.0.30"], "11.0.29")).toEqual(["fixed", "11.0.30"]);
    expect(fixes(["9.0.125", "10.1.63", "11.0.30"], "10.1.62")).toEqual(["fixed", "10.1.63", "11.0.30"]);
  });
  it("reads Xray's brackets", () => expect(fixes(["[9.0.125]", "[11.0.30]"], "11.0.29")).toEqual(["fixed", "11.0.30"]));
  it("says no fix when only older lines were fixed", () => expect(fixes(["9.0.125"], "11.0.29")).toEqual(["not-fixed"]));
  it("keeps everything when the installed version is unknown", () => expect(fixes(["2.0", "1.0"], null)).toEqual(["fixed", "1.0", "2.0"]));
  it("leaves a distribution's own answer alone", () =>
    expect(fixes(["1.46.2-2+deb11u1"], "2.1-1.46.2-2", "pkg:deb/debian/comerr-dev@2.1-1.46.2-2")).toEqual(["fixed", "1.46.2-2+deb11u1"]));
  it("does not lose a distribution fix over an epoch only one side states", () => {
    expect(fixes(["3.0.7-25.el9"], "1:3.0.7-24.el9")).toEqual(["fixed", "3.0.7-25.el9"]);
    expect(fixes(["1:3.0.7-25.el9"], "1:3.0.7-24.el9")).toEqual(["fixed", "1:3.0.7-25.el9"]);
  });
});

describe("a fix named only in the description", () => {
  const text = (list: string) => `This issue affects Apache Tomcat: from 11.0.0-M1 through 11.0.29, from 9.0.0.M1 through 9.0.124.\n\nUsers are recommended to ${list}`;
  it.each([
    ["upgrade to version 11.0.30, 10.1.63 or 9.0.125, which fix the issue."],
    ["upgrade to version 11.0.30. 10.1.63, 9.0.125, which fix the issue."],
    ["upgrade to version 11.0.30, 10.1.63, 90.125, which fixes the issue."],
    ["switch to TLS 1.2 and TLS-PSK or upgrade to version 11.0.30, 10.1.63 or 9.0.125 (when released), which fix the issue."],
  ])("reads: %s", (s) => expect(fixFromText(text(s), "11.0.29")).toBe("11.0.30"));
  it("picks the installed line", () => expect(fixFromText(text("upgrade to version 11.0.30, 10.1.63 or 9.0.125."), "9.0.124")).toBe("9.0.125"));
  it("takes no affected version, other major, older version or paid release for a fix", () => {
    expect(fixFromText("Affects 11.0.0 through 11.0.29.", "11.0.29")).toBeNull();
    expect(fixFromText("Upgrade to version 12.0.1.", "11.0.29")).toBeNull();
    expect(fixFromText("Upgrade to version 11.0.20.", "11.0.29")).toBeNull();
    expect(fixFromText("Upgrade to 6.2.20 (Enterprise Support only).", "6.2.19")).toBeNull();
  });
  it("only fills a gap, and never for operating system packages", () => {
    const description = text("upgrade to version 11.0.30.");
    const go = (over: Partial<ParsedFinding>, purl = "pkg:maven/a/b@11.0.29") => completeFromText(finding({ description, ...over }), "11.0.29", purl).fixVersions;
    expect(go({ fixState: "unknown" })).toEqual(["11.0.30"]);
    expect(go({ fixVersions: ["11.0.31"] })).toEqual(["11.0.31"]);
    expect(go({ fixState: "wont-fix" })).toEqual([]);
    expect(go({ fixState: "unknown" }, "pkg:deb/debian/tomcat11@11.0.29")).toEqual([]);
  });
});
