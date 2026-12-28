import { describe, expect, it } from "vitest";
import { compareIn, isDateBeside, isGoState, isReleaseIn, isVersionIn, sameVersion } from "../../src/services/scanner/ecosystem-versions.js";
import { advisoryRecord } from "../../src/services/scanner/advisories.js";
import { decideFix, NO_SOURCES } from "../../src/services/scanner/decide-fix.js";

/** Each list is in the registry's own order, oldest first. */
const ORDER: Record<string, string[]> = {
  npm: ["8.1.0-beta.2", "8.1.0-canary.1", "8.1.0-next.0", "8.1.0-next.1", "8.1.0-next.11", "8.1.0", "8.1.1"],
  Go: ["v0.0.0-20210220113218-6d2fbf2eea42", "v1.3.1-0.20210220113218-6d2fbf2eea42", "v1.3.1-rc.1", "v1.3.1", "v1.3.2-0.20210220113218-6d2fbf2eea42", "v2.0.0+incompatible"],
  NuGet: ["6.0.2-mauipre.1.22054.8", "6.0.2", "6.0.2.1", "6.0.10"],
  "crates.io": ["0.9.0-alpha.1", "0.9.0", "0.10.0"],
  PyPI: ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1.dev0", "1.10", "1!0.1"],
  RubyGems: ["1.0.0.beta1", "1.0.0.rc1", "1.0.0", "1.0.0.1", "1.10"],
  Packagist: ["1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta2", "1.0.0-RC1", "1.0.0", "1.0.0-p3", "1.0.0-pl4", "1.0.1"],
  Maven: ["1.0-alpha-1", "1.0-beta1", "1.0-M1", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0-SP1", "1.0-jre", "1.0-1", "1.0.1", "1.10"],
};

describe("the order of an ecosystem's versions", () => {
  for (const [ecosystem, list] of Object.entries(ORDER)) {
    it(ecosystem, () => {
      for (let i = 0; i < list.length; i++) {
        for (let j = 0; j < list.length; j++) {
          expect([list[i], list[j], Math.sign(compareIn(ecosystem, list[i]!, list[j]!)!)]).toEqual([list[i], list[j], Math.sign(i - j)]);
        }
      }
    });
  }
});

describe("what is a release", () => {
  it.each([
    ["npm", ["1.0.0"], ["1.0.0-canary.1", "1.0.0-next.0", "1.0.0-0", "latest"]],
    ["Go", ["v1.3.1", "v2.0.0+incompatible"], ["v1.3.1-0.20210220113218-6d2fbf2eea42", "v1.3.1-beta"]],
    ["NuGet", ["6.0.2", "1.0"], ["6.0.2-mauipre.1.22054.8", "6.0.2-x"]],
    ["crates.io", ["1.0.0"], ["1.0.0-foo"]],
    ["PyPI", ["0.1.1", "1.0.post1", "2012d"].slice(0, 2), ["0.1.1-py2.5", "0.1.1.win32", "1.0rc1", "1.0.dev3", "1.0+cpu", "2012d"]],
    ["RubyGems", ["1.0.0"], ["1.0.0.rc1", "1.0.0-java"]],
    ["Packagist", ["1.0.0", "1.0.0-pl4", "1.0.0-p3", "v2.1"], ["1.0.0-RC1", "1.0.x-dev", "dev-main"]],
    ["Maven", ["1.10", "15.1.5.Final", "2.0.0.RELEASE", "1.0-SP1"], ["1.0-M2", "1.0-b05", "2.0-SNAPSHOT", "3.0-preview", "32.0.0-jre", "1.0.redhat-00001"]],
  ])("%s", (ecosystem, yes, no) => {
    for (const v of yes) expect([v, isReleaseIn(ecosystem, v)]).toEqual([v, true]);
    for (const v of no) expect([v, isReleaseIn(ecosystem, v)]).toEqual([v, false]);
  });

  it("keeps the special build somebody has", () => {
    expect(isReleaseIn("Maven", "33.0.0-jre", "31.1-jre")).toBe(true);
    expect(isReleaseIn("Maven", "33.0.0-android", "31.1-jre")).toBe(false);
    expect(isReleaseIn("Maven", "33.0.0", "31.1-jre")).toBe(true);
  });
});

describe("long made-up versions", () => {
  // A version comes with an uploaded SBOM. The shortest text comes first: a slow pattern fails there, before it would take hours.
  const STARTS = ["", "v", "1", "1.", "1-", "1.0-", "1.0-beta", "1.0-beta.", "1.0-p", "1.0+", "1.0.dev", "1.0a", "1.0.post", "1!1", "1.0-1", "1.0.0-0.", "1.0.x"];
  const PARTS = ["1", "0", ".1", "-1", "_1", "a", ".a", "-a", "a1", "1a", ".-", "-", ".", "+", "+a", "rc1", ".dev1", "-beta", ".post1", "p1", " "];
  const ENDS = ["", "x", "!", "-", ".", "+", " ", "-dev", "\n"];
  const LENGTHS = [20, 26, 32, 60, 199, 255, 5_000];
  const PURL: Record<string, string> = { npm: "npm/x", Go: "golang/example.com/x", NuGet: "nuget/x", "crates.io": "cargo/x", PyPI: "pypi/x", RubyGems: "gem/x", Packagist: "composer/a/x", Maven: "maven/a/x" };
  const NAME: Record<string, string> = { Go: "example.com/x", Packagist: "a/x", Maven: "a:x" };
  const SLOW_MS = 500;
  /** The fastest of three: a busy computer is not a slow pattern. */
  const ms = (run: () => void) => {
    let best = Infinity;
    for (let i = 0; i < 3 && best > SLOW_MS; i++) {
      const start = performance.now();
      run();
      best = Math.min(best, performance.now() - start);
    }
    return best;
  };

  it.each(Object.keys(ORDER))("%s reads them at once", (ecosystem) => {
    for (const length of LENGTHS) {
      for (const start of STARTS) {
        for (const part of PARTS) {
          for (const end of ENDS) {
            const version = start + part.repeat(Math.ceil(length / part.length)) + end;
            let n = 0;
            // Another text each time: a version is kept once it was read.
            const took = ms(() => isVersionIn(ecosystem, `${version}${" ".repeat(n++)}`));
            if (took > SLOW_MS) expect.fail(`${JSON.stringify(start)} + ${length} characters of ${JSON.stringify(part)} + ${JSON.stringify(end)} took ${Math.round(took)} ms`);
          }
        }
      }
    }
  }, 60_000);

  it.each(Object.keys(ORDER))("%s: also as the installed, the named and a published version", (ecosystem) => {
    const range = (fixed: string) => ({ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] });
    for (const length of [29, 255]) {
      for (const [start, end] of [["1.0-beta", "x"], ["1.0.", "x"], ["1.0-", "!"], ["1.", ""]] as const) {
        const long = start + "1".repeat(length - start.length - end.length) + end;
        for (const [installed, named, published] of [[long, "2.0.0", "2.0.1"], ["1.0.0", long, "2.0.1"], ["1.0.0", "2.0.0", long]] as const) {
          const advisories = [advisoryRecord({ id: "GHSA-1", aliases: ["CVE-2099-1"], published: "2026-12-01T00:00:00Z", affected: [{ package: { ecosystem, name: NAME[ecosystem] ?? "x" }, ranges: [range(named)] }] })!];
          const list = { askedFor: null, versions: [installed, published].map((v) => ({ v })) };
          const took = ms(() => decideFix({ base: { state: "fixed", versions: [named] }, described: null, installed, purl: `pkg:${PURL[ecosystem]}@${encodeURIComponent(installed)}`, advisories }, { ...NO_SOURCES, otherPackages: true, today: new Date("2026-12-10T00:00:00Z"), lists: () => ({ public: list, own: null, ownConnected: false }) }));
          if (took > SLOW_MS) expect.fail(`${long.slice(0, 20)}, ${length} characters, took ${Math.round(took)} ms`);
        }
      }
    }
  }, 60_000);

  it("Composer's stages keep their numbers", () => {
    for (const v of ["1.0-beta", "1.0-beta1", "1.0-beta.1", "1.0-beta-1.2-3", "1.0-p3", "1.0RC1.2", "1.0-beta1-dev", "1.0-beta1+x"]) expect([v, isVersionIn("Packagist", v)]).toEqual([v, true]);
    for (const v of ["1.0-beta..1", "1.0-beta1.", "1.0-beta1x", "1.0-beta_1"]) expect([v, isVersionIn("Packagist", v)]).toEqual([v, false]);
    expect(compareIn("Packagist", "1.0-beta1.2", "1.0-beta1.10")).toBeLessThan(0);
  });
});

describe("the same version", () => {
  it.each([
    ["Maven", "15.1.5", "15.1.5.Final"], ["Maven", "15.1.5.RELEASE", "15.1.5.GA"], ["Maven", "1.0", "1.0.0"],
    ["PyPI", "2.10", "2.10.0"], ["PyPI", "1.0c1", "1.0rc1"], ["PyPI", "1.0-1", "1.0.post1"], ["PyPI", "3.1.0.rc1", "3.1rc1"],
    ["NuGet", "2.0", "2.0.0.0"], ["NuGet", "2.0.0-Beta", "2.0.0-beta+abc"], ["RubyGems", "1.0", "1.0.0"],
    ["Packagist", "v1.0", "1.0.0"], ["npm", "v1.0.0", "1.0.0"], ["Go", "v27.1.1+incompatible", "27.1.1"],
  ])("%s %s and %s", (ecosystem, a, b) => expect([sameVersion(ecosystem, a, b), sameVersion(ecosystem, b, a)]).toEqual([true, true]));

  it.each([
    ["Maven", "32.0.0", "32.0.0-jre"], ["Maven", "32.0.0-android", "32.0.0-jre"], ["Maven", "1.0", "1.0.redhat-00001"], ["Maven", "1.0", "1.0-rc1"],
    ["PyPI", "1.0", "1.0+cpu"], ["PyPI", "1.0", "1.0.post1"], ["npm", "1.0", "1.0.0"], ["Go", "1.0", "1.0.0"], ["crates.io", "1.0", "1.0.0"],
    ["Hex", "1.0", "1.0.0"], ["PyPI", "1.1", "1.10"],
  ])("%s not %s and %s", (ecosystem, a, b) => expect([sameVersion(ecosystem, a, b), sameVersion(ecosystem, b, a)]).toEqual([false, false]));
});

it("knows Go's states, dates and what is no version", () => {
  for (const v of ["v0.0.0-20210220113218-6d2fbf2eea42", "0.58.1-0.20261009181718-2f1f834330b2", "v1.2.4-rc.1.0.20210220113218-6d2fbf2eea42"]) expect(isGoState(v)).toBe(true);
  expect(isGoState("v1.3.1-rc.1")).toBe(false);
  expect(isDateBeside("Maven", "20041012.002804", "1.10")).toBe(true);
  expect(isDateBeside("Maven", "2023.1", "2022.4")).toBe(false);
  expect(isDateBeside("Maven", "20240303", "20231013")).toBe(false);
  expect(isVersionIn("PyPI", "0.1.1-py2.5")).toBe(false);
  expect(compareIn("npm", "latest", "1.0.0")).toBeNull();
  // A long text does not keep a pattern busy.
  const started = performance.now();
  for (const e of Object.keys(ORDER)) for (const s of [`1${".1".repeat(50_000)}!`, `1-${"a-".repeat(95)}!`, `1${"-1".repeat(98)}!`]) isVersionIn(e, s);
  expect(performance.now() - started).toBeLessThan(500);
});
