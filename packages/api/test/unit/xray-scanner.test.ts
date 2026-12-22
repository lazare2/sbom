import { judgeFreshness } from "../../src/modules/vulnerabilities/xray-lane.js";
import { describe, expect, it, vi } from "vitest";
import type { FastifyBaseLogger } from "fastify";
import { XRAY_CHUNK, XRAY_MIN_CHUNK, XrayScanner } from "../../src/services/scanner/xray.js";
import { XrayError, type XrayClient, type XrayScanResult } from "../../src/services/scanner/xray-client.js";
import type { ScannablePackage } from "../../src/services/scanner/grype-output.js";

/**
 * The Xray scanner as the sweep sees it.
 *
 * One property here matters more than everything else in the file: `submittedComponentIds`
 * is what the sweep stamps as assessed, and a package that could not be turned into an Xray
 * coordinate must not appear in it.
 *
 * Get that wrong and the platform records "we asked Xray about this package and it had
 * nothing" for a package that was never sent. There is no error, no empty state and no way
 * for a reader to tell - the component simply joins the clean ones. On a container image the
 * packages most likely to be unmappable are the operating-system ones, which is most of the
 * image.
 */

const logger = {
  debug: vi.fn(),
  warn: vi.fn(),
  info: vi.fn(),
  error: vi.fn(),
} as unknown as FastifyBaseLogger;

/** When the platform last asked Xray to assess everything afresh. */
const EPOCH = new Date("2026-12-16T08:00:00Z");

function scannerWith(result: XrayScanResult, spy?: (coords: readonly string[]) => void) {
  const client = {
    version: async () => "3.118.24",
    scanGraph: async (coordinates: readonly string[]) => {
      spy?.(coordinates);
      return result;
    },
  } as unknown as XrayClient;

  return new XrayScanner(
    { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
    { logger, client, assessmentEpoch: EPOCH },
  );
}

function pkg(over: Partial<ScannablePackage> & { componentId: number }): ScannablePackage {
  return {
    name: "lodash",
    version: "4.17.15",
    purl: "pkg:npm/lodash@4.17.15",
    ecosystem: "npm",
    ...over,
  };
}

const EMPTY: XrayScanResult = { status: "completed", vulnerabilities: [] };

describe("matching a batch against Xray", () => {
  it("marks only the packages it actually submitted as assessed", async () => {
    /*
      The regression this whole file exists for. Four packages, two of which cannot be
      expressed: a program file Xray was not proven to know, and a deb package with no
      release cannot be identified correctly. Both must be left out of the submitted
      list so the sweep leaves them unassessed.
    */
    const scanner = scannerWith(EMPTY);
    const result = await scanner.match([
      pkg({ componentId: 1 }),
      pkg({ componentId: 2, ecosystem: "generic", purl: "pkg:generic/brotli@1.1.0", name: "brotli" }),
      pkg({
        componentId: 3,
        ecosystem: "deb",
        name: "openssl",
        version: "1.1.1n",
        purl: "pkg:deb/debian/openssl@1.1.1n",
      }),
      pkg({
        componentId: 4,
        ecosystem: "deb",
        name: "openssl",
        version: "1.1.1n",
        purl: "pkg:deb/debian/openssl@1.1.1n?arch=amd64&distro=debian-10",
      }),
    ]);

    expect(result.submittedComponentIds.sort()).toEqual([1, 4]);
  });

  it("sends each distinct coordinate once, however many components share it", async () => {
    // The platform deduplicates components by identity hash, but two identity hashes can
    // still produce one Xray coordinate. Submitting it twice would ask a shared corporate
    // server the same question twice for no reason.
    let sent: readonly string[] = [];
    const scanner = scannerWith(EMPTY, (coords) => {
      sent = coords;
    });

    await scanner.match([
      pkg({ componentId: 1 }),
      pkg({ componentId: 2, purl: "pkg:npm/lodash@4.17.15?foo=bar" }),
    ]);

    expect(sent).toEqual(["npm://lodash:4.17.15"]);
  });

  it("returns a finding to every component behind a shared coordinate", async () => {
    // The other half of deduplication: one answer has to reach both components, or the
    // second reads as clean.
    const scanner = scannerWith({
      status: "completed",
      vulnerabilities: [
        {
          issue_id: "XRAY-1",
          severity: "High",
          cves: [{ cve: "CVE-2020-8203" }],
          components: { "npm://lodash:4.17.15": { fixed_versions: ["4.17.19"] } },
        },
      ],
    });

    const result = await scanner.match([
      pkg({ componentId: 1 }),
      pkg({ componentId: 2, purl: "pkg:npm/lodash@4.17.15?foo=bar" }),
    ]);

    expect(result.findings.map((f) => f.componentId).sort()).toEqual([1, 2]);
    expect(result.findings[0]!.vulnerabilityId).toBe("CVE-2020-8203");
  });

  it("does not call Xray at all when nothing in the batch can be mapped", async () => {
    // A batch of OS packages on a deployment that cannot express them should cost no
    // request, and must still report nothing as assessed.
    const scanGraph = vi.fn(async () => EMPTY);
    const scanner = new XrayScanner(
      { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
      { logger, client: { version: async () => "3", scanGraph } as unknown as XrayClient },
    );

    const result = await scanner.match([
      pkg({ componentId: 1, ecosystem: "generic", purl: "pkg:generic/a@1" }),
    ]);

    expect(scanGraph).not.toHaveBeenCalled();
    expect(result.submittedComponentIds).toEqual([]);
    expect(result.findings).toEqual([]);
  });
});

describe("what the scanner reports about the database", () => {
  it("dates its data by the assessment epoch, never by the clock", async () => {
    /*
      Xray publishes no build timestamp, so the date is the epoch this platform keeps: when it
      last asked for a fresh assessment. It must not be null - the merging scanner reads a
      member with no date as one with no database and leaves it out of every match, which kept
      a connected Xray from ever being asked (0.9.1). And it must not be the time of the call,
      or every package would look stale on every sweep.
    */
    const status = await scannerWith(EMPTY).dbStatus();
    expect(status.present).toBe(true);
    expect(status.builtAt).toEqual(EPOCH);
  });

  it("has no date when Xray cannot be reached", async () => {
    const scanner = new XrayScanner(
      { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
      {
        logger,
        assessmentEpoch: EPOCH,
        client: {
          version: async () => {
            throw new Error("No answer within 30 seconds.");
          },
        } as unknown as XrayClient,
      },
    );
    const status = await scanner.dbStatus();
    expect(status.present).toBe(false);
    expect(status.builtAt).toBeNull();
  });

  it("refuses a database update instead of quietly reporting success", async () => {
    // `already-current` would be the comfortable answer and a claim about a database this
    // platform cannot see. It would also appear in the update history as a completed check.
    const result = await scannerWith(EMPTY).updateDb();
    expect(result.outcome).toBe("failed");
    expect(result.message).toMatch(/managed on the Xray server/i);
  });
});

describe("probing what this Xray actually covers", () => {
  it("reports an ecosystem whose canary returned findings as covered", async () => {
    const scanner = scannerWith({
      status: "completed",
      vulnerabilities: [
        {
          issue_id: "XRAY-192503",
          cves: [{ cve: "CVE-2021-44228" }],
          severity: "Critical",
          components: { "gav://org.apache.logging.log4j:log4j-core:2.14.1": {} },
        },
      ],
    });

    const coverage = await scanner.probeCoverage();
    expect(coverage.covered).toContain("maven");
    // Everything else went unanswered, so it is uncovered - not clean.
    expect(coverage.uncovered).toContain("npm");
    expect(coverage.uncovered).toContain("deb");
  });

  it("reports every ecosystem as uncovered when the database answers nothing", async () => {
    /*
      The silent-failure case the original manual investigation was designed to rule out: an
      Xray that is reachable, authenticates, and returns a clean result for everything
      because its database never synchronised. Without this the platform would report an
      entire estate as vulnerability-free.
    */
    const coverage = await scannerWith(EMPTY).probeCoverage();
    expect(coverage.covered).toEqual([]);
    expect(coverage.uncovered.length).toBeGreaterThan(5);
  });
});

describe("whether Xray's data keeps up", () => {
  it("tells a server that knows only old flaws from one that knows a recent one", async () => {
    const answer = (cve: string) => ({
      status: "completed" as const,
      vulnerabilities: [
        { issue_id: "XRAY-1", cves: [{ cve }], severity: "High", components: { "gav://org.apache.tomcat.embed:tomcat-embed-core:11.0.29": {} } },
      ],
    });
    expect((await scannerWith(answer("CVE-2026-133325")).probeCoverage()).recent?.found).toBe(true);
    expect((await scannerWith(answer("CVE-2020-1938")).probeCoverage()).recent?.found).toBe(false);
  });

  const newest = (...known: boolean[]) => known.map((k, i) => ({ vulnerabilityId: `CVE-2026-${9000 - i}`, packageName: `p${i}`, known: k }));

  it("calls it outdated only when all of the newest are missing", () => {
    expect(judgeFreshness(newest(false, false, false, false, false, true, true)).state).toBe("outdated");
    expect(judgeFreshness(newest(false, false, true, false, false, false)).state).toBe("current");
  });

  it("does not judge from a handful", () => {
    expect(judgeFreshness(newest(false, false, false, false)).state).toBe("unknown");
    expect(judgeFreshness([]).state).toBe("unknown");
  });
});

describe("large batches", () => {
  const many = (n: number) =>
    Array.from({ length: n }, (_, i) => pkg({ componentId: i + 1, name: `pkg-${i}`, version: "1.0.0", purl: `pkg:npm/pkg-${i}@1.0.0` }));

  function scannerWithClient(scanGraph: (coords: readonly string[]) => Promise<XrayScanResult>) {
    return new XrayScanner(
      { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
      { logger, client: { version: async () => "3", scanGraph } as unknown as XrayClient, assessmentEpoch: EPOCH },
    );
  }

  it("sends a big batch as several scans of at most XRAY_CHUNK packages", async () => {
    const sizes: number[] = [];
    const scanner = scannerWithClient(async (coords) => {
      sizes.push(coords.length);
      return EMPTY;
    });
    const result = await scanner.match(many(2 * XRAY_CHUNK + 500));
    expect(sizes).toEqual([XRAY_CHUNK, XRAY_CHUNK, 500]);
    expect(result.submittedComponentIds).toHaveLength(2 * XRAY_CHUNK + 500);
  });

  it("sends the administrator's number of scans at a time, never more", async () => {
    let inFlight = 0;
    let most = 0;
    const scanner = new XrayScanner(
      { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
      {
        logger,
        parallel: 2,
        assessmentEpoch: EPOCH,
        client: {
          version: async () => "3",
          scanGraph: async () => {
            inFlight++;
            most = Math.max(most, inFlight);
            await new Promise((r) => setTimeout(r, 10));
            inFlight--;
            return EMPTY;
          },
        } as unknown as XrayClient,
      },
    );
    const result = await scanner.match(many(5 * XRAY_CHUNK));
    expect(most).toBe(2);
    expect(result.submittedComponentIds).toHaveLength(5 * XRAY_CHUNK);
  });

  it("stops sending the rest once a parallel scan fails", async () => {
    let calls = 0;
    const scanner = new XrayScanner(
      { baseUrl: "https://xray.example.org", username: "u", token: "t", allowSelfSigned: false },
      {
        logger,
        parallel: 2,
        assessmentEpoch: EPOCH,
        client: {
          version: async () => "3",
          scanGraph: async () => {
            calls++;
            await new Promise((r) => setTimeout(r, 5));
            throw new XrayError("denied", "auth", 403);
          },
        } as unknown as XrayClient,
      },
    );
    await expect(scanner.match(many(6 * XRAY_CHUNK))).rejects.toThrow("denied");
    expect(calls).toBe(2);
  });

  it("splits a scan that times out and keeps every finding", async () => {
    const sizes: number[] = [];
    const scanner = scannerWithClient(async (coords) => {
      sizes.push(coords.length);
      if (coords.length > 250) throw new XrayError("too slow", "scan_timeout");
      return {
        status: "completed",
        vulnerabilities: coords.includes("npm://pkg-7:1.0.0")
          ? [{ cves: [{ cve: "CVE-2026-0007" }], severity: "High", components: { "npm://pkg-7:1.0.0": { fixed_versions: ["1.0.1"] } } }]
          : [],
      } as XrayScanResult;
    });
    const result = await scanner.match(many(XRAY_CHUNK));
    expect(sizes.filter((n) => n <= 250).reduce((a, b) => a + b, 0)).toBe(XRAY_CHUNK);
    expect(result.findings.map((f) => f.vulnerabilityId)).toEqual(["CVE-2026-0007"]);
  });

  it("gives up once a scan of XRAY_MIN_CHUNK packages still times out", async () => {
    const scanner = scannerWithClient(async () => {
      throw new XrayError("too slow", "scan_timeout");
    });
    await expect(scanner.match(many(XRAY_MIN_CHUNK * 2))).rejects.toThrow("too slow");
  });

  it("does not retry errors other than a timeout", async () => {
    let calls = 0;
    const scanner = scannerWithClient(async () => {
      calls += 1;
      throw new XrayError("denied", "auth", 403);
    });
    await expect(scanner.match(many(XRAY_CHUNK))).rejects.toThrow("denied");
    expect(calls).toBe(1);
  });
});
