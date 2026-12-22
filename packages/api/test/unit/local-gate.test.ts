import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { freshStaging, LocalGate, swapFolders } from "../../src/services/scanner/local-gate.js";

/*
  Replaces the rule that a sweep and a database update exclude each other for their whole length:
  an upload then waited for a download, and an update for a re-check of the estate. What still has
  to hold is that no scanner reads a database while it is being swapped.
*/
const later = () => {
  let release = () => {};
  const until = new Promise<void>((r) => (release = r));
  return { until, release };
};

describe("taking turns at the local scanners", () => {
  it("runs one at a time, new packages before a waiting re-check", async () => {
    const gate = new LocalGate();
    const order: string[] = [];
    const first = later();
    const running = gate.run("recheck", async () => {
      order.push("re-check 1");
      await first.until;
    });
    const others = [
      gate.run("recheck", async () => void order.push("re-check 2")),
      gate.run("advice", async () => void order.push("recommended version")),
      gate.run("new", async () => void order.push("upload")),
    ];
    await Promise.resolve();
    expect(order).toEqual(["re-check 1"]);
    first.release();
    await Promise.all([running, ...others]);
    expect(order).toEqual(["re-check 1", "upload", "recommended version", "re-check 2"]);
  });

  it("goes on after a run that failed", async () => {
    const gate = new LocalGate();
    const failing = gate.run("new", async () => Promise.reject(new Error("scanner died")));
    const next = gate.run("recheck", async () => "ran");
    await expect(failing).rejects.toThrow("scanner died");
    expect(await next).toBe("ran");
  });

  it("swaps a database only between runs", async () => {
    const gate = new LocalGate();
    const scan = later();
    let scanning = true;
    const running = gate.run("new", async () => {
      await scan.until;
      scanning = false;
    });
    const swapped = gate.swap(async () => expect(scanning).toBe(false));
    scan.release();
    await Promise.all([running, swapped]);
  });

  it("reads the scanners' state again when a swap fell in the middle of it", async () => {
    // Read during the swap, a database looks absent, and the whole estate would be re-queued.
    const gate = new LocalGate();
    const reading = later();
    let present = false;
    let reads = 0;
    const state = gate.steady(async () => {
      const seen = present;
      if (reads++ === 0) await reading.until;
      return seen;
    });
    await gate.swap(async () => void (present = true));
    reading.release();
    expect(await state).toBe(true);
    expect(reads).toBe(2);
  });
});

describe("putting a downloaded database in place", () => {
  let live: string;
  beforeEach(async () => {
    live = await mkdtemp(path.join(tmpdir(), "sbom-swap-test-"));
    await mkdir(path.join(live, "6"));
    await writeFile(path.join(live, "6", "vulnerability.db"), "old");
    await writeFile(path.join(live, "ca-bundle.pem"), "certificate");
  });
  afterEach(() => rm(live, { recursive: true, force: true }));

  it("replaces the database and leaves the files beside it alone", async () => {
    const staging = await freshStaging(live);
    await mkdir(path.join(staging, "6"));
    await writeFile(path.join(staging, "6", "vulnerability.db"), "new");
    expect(await readFile(path.join(live, "6", "vulnerability.db"), "utf8")).toBe("old");
    await swapFolders(staging, live);
    expect(await readFile(path.join(live, "6", "vulnerability.db"), "utf8")).toBe("new");
    expect(await readdir(live)).toEqual(expect.arrayContaining(["6", "ca-bundle.pem"]));
    expect(await readdir(live)).not.toContain("6.old");
  });

  it("starts from an empty folder after a download that was cut off", async () => {
    await writeFile(path.join(await freshStaging(live), "half"), "x");
    expect(await readdir(await freshStaging(live))).toEqual([]);
  });
});
