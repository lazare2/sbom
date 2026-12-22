import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { GrypeScanner } from "../../src/services/scanner/grype.js";

/*
  "grype db status" reads the whole database, over 4 GB, each time it is asked. It was asked for
  every batch and every look at the admin page, several times at once.
*/
let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), "sbom-grype-status-"));
  await mkdir(path.join(dir, "6"));
  await install("one");
});
afterEach(() => rm(dir, { recursive: true, force: true }));

async function install(content: string) {
  await writeFile(path.join(dir, "6", "vulnerability.db"), content);
  await writeFile(path.join(dir, "6", "import.json"), "{}");
}

function scanner(valid = true) {
  const s = new GrypeScanner({ GRYPE_DB_CACHE_DIR: dir, GRYPE_PATH: path.join(dir, "no-such-grype") } as never);
  const answer = { code: 0, stderr: "", stdout: JSON.stringify(valid ? { schemaVersion: "v6", built: "2026-12-21T06:26:26Z", valid: true } : { valid: false, error: "damaged" }) };
  const run = vi.spyOn(s as unknown as { run: () => Promise<unknown> }, "run").mockImplementation(async () => answer);
  return { s, run };
}

it("reads an unchanged database once, also for callers asking together", async () => {
  const { s, run } = scanner();
  const all = await Promise.all([s.dbStatus(), s.dbStatus(), s.dbStatus()]);
  await s.watermark();
  expect(all.every((x) => x.present)).toBe(true);
  expect(run).toHaveBeenCalledTimes(1);
});

it("reads again when the database was replaced, or after six hours", async () => {
  const { s, run } = scanner();
  await s.dbStatus();
  await install("a newer database");
  await s.dbStatus();
  expect(run).toHaveBeenCalledTimes(2);
  const now = Date.now();
  const clock = vi.spyOn(Date, "now").mockReturnValue(now + 7 * 3_600_000);
  await s.dbStatus();
  clock.mockRestore();
  expect(run).toHaveBeenCalledTimes(3);
});

it("downloads a damaged database again, though its date is the current one", async () => {
  const s = new GrypeScanner({ GRYPE_DB_CACHE_DIR: dir, GRYPE_DB_UPDATE_URL: "https://example.org", GRYPE_PATH: path.join(dir, "no-such-grype") } as never);
  vi.spyOn(s, "checkReachable").mockResolvedValue({ reachable: true, url: "https://example.org" } as never);
  const asked: string[] = [];
  let valid = false;
  vi.spyOn(s as unknown as { run: (args: string[]) => Promise<unknown> }, "run").mockImplementation(async (args) => {
    asked.push(args.join(" "));
    // "db check" says current, and the download itself fails.
    return { code: args[1] === "update" ? 1 : 0, stderr: "stopped", stdout: JSON.stringify({ schemaVersion: "v6", built: "2026-12-21T06:26:26Z", valid }) };
  });
  expect((await s.updateDb()).outcome).toBe("failed");
  expect(asked).toContain("db update");
  valid = true;
  await install("whole again");
  expect((await s.updateDb()).outcome).toBe("already-current");
});

it("does not remember a bad answer", async () => {
  const { s, run } = scanner(false);
  await s.dbStatus();
  await s.dbStatus();
  expect(run).toHaveBeenCalledTimes(2);
});
