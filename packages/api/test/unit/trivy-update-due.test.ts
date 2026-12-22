import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { TrivyScanner } from "../../src/services/scanner/trivy.js";

/*
  A download goes to an empty folder beside the live database. Trivy, asked there, fetches the
  whole database each time, so whether one is due is decided before Trivy is started. No Trivy
  exists at the path below: "failed" means a download was attempted.
*/
let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), "sbom-trivy-due-"));
  await mkdir(path.join(dir, "db"));
  await writeFile(path.join(dir, "db", "trivy.db"), "database");
});
afterEach(() => rm(dir, { recursive: true, force: true }));

const hours = (n: number) => new Date(Date.now() + n * 3_600_000).toISOString();
async function update(meta: { NextUpdate: string; DownloadedAt: string }): Promise<string> {
  await writeFile(path.join(dir, "db", "metadata.json"), JSON.stringify({ Version: 2, UpdatedAt: hours(-30), ...meta }));
  const scanner = new TrivyScanner(
    { TRIVY_CACHE_DIR: dir, TRIVY_PATH: path.join(dir, "no-such-trivy"), TRIVY_DB_REPOSITORY: "example.org/db:2", GRYPE_DB_UPDATE_TIMEOUT_MS: 1000 } as never,
    { caCert: async () => null },
  );
  return (await scanner.updateDb()).outcome;
}

it("downloads only when a newer Trivy database is due", async () => {
  expect(await update({ NextUpdate: hours(5), DownloadedAt: hours(-20) })).toBe("already-current");
  expect(await update({ NextUpdate: hours(-1), DownloadedAt: hours(-0.5) })).toBe("already-current");
  expect(await update({ NextUpdate: hours(-1), DownloadedAt: hours(-20) })).toBe("failed");
});
