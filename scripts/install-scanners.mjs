#!/usr/bin/env node
/**
 * Fetches the pinned Trivy and osv-scanner builds into var/bin, checksum-verified.
 *
 * The development counterpart of what the API image does at build time; Grype has its own
 * script (install-grype.mjs). Every download is compared against a SHA-256 published by the
 * project and copied here, so a tampered or truncated binary is refused rather than run.
 *
 * Upgrading: change the version and the checksums below, taking them from
 * trivy_<version>_checksums.txt and osv-scanner_SHA256SUMS on the release pages.
 */
import { createHash } from "node:crypto";
import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const TRIVY_VERSION = "0.77.0";
const TRIVY_CHECKSUMS = {
  "linux-amd64": ["Linux-64bit.tar.gz", "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"],
  "linux-arm64": ["Linux-ARM64.tar.gz", "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"],
  "darwin-amd64": ["macOS-64bit.tar.gz", "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7"],
  "darwin-arm64": ["macOS-ARM64.tar.gz", "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5"],
  "windows-amd64": ["windows-64bit.zip", "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb"],
};

const OSV_VERSION = "2.8.1";
const OSV_CHECKSUMS = {
  "linux-amd64": ["linux_amd64", "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f"],
  "linux-arm64": ["linux_arm64", "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc"],
  "darwin-amd64": ["darwin_amd64", "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45"],
  "darwin-arm64": ["darwin_arm64", "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5"],
  "windows-amd64": ["windows_amd64.exe", "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af"],
  "windows-arm64": ["windows_arm64.exe", "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9"],
};

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN_DIR = path.join(REPO_ROOT, "var", "bin");
const EXE = process.platform === "win32" ? ".exe" : "";

function platformKey() {
  const os = process.platform === "win32" ? "windows" : process.platform === "darwin" ? "darwin" : "linux";
  return `${os}-${process.arch === "arm64" ? "arm64" : "amd64"}`;
}

function run(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: "inherit", shell: false });
    child.on("error", reject);
    child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`${command} exited with ${code}`))));
  });
}

async function download(url, expected) {
  console.log(`  ${url}`);
  const response = await fetch(url, { redirect: "follow" });
  if (!response.ok) throw new Error(`${url} answered HTTP ${response.status}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  const actual = createHash("sha256").update(bytes).digest("hex");
  if (actual !== expected) throw new Error(`checksum mismatch for ${url}: expected ${expected}, got ${actual}`);
  return bytes;
}

async function installTrivy(key) {
  const pinned = TRIVY_CHECKSUMS[key];
  if (!pinned) return console.warn(`No pinned Trivy build for ${key}; install it yourself or set TRIVY_PATH.`);
  const [suffix, sum] = pinned;
  console.log(`Trivy ${TRIVY_VERSION}`);
  const bytes = await download(`https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${suffix}`, sum);
  const archive = path.join(BIN_DIR, `trivy-download.${suffix.endsWith(".zip") ? "zip" : "tar.gz"}`);
  await writeFile(archive, bytes);
  const staging = path.join(BIN_DIR, "trivy-extract");
  try {
    if (process.platform === "win32") {
      // As install-grype does: Expand-Archive is on every Windows machine, and the `tar` on a
      // Git Bash PATH is GNU tar, which reads "C:" in a path as a remote host.
      await run("powershell", [
        "-NoProfile",
        "-Command",
        `Expand-Archive -LiteralPath '${archive}' -DestinationPath '${staging}' -Force`,
      ]);
      await writeFile(path.join(BIN_DIR, "trivy.exe"), await readFile(path.join(staging, "trivy.exe")));
    } else {
      await run("tar", ["-xzf", archive, "-C", BIN_DIR, "trivy"]);
    }
  } finally {
    await rm(archive, { force: true });
    await rm(staging, { recursive: true, force: true });
  }
  if (!EXE) await chmod(path.join(BIN_DIR, "trivy"), 0o755);
}

async function installOsv(key) {
  const pinned = OSV_CHECKSUMS[key];
  if (!pinned) return console.warn(`No pinned osv-scanner build for ${key}; install it yourself or set OSV_SCANNER_PATH.`);
  const [suffix, sum] = pinned;
  console.log(`osv-scanner ${OSV_VERSION}`);
  const bytes = await download(`https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_${suffix}`, sum);
  const target = path.join(BIN_DIR, `osv-scanner${EXE}`);
  await writeFile(target, bytes);
  if (!EXE) await chmod(target, 0o755);
}

async function main() {
  await mkdir(BIN_DIR, { recursive: true });
  const key = platformKey();
  await installTrivy(key);
  await installOsv(key);
  // Read back so a silently empty file is caught here rather than at the first sweep.
  for (const name of [`trivy${EXE}`, `osv-scanner${EXE}`]) {
    const size = (await readFile(path.join(BIN_DIR, name)).catch(() => Buffer.alloc(0))).length;
    console.log(`  ${name}: ${size > 0 ? `${(size / 1e6).toFixed(1)} MB` : "missing"}`);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
