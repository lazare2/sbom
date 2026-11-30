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

const TRIVY_VERSION = "0.76.2";
const TRIVY_CHECKSUMS = {
  "linux-amd64": ["Linux-64bit.tar.gz", "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"],
  "linux-arm64": ["Linux-ARM64.tar.gz", "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3"],
  "darwin-amd64": ["macOS-64bit.tar.gz", "e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b"],
  "darwin-arm64": ["macOS-ARM64.tar.gz", "ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8"],
  "windows-amd64": ["windows-64bit.zip", "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6"],
};

const OSV_VERSION = "2.7.1";
const OSV_CHECKSUMS = {
  "linux-amd64": ["linux_amd64", "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"],
  "linux-arm64": ["linux_arm64", "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81"],
  "darwin-amd64": ["darwin_amd64", "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b"],
  "darwin-arm64": ["darwin_arm64", "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3"],
  "windows-amd64": ["windows_amd64.exe", "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800"],
  "windows-arm64": ["windows_arm64.exe", "5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7"],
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
