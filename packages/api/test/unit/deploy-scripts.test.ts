import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";

// Starts shells: slow on a busy computer.
vi.setConfig({ testTimeout: 60_000 });

const deploy = resolve(import.meta.dirname, "../../../../deploy");
const read = (path: string) => readFileSync(join(deploy, path), "utf8");

/**
 * The Windows scripts are also shipped as blocks to paste. Copying lost the backticks of one such
 * block and turned the quotes of another curly: a CA certificate and the .env of a server were
 * damaged, and the blocks said that all was well.
 */
describe("scripts that are pasted", () => {
  const pasted = [...readdirSync(join(deploy, "windows")).filter((f) => f.endsWith(".ps1")).map((f) => `windows/${f}`), "linux/registry.sh"];

  it.each(pasted)("%s has no backtick and no curly quote", (path) => {
    const bad = read(path)
      .split("\n")
      .flatMap((line, i) => (/[\u0060\u2018-\u201f]/.test(line) ? [`line ${i + 1}: ${line.trim()}`] : []));
    expect(bad).toEqual([]);
  });

  it.each(pasted)("%s is plain ASCII", (path) => {
    expect(/[^\x09\x0a\x0d\x20-\x7e]/.exec(read(path))).toBeNull();
  });

  it("never switches certificate checking off", () => {
    for (const path of [...pasted, "linux/update.sh", "linux/upgrade.sh", "linux/common.sh"]) {
      expect(read(path)).not.toMatch(/insecure-registries|--tls-verify=false|curl[^\n]* -k\b/);
    }
  });
});

// The shell functions themselves. CI runs on Linux; on Windows only where sh is on the PATH.
const hasSh = spawnSync("sh", ["-c", "command -v awk grep sed"]).status === 0;

describe.runIf(hasSh)("deploy/linux/registry.sh", () => {
  const call = (command: string, input = "") => {
    const dir = mkdtempSync(join(tmpdir(), "registry-"));
    try {
      writeFileSync(join(dir, "registry.sh"), read("linux/registry.sh").replaceAll("\r", ""));
      writeFileSync(join(dir, "log"), input);
      const run = spawnSync("sh", ["-c", `. ./registry.sh; ${command}`], { cwd: dir, encoding: "utf8" });
      return { code: run.status, out: run.stdout.trim() };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it.each([
    ["registry.example.com/ghcr-io/lazare2/sbom", 0],
    ["ghcr-io.registry.example.com/lazare2/sbom", 0],
    ["registry.example.com:8443/ghcr-io/lazare2/sbom", 0],
    ["https://registry.example.com/lazare2/sbom", 1],
    ["registry.example.com/lazare2/sbom/", 1],
    ["registry.example.com", 1],
    ["registry.example.com/a b", 1],
    ["registry.example.com/a;b", 1],
  ])("accepts an address or not: %s", (address, code) => {
    expect(call(`registry_valid '${address}'`).code).toBe(code);
  });

  it.each([
    ["registry.example.com/ghcr-io/lazare2/sbom", "ghcr-io.registry.example.com/lazare2/sbom"],
    ["ghcr-io.registry.example.com/lazare2/sbom", "registry.example.com/ghcr-io/lazare2/sbom"],
    ["registry.example.com:8443/ghcr-io/lazare2/sbom", "ghcr-io.registry.example.com:8443/lazare2/sbom"],
    ["ghcr-io.registry.example.com/ghcr-io/lazare2/sbom", "ghcr-io.registry.example.com/lazare2/sbom"],
    ["ghcr.io/lazare2/sbom", ""],
  ])("gives the other form of %s", (address, other) => {
    expect(call(`registry_other_form '${address}'`).out).toBe(other);
  });

  it.each([
    ['unable to load CA cert "/etc/docker/certs.d/registry.example.com/ca.crt"', "ca-damaged"],
    ["tls: failed to verify certificate: x509: certificate signed by unknown authority", "untrusted"],
    ["x509: certificate is valid for a.example.com, not b.example.com", "certificate"],
    ["x509: certificate has expired or is not yet valid", "certificate"],
    ["dial tcp: lookup registry.example.com on 192.0.2.1:53: no such host", "name"],
    ["dial tcp 192.0.2.7:443: i/o timeout", "unreachable"],
    ["dial tcp 192.0.2.7:443: connect: connection refused", "unreachable"],
    ["login attempt to https://registry.example.com/v2/ failed with status: 401 Unauthorized", "login"],
    ["error from registry: denied", "login"],
    ["registry.example.com/ghcr-io/lazare2/sbom/release:latest: not found", "path"],
    ["no space left on device", "other"],
  ])("understands Docker's message: %s", (message, why) => {
    expect(call("registry_why log", `Error response from daemon: ${message}\n`).out).toBe(why);
  });

  it("ends every explanation with what is certain: nothing was changed", () => {
    for (const why of ["name", "unreachable", "untrusted", "ca-damaged", "certificate", "login", "path", "other"]) {
      expect(call(`registry_explain ${why} registry.example.com/ghcr-io/lazare2/sbom`).out).toMatch(/\nNothing was changed\.$/);
    }
  });
});
