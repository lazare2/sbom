import { describe, expect, it } from "vitest";
import { GITLEAKS_PINNED_VERSION } from "@sbom/shared";
import { parseGitleaksVersion } from "../../src/modules/secrets/secrets.service.js";
import { PLATFORM_MODULES } from "../../src/modules/platform/index.js";

describe("secret scanning", () => {
  it("reads the version gitleaks prints", () => {
    expect(parseGitleaksVersion("v8.30.1\n")).toBe("8.30.1");
    expect(parseGitleaksVersion("8.30.1")).toBe("8.30.1");
    expect(parseGitleaksVersion("")).toBeNull();
    expect(parseGitleaksVersion("unknown")).toBeNull();
  });

  it("is a switchable module, pointing at its own settings page", () => {
    const module = PLATFORM_MODULES.find((m) => m.id === "secrets");
    expect(module?.toggle?.settingsPath).toBe("/admin/scanners/secrets");
  });

  it("pins the same gitleaks version the server image installs", async () => {
    const { readFile } = await import("node:fs/promises");
    const dockerfile = await readFile(new URL("../../Dockerfile", import.meta.url), "utf8");
    expect(dockerfile).toContain(`gitleaks/releases/download/v${GITLEAKS_PINNED_VERSION}/`);
  });
});
