import { describe, expect, it } from "vitest";
import { coverageText, sourceNotCheckedText } from "@sbom/shared";
import { imageDigest, isFullCommit, pathOnServer, plainRepositoryAddress, plainWebAddress, repositoryAddress } from "../../src/modules/source/address.js";
import { comparableMethods, movement, sourceMethod } from "../../src/modules/source/compare.js";
import { contested, findLockFiles, managerIn, pick } from "../../src/modules/source/find.js";
import { findRepositoryLockFiles, purlOf } from "../../src/modules/repositories/packages/reader.js";
import { LockFileError, parseLockFile, readLockFile } from "../../src/modules/source/lockfiles.js";

const names = (c: { packages: { name: string; version: string }[] }) => c.packages.map((p) => `${p.name}@${p.version}`).sort();
const problem = (run: () => unknown): string => {
  try {
    run();
  } catch (error) {
    if (error instanceof LockFileError) return error.code;
    throw error;
  }
  return "read";
};

describe("lock files", () => {
  const manifest = JSON.stringify({ dependencies: { "@example/kit": "^1.0.0" }, devDependencies: { tester: "^3.0.0" } });

  it("npm 1: nested packages, scoped names, development left out", () => {
    const lock = JSON.stringify({ lockfileVersion: 1, dependencies: {
      "@example/kit": { version: "1.2.3", requires: { inner: "^2.0.0" }, dependencies: { inner: { version: "2.0.0" } } },
      inner: { version: "1.0.0" }, tester: { version: "3.0.0", dev: true },
    } });
    const read = parseLockFile("package-lock.json", lock, manifest);
    expect(names(read)).toEqual(["@example/kit@1.2.3", "inner@1.0.0", "inner@2.0.0"]);
    expect(read.leftOut.development).toBe(1);
  });

  it.each([2, 3])("npm %i: aliases by their real name, own packages and links counted apart", (lockfileVersion) => {
    const lock = JSON.stringify({ lockfileVersion, packages: {
      "": { name: "app" }, "packages/own": { name: "own", version: "1.0.0" }, "node_modules/own": { resolved: "packages/own", link: true },
      "node_modules/@example/kit": { version: "1.2.3" }, "node_modules/a/node_modules/inner": { version: "2.0.0" },
      "node_modules/short": { name: "real-name", version: "4.0.0" }, "node_modules/tester": { version: "3.0.0", dev: true },
    } });
    const read = parseLockFile("package-lock.json", lock, manifest);
    expect(names(read)).toEqual(["@example/kit@1.2.3", "inner@2.0.0", "real-name@4.0.0"]);
    expect(read.leftOut).toMatchObject({ development: 1 });
    expect(read.leftOut.own + read.leftOut.local).toBeGreaterThan(0);
  });

  it("yarn classic and newer", () => {
    const classic = `# yarn lockfile v1\n\n"@example/kit@^1.0.0":\n  version "1.2.3"\n  dependencies:\n    inner "^2.0.0"\n\ninner@^2.0.0:\n  version "2.0.0"\n\ntester@^3.0.0:\n  version "3.0.0"\n`;
    expect(names(parseLockFile("yarn.lock", classic, manifest))).toEqual(["@example/kit@1.2.3", "inner@2.0.0"]);
    const newer = `__metadata:\n  version: 8\n\n"@example/kit@npm:^1.0.0":\n  version: 1.2.3\n  resolution: "@example/kit@npm:1.2.3"\n  dependencies:\n    inner: "npm:^2.0.0"\n  languageName: node\n  linkType: hard\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n  dependencies:\n    "@example/kit": "npm:^1.0.0"\n    tester: "npm:^3.0.0"\n  languageName: unknown\n  linkType: soft\n\n"inner@npm:^2.0.0":\n  version: 2.0.0\n  resolution: "inner@npm:2.0.0"\n  languageName: node\n  linkType: hard\n\n"tester@npm:^3.0.0":\n  version: 3.0.0\n  resolution: "tester@npm:3.0.0"\n  languageName: node\n  linkType: hard\n`;
    expect(names(parseLockFile("yarn.lock", newer, manifest))).toEqual(["@example/kit@1.2.3", "inner@2.0.0"]);
  });

  it("pnpm 6 and 9", () => {
    const six = `lockfileVersion: '6.0'\n\ndependencies:\n  '@example/kit':\n    specifier: ^1.0.0\n    version: 1.2.3(inner@2.0.0)\n\npackages:\n\n  /@example/kit@1.2.3(inner@2.0.0):\n    resolution: {integrity: x}\n    dev: false\n\n  /inner@2.0.0:\n    resolution: {integrity: x}\n    dev: false\n\n  /tester@3.0.0:\n    resolution: {integrity: x}\n    dev: true\n`;
    expect(names(parseLockFile("pnpm-lock.yaml", six, manifest))).toEqual(["@example/kit@1.2.3", "inner@2.0.0"]);
    const nine = `lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      '@example/kit':\n        specifier: ^1.0.0\n        version: 1.2.3(inner@2.0.0)\n    devDependencies:\n      tester:\n        specifier: ^3.0.0\n        version: 3.0.0\n\npackages:\n  '@example/kit@1.2.3':\n    resolution: {integrity: x}\n  inner@2.0.0:\n    resolution: {integrity: x}\n  tester@3.0.0:\n    resolution: {integrity: x}\n\nsnapshots:\n  '@example/kit@1.2.3(inner@2.0.0)':\n    dependencies:\n      inner: 2.0.0\n  inner@2.0.0: {}\n  tester@3.0.0: {}\n`;
    expect(names(parseLockFile("pnpm-lock.yaml", nine, manifest))).toEqual(["@example/kit@1.2.3", "inner@2.0.0"]);
  });

  it("fails rather than giving a partial or empty list", () => {
    expect(problem(() => parseLockFile("package-lock.json", "", "{}"))).toBe("damaged");
    expect(problem(() => parseLockFile("package-lock.json", '{"lockfileVersion": 3, "packages": {', "{}"))).toBe("damaged");
    expect(problem(() => parseLockFile("package-lock.json", '{"lockfileVersion": 99, "packages": {}}', "{}"))).toBe("unknown_version");
    expect(problem(() => parseLockFile("pnpm-lock.yaml", "lockfileVersion: '99.0'\n", "{}"))).toBe("unknown_version");
    expect(problem(() => parseLockFile("package-lock.json", '{"lockfileVersion": 3, "packages": {"": {}}}', "{}"))).toBe("no_packages");
    const three = JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0" }, "node_modules/c": { version: "1.0.0" } } });
    expect(problem(() => parseLockFile("package-lock.json", three, "{}", 2))).toBe("too_many_packages");
  });

  it("stops a file that takes too long", async () => {
    const lock = JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0" } } });
    await expect(readLockFile("package-lock.json", lock, "{}", { timeoutMs: 0 })).rejects.toMatchObject({ code: "too_slow" });
  });
});

describe("finding the lock file", () => {
  const tree = (...paths: string[]) => paths.map((path) => ({ path, type: "blob", mode: "100644" }));
  const none = new Map<string, string | null>();

  it("one, several, none, and no front end", () => {
    expect(pick(findLockFiles(tree("package.json", "yarn.lock")), none)).toEqual({ state: "read", paths: ["yarn.lock"] });
    expect(pick(findLockFiles(tree("a/package.json", "a/yarn.lock", "b/package.json", "b/package-lock.json")), none)).toMatchObject({ state: "choose", reason: "several_folders" });
    expect(pick(findLockFiles(tree("package.json")), none)).toEqual({ state: "no_lock_file" });
    expect(pick(findLockFiles(tree("yarn.lock", "pom.xml")), none)).toEqual({ state: "no_front_end" });
  });

  it("two in one folder: package.json decides, or a person does", () => {
    const found = findLockFiles(tree("package.json", "yarn.lock", "package-lock.json"));
    expect(contested(found)).toEqual([""]);
    expect(managerIn('{"packageManager": "yarn@4.1.0"}')).toBe("yarn");
    expect(pick(found, new Map([["", "yarn"]]))).toEqual({ state: "read", paths: ["yarn.lock"] });
    expect(pick(found, new Map([["", null]]))).toMatchObject({ state: "choose", reason: "two_managers" });
  });

  it("skips built and downloaded folders, dot folders and links", () => {
    for (const f of ["node_modules", "bower_components", "vendor", "dist", "build", "target", "out", "bin", "obj", "coverage", "venv", ".cache"])
      expect(findLockFiles(tree(`${f}/package.json`, `${f}/yarn.lock`)), f).toEqual({ lockFiles: [], hasManifest: false });
    expect(findLockFiles([{ path: "yarn.lock", type: "blob", mode: "120000" }, ...tree("package.json")]).lockFiles).toEqual([]);
  });
});

describe("addresses", () => {
  it("are kept without anything secret", () => {
    expect(plainWebAddress("https://user:hidden@ci.example.com/job/1?token=hidden#log")).toBe("https://ci.example.com/job/1");
    expect(plainWebAddress("javascript:alert(1)")).toBeNull();
    for (const raw of ["https://user:hidden@git.example.com/a/b.git?x=hidden", "ssh://user:hidden@git.example.com/a/b.git", "user:hidden@git.example.com:a/b.git"])
      expect(plainRepositoryAddress(raw), raw).not.toContain("hidden");
  });
  it("name one repository however they are written", () => {
    for (const raw of ["https://git.example.com/group/name.git", "git@git.example.com:group/name.git", "ssh://git@git.example.com:2222/group/name.git", "HTTPS://GIT.example.com/group/name/"])
      expect(repositoryAddress(raw), raw).toEqual({ host: "git.example.com", path: "group/name" });
    expect(pathOnServer({ host: "git.example.com", path: "gitlab/group/name" }, "https://git.example.com/gitlab")).toBe("group/name");
    expect(pathOnServer({ host: "git.example.com.evil.example", path: "group/name" }, "https://git.example.com")).toBeNull();
  });
  it("digests and commits only when complete", () => {
    expect(imageDigest(`sha256:${"A".repeat(64)}`)).toBe(`sha256:${"a".repeat(64)}`);
    expect(imageDigest("sha256:abc")).toBeNull();
    expect([isFullCommit("a".repeat(40)), isFullCommit("a".repeat(8)), isFullCommit("main")]).toEqual([true, false, false]);
  });
});

describe("comparing", () => {
  const image = { image: true, source: false }, source = { image: false, source: true };
  it("a change of method is neither a fix nor something new", () => {
    expect(movement(source, null, null, false)).toBe("newly_visible");
    expect(movement(null, source, source, false)).toBe("not_checked");
    expect(movement(source, image, image, false)).toBe("unchanged");
    expect(movement(image, source, source, false)).toBe("unchanged");
    expect(movement(source, null, source, true)).toBe("unchanged");
    expect([movement(source, null, null, true), movement(null, source, source, true)]).toEqual(["added", "gone"]);
    expect([movement(image, null, null, false), movement(null, image, null, false)]).toEqual(["added", "gone"]);
  });
  it("methods are alike only for the same lock files", () => {
    expect(comparableMethods(sourceMethod(["yarn.lock"], false), sourceMethod(["yarn.lock"], true))).toBe(true);
    expect(comparableMethods(sourceMethod(["a/yarn.lock"], true), sourceMethod(["b/yarn.lock"], true))).toBe(false);
    expect(comparableMethods(null, null)).toBe(false);
  });
  it("says so only where there is something to say", () => {
    expect(coverageText(null)).toBeNull();
    expect(coverageText({ checked: 3, notChecked: 0, checkedBefore: 0 })).toBeNull();
    expect(coverageText({ checked: 3, notChecked: 2, checkedBefore: 1 })).toContain("3 of 5 projects");
    expect(sourceNotCheckedText([], () => "")).toBeNull();
  });
});

describe("composer.lock, for repositories without an image", () => {
  const lock = (packages: object[], dev: object[] | null = []) => JSON.stringify({ "content-hash": "x", packages, "packages-dev": dev });
  const read = (packages: object[], dev?: object[] | null) => parseLockFile("composer.lock", lock(packages, dev), '{"require":{"php":"^8.1"}}');

  it("keeps names and versions as written, and leaves out what is for development", () => {
    const found = read(
      [{ name: "guzzlehttp/guzzle", version: "6.5.0" }, { name: "twig/twig", version: "v2.12.0" }, { name: "example/four", version: "1.2.3.4" }, { name: "example/beta", version: "3.0.0-beta1" }, { name: "example/year", version: "2023.10" }],
      [{ name: "phpunit/phpunit", version: "9.6.0" }],
    );
    expect(names(found)).toEqual(["example/beta@3.0.0-beta1", "example/four@1.2.3.4", "example/year@2023.10", "guzzlehttp/guzzle@6.5.0", "twig/twig@v2.12.0"]);
    expect(found).toMatchObject({ leftOut: { development: 1, noVersion: 0 }, mayIncludeDev: false });
    expect(names(read([{ name: "a/b", version: "1.0.0" }], null))).toEqual(["a/b@1.0.0"]);
  });

  it("a branch is no version, and a folder of the repository is not a package of others", () => {
    const found = read([
      { name: "a/b", version: "1.0.0" }, { name: "a/main", version: "dev-main" }, { name: "a/line", version: "2.x-dev" }, { name: "a/nine", version: "9999999-dev" },
      { name: "a/none" }, { name: "a/own", version: "1.0.0", dist: { type: "path", url: "../own" } },
    ]);
    expect(names(found)).toEqual(["a/b@1.0.0"]);
    expect(found.leftOut).toEqual({ development: 0, own: 0, local: 1, noVersion: 4 });
  });

  it("refuses hostile and damaged files", () => {
    const say = (text: string) => problem(() => parseLockFile("composer.lock", text, "{}"));
    expect(say("{}")).toBe("damaged");
    expect(say('{"packages": {"a/b": "1.0"}}')).toBe("damaged");
    expect(say(lock([{ version: "1.0.0" }]))).toBe("damaged");
    expect(say(lock([{ name: "../../etc/passwd", version: "1.0.0" }]))).toBe("damaged");
    expect(say(lock([]))).toBe("no_packages");
    expect(say(lock([], [{ name: "a/b", version: "1.0.0" }]))).toBe("only_development");
    const started = Date.now();
    expect(read([{ name: "a/b", version: "1.0.0" }, { name: "a/c", version: `1.0-${"1-".repeat(120)}!` }]).leftOut.noVersion).toBe(1);
    expect(Date.now() - started).toBeLessThan(500);
  });

  it("is not read for builds: their image has the PHP packages, and what they say stays the same", () => {
    const files = (...paths: string[]) => paths.map((path) => ({ path, type: "blob", mode: "100644" }));
    expect(findLockFiles(files("composer.json", "composer.lock"))).toEqual({ lockFiles: [], hasManifest: false });
    expect(pick(findLockFiles(files("composer.json", "composer.lock")), new Map())).toEqual({ state: "no_front_end" });
    expect(findRepositoryLockFiles(files("composer.json", "composer.lock", "web/package.json", "web/package-lock.json", "vendor/a/composer.json", "vendor/a/composer.lock", "x/yarn.lock")))
      .toEqual({ lockFiles: ["composer.lock", "web/package-lock.json"], withoutLock: [] });
    expect(findRepositoryLockFiles(files("composer.json", "web/package.json", "web/yarn.lock"))).toEqual({ lockFiles: ["web/yarn.lock"], withoutLock: ["composer"] });
  });

  it("spells addresses as Syft does", () => {
    expect(purlOf("composer", { name: "twig/twig", version: "v2.12.0" })).toBe("pkg:composer/twig/twig@v2.12.0");
    expect(purlOf("composer", { name: "a/b", version: "1.0.0+7" })).toBe("pkg:composer/a/b@1.0.0%2B7");
    expect(purlOf("npm", { name: "@a/b", version: "1.0.0" })).toBe("pkg:npm/%40a/b@1.0.0");
  });
});
