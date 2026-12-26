import { describe, expect, it } from "vitest";
import { imageParts, imagesOf, isPhpConstraint, knownImage, parseFile, readFiles } from "../../src/modules/repositories/look/files.js";
import { counts, isDockerfile, languagesOf } from "../../src/modules/repositories/look/kinds.js";

const short = (text: string) => imagesOf(text).images.map((i) => `${i.image ?? i.state}${i.ships ? "*" : ""}`);

describe("what a Dockerfile starts from", () => {
  it.each<[string, string, string[]]>([
    ["one FROM", "FROM php:8.1-fpm\nRUN true", ["php:8.1-fpm*"]],
    ["small letters, BOM and Windows lines", "\uFEFFfrom node:22-alpine\r\nRUN true\r\n", ["node:22-alpine*"]],
    ["the last stage ships", "FROM golang:1.25 AS build\nFROM alpine:3.22\nCOPY --from=build /a /a", ["golang:1.25", "alpine:3.22*"]],
    ["a stage from a stage", "FROM node:22 AS base\nFROM base AS build\nFROM Base", ["node:22*"]],
    ["scratch", "FROM golang:1.25 as b\nFROM scratch", ["golang:1.25", "scratch*"]],
    ["a platform", "FROM --platform=$BUILDPLATFORM golang:1.25", ["golang:1.25*"]],
    ["a digest", `FROM php:8.3@sha256:${"a".repeat(64)}`, [`php:8.3@sha256:${"a".repeat(64)}*`]],
    ["a default of ARG", "ARG V=8.2\nARG IMG=\"php:${V}-cli\"\nFROM ${IMG}", ["php:8.2-cli*"]],
    ["an ARG without a default", "ARG BASE\nFROM $BASE", ["set_by_build*"]],
    ["an ARG inside a stage does not count", "FROM alpine:3.22\nARG V=1\nFROM php:$V", ["alpine:3.22", "set_by_build*"]],
    ["fallbacks", "ARG E=\nFROM php:${E:-8.4}${NOPE:+x}\nFROM node:${N-22}", ["php:8.4", "node:22*"]],
    ["a fallback the reader does not know", "ARG V=8.2\nFROM php:${V%.2}", ["set_by_build*"]],
    ["continued lines with comments between", "FROM \\\n# note\n\n  php:8.4 \\\n AS app\nRUN a", ["php:8.4*"]],
    ["another escape character", "# escape=`\nFROM `\nphp:8.4", ["php:8.4*"]],
    ["a FROM inside a heredoc", "FROM alpine:3.22\nRUN <<EOF\nFROM evil:1\nEOF\nRUN true", ["alpine:3.22*"]],
    ["a heredoc without an end", "FROM alpine:3.22\nRUN echo $((1 <<X))\nFROM php:8.4", ["alpine:3.22", "php:8.4*"]],
    ["a FROM in a comment", "# FROM a:1\nFROM b:2", ["b:2*"]],
    ["nothing", "", []],
  ])("%s", (_name, text, expected) => expect(short(text)).toEqual(expected));

  it("never keeps a password or a token", () => {
    const token = ["glpat", "abcdefgh12345678"].join("-");
    for (const text of ["ARG P=hunter2 secret\nFROM user:hunter2@host/img", `FROM php:${token}`, "FROM php:8.1;hunter2", "FROM $(hunter2)", "ARG X='hunter2 x'\nFROM $X"]) {
      const found = imagesOf(text);
      expect(JSON.stringify(found), text).not.toMatch(/hunter2|glpat/);
    }
  });

  it("stops at many stages and says so", () => {
    const found = imagesOf("FROM a:1\n".repeat(400));
    expect(found.images).toHaveLength(50);
    expect(found.partly).toBe(true);
  });
});

describe("image names", () => {
  it.each<[string, string | null, string | null]>([
    ["php:8.2-fpm", "php", "8.2"], ["php:latest", "php", null], ["php", "php", null], ["library/php:8", "php", "8"],
    ["registry.example.com/hub/library/php:8.2", "php", "8.2"], ["registry.example.com:5000/node:v22.1.0", "node", "22.1.0"],
    ["mycompany/php:8.2", null, null], ["golang:1.25.3-alpine", "go", "1.25.3"], ["openjdk:8u342-jdk", "openjdk", "8"],
    ["eclipse-temurin:21.0.1_12-jre", "java", "21.0.1"], ["amazoncorretto:17", "corretto", "17"], ["debian:bookworm-slim", "debian", "12"],
    ["ubuntu:jammy", "ubuntu", "22.04"], ["debian:stable", "debian", null], ["mcr.microsoft.com/dotnet/aspnet:8.0", "dotnet", "8.0"], ["nginx:1.25", null, null],
  ])("%s", (image, product, version) => {
    const parts = imageParts(image)!;
    expect(knownImage(parts.name, parts.tag)).toEqual({ product, version });
  });
  it.each(["a b", "http://host/x", "UPPER/x:1", "x:", "x@sha256:12", "/x", "x//y", "", "x:tag:tag"])("refuses %s", (image) => expect(imageParts(image)).toBeNull());
});

describe("composer.json", () => {
  const php = (doc: unknown) => parseFile({ kind: "composer", path: "composer.json", text: typeof doc === "string" ? doc : JSON.stringify(doc) });
  it("says what it asks for, as written, the platform first", () => {
    expect(php({ require: { php: "^8.1" } }).php).toBe("^8.1");
    expect(php({ require: { php: "^8.1" }, config: { platform: { php: "8.1.27" } } }).php).toBe("8.1.27");
    expect(php({ require: { php: ">=7.4 <8.3 || ~8.4.0" } }).php).toBe(">=7.4 <8.3 || ~8.4.0");
    expect(php({ require: {} })).toMatchObject({ php: null, partly: false });
  });
  it("drops what is not a version", () => {
    for (const said of ["hunter2", "8.1 hunter2", "$(id)", "=".repeat(200)]) expect(isPhpConstraint(said), said).toBe(false);
    expect(php({ require: { php: "hunter2" } })).toMatchObject({ php: null, partly: true });
    expect(php("{ not json")).toMatchObject({ php: null, partly: true });
    expect(php('{"__proto__":{"require":{"php":"8.1"}},"require":[1]}').php).toBeNull();
  });
});

describe("hostile files", () => {
  it.each([
    ["spaces", `FROM ${" ".repeat(190_000)}x`], ["dollars", `ARG A=${"$A".repeat(50_000)}\nFROM $A`], ["braces", `FROM ${"${A:-".repeat(30_000)}`],
    ["heredocs", `RUN ${"<<A ".repeat(40_000)}\n${"A\n".repeat(10_000)}`], ["heredocs after their ends", `${"A\n".repeat(50_000)}RUN ${"<<A ".repeat(25_000)}`],
    ["continuations", "\\\n".repeat(90_000)],
    ["growing", `${Array.from({ length: 60 }, (_, i) => `ARG A${i + 1}=$A${i}$A${i}`).join("\n").replace("$A0$A0", "xx")}\nFROM $A60`],
  ])("%s end quickly", (_name, text) => {
    const start = Date.now();
    imagesOf(text);
    expect(Date.now() - start).toBeLessThan(2_000);
  });
  it("is read in a thread, and given up when it takes too long", async () => {
    expect((await readFiles([{ kind: "dockerfile", path: "Dockerfile", text: "FROM php:8.4" }]))?.[0]?.images[0]?.image).toBe("php:8.4");
    expect(await readFiles([{ kind: "dockerfile", path: "Dockerfile", text: "FROM php:8.4" }], { timeoutMs: 0 })).toBeNull();
  });
});

describe("file names", () => {
  it("knows every row of the table", () => {
    expect(languagesOf(["a/package.json"])).toEqual(["JavaScript"]);
    expect(languagesOf(["pnpm-lock.yaml", "yarn.lock", "package-lock.json"])).toEqual(["JavaScript"]);
    expect(languagesOf(["composer.lock", "composer.json"])).toEqual(["PHP"]);
    expect(languagesOf(["pom.xml", "build.gradle", "build.gradle.kts"])).toEqual(["Java or Kotlin"]);
    expect(languagesOf(["App.csproj", "App.sln"])).toEqual([".NET"]);
    expect(languagesOf(["requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock"])).toEqual(["Python"]);
    expect(languagesOf(["go.mod", "Gemfile.lock", "Cargo.lock"])).toEqual(["Go", "Ruby", "Rust"]);
    for (const f of ["Podfile.lock", "Package.resolved", "pubspec.lock", "app/src/main/AndroidManifest.xml"]) expect(languagesOf([f])).toEqual(["Mobile app"]);
    expect(languagesOf(["constructor", "README.md"])).toEqual([]);
  });
  it("knows Dockerfiles", () => {
    expect(["Dockerfile", "a/dockerfile", "Dockerfile.prod", "web.Dockerfile", "Containerfile"].every(isDockerfile)).toBe(true);
    expect(["Dockerfile.dockerignore", "docker-compose.yml", "MyDockerfile", "Dockerfiles/x"].some(isDockerfile)).toBe(false);
  });
  it("follows no links, submodules or other people's folders", () => {
    const file = (path: string, type = "blob", mode = "100644") => counts({ path, type, mode });
    expect(file("Dockerfile")).toBe(true);
    expect(file("Dockerfile", "blob", "120000")).toBe(false);
    expect(file("Dockerfile", "commit", "160000")).toBe(false);
    expect(file("web/node_modules/x/Dockerfile")).toBe(false);
    expect(file("build/Dockerfile")).toBe(true);
  });
});
