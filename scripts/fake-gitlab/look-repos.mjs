// Made-up repositories for Administration > Repositories in the demo: what nobody checks, old base images,
// PHP sites without an image, a mobile app, several Dockerfiles, one too large, one that may not be read.
import { createHash } from "node:crypto";

const readme = { "README.md": "Example\n" };
const many = (folder, n) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`${folder}/page-${i}.html`, ""]));
const php = (version, more = {}) => ({ "composer.json": JSON.stringify({ name: "example/site", require: { php: version } }), "index.php": "", ...more });
// Lock files with old, real package versions, so the scanners have something to say.
const composerLock = (packages, dev = {}) => {
  const list = (all) => Object.entries(all).map(([name, version]) => ({ name, version, type: "library" }));
  return JSON.stringify({ packages: list(packages), "packages-dev": list(dev) });
};
const npmLock = (packages, dev = {}) =>
  JSON.stringify({ name: "example", lockfileVersion: 3, packages: Object.fromEntries([["", { name: "example" }],
    ...Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version }]), ...Object.entries(dev).map(([name, version]) => [`node_modules/${name}`, { version, dev: true }])]) });

/** id, path, files, and what GitLab says otherwise. closed: the code is refused. */
export const LOOK_REPOS = [
  { id: 6001, path: "sites/museum", files: { ...readme, ...php("^7.4"), "vendor/autoload.php": "", ...many("vendor/example/lib", 300),
    "composer.lock": composerLock({ "guzzlehttp/guzzle": "6.5.0", "guzzlehttp/psr7": "1.6.1", "twig/twig": "v2.12.0", "symfony/http-foundation": "v4.4.0", "symfony/polyfill-mbstring": "v1.13.1", "phpmailer/phpmailer": "v6.1.3", "monolog/monolog": "1.25.3", "example/theme": "dev-main" }, { "phpunit/phpunit": "8.5.0", "mockery/mockery": "1.3.1" }),
    "theme/package.json": "{}", "theme/package-lock.json": npmLock({ jquery: "3.4.1", lodash: "4.17.15", bootstrap: "4.6.2" }, { webpack: "4.41.0", sass: "1.24.0", "demo-evil-bundler": "2.0.1" }) }, languages: { PHP: 71.2, JavaScript: 22.4, CSS: 6.4 }, at: "2025-06-02" },
  { id: 6002, path: "sites/city-guide", files: { ...readme, ...php(">=8.1"), "package.json": "{}", "docker/Dockerfile": "FROM php:8.2-apache\nCOPY . /var/www/html\n" }, languages: { PHP: 64, Vue: 30, SCSS: 6 }, at: "2026-12-09" },
  { id: 6003, path: "mobile/rider-app", files: { ...readme, "ios/Podfile.lock": "", "android/app/src/main/AndroidManifest.xml": "", "android/build.gradle.kts": "" }, languages: { Kotlin: 52, Swift: 47, Shell: 1 }, at: "2026-12-23" },
  {
    id: 6004, path: "platform/build-images", at: "2026-12-15", languages: { Dockerfile: 90, Shell: 10 },
    files: {
      ...readme, "node/Dockerfile": "FROM node:20-bookworm\n", "php/Dockerfile": "FROM php:8.4-cli\n", "proxy/Dockerfile": "FROM nginx:latest\n",
      "tools/ci.Dockerfile": "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n",
    },
  },
  { id: 6005, path: "platform/data-archive", files: Object.assign({ ...readme, "package.json": "{}" }, ...Array.from({ length: 80 }, (_, i) => many(`year-${i}`, 120))), languages: { HTML: 80, JavaScript: 20 }, at: "2026-11-30" },
  { id: 6006, path: "platform/private-tools", files: {}, closed: true, at: "2026-12-21" },
  { id: 6007, path: "platform/new-idea", files: null, at: "2026-12-18" },
  { id: 6008, path: "storefront/legacy-api", files: { ...readme, ...php("^8.0"), "composer.lock": "<<<<<<< HEAD", Dockerfile: "FROM php:8.1-fpm\n" }, languages: { PHP: 97, Shell: 3 }, at: "2026-12-11" },
  { id: 6012, path: "sites/events", files: { ...readme, "package.json": "{}", "package-lock.json": npmLock({ "demo-evil-colors": "1.4.2", minimist: "1.2.0", express: "4.17.1", ms: "2.1.3" }, { eslint: "8.0.0" }) }, languages: { JavaScript: 85, CSS: 15 }, at: "2026-12-19" },
  { id: 6013, path: "sites/press", files: { ...readme, "package.json": "{}", "package-lock.json": npmLock({ ms: "2.1.3", picocolors: "1.1.1" }) }, languages: { JavaScript: 100 }, at: "2026-12-16" },
  { id: 6009, path: "payments/refund-jobs", files: { ...readme, "requirements.txt": "", Dockerfile: "FROM python:3.12-slim\n" }, languages: { Python: 100 }, at: "2026-12-17" },
  { id: 6010, path: "ana.example/notes", personal: true, files: readme, at: "2026-12-01" },
  { id: 6011, path: "sam.example/trial", personal: true, files: { Dockerfile: "FROM alpine:3.12\n" }, at: "2026-10-01" },
];

/** What the other repositories hold: one of these each, always the same one. */
const KINDS = [
  [{ "package.json": "{}", "package-lock.json": npmLock({ vue: "3.5.13", ms: "2.1.3" }), Dockerfile: "FROM node:22-alpine AS build\nRUN npm ci\nFROM nginx:1.29-alpine\nCOPY --from=build /app/dist /usr/share/nginx/html\n" }, { TypeScript: 88, CSS: 12 }],
  [{ "pom.xml": "", Dockerfile: "FROM eclipse-temurin:21-jre\n" }, { Java: 99, Shell: 1 }],
  [{ "go.mod": "", Dockerfile: "FROM golang:1.25 AS build\nFROM scratch\nCOPY --from=build /app /app\n" }, { Go: 98, Makefile: 2 }],
  [{ "Api/Api.csproj": "", "Api.sln": "", Dockerfile: "FROM mcr.microsoft.com/dotnet/aspnet:8.0\n" }, { "C#": 96, HTML: 4 }],
  [{ "pyproject.toml": "", Dockerfile: "FROM python:3.12-slim\n" }, { Python: 100 }],
  [{ "scripts/run.sh": "" }, { Shell: 100 }],
];

/** The files and languages of any repository the server knows; `source` are the files of a source-packages repository. */
export function lookOf(id, source) {
  const made = LOOK_REPOS.find((r) => r.id === id);
  if (made) return { files: made.files, languages: made.languages ?? {}, closed: made.closed ?? false };
  if (source) return { files: source, languages: { JavaScript: 90, CSS: 10 }, closed: false };
  const [files, languages] = KINDS[id % KINDS.length];
  return { files: { ...readme, ...files }, languages, closed: false };
}
export const headOf = (id) => createHash("sha1").update(`look ${id}`).digest("hex");

/** GitLab's answer for a list of files: folders too, one level or all, from a folder on. */
export function treeOf(files, folder, deep) {
  const at = folder ? `${folder}/` : "";
  const names = Object.keys(files);
  const trees = new Set(names.flatMap((p) => p.split("/").slice(0, -1).map((_, i, parts) => parts.slice(0, i + 1).join("/"))));
  const inside = (p) => p.startsWith(at) && (deep || !p.slice(at.length).includes("/"));
  const entry = (type) => (p) => ({ path: p, name: p.split("/").pop(), type, mode: type === "tree" ? "040000" : "100644" });
  return [...[...trees].filter(inside).map(entry("tree")), ...names.filter(inside).map(entry("blob"))];
}
