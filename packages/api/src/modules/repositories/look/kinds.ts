import type { RepositoryLanguage } from "@sbom/shared";
import type { TreeEntry } from "../../source/find.js";

/** What a file's name says about a repository. The only place these names stand. */
const BY_NAME: Record<string, RepositoryLanguage> = {
  "package.json": "JavaScript", "package-lock.json": "JavaScript", "npm-shrinkwrap.json": "JavaScript", "yarn.lock": "JavaScript", "pnpm-lock.yaml": "JavaScript",
  "composer.json": "PHP", "composer.lock": "PHP",
  "pom.xml": "Java or Kotlin", "build.gradle": "Java or Kotlin", "build.gradle.kts": "Java or Kotlin",
  "requirements.txt": "Python", "pyproject.toml": "Python", "poetry.lock": "Python", "pipfile.lock": "Python",
  "go.mod": "Go", "gemfile.lock": "Ruby", "cargo.lock": "Rust",
  "podfile.lock": "Mobile app", "package.resolved": "Mobile app", "pubspec.lock": "Mobile app", "androidmanifest.xml": "Mobile app",
};
const BY_ENDING: Array<[string, RepositoryLanguage]> = [[".csproj", ".NET"], [".sln", ".NET"]];

/** Folders with other people's code: a file in them says nothing about the repository. */
const SKIPPED = new Set(["vendor", "node_modules", "bower_components"]);
export const isSkippedFolder = (path: string): boolean => SKIPPED.has(path.slice(path.lastIndexOf("/") + 1).toLowerCase());

const nameOf = (path: string): string => path.slice(path.lastIndexOf("/") + 1).toLowerCase();
/** A plain file outside the skipped folders. Links (mode 120000) and submodules are not followed. */
export const counts = (e: TreeEntry): boolean =>
  e.type === "blob" && e.mode !== "120000" && !e.path.split("/").slice(0, -1).some((f) => SKIPPED.has(f.toLowerCase()));

export function languagesOf(paths: readonly string[]): RepositoryLanguage[] {
  const found = new Set<RepositoryLanguage>();
  for (const path of paths) {
    const name = nameOf(path);
    const kind = Object.hasOwn(BY_NAME, name) ? BY_NAME[name] : BY_ENDING.find(([end]) => name.endsWith(end))?.[1];
    if (kind) found.add(kind);
  }
  return [...found].sort();
}

/** Dockerfile, Dockerfile.*, *.Dockerfile and Containerfile; not a Dockerfile's own ignore list. */
export function isDockerfile(path: string): boolean {
  const name = nameOf(path);
  if (name.endsWith(".dockerignore")) return false;
  return name === "dockerfile" || name === "containerfile" || name.startsWith("dockerfile.") || name.endsWith(".dockerfile");
}
export const isComposer = (path: string): boolean => nameOf(path) === "composer.json";

/** The ones nearest the top first, then by name. */
export const nearestFirst = (a: string, b: string): number => a.split("/").length - b.split("/").length || (a < b ? -1 : a > b ? 1 : 0);
