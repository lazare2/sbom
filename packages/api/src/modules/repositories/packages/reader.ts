import type { RepositoryPackagesState, SourceLeftOut } from "@sbom/shared";
import { PACKAGES_MAX_REQUESTS } from "@sbom/shared";
import { folderOf, looked, type TreeEntry } from "../../source/find.js";
import { LockFileError, readLockFile, REPOSITORY_LOCK_FILES, type LockedPackage, type LockFileProblem, type RepositoryLockFileName } from "../../source/lockfiles.js";
import { purlOf as npmPurl } from "../../source/reader.service.js";
import { gitlabFile, GitlabError, TooLargeError, type GitlabTarget } from "../gitlab-client.js";
import { nearestFirst } from "../look/kinds.js";
import type { LookResult } from "../look/reader.js";

/** Raise when more lock files are found, or one is read better: chosen repositories are read again. */
export const PACKAGES_READER = 1;

/** Each needs the file and the manifest beside it. */
const MOST_LOCK_FILES = PACKAGES_MAX_REQUESTS / 2;
const LOCK_BYTES = 30_000_000;
const MANIFEST_BYTES = 2_000_000;

export type RepositoryFileProblem = LockFileProblem | "too_large" | "not_allowed";
/** Not a failure: the file was read, and there is nothing in it for the scanners. */
export const NOTHING_IN_IT: readonly RepositoryFileProblem[] = ["no_packages", "only_development"];

export interface ReadPackage extends LockedPackage {
  ecosystem: string;
  purl: string;
}
export interface ReadLockFile {
  path: string;
  manager: string;
  problem: RepositoryFileProblem | null;
  ecosystem: string;
  packages: ReadPackage[];
  /** Used for building only; null when they are not known. */
  development: LockedPackage[] | null;
  mayIncludeDev: boolean;
  leftOut: SourceLeftOut | null;
}
export interface ReadPackages {
  state: RepositoryPackagesState;
  /** requests, lock_files, files, no_npm_lock, no_composer_lock: why it is incomplete. */
  reasons: string[];
  files: ReadLockFile[];
}

const nameOf = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const typeOf = (path: string) => (Object.hasOwn(REPOSITORY_LOCK_FILES, nameOf(path)) ? REPOSITORY_LOCK_FILES[nameOf(path) as RepositoryLockFileName] : null);
const beside = (path: string, name: string) => (folderOf(path) ? `${folderOf(path)}/${name}` : name);

/** The same spelling Syft uses, so a package in an image and in a lock file is one package. */
export const purlOf = (ecosystem: string, p: LockedPackage): string =>
  ecosystem === "composer" ? `pkg:composer/${p.name}@${p.version.replaceAll("+", "%2B")}` : npmPurl(p);

/** The lock files with a manifest beside them, and the ecosystems that have a manifest and no lock file at all. */
export function findRepositoryLockFiles(entries: readonly TreeEntry[]): { lockFiles: string[]; withoutLock: string[] } {
  // Files only: no folders, links (mode 120000) or submodules.
  const files = new Set(entries.filter((e) => e.type === "blob" && e.mode !== "120000" && looked(e.path)).map((e) => e.path));
  const lockFiles = [...files].filter((p) => typeOf(p) !== null && files.has(beside(p, typeOf(p)!.manifest))).sort(nearestFirst);
  const locked = new Set<string>(lockFiles.map((p) => typeOf(p)!.ecosystem));
  const asked = new Set<string>(Object.values(REPOSITORY_LOCK_FILES).filter((t) => [...files].some((p) => nameOf(p) === t.manifest)).map((t) => t.ecosystem));
  return { lockFiles, withoutLock: [...asked].filter((e) => !locked.has(e)).sort() };
}

/**
 * Reads the lock files of one repository at the commit it was just looked at. Only these files and the
 * manifests beside them are downloaded; their text goes to the reading thread and nowhere else.
 */
export class LockFilesReader {
  requests = 0;

  constructor(
    private readonly target: GitlabTarget,
    private readonly pause: () => Promise<void>,
  ) {}

  async read(repoId: number, looked: LookResult): Promise<ReadPackages> {
    if (!looked.tree || !looked.commitSha) return { state: looked.state === "empty" ? "none" : "not_read", reasons: looked.state === "empty" ? [] : ["code"], files: [] };
    const { lockFiles, withoutLock } = findRepositoryLockFiles(looked.tree.entries);
    const reasons = looked.tree.complete ? [] : ["requests"];
    if (lockFiles.length === 0) {
      const state = reasons.length > 0 ? "incomplete" : withoutLock.length > 0 ? "no_lock_file" : "none";
      return { state, reasons, files: [] };
    }
    if (lockFiles.length > MOST_LOCK_FILES) reasons.push("lock_files");
    for (const ecosystem of withoutLock) reasons.push(`no_${ecosystem}_lock`);
    const files: ReadLockFile[] = [];
    for (const path of lockFiles.slice(0, MOST_LOCK_FILES)) files.push(await this.one(repoId, looked.commitSha, path));
    const failed = files.filter((f) => f.problem !== null && !NOTHING_IN_IT.includes(f.problem));
    if (failed.length > 0) reasons.push("files");
    return { state: failed.length === files.length ? "not_read" : reasons.length > 0 ? "incomplete" : "read", reasons, files };
  }

  private async one(repoId: number, commit: string, path: string): Promise<ReadLockFile> {
    const type = typeOf(path)!;
    const empty = { path, manager: type.manager, ecosystem: type.ecosystem, development: null, packages: [], mayIncludeDev: false, leftOut: null };
    try {
      const lock = await this.download(repoId, commit, path, LOCK_BYTES);
      const manifest = await this.download(repoId, commit, beside(path, type.manifest), MANIFEST_BYTES);
      if (lock === null || manifest === null) return { ...empty, problem: "not_allowed" };
      const found = await readLockFile(nameOf(path) as RepositoryLockFileName, lock, manifest);
      const packages = found.packages.map((p) => ({ ...p, ecosystem: type.ecosystem, purl: purlOf(type.ecosystem, p) }));
      return { ...empty, problem: null, packages, development: found.development, mayIncludeDev: found.mayIncludeDev, leftOut: found.leftOut };
    } catch (error) {
      if (error instanceof LockFileError) return { ...empty, problem: error.code, development: error.development };
      if (error instanceof TooLargeError) return { ...empty, problem: "too_large" };
      if (error instanceof GitlabError && error.status === 403) return { ...empty, problem: "not_allowed" };
      throw error;
    }
  }

  private async download(repoId: number, commit: string, path: string, bytes: number): Promise<string | null> {
    this.requests++;
    try {
      return await gitlabFile(this.target, repoId, commit, path, bytes, true);
    } finally {
      await this.pause();
    }
  }
}
