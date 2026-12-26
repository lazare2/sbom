import type { SourceLockFile, SourceReason } from "@sbom/shared";
import { LOCK_FILES, type LockFileName } from "./lockfiles.js";

/** Folders that hold what was installed or built, not what the project says about itself. */
const SKIPPED = new Set([
  "node_modules", "bower_components", "vendor", "dist", "build", "target", "out", "bin", "obj", "coverage", "venv",
]);
/** Folders below the top one that are looked into. */
export const MAX_DEPTH = 6;

/** One line of GitLab's listing of a repository's files. */
export interface TreeEntry {
  path: string;
  type: string;
  mode: string;
}

/** What the listing says, before anything is read. */
export interface FoundFiles {
  /** Lock files with a package.json beside them. */
  lockFiles: SourceLockFile[];
  hasManifest: boolean;
}

export const folderOf = (path: string): string => (path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "");
const nameOf = (path: string): string => path.slice(path.lastIndexOf("/") + 1);
export const lockFileName = (path: string): LockFileName | null => {
  const name = nameOf(path);
  return Object.hasOwn(LOCK_FILES, name) ? (name as LockFileName) : null;
};
export const manifestOf = (path: string): string => {
  const folder = folderOf(path);
  return `${folder ? `${folder}/` : ""}${LOCK_FILES[lockFileName(path)!].manifest}`;
};

export function looked(path: string): boolean {
  const folders = path.split("/").slice(0, -1);
  return folders.length <= MAX_DEPTH && !folders.some((f) => SKIPPED.has(f.toLowerCase()) || f.startsWith("."));
}

export function findLockFiles(entries: readonly TreeEntry[]): FoundFiles {
  // Files only: no folders, links (mode 120000) or submodules.
  const files = new Set(entries.filter((e) => e.type === "blob" && e.mode !== "120000" && looked(e.path)).map((e) => e.path));
  const lockFiles = [...files]
    .filter((p) => lockFileName(p) !== null && files.has(manifestOf(p)))
    .sort((a, b) => a.split("/").length - b.split("/").length || (a < b ? -1 : 1))
    .map((path) => ({ path, manager: LOCK_FILES[lockFileName(path)!].manager }));
  const manifests = new Set<string>(Object.values(LOCK_FILES).map((t) => t.manifest));
  return { lockFiles, hasManifest: [...files].some((p) => manifests.has(nameOf(p))) };
}

/** Folders with more than one lock file: their package.json may say which one is used. */
export function contested(found: FoundFiles): string[] {
  const count = new Map<string, number>();
  for (const f of found.lockFiles) count.set(folderOf(f.path), (count.get(folderOf(f.path)) ?? 0) + 1);
  return [...count].filter(([, n]) => n > 1).map(([folder]) => folder);
}

/** `"packageManager": "pnpm@9.1.0"`: pnpm. */
export function managerIn(manifest: string): string | null {
  try {
    const said = (JSON.parse(manifest.replace(/^\uFEFF/, "")) as { packageManager?: unknown }).packageManager;
    return typeof said === "string" ? (/^([a-z]+)@/i.exec(said)?.[1]?.toLowerCase() ?? null) : null;
  } catch {
    return null;
  }
}

export type Picked =
  | { state: "read"; paths: string[] }
  | { state: "choose"; reason: SourceReason; candidates: SourceLockFile[] }
  | { state: "no_lock_file" | "no_front_end" };

/** `managers`: per contested folder, what its package.json names. */
export function pick(found: FoundFiles, managers: ReadonlyMap<string, string | null>): Picked {
  if (found.lockFiles.length === 0) return { state: found.hasManifest ? "no_lock_file" : "no_front_end" };
  let undecided = false;
  const candidates = found.lockFiles.filter((f) => {
    const folder = folderOf(f.path);
    if (!managers.has(folder)) return true;
    const named = found.lockFiles.some((o) => folderOf(o.path) === folder && o.manager === managers.get(folder));
    if (!named) undecided = true;
    return !named || f.manager === managers.get(folder);
  });
  if (undecided) return { state: "choose", reason: "two_managers", candidates };
  if (candidates.length > 1) return { state: "choose", reason: "several_folders", candidates };
  return { state: "read", paths: [candidates[0]!.path] };
}
