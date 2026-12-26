import { parentPort, Worker, workerData } from "node:worker_threads";
import { parseAllDocuments } from "yaml";

/**
 * Reads the packages out of a lock file. Nothing is run and nothing is downloaded: a lock file is
 * text that already names every package and its exact version.
 *
 * The files come from repositories and are not trusted, so `readLockFile` works in a thread of its own with a
 * limit on memory and time. That thread runs this same file, which is why it imports nothing of the
 * platform's own.
 *
 * A lock file version nobody has checked this reader against is refused, never read in part.
 * Checked against npm, yarn, pnpm and Syft: docs/scanning.md says where they differ and why.
 *
 * To add a kind of lock file: an entry in `LOCK_FILES`, its reader below, and a test.
 */

/** Raise when a reader is corrected: files read by an older one are read again. */
export const READER_VERSION = 1;
/** The same for the packages used for building only: raising this one reads only those again. */
export const BUILD_READER = 1;

export const LOCK_FILES = {
  "package-lock.json": { kind: "npm", manager: "npm", ecosystem: "npm", manifest: "package.json", read: npm },
  "yarn.lock": { kind: "yarn", manager: "yarn", ecosystem: "npm", manifest: "package.json", read: yarn },
  "pnpm-lock.yaml": { kind: "pnpm", manager: "pnpm", ecosystem: "npm", manifest: "package.json", read: pnpm },
} as const satisfies Record<string, LockFileType>;
export type LockFileName = keyof typeof LOCK_FILES;

/**
 * Also read in repositories no project checks (repositories/packages). Not for builds: there the image
 * has the PHP packages already. A correction here raises PACKAGES_READER, not READER_VERSION.
 */
export const REPOSITORY_LOCK_FILES = {
  ...LOCK_FILES,
  "composer.lock": { kind: "composer", manager: "composer", ecosystem: "composer", manifest: "composer.json", read: composer },
} as const satisfies Record<string, LockFileType>;
export type RepositoryLockFileName = keyof typeof REPOSITORY_LOCK_FILES;

interface LockFileType {
  kind: string;
  /** Its name in package.json's `packageManager`. */
  manager: string;
  ecosystem: string;
  manifest: string;
  read: (lock: string, manifest: Manifest) => Found;
}

export interface LockFileLimits {
  timeoutMs: number;
  memoryMb: number;
  packages: number;
}
const LIMITS: LockFileLimits = { timeoutMs: 60_000, memoryMb: 1024, packages: 50_000 };

export interface LockedPackage {
  name: string;
  version: string;
}

/** Entries that are not in the list, by reason. */
export interface LeftOut {
  /** Only used while developing or testing. */
  development: number;
  /** The project's own packages in the same repository (workspaces). */
  own: number;
  /** Links and local folders or files. */
  local: number;
  /** No exact version, such as a git address. */
  noVersion: number;
}

export interface LockFileContents {
  packages: LockedPackage[];
  /** Used for developing and building only. Null: more than allowed. */
  development: LockedPackage[] | null;
  leftOut: LeftOut;
  /** The lock file does not say which packages are for development only, so they are in the list. */
  mayIncludeDev: boolean;
}

export type LockFileProblem = "damaged" | "unknown_version" | "no_packages" | "only_development" | "too_many_packages" | "too_slow" | "too_much_memory";

export class LockFileError extends Error {
  code: LockFileProblem;
  /** With `only_development`: what it lists. */
  development: LockedPackage[] | null = null;
  constructor(code: LockFileProblem, message: string, development: LockedPackage[] | null = null) {
    super(message);
    this.code = code;
    this.development = development;
  }
}

type Manifest = Record<string, unknown>;
/** One entry of a lock file. `dev` null: the file does not say. */
interface Entry {
  name: string;
  version: unknown;
  dev: boolean | null;
  skip?: "own" | "local";
}
interface Found {
  entries: Entry[];
  /** Which entries are for development only could not be worked out. */
  unknownDev?: boolean;
}

// ---- in a thread of its own ---------------------------------------------------------------------

export function readLockFile(file: RepositoryLockFileName, lock: string, manifest: string, limits: Partial<LockFileLimits> = {}): Promise<LockFileContents> {
  const { timeoutMs, memoryMb, packages } = { ...LIMITS, ...limits };
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL(import.meta.url), {
      workerData: { lockFileJob: { file, lock, manifest, packages } },
      resourceLimits: { maxOldGenerationSizeMb: memoryMb },
      env: {},
      execArgv: [],
    });
    const timer = setTimeout(() => {
      reject(new LockFileError("too_slow", `Reading took longer than ${Math.round(timeoutMs / 1000)} seconds.`));
      void worker.terminate();
    }, timeoutMs);
    const end = (settle: () => void) => {
      clearTimeout(timer);
      settle();
      void worker.terminate();
    };
    worker.on("message", (m: { ok?: LockFileContents; code?: LockFileProblem; message?: string; development?: LockedPackage[] | null }) =>
      end(() => (m.ok ? resolve(m.ok) : reject(new LockFileError(m.code!, m.message!, m.development ?? null)))),
    );
    worker.on("error", (error: NodeJS.ErrnoException) =>
      end(() =>
        reject(error.code === "ERR_WORKER_OUT_OF_MEMORY" ? new LockFileError("too_much_memory", "Reading it needs more memory than allowed.") : error),
      ),
    );
    worker.on("exit", () => end(() => reject(new LockFileError("damaged", "Reading stopped without an answer."))));
  });
}

// ---- the list -----------------------------------------------------------------------------------

const NAME = /^(@[a-z0-9~._-]+\/)?[a-z0-9~._-]+$/i;
const VERSION = /^\d+\.\d+\.\d+(-[0-9a-z.-]+)?(\+[0-9a-z.-]+)?$/i;

const PHP_NAME = /^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/i;
/** "v2.4.0", "1.2.3.4", "3.0.0-beta1", "2023.10". A branch ("dev-main", "2.x-dev") is no version: it moves. */
const PHP_VERSION = /^v?\d+(?:\.\d+){0,3}(?:[-+_.]?[a-z][0-9a-z.+-]*|[-+]\d[0-9a-z.+-]*)?$/i;
const isPhpVersion = (v: string) => PHP_VERSION.test(v) && !/^dev-|[-.]?dev$/i.test(v);

/** The same without a thread: for the thread itself, and tests. */
export function parseLockFile(file: RepositoryLockFileName, lock: string, manifest: string, most: number = LIMITS.packages): LockFileContents {
  const type = REPOSITORY_LOCK_FILES[file];
  const php = type.ecosystem === "composer";
  const { entries, unknownDev } = type.read(lock.replace(/^\uFEFF/, ""), object(json(manifest, type.manifest), type.manifest));
  const leftOut: LeftOut = { development: 0, own: 0, local: 0, noVersion: 0 };
  const kept = new Map<string, LockedPackage>();
  const development = new Map<string, LockedPackage>();
  const without = new Map<string, "own" | "local" | "noVersion">();
  for (const e of entries) {
    if (e.skip) {
      without.set(`${e.skip}:${e.name}`, e.skip);
      continue;
    }
    if (!(php ? PHP_NAME : NAME).test(e.name) || e.name.length > 214) throw damaged(`"${e.name.slice(0, 60)}" is not a package name.`);
    if (typeof e.version !== "string" || e.version.length > 256 || !(php ? isPhpVersion(e.version) : VERSION.test(e.version))) {
      without.set(`noVersion:${e.name}:${String(e.version)}`, "noVersion");
      continue;
    }
    const key = `${e.name}@${e.version}`;
    if (e.dev === true) development.set(key, { name: e.name, version: e.version });
    else kept.set(key, { name: e.name, version: e.version });
  }
  for (const reason of without.values()) leftOut[reason]++;
  for (const key of kept.keys()) development.delete(key);
  leftOut.development = development.size;
  const building = development.size > most ? null : sorted(development);
  if (kept.size > most) {
    throw new LockFileError("too_many_packages", `It lists ${kept.size.toLocaleString("en-US")} packages, more than the ${most.toLocaleString("en-US")} allowed.`);
  }
  if (kept.size === 0) {
    if (leftOut.development > 0) throw new LockFileError("only_development", "It lists only packages used for development.", building);
    throw new LockFileError("no_packages", "It lists no packages.");
  }
  return { packages: sorted(kept), development: building, leftOut, mayIncludeDev: unknownDev === true };
}

const sorted = (list: Map<string, LockedPackage>) => [...list.values()].sort((a, b) => order(a.name, b.name) || order(a.version, b.version));
const order = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const damaged = (message: string) => new LockFileError("damaged", message);
const unknown = (version: unknown) =>
  new LockFileError("unknown_version", `Its format version (${String(version ?? "none").slice(0, 20)}) is not one the platform can read.`);

function json(text: string, what: string): unknown {
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw damaged(`${what} is not valid JSON.`);
  }
}

function object(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw damaged(`${what} is not what it should be.`);
  return value as Record<string, unknown>;
}
const optional = (value: unknown, what: string) => (value === undefined || value === null ? {} : object(value, what));

/** YAML without its extras: anchors that multiply (a small file that grows without end) are refused. */
function yaml(text: string): Record<string, unknown> {
  // pnpm may put a second document, about pnpm itself, before the project's own.
  const doc = parseAllDocuments(text, { uniqueKeys: false, logLevel: "error" }).at(-1);
  if (!doc || !("errors" in doc) || doc.errors.length > 0) throw damaged("It is not valid YAML.");
  return object(doc.toJS({ maxAliasCount: 0 }), "The lock file");
}

/** The packages package.json asks for outside development, by the name used in the code. */
function wanted(manifest: Manifest): Array<[string, string]> {
  return ["dependencies", "optionalDependencies"].flatMap((field) =>
    Object.entries(optional(manifest[field], `package.json ${field}`)).map(([n, r]) => [n, String(r)] as [string, string]),
  );
}

/** Everything reachable from `start`; null when an edge leads nowhere, so nothing certain can be said. */
function reach(start: string[], next: (key: string) => Array<string | null>): Set<string> | null {
  const seen = new Set<string>();
  const todo = [...start];
  while (todo.length > 0) {
    const key = todo.pop()!;
    if (seen.has(key)) continue;
    seen.add(key);
    for (const n of next(key)) {
      if (n === null) return null;
      if (!seen.has(n)) todo.push(n);
    }
  }
  return seen;
}

// ---- npm ----------------------------------------------------------------------------------------

function npm(lock: string): Found {
  const doc = object(json(lock, "The lock file"), "The lock file");
  const version = doc.lockfileVersion;
  if (version !== 1 && version !== 2 && version !== 3) throw unknown(version);
  const entries: Entry[] = [];
  if (version !== 1 && doc.packages !== undefined) {
    for (const [path, value] of Object.entries(object(doc.packages, "packages"))) {
      if (path === "") continue;
      const p = object(value, `The entry ${path}`);
      const at = path.lastIndexOf("node_modules/");
      const name = typeof p.name === "string" ? p.name : at < 0 ? path : path.slice(at + "node_modules/".length);
      if (at < 0) entries.push({ name: path, version: p.version, dev: null, skip: "own" });
      // The link to a package of the repository: the package itself is counted above.
      else if (p.link === true) {
        const target = String(p.resolved ?? "");
        if (!(target in object(doc.packages, "packages"))) entries.push({ name: path, version: null, dev: null, skip: "local" });
      } else if (typeof p.resolved === "string" && p.resolved.startsWith("file:")) entries.push({ name: path, version: null, dev: null, skip: "local" });
      else entries.push({ name, version: p.version, dev: p.dev === true });
    }
    return { entries };
  }
  if (version === 3) throw damaged("It has no list of packages.");
  const walk = (dependencies: unknown, depth: number): void => {
    if (depth > 200) throw damaged("Its packages are nested too deeply.");
    for (const [name, value] of Object.entries(optional(dependencies, "dependencies"))) {
      const p = object(value, `The entry ${name}`);
      const said = String(p.version ?? "");
      const alias = /^npm:(.+)@([^@]+)$/.exec(said);
      if (said.startsWith("file:") || said.startsWith("link:")) entries.push({ name, version: null, dev: null, skip: "local" });
      else entries.push({ name: alias ? alias[1]! : name, version: alias ? alias[2] : p.version, dev: p.dev === true });
      walk(p.dependencies, depth + 1);
    }
  };
  walk(doc.dependencies, 0);
  return { entries };
}

// ---- yarn ---------------------------------------------------------------------------------------

interface YarnEntry {
  name: string;
  version: string | null;
  skip?: "own" | "local";
  /** What it needs, as the keys the lock file uses. */
  needs: string[];
}

function yarn(lock: string, manifest: Manifest): Found {
  const berry = /^__metadata:/m.test(lock);
  if (!berry && !/^# yarn lockfile v1\s*$/m.test(lock)) throw unknown(/^# yarn lockfile (v\S+)/m.exec(lock)?.[1]);
  const byKey = berry ? yarnBerry(lock) : yarnClassic(lock);
  const entries = new Set(byKey.values());
  /*
    Neither yarn says which packages are for development only. In a project of one package it
    follows from package.json: what cannot be reached from its dependencies. With workspaces the other
    package.json files would be needed too, and an entry that cannot be followed (a resolution set by
    hand) makes the rest uncertain: then everything stays, marked.
  */
  let used: Set<YarnEntry> | null = null;
  // A range replaced by hand ("resolutions") has no key; with one entry of that name it can only be that one.
  const onlyOne = new Map<string, YarnEntry | undefined>();
  for (const [key, e] of byKey) onlyOne.set(split(key)[0], onlyOne.has(split(key)[0]) && onlyOne.get(split(key)[0]) !== e ? undefined : e);
  if (manifest.workspaces === undefined) {
    const keyOf = (name: string, range: string) => `${name}@${berry && !/^[a-z+]+:/i.test(range) ? `npm:${range}` : range}`;
    const reached = reach(
      wanted(manifest).map(([n, r]) => keyOf(n, r)),
      (key) => (byKey.get(key) ?? onlyOne.get(split(key)[0]))?.needs ?? [null],
    );
    if (reached) used = new Set([...reached].map((k) => byKey.get(k) ?? onlyOne.get(split(k)[0])!));
  }
  return {
    entries: [...entries].map((e) => ({ name: e.name, version: e.version, dev: used ? !used.has(e) : null, ...(e.skip ? { skip: e.skip } : {}) })),
    unknownDev: used === null,
  };
}

/** The key's name and range: `@scope/name@^1.0.0`. */
function split(key: string): [string, string] {
  const at = key.indexOf("@", 1);
  if (at < 0) throw damaged(`"${key.slice(0, 60)}" is not a package.`);
  return [key.slice(0, at), key.slice(at + 1)];
}

/** Yarn 1 has a format of its own: two spaces per level, `key value`, quotes where needed. */
function yarnClassic(lock: string): Map<string, YarnEntry> {
  const byKey = new Map<string, YarnEntry>();
  const words = (line: string) => (line.match(/"(?:[^"\\]|\\.)*"|[^\s,]+/g) ?? []).map((w) => (w.startsWith('"') ? (json(w, "The lock file") as string) : w));
  let entry: YarnEntry | null = null;
  let inNeeds = false;
  for (const line of lock.split(/\r?\n/)) {
    if (line.trim() === "" || line.startsWith("#")) continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      if (!line.endsWith(":")) throw damaged(`A line could not be understood: "${line.slice(0, 60)}".`);
      const keys = words(line.slice(0, -1));
      if (keys.length === 0) throw damaged("An entry has no name.");
      const [name, range] = split(keys[0]!);
      const alias = /^npm:(.+)$/.exec(range);
      entry = { name: alias && alias[1]!.indexOf("@", 1) > 0 ? split(alias[1]!)[0] : name, version: null, needs: [] };
      if (/^(file|link):/.test(range)) entry.skip = "local";
      for (const k of keys) byKey.set(k, entry);
      inNeeds = false;
      continue;
    }
    if (!entry) throw damaged("It starts in the middle of an entry.");
    const [key, value] = words(line.trim());
    if (indent === 2) {
      inNeeds = /^(dependencies|optionalDependencies):$/.test(line.trim());
      if (key === "version") entry.version = value ?? null;
    } else if (inNeeds) {
      if (key === undefined || value === undefined) throw damaged(`A line could not be understood: "${line.slice(0, 60)}".`);
      entry.needs.push(`${key}@${value}`);
    }
  }
  for (const e of byKey.values()) if (e.version === null) throw damaged(`${e.name} has no version: the file is cut short.`);
  return byKey;
}

/** Yarn 2 and later: YAML. */
function yarnBerry(lock: string): Map<string, YarnEntry> {
  const doc = yaml(lock);
  const version = Number(object(doc.__metadata, "__metadata").version);
  if (![4, 5, 6, 7, 8, 9, 10].includes(version)) throw unknown(object(doc.__metadata, "__metadata").version);
  const byKey = new Map<string, YarnEntry>();
  for (const [keys, value] of Object.entries(doc)) {
    if (keys === "__metadata") continue;
    const e = object(value, `The entry ${keys.slice(0, 60)}`);
    if (typeof e.resolution !== "string") throw damaged(`${keys.slice(0, 60)} does not say what it is: the file is cut short.`);
    const [name, where] = split(e.resolution);
    const entry: YarnEntry = {
      name,
      version: e.version === undefined ? null : String(e.version),
      needs: Object.entries(optional(e.dependencies, "dependencies")).map(([n, r]) => `${n}@${/^[a-z+]+:/i.test(String(r)) ? String(r) : `npm:${String(r)}`}`),
    };
    if (where.startsWith("workspace:")) entry.skip = "own";
    else if (/^(link|portal|file):/.test(where)) entry.skip = "local";
    for (const k of keys.split(/,\s*/)) byKey.set(k, entry);
  }
  return byKey;
}

// ---- pnpm ---------------------------------------------------------------------------------------

function pnpm(lock: string): Found {
  const doc = yaml(lock);
  const version = String(doc.lockfileVersion ?? "");
  const major = /^(5|6|9)(\.\d+)?$/.exec(version)?.[1];
  if (!major) throw unknown(doc.lockfileVersion);
  const entries: Entry[] = [];
  const own = Object.keys(optional(doc.importers, "importers")).filter((k) => k !== ".");
  for (const name of own) entries.push({ name, version: null, dev: null, skip: "own" });

  // 9 no longer marks development packages: what the projects' own dependencies reach is not one.
  const used = major === "9" ? pnpmUsed(doc) : null;
  for (const [key, value] of Object.entries(optional(doc.packages, "packages"))) {
    const p = object(value, `The entry ${key.slice(0, 60)}`);
    const plain = withoutPeers(key.replace(/^\//, ""));
    const dev = major === "9" ? (used ? !used.has(plain) : null) : p.dev === true;
    let name: string;
    let exact: unknown;
    if (/(^|@)(file|link):/.test(plain)) {
      entries.push({ name: plain, version: null, dev: null, skip: "local" });
      continue;
    }
    if (typeof p.name === "string") [name, exact] = [p.name, p.version];
    else if (major === "5") {
      // /name/1.2.3 or /@scope/name/1.2.3, with _peers after it.
      const m = /^((?:@[^/]+\/)?[^/]+)\/([^/_]+)(?:_.*)?$/.exec(plain);
      if (!m) throw damaged(`"${key.slice(0, 60)}" is not a package.`);
      [name, exact] = [m[1]!, m[2]];
    } else {
      [name, exact] = split(plain);
      if (typeof p.version === "string") exact = p.version;
    }
    entries.push({ name, version: exact, dev });
  }
  return { entries, unknownDev: major === "9" && used === null };
}

/** `name@1.2.3(peer@2.0.0)` without the part in brackets. */
const withoutPeers = (key: string) => key.replace(/\(.*$/s, "");

function pnpmUsed(doc: Record<string, unknown>): Set<string> | null {
  const snapshots = optional(doc.snapshots, "snapshots");
  // A version alone, or name@version when the package is installed under another name.
  const keyOf = (name: string, said: string): string | null | undefined => {
    if (/^(link|workspace):/.test(said)) return undefined;
    if (`${name}@${said}` in snapshots) return `${name}@${said}`;
    return said in snapshots ? said : null;
  };
  const start: string[] = [];
  for (const [path, value] of Object.entries(optional(doc.importers, "importers"))) {
    const importer = object(value, `The project ${path}`);
    for (const field of ["dependencies", "optionalDependencies"]) {
      for (const [name, d] of Object.entries(optional(importer[field], field))) {
        const key = keyOf(name, String(object(d, name).version));
        if (key === null) return null;
        if (key !== undefined) start.push(key);
      }
    }
  }
  const reached = reach(start, (key) => {
    const s = optional(snapshots[key], key);
    return [...Object.entries(optional(s.dependencies, key)), ...Object.entries(optional(s.optionalDependencies, key))]
      .map(([n, v]) => keyOf(n, String(v)))
      .filter((k) => k !== undefined);
  });
  return reached && new Set([...reached].map(withoutPeers));
}

// ---- the thread's own work: last, once everything above exists --------------------------------

// ---- composer -----------------------------------------------------------------------------------

/** Names and versions as written, "v" included: Syft keeps them too, so an image's package is the same one. */
function composer(lock: string): Found {
  const doc = object(json(lock, "The lock file"), "The lock file");
  const list = (value: unknown, dev: boolean): Entry[] => {
    if (!Array.isArray(value)) throw damaged("It has no list of packages.");
    return value.map((entry) => {
      const p = object(entry, "A package");
      if (typeof p.name !== "string") throw damaged("A package has no name.");
      const from = optional(p.dist, `${p.name.slice(0, 60)} dist`).type;
      return { name: p.name, version: p.version, dev, ...(from === "path" ? { skip: "local" as const } : {}) };
    });
  };
  return { entries: [...list(doc.packages, false), ...list(doc["packages-dev"] ?? [], true)] };
}

const job = (workerData as { lockFileJob?: { file: RepositoryLockFileName; lock: string; manifest: string; packages: number } } | null)?.lockFileJob;
if (job && parentPort) {
  try {
    parentPort.postMessage({ ok: parseLockFile(job.file, job.lock, job.manifest, job.packages) });
  } catch (error) {
    const known = error instanceof LockFileError;
    parentPort.postMessage({
      code: known ? error.code : "damaged",
      message: known ? error.message : "The file could not be understood.",
      development: known ? error.development : null,
    });
  }
}
