import { sql } from "drizzle-orm";
import type { SourceLeftOut, SourceLockFile, SourceReason } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { sha256Hex } from "../../lib/crypto.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { sbomBlobKey, type BlobStore } from "../../services/blob-store/index.js";
import { gitlabFile, gitlabGet, GitlabError, headerNumber, refusal, TooLargeError, type GitlabTarget } from "../repositories/gitlab-client.js";
import { contested, findLockFiles, folderOf, lockFileName, managerIn, manifestOf, type FoundFiles, type TreeEntry } from "./find.js";
import { LOCK_FILES, LockFileError, READER_VERSION, readLockFile, type LockedPackage, type LockFileContents, type LockFileLimits } from "./lockfiles.js";

export interface ReaderLimits extends Partial<LockFileLimits> {
  /** Pages of 100 files listed per commit. */
  pages: number;
  lockFileBytes: number;
}
const LIMITS: ReaderLimits = { pages: 100, lockFileBytes: 30_000_000 };
const MANIFEST_BYTES = 2_000_000;
/** Listings kept in memory: the same commit often arrives in several environments. */
const LISTINGS_KEPT = 200;

/** Why a build's source could not be read, for good: trying again changes nothing by itself. */
export class SourceProblem extends Error {
  constructor(
    readonly reason: SourceReason,
    readonly detail: string | null = null,
  ) {
    super(detail ?? reason);
  }
}

export interface Place {
  serverId: string;
  repoId: number;
  commit: string;
}

export interface Listing extends FoundFiles {
  /** Per folder with several lock files: the package manager its package.json names. */
  managers: Map<string, string | null>;
  incomplete: boolean;
}

export interface ReadFile {
  path: string;
  packages: LockedPackage[];
  mayIncludeDev: boolean;
  leftOut: SourceLeftOut;
}

export type BuildFound = Pick<LockFileContents, "development" | "mayIncludeDev">;

/** GitLab problems that pass by themselves. Everything else needs somebody to do something. */
export function passes(error: unknown): boolean {
  return error instanceof GitlabError && !(error instanceof TooLargeError) && ["unreachable", "timeout", "rate_limited", "server_error"].includes(error.code)
    && (error.status === null || error.status >= 500 || error.status === 429);
}

/**
 * Finds and reads lock files in a repository at one commit, through GitLab's API: a list of files,
 * then the lock file and the package.json beside it. No repository is downloaded and nothing in it is run.
 */
export class SourceReader {
  private readonly listings = new Map<string, Listing>();
  private readonly limits: ReaderLimits;

  constructor(
    private readonly deps: {
      db: Database;
      blobStore: BlobStore;
      connection: (serverId: string) => Promise<GitlabTarget>;
      limits?: Partial<ReaderLimits>;
      /** A lock file was just read: its packages for building only (null: more than allowed), or that it does not say which they are. */
      buildPackages?: (place: Place, path: string, found: BuildFound) => Promise<void>;
    },
  ) {
    this.limits = { ...LIMITS, ...deps.limits };
  }

  /** Makes sure the repository has exactly this commit: GitLab also answers for a branch of that name. */
  async requireCommit(place: Place): Promise<void> {
    const answer = await gitlabGet(await this.deps.connection(place.serverId), `/projects/${place.repoId}/repository/commits/${place.commit}`, {
      stats: false,
    });
    if (answer.status === 404) {
      const said = String((answer.body as { message?: unknown } | null)?.message ?? "");
      throw new SourceProblem(/project/i.test(said) ? "repository_missing" : "commit_missing");
    }
    refuse(answer);
    const id = (answer.body as { id?: unknown } | null)?.id;
    if (typeof id !== "string" || id.toLowerCase() !== place.commit.toLowerCase()) throw new SourceProblem("commit_missing");
  }

  async list(place: Place): Promise<Listing> {
    const key = `${place.serverId}|${place.repoId}|${place.commit}`;
    const kept = this.listings.get(key);
    if (kept) return kept;
    const target = await this.deps.connection(place.serverId);
    const entries: TreeEntry[] = [];
    // The top folder first: in a very large repository the listing of everything may stop before it.
    await this.pages(target, place, false, 10, entries);
    const complete = await this.pages(target, place, true, this.limits.pages, entries);
    const found = findLockFiles(entries);
    const managers = new Map<string, string | null>();
    for (const folder of contested(found)) {
      const beside = found.lockFiles.find((f) => folderOf(f.path) === folder)!;
      managers.set(folder, managerIn((await this.download(target, place, manifestOf(beside.path), MANIFEST_BYTES)) ?? ""));
    }
    const listing = { ...found, managers, incomplete: !complete };
    this.listings.set(key, listing);
    while (this.listings.size > LISTINGS_KEPT) this.listings.delete(this.listings.keys().next().value!);
    return listing;
  }

  private async pages(target: GitlabTarget, place: Place, recursive: boolean, most: number, into: TreeEntry[]): Promise<boolean> {
    for (let page = 1; page <= most; page++) {
      const answer = await gitlabGet(target, `/projects/${place.repoId}/repository/tree`, { ref: place.commit, recursive, per_page: 100, page });
      // A commit without any file: GitLab has no tree for it.
      if (answer.status === 404 && page === 1) {
        if (/project/i.test(String((answer.body as { message?: unknown } | null)?.message ?? ""))) throw new SourceProblem("repository_missing");
        return true;
      }
      refuse(answer);
      if (!Array.isArray(answer.body)) throw new GitlabError("server_error", "GitLab sent no list of files.");
      const list = (answer.body as Array<Partial<TreeEntry>>).filter(
        (e): e is TreeEntry => typeof e?.path === "string" && typeof e.type === "string",
      );
      into.push(...list.map((e) => ({ path: e.path, type: e.type, mode: String(e.mode ?? "") })));
      const next = headerNumber(answer, "x-next-page");
      if (next !== null ? next <= page : answer.body.length < 100) return true;
    }
    return false;
  }

  /** The packages of one lock file; null when the commit does not have it. A file already read is not read again. */
  async read(place: Place, path: string): Promise<ReadFile | null> {
    const name = lockFileName(path);
    if (!name) return null;
    const before = await this.readBefore(place, path);
    if (before) return before;
    const target = await this.deps.connection(place.serverId);
    const text = await this.texts(target, place, path);
    if (!text) return null;
    let found: LockFileContents;
    try {
      found = await readLockFile(name, text.lock, text.manifest, this.limits);
    } catch (error) {
      if (!(error instanceof LockFileError)) throw error;
      if (error.code === "only_development") await this.deps.buildPackages?.(place, path, { development: error.development, mayIncludeDev: false });
      throw new SourceProblem(error.code, error.message);
    }
    const { development, ...contents } = found;
    await this.deps.buildPackages?.(place, path, { development, mayIncludeDev: contents.mayIncludeDev });
    const type = LOCK_FILES[name];
    // Only the list, without the addresses the packages were downloaded from: those may name internal servers or hold a token.
    const list = Buffer.from(JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      metadata: { properties: [{ name: "sbom-platform:lock-file", value: path }] },
      components: contents.packages.map((p) => ({ type: "library", name: p.name, version: p.version, purl: purlOf(p) })),
    }));
    const blobKey = sbomBlobKey(sha256Hex(list));
    await this.deps.blobStore.put(blobKey, list);
    await this.deps.db.execute(sql`
      INSERT INTO source_lock_file (server_id, repo_id, commit_sha, path, reader, kind, blob_key, package_count, may_include_dev, left_out)
      VALUES (${place.serverId}::uuid, ${place.repoId}, ${place.commit}, ${path}, ${READER_VERSION}, ${type.kind}, ${blobKey},
              ${contents.packages.length}, ${contents.mayIncludeDev}, ${JSON.stringify(contents.leftOut)}::jsonb)
      ON CONFLICT (server_id, repo_id, commit_sha, path) DO UPDATE SET
        reader = excluded.reader, kind = excluded.kind, blob_key = excluded.blob_key, package_count = excluded.package_count,
        may_include_dev = excluded.may_include_dev, left_out = excluded.left_out, read_at = now()
    `);
    return { path, ...contents };
  }

  /** Only the packages for building, of a lock file whose others are known already. Waits behind every other request. */
  async readBuildPackages(place: Place, path: string, pause: () => Promise<void>): Promise<BuildFound | null> {
    const name = lockFileName(path);
    if (!name) return null;
    const text = await this.texts(await this.deps.connection(place.serverId), place, path, pause);
    if (!text) return null;
    try {
      return await readLockFile(name, text.lock, text.manifest, this.limits);
    } catch (error) {
      if (!(error instanceof LockFileError)) throw error;
      if (error.code === "only_development") return { development: error.development, mayIncludeDev: false };
      throw new SourceProblem(error.code, error.message);
    }
  }

  private async texts(target: GitlabTarget, place: Place, path: string, pause?: () => Promise<void>): Promise<{ lock: string; manifest: string } | null> {
    const lock = await this.download(target, place, path, this.limits.lockFileBytes, pause !== undefined);
    await pause?.();
    if (lock === null) return null;
    const manifest = await this.download(target, place, manifestOf(path), MANIFEST_BYTES, pause !== undefined);
    await pause?.();
    return manifest === null ? null : { lock, manifest };
  }

  private async readBefore(place: Place, path: string): Promise<ReadFile | null> {
    const row = rowsOf(
      await this.deps.db.execute<Row<{ blob_key: string; may_include_dev: boolean; left_out: SourceLeftOut }>>(sql`
        SELECT blob_key, may_include_dev, left_out FROM source_lock_file
         WHERE server_id = ${place.serverId}::uuid AND repo_id = ${place.repoId} AND commit_sha = ${place.commit}
           AND path = ${path} AND reader = ${READER_VERSION}`),
    )[0];
    if (!row) return null;
    const list = await this.deps.blobStore.get(row.blob_key).catch(() => null);
    if (!list) return null;
    const doc = JSON.parse(list.toString("utf8")) as { components: LockedPackage[] };
    return { path, packages: doc.components, mayIncludeDev: row.may_include_dev, leftOut: row.left_out };
  }

  private async download(target: GitlabTarget, place: Place, path: string, limit: number, background = false): Promise<string | null> {
    try {
      return await gitlabFile(target, place.repoId, place.commit, path, limit, background);
    } catch (error) {
      if (error instanceof TooLargeError) throw new SourceProblem("too_large", `${Math.round(limit / 1_000_000)} MB`);
      if (error instanceof GitlabError && error.status === 403) throw new SourceProblem("not_allowed");
      throw error;
    }
  }

  /** Lists no build uses any more go, and their files when no build and no other list has the same bytes. */
  async forgetUnused(): Promise<number> {
    const gone = rowsOf(
      await this.deps.db.execute<Row<{ blob_key: string }>>(sql`
        DELETE FROM source_lock_file f
         WHERE f.read_at < now() - interval '1 day'
           AND NOT EXISTS (
             SELECT 1 FROM scan_source src JOIN scan s ON s.id = src.scan_id
              WHERE src.server_id = f.server_id AND src.repo_id = f.repo_id AND lower(s.commit_sha) = f.commit_sha
                AND f.path = ANY(src.lock_files))
        RETURNING f.blob_key`),
    );
    for (const { blob_key } of gone) {
      const used = await this.deps.db.execute<Row<{ n: number }>>(sql`
        SELECT 1 AS n WHERE EXISTS (SELECT 1 FROM source_lock_file WHERE blob_key = ${blob_key})
                         OR EXISTS (SELECT 1 FROM scan WHERE sbom_blob_key = ${blob_key})`);
      if (rowsOf(used).length === 0) await this.deps.blobStore.delete(blob_key);
    }
    return gone.length;
  }

  /** Whether the token may list a repository's files and download one, for the administrator's test. */
  async tryAccess(serverId: string, repoId: number, branch: string): Promise<{ canList: boolean; canDownload: boolean | null }> {
    const target = await this.deps.connection(serverId);
    const tree = await gitlabGet(target, `/projects/${repoId}/repository/tree`, { ref: branch, per_page: 100 });
    if (tree.status === 403 || tree.status === 404) return { canList: false, canDownload: null };
    refuse(tree);
    const file = (Array.isArray(tree.body) ? (tree.body as TreeEntry[]) : []).find((e) => e.type === "blob" && e.mode !== "120000");
    if (!file) return { canList: true, canDownload: null };
    try {
      return { canList: true, canDownload: (await gitlabFile(target, repoId, branch, file.path, MANIFEST_BYTES)) !== null };
    } catch (error) {
      if (error instanceof TooLargeError) return { canList: true, canDownload: true };
      if (error instanceof GitlabError && error.status === 403) return { canList: true, canDownload: false };
      throw error;
    }
  }
}

export function purlOf(p: LockedPackage): string {
  // The same spelling Syft uses, so a package in the image and in the lock file is one package.
  const name = p.name.startsWith("@") ? `%40${p.name.slice(1)}` : p.name;
  return `pkg:npm/${name}@${p.version.replaceAll("+", "%2B")}`;
}

function refuse(answer: Awaited<ReturnType<typeof gitlabGet>>): void {
  if (answer.status === 403) throw new SourceProblem("not_allowed");
  const refused = refusal(answer);
  if (refused) throw refused;
}

export type { SourceLockFile };
