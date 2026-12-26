import { LOOK_MAX_REQUESTS, type RepositoryLanguage, type RepositoryLookState } from "@sbom/shared";
import type { TreeEntry } from "../../source/find.js";
import { gitlabFile, gitlabGet, GitlabError, headerNumber, refusal, TooLargeError, type GitlabTarget } from "../gitlab-client.js";
import { readFiles, type FileJob, type FoundFile } from "./files.js";
import { counts, isComposer, isDockerfile, isSkippedFolder, languagesOf, nearestFirst } from "./kinds.js";

const MOST_DOCKERFILES = 10;
const MOST_COMPOSERS = 5;
const FILE_BYTES = 200_000;
/** Pages of 100 entries of a whole repository; past them it is listed folder by folder. */
const ROOT_PAGES = 20;
/** The same for one folder. */
const FOLDER_PAGES = 5;
/** Kept for the files themselves when listing a large repository. */
const FOR_DOWNLOADS = MOST_DOCKERFILES + MOST_COMPOSERS;

export interface ToLookAt {
  repoId: number;
  /** As the list says; null when it says none. */
  branch: string | null;
  /** The commit an earlier look read completely with this reader: the same one is not read again. */
  known: string | null;
}

export interface LookResult {
  state: RepositoryLookState;
  /** requests, dockerfiles, composers, files: why it is incomplete. */
  reasons: string[];
  branch: string | null;
  commitSha: string | null;
  languages: RepositoryLanguage[];
  gitlabLanguages: Array<{ name: string; percent: number }> | null;
  files: FoundFile[];
  dockerfileCount: number;
  skippedFolders: string[];
  /** The list of files, for the lock files. Null: there was none to read. */
  tree: { entries: TreeEntry[]; complete: boolean } | null;
}

export type Looked = { same: true; branch: string; commitSha: string } | ({ same: false } & LookResult) | { gone: "missing" };

/** Stops the listing: the repository has had its requests. */
class Enough extends Error {}

/**
 * Looks at one repository's default branch at its newest commit: GitLab's list of files, and the text
 * of its Dockerfiles and composer.json. One request at a time; no other file is ever downloaded.
 */
export class RepositoryReader {
  requests = 0;

  constructor(
    private readonly target: GitlabTarget,
    private readonly pause: () => Promise<void>,
  ) {}

  private async ask<T>(call: () => Promise<T>): Promise<T> {
    this.requests++;
    try {
      return await call();
    } finally {
      await this.pause();
    }
  }
  private get(path: string, query: Record<string, string | number | boolean> = {}) {
    return this.ask(() => gitlabGet(this.target, path, query, true));
  }

  async look(repo: ToLookAt): Promise<Looked> {
    const at = `/projects/${repo.repoId}`;
    let branch = repo.branch;
    if (!branch) {
      const about = await this.about(repo.repoId);
      if ("gone" in about) return about;
      if (about.state) return { same: false, ...nothing(about.state) };
      branch = about.branch!;
    }
    const commits = await this.get(`${at}/repository/commits`, { ref_name: branch, per_page: 1 });
    if (commits.status === 403) {
      const about = await this.about(repo.repoId);
      return "gone" in about ? about : { same: false, ...nothing(about.state === "code_off" ? "code_off" : "no_access") };
    }
    const newest = commits.status === 200 && Array.isArray(commits.body) ? (commits.body[0] as { id?: unknown } | undefined)?.id : undefined;
    if (typeof newest !== "string" || !/^[0-9a-f]{40,64}$/i.test(newest)) {
      if (commits.status !== 404 && commits.status !== 200) throw refusal(commits) ?? new GitlabError("server_error", `GitLab answered with HTTP ${commits.status}.`, null, commits.status);
      // No commit there: ask what kind of repository this is.
      const about = await this.about(repo.repoId);
      if ("gone" in about) return about;
      return { same: false, ...nothing(about.state ?? (commits.status === 200 ? "empty" : "no_branch")) };
    }
    const commitSha = newest.toLowerCase();
    if (commitSha === repo.known) return { same: true, branch, commitSha };

    const gitlabLanguages = await this.languages(at);
    const tree = await this.tree(at, commitSha);
    if (tree === null) return { same: false, ...nothing("no_access") };
    const reasons = tree.complete ? [] : ["requests"];
    const paths = [...new Set(tree.entries.filter(counts).map((e) => e.path))];
    const dockerfiles = paths.filter(isDockerfile).sort(nearestFirst);
    const composers = paths.filter(isComposer).sort(nearestFirst);
    if (dockerfiles.length > MOST_DOCKERFILES) reasons.push("dockerfiles");
    if (composers.length > MOST_COMPOSERS) reasons.push("composers");

    const jobs: FileJob[] = [];
    const files: FoundFile[] = [];
    const wanted: Array<[FileJob["kind"], string]> = [
      ...dockerfiles.slice(0, MOST_DOCKERFILES).map((p): [FileJob["kind"], string] => ["dockerfile", p]),
      ...composers.slice(0, MOST_COMPOSERS).map((p): [FileJob["kind"], string] => ["composer", p]),
    ];
    for (const [kind, path] of wanted) {
      const text = await this.download(repo.repoId, commitSha, path);
      if (text === null) files.push(notRead(kind, path));
      else jobs.push({ kind, path, text });
    }
    const read = await readFiles(jobs);
    files.push(...(read ?? jobs.map((j) => notRead(j.kind, j.path))));
    if (files.some((f) => f.partly)) reasons.push("files");
    return {
      same: false,
      state: reasons.length > 0 ? "incomplete" : "read",
      reasons,
      branch,
      commitSha,
      languages: languagesOf(paths),
      gitlabLanguages,
      files,
      dockerfileCount: dockerfiles.length,
      skippedFolders: [...tree.skipped].sort(nearestFirst).slice(0, 20),
      tree: { entries: tree.entries, complete: tree.complete },
    };
  }

  /** A repository without a branch or commit in the list: empty, its code switched off, or not for this token. */
  private async about(repoId: number): Promise<{ gone: "missing" } | { state: RepositoryLookState | null; branch: string | null }> {
    const answer = await this.get(`/projects/${repoId}`);
    if (answer.status === 404) return { gone: "missing" };
    if (answer.status === 403) return { state: "no_access", branch: null };
    const refused = refusal(answer);
    if (refused) throw refused;
    const p = answer.body as { default_branch?: string | null; empty_repo?: boolean; repository_access_level?: string } | null;
    if (p?.repository_access_level === "disabled") return { state: "code_off", branch: null };
    if (p?.empty_repo === true) return { state: "empty", branch: null };
    if (p?.default_branch) return { state: null, branch: p.default_branch };
    // GitLab leaves the branch out for whoever may not see the code.
    return { state: p && "default_branch" in p ? "no_branch" : "no_access", branch: null };
  }

  /** GitLab only says this about the default branch, not about a commit. */
  private async languages(at: string): Promise<LookResult["gitlabLanguages"]> {
    const answer = await this.get(`${at}/languages`);
    if (answer.status === 403 || answer.status === 404) return null;
    const refused = refusal(answer);
    if (refused) throw refused;
    if (!answer.body || typeof answer.body !== "object" || Array.isArray(answer.body)) return null;
    return Object.entries(answer.body)
      .filter((e): e is [string, number] => typeof e[1] === "number" && e[0].length <= 50)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20)
      .map(([name, percent]) => ({ name, percent }));
  }

  private async download(repoId: number, commit: string, path: string): Promise<string | null> {
    try {
      return await this.ask(() => gitlabFile(this.target, repoId, commit, path, FILE_BYTES, true));
    } catch (error) {
      if (error instanceof TooLargeError || (error instanceof GitlabError && error.status === 403)) return null;
      throw error;
    }
  }

  // ---- the list of files -------------------------------------------------------------------------

  /** Null when the token may not list files. */
  private async tree(at: string, commit: string): Promise<{ entries: TreeEntry[]; complete: boolean; skipped: Set<string> } | null> {
    const entries: TreeEntry[] = [];
    const skipped = new Set<string>();
    const most = LOOK_MAX_REQUESTS - FOR_DOWNLOADS;

    /** One listing. "large": it has more pages than allowed, or holds a folder that is skipped. */
    const list = async (folder: string, recursive: boolean, pages: number): Promise<"all" | "large" | "refused"> => {
      for (let page = 1; page <= pages; page++) {
        if (this.requests >= most) throw new Enough();
        const answer = await this.get(`${at}/repository/tree`, { ref: commit, recursive, per_page: 100, page, ...(folder ? { path: folder } : {}) });
        if (answer.status === 403) return "refused";
        if (answer.status === 404) return "all";
        const refused = refusal(answer);
        if (refused) throw refused;
        if (!Array.isArray(answer.body)) throw new GitlabError("server_error", "GitLab sent no list of files.");
        const found = (answer.body as Array<Partial<TreeEntry>>).filter(
          (e): e is TreeEntry => typeof e?.path === "string" && typeof e.type === "string" && e.path.length <= 1_000,
        );
        for (const e of found) entries.push({ path: e.path, type: e.type, mode: String(e.mode ?? "") });
        const next = headerNumber(answer, "x-next-page");
        if (next !== null ? next <= page : answer.body.length < 100) return "all";
        // The rest may be thousands of files of other people's: go around them.
        if (recursive && found.some((e) => e.type === "tree" && isSkippedFolder(e.path))) return "large";
      }
      return "large";
    };
    const foldersIn = (from: number): string[] => {
      const inside: string[] = [];
      for (const e of entries.slice(from)) {
        if (e.type !== "tree") continue;
        if (isSkippedFolder(e.path)) {
          if (!e.path.split("/").slice(0, -1).some(isSkippedFolder)) skipped.add(e.path);
        }
        else inside.push(e.path);
      }
      return inside;
    };

    try {
      // The top folder first: it says most, and whether vendor or node_modules is there.
      if ((await list("", false, most)) === "refused") return null;
      const top = foldersIn(0);
      let queue: string[] = top;
      if (top.length === 0) return { entries, complete: true, skipped };
      if (skipped.size === 0) {
        const from = entries.length;
        if ((await list("", true, ROOT_PAGES)) === "all") {
          foldersIn(from);
          return { entries, complete: true, skipped };
        }
      }
      // Folder by folder, nearest the top first; one that is too large itself goes by its own folders.
      while (queue.length > 0) {
        const next: string[] = [];
        for (const folder of queue) {
          const from = entries.length;
          if ((await list(folder, true, FOLDER_PAGES)) === "all") {
            foldersIn(from);
            continue;
          }
          const own = entries.length;
          await list(folder, false, most);
          next.push(...foldersIn(own));
        }
        queue = next.sort(nearestFirst);
      }
      return { entries, complete: true, skipped };
    } catch (error) {
      if (error instanceof Enough) return { entries, complete: false, skipped };
      throw error;
    }
  }
}

function nothing(state: RepositoryLookState): LookResult {
  return { state, reasons: [], branch: null, commitSha: null, languages: [], gitlabLanguages: null, files: [], dockerfileCount: 0, skippedFolders: [], tree: null };
}
function notRead(kind: FileJob["kind"], path: string): FoundFile {
  const image = { image: null, state: "unreadable" as const, ships: false, product: null, version: null };
  return { kind, path, images: kind === "dockerfile" ? [image] : [], php: null, partly: true };
}
