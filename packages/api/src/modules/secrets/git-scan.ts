import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import type { GitlabTarget } from "../repositories/gitlab-client.js";

/**
 * One secret scan of one repository, start to finish, without keeping anything of the code.
 *
 * 1. `git ls-remote` asks for the newest commit of the default branch. Unchanged since the last
 *    scan: nothing is downloaded.
 * 2. The repository is downloaded into a fresh temporary folder: the whole history the first
 *    time, afterwards only commits since the last scan (`--shallow-since`).
 * 3. gitleaks reads the new commits (`gitleaks git`, `gitleaks:allow` lines included), then the
 *    current files of the default branch (`gitleaks dir`), which says what is still in the code.
 * 4. Each secret becomes a SHA-256 and a masked hint here, in memory. The folder is deleted
 *    whatever happened.
 *
 * The token travels to git in its environment (never on the command line), as an HTTP header.
 *
 * gitleaks always gets the platform's own rules (`--config`) and an empty ignore folder. A
 * repository's own .gitleaks.toml would replace the rules and its .gitleaksignore would hide
 * findings, so neither is used: the .gitleaksignore is read, removed from the download before
 * gitleaks runs, and the findings it lists are reported marked as allowed, with who listed them.
 */

export interface ScanTools {
  git: string;
  gitleaks: string;
}

export interface FoundSecret {
  ruleId: string;
  description: string;
  file: string;
  startLine: number;
  endLine: number;
  startColumn: number;
  endColumn: number;
  commit: string | null;
  commitMessage: string | null;
  committedAt: string | null;
  authorName: string | null;
  authorEmail: string | null;
  committerName: string | null;
  committerEmail: string | null;
  secretHash: string;
  hint: string;
  entropy: number | null;
  allowedInCode: boolean;
  /** comment: gitleaks:allow on the line; ignore_file: listed in the repository's .gitleaksignore. */
  allowedHow?: "comment" | "ignore_file" | null;
  /** Who added the allow: the earliest copy of the line carrying it, or who listed it. */
  allowedFrom?: AllowInfo | null;
}

export interface AllowInfo {
  commit: string;
  authorName: string;
  at: string;
  message: string;
}

export type ScanOutcome =
  | { kind: "unchanged"; head: string }
  | {
      kind: "scanned";
      head: string;
      headAt: string | null;
      /** Secrets added by the commits read. */
      history: FoundSecret[];
      /** Secrets in the default branch's current files. */
      current: FoundSecret[];
      /** Who last added a gitleaks:allow to a file, for current findings that carry one. */
      allowedBy: Map<string, AllowInfo>;
      /** The repository's own gitleaks files (.gitleaks.toml, .gitleaksignore): seen, not used. */
      ignoreFiles: string[];
    };

export class ScanError extends Error {
  constructor(message: string, readonly detail: string | null = null) {
    super(message);
  }
}

// ---- secrets in, hashes and hints out -----------------------------------------------------------

export function secretHash(secret: string): string {
  return createHash("sha256").update(secret, "utf8").digest("hex");
}

/**
 * Enough of a secret to recognize it, never enough to use it: at most a sixth of it from the
 * start (six characters at most, which is the token's prefix such as "glpat-" or "AKIA"), and the
 * last two of a long one. Short secrets show nothing.
 */
export function maskSecret(secret: string): string {
  const s = secret.replace(/\s+/g, " ").trim();
  if (s.length < 8) return "••••••••";
  const head = s.slice(0, Math.min(6, Math.floor(s.length / 6)));
  const tail = s.length >= 20 ? s.slice(-2) : "";
  return `${head}••••••••${tail}`;
}

interface GitleaksFinding {
  RuleID?: string;
  Description?: string;
  StartLine?: number;
  EndLine?: number;
  StartColumn?: number;
  EndColumn?: number;
  Secret?: string;
  File?: string;
  Commit?: string;
  Entropy?: number;
  Author?: string;
  Email?: string;
  Date?: string;
  Message?: string;
}

/** gitleaks' JSON report, turned into findings without the secret. `root` is stripped from paths. */
export function parseGitleaksReport(stdout: string, root: string | null): FoundSecret[] {
  const text = stdout.trim();
  if (text === "") return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ScanError("gitleaks gave a report that could not be read.");
  }
  if (!Array.isArray(parsed)) return [];
  const out: FoundSecret[] = [];
  for (const raw of parsed as GitleaksFinding[]) {
    if (!raw || typeof raw.RuleID !== "string" || typeof raw.File !== "string" || typeof raw.Secret !== "string") continue;
    let file = raw.File;
    if (root) file = relative(root, file);
    file = file.split(sep).join("/");
    out.push({
      ruleId: raw.RuleID,
      description: raw.Description ?? "",
      file,
      startLine: raw.StartLine ?? 0,
      endLine: raw.EndLine ?? raw.StartLine ?? 0,
      startColumn: raw.StartColumn ?? 0,
      endColumn: raw.EndColumn ?? 0,
      commit: raw.Commit || null,
      commitMessage: raw.Message ? firstLine(raw.Message) : null,
      committedAt: raw.Date || null,
      authorName: raw.Author || null,
      authorEmail: raw.Email || null,
      committerName: null,
      committerEmail: null,
      secretHash: secretHash(raw.Secret),
      hint: maskSecret(raw.Secret),
      entropy: typeof raw.Entropy === "number" ? raw.Entropy : null,
      allowedInCode: false,
    });
  }
  return out;
}

function firstLine(message: string): string {
  return (message.split(/\r?\n/)[0] ?? "").trim().slice(0, 200);
}

/** The key one finding is stored under: the same secret in the same file by the same rule. */
export function findingKey(f: Pick<FoundSecret, "ruleId" | "file" | "secretHash">): string {
  return `${f.ruleId}\u0000${f.file}\u0000${f.secretHash}`;
}

function allowOf(f: FoundSecret): AllowInfo | null {
  if (f.allowedFrom) return f.allowedFrom;
  if (!f.allowedInCode || !f.commit) return null;
  return { commit: f.commit, authorName: f.authorName ?? "", at: f.committedAt ?? "", message: f.commitMessage ?? "" };
}

/**
 * Keeps one finding per key: the earliest commit (the one that added the secret). When any copy
 * carried gitleaks:allow, it is marked allowed, with the earliest such copy as who added the allow.
 */
export function earliestPerKey(found: FoundSecret[]): FoundSecret[] {
  const byKey = new Map<string, FoundSecret>();
  const before = (a: string | null | undefined, b: string | null | undefined) => (a || "9999") < (b || "9999");
  for (const f of found) {
    const key = findingKey(f);
    const had = byKey.get(key);
    if (!had) {
      byKey.set(key, { ...f, allowedFrom: allowOf(f) });
      continue;
    }
    const earlier = before(f.committedAt, had.committedAt) ? f : had;
    const a = had.allowedFrom ?? null;
    const b = allowOf(f);
    const allow = a && b ? (before(b.at, a.at) ? b : a) : (a ?? b);
    byKey.set(key, {
      ...earlier,
      allowedInCode: had.allowedInCode || f.allowedInCode,
      allowedHow: had.allowedHow ?? f.allowedHow ?? null,
      allowedFrom: allow,
    });
  }
  return [...byKey.values()];
}

export const ALLOW_MARK = "gitleaks:allow";

/** Whether the lines a finding covers carry gitleaks:allow. */
export function linesCarryAllow(content: string, startLine: number, endLine: number): boolean {
  const lines = content.split(/\r?\n/);
  for (let n = Math.max(1, startLine); n <= Math.max(startLine, endLine); n++) {
    if ((lines[n - 1] ?? "").includes(ALLOW_MARK)) return true;
  }
  return false;
}

// ---- the repository's own gitleaks files ---------------------------------------------------------

/** gitleaks files a repository may carry; the platform never lets gitleaks use them. */
export const REPOSITORY_IGNORE_FILES = [".gitleaks.toml", ".gitleaksignore"] as const;

export interface IgnoreEntry {
  /** The line as written, to find who added it. */
  raw: string;
  /** What comes before rule and line: the file, or commit:file, or a path ending in the file. */
  where: string;
  ruleId: string;
  line: number;
}

/**
 * The entries of a .gitleaksignore: gitleaks fingerprints, `commit:file:rule:line` from a history
 * scan or `file:rule:line` from a folder scan. Comments and blank lines are skipped.
 */
export function parseIgnoreFile(content: string): IgnoreEntry[] {
  const out: IgnoreEntry[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const raw = rawLine.trim();
    if (raw === "" || raw.startsWith("#")) continue;
    const parts = raw.split(":");
    if (parts.length < 3) continue;
    const line = Number(parts.at(-1));
    const ruleId = parts.at(-2) ?? "";
    const where = parts.slice(0, -2).join(":");
    if (!Number.isInteger(line) || ruleId === "" || where === "") continue;
    out.push({ raw, where, ruleId, line });
  }
  return out;
}

/** The entry of a .gitleaksignore that names this finding, if any. */
export function ignoreEntryFor(f: Pick<FoundSecret, "ruleId" | "file" | "startLine" | "commit">, entries: IgnoreEntry[]): IgnoreEntry | null {
  for (const e of entries) {
    if (e.ruleId !== f.ruleId || e.line !== f.startLine) continue;
    if (e.where === f.file || (f.commit && e.where === `${f.commit}:${f.file}`) || e.where.endsWith(`/${f.file}`)) return e;
  }
  return null;
}

// ---- running git and gitleaks ------------------------------------------------------------------

interface Run {
  code: number;
  stdout: Buffer;
  stderr: string;
  error: Error | null;
}

function run(binary: string, args: string[], opts: { env: NodeJS.ProcessEnv; timeoutMs: number; input?: string; maxBytes?: number }): Promise<Run> {
  return new Promise((resolve) => {
    const child = spawn(binary, args, { env: opts.env, shell: false, windowsHide: true });
    const chunks: Buffer[] = [];
    let size = 0;
    let stderr = "";
    let settled = false;
    const limit = opts.maxBytes ?? 512 * 1024 * 1024;
    const finish = (r: Run) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(r);
    };
    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        child.kill("SIGKILL");
        finish({ code: -1, stdout: Buffer.alloc(0), stderr, error: new Error("too much output") });
        return;
      }
      chunks.push(chunk);
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      stderr = (stderr + chunk).slice(-8192);
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish({ code: -1, stdout: Buffer.concat(chunks), stderr, error: new Error("timed out") });
    }, Math.max(1000, opts.timeoutMs));
    timer.unref();
    child.on("error", (err) => finish({ code: -1, stdout: Buffer.alloc(0), stderr, error: err }));
    child.on("close", (code) => finish({ code: code ?? -1, stdout: Buffer.concat(chunks), stderr, error: null }));
    if (opts.input !== undefined) child.stdin.end(opts.input);
    else child.stdin.end();
  });
}

/** The last meaningful line git or gitleaks wrote, without anything that looks like a credential. */
export function cleanError(stderr: string): string {
  const lines = stderr
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "" && !/^hint:/i.test(l));
  return (lines.at(-1) ?? "")
    .replace(/(https?:\/\/)[^@/\s]+@/gi, "$1")
    .replace(/(authorization:\s*\w+\s+)\S+/gi, "$1***")
    .slice(0, 400);
}

/** Explains a failed git download in plain words. */
export function explainGitFailure(stderr: string): string {
  const s = stderr.toLowerCase();
  if (/http basic: access denied|authentication failed|401|403|not allowed|permission denied/.test(s)) {
    return "GitLab refused the download: the token needs the read_repository scope and at least the Reporter role.";
  }
  if (/not found|does not appear to be a git repository|404/.test(s)) return "GitLab no longer finds this repository.";
  if (/certificate|ssl/.test(s)) return "The GitLab server's certificate is not trusted. Check the CA certificate in Integrations > GitLab.";
  if (/could not resolve host|connection refused|timed out|couldn't connect|failed to connect/.test(s)) {
    return "The GitLab server could not be reached.";
  }
  if (/remote branch .* not found|couldn't find remote ref|empty repository/.test(s)) return "The repository has no commits yet.";
  return "The repository could not be downloaded.";
}

/**
 * git's environment: no prompts, no system or user git settings, no saved credentials, and the
 * token as an Authorization header. HTTPS_PROXY and NO_PROXY pass through as for every other call.
 */
export function gitEnv(token: string, caFile: string | null): NodeJS.ProcessEnv {
  const config: [string, string][] = [
    ["credential.helper", ""],
    ["http.extraHeader", `Authorization: Basic ${Buffer.from(`oauth2:${token}`, "utf8").toString("base64")}`],
    ["core.askPass", ""],
    ["advice.detachedHead", "false"],
    ["safe.directory", "*"],
  ];
  if (caFile) config.push(["http.sslCAInfo", caFile]);
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_TERMINAL_PROMPT: "0",
    GCM_INTERACTIVE: "never",
    GIT_ASKPASS: "",
    SSH_ASKPASS: "",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null",
    GIT_LFS_SKIP_SMUDGE: "1",
    GIT_CONFIG_COUNT: String(config.length),
  };
  config.forEach(([key, value], i) => {
    env[`GIT_CONFIG_KEY_${i}`] = key;
    env[`GIT_CONFIG_VALUE_${i}`] = value;
  });
  return env;
}

/** Where git downloads a repository from: the server's address (as an administrator set it) and the path. */
export function cloneUrl(serverUrl: string, path: string): string {
  return `${serverUrl.replace(/\/+$/, "")}/${path.split("/").map(encodeURIComponent).join("/")}.git`;
}

export interface ScanRequest {
  target: GitlabTarget;
  path: string;
  lastCommit: string | null;
  lastCommitAt: string | null;
  /** Scan even when the newest commit is the one read last time. */
  force: boolean;
  timeoutMs: number;
  /** The platform's gitleaks rules (TOML), always used in place of anything in the repository. */
  rulesToml: string;
}

export async function scanRepository(tools: ScanTools, req: ScanRequest): Promise<ScanOutcome> {
  const deadline = Date.now() + req.timeoutMs;
  const left = () => {
    const ms = deadline - Date.now();
    if (ms <= 0) throw new ScanError(`The scan took longer than ${Math.round(req.timeoutMs / 60000)} minutes and was stopped.`);
    return ms;
  };
  const dir = await mkdtemp(join(tmpdir(), "sbom-secrets-"));
  try {
    let caFile: string | null = null;
    if (req.target.ca && req.target.ca.length > 0) {
      caFile = join(dir, "ca.pem");
      await writeFile(caFile, req.target.ca.join("\n"), { mode: 0o600 });
    }
    const env = gitEnv(req.target.token, caFile);
    const url = cloneUrl(req.target.url, req.path);

    // 1. The newest commit, without downloading anything.
    const remote = await run(tools.git, ["ls-remote", url, "HEAD"], { env, timeoutMs: Math.min(left(), 60_000) });
    if (remote.error || remote.code !== 0) throw new ScanError(explainGitFailure(remote.stderr || String(remote.error)), cleanError(remote.stderr));
    const head = remote.stdout.toString("utf8").trim().split(/\s+/)[0] ?? "";
    if (!/^[0-9a-f]{7,64}$/.test(head)) throw new ScanError("The repository has no commits yet.");
    if (!req.force && req.lastCommit === head) return { kind: "unchanged", head };

    // 2. Download: everything the first time, then only commits since the last scan.
    const work = join(dir, "repo");
    const cloneArgs = ["clone", "--quiet", "--no-tags", "--single-branch"];
    if (req.lastCommit && req.lastCommitAt && !req.force) {
      const since = new Date(new Date(req.lastCommitAt).getTime() - 24 * 3600 * 1000).toISOString();
      cloneArgs.push(`--shallow-since=${since}`);
    }
    cloneArgs.push(url, work);
    let clone = await run(tools.git, cloneArgs, { env, timeoutMs: left() });
    if (clone.code !== 0 && cloneArgs.some((a) => a.startsWith("--shallow-since"))) {
      // A server that cannot cut history by date: the whole of it, once.
      await rm(work, { recursive: true, force: true });
      clone = await run(tools.git, ["clone", "--quiet", "--no-tags", "--single-branch", url, work], { env, timeoutMs: left() });
    }
    if (clone.error || clone.code !== 0) {
      if (clone.error?.message === "timed out") left();
      throw new ScanError(explainGitFailure(clone.stderr || String(clone.error)), cleanError(clone.stderr));
    }
    const git = (args: string[], input?: string) =>
      run(tools.git, ["-C", work, ...args], { env, timeoutMs: left(), ...(input !== undefined ? { input } : {}) });

    const headAtRun = await git(["log", "-1", "--format=%cI", "HEAD"]);
    const headAt = headAtRun.code === 0 ? headAtRun.stdout.toString("utf8").trim() || null : null;

    // The repository's own gitleaks files: noted, the ignore list kept for marking findings, and
    // removed from the download so gitleaks cannot read them. Our rules and an empty ignore folder
    // go in their place.
    const ignoreFiles: string[] = [];
    let ignoreEntries: IgnoreEntry[] = [];
    for (const name of REPOSITORY_IGNORE_FILES) {
      const path = join(work, name);
      if (!(await stat(path).then((s) => s.isFile()).catch(() => false))) continue;
      ignoreFiles.push(name);
      if (name === ".gitleaksignore") ignoreEntries = parseIgnoreFile(await readFile(path, "utf8").catch(() => ""));
      await rm(path, { force: true });
    }
    const rulesFile = join(dir, "rules.toml");
    await writeFile(rulesFile, req.rulesToml, { mode: 0o600 });
    const noIgnore = join(dir, "no-ignore");
    await mkdir(noIgnore);

    // 3a. History: the commits since the last scan, or all of them.
    let range: string | null = null;
    if (req.lastCommit && !req.force) {
      const known = await git(["cat-file", "-e", `${req.lastCommit}^{commit}`]);
      if (known.code === 0) range = `${req.lastCommit}..HEAD`;
    }
    const leaksArgs = ["--config", rulesFile, "--gitleaks-ignore-path", noIgnore, "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", "-", "--no-banner", "--log-level", "error", "--exit-code", "0", "--max-target-megabytes", "20"];
    const historyRun = await run(tools.gitleaks, ["git", work, ...leaksArgs, ...(range ? ["--log-opts", range] : [])], {
      env: gitleaksEnv(),
      timeoutMs: left(),
    });
    if (historyRun.error || historyRun.code !== 0) {
      if (historyRun.error?.message === "timed out") left();
      throw new ScanError("gitleaks could not read the repository's history.", cleanError(historyRun.stderr));
    }
    const history = parseGitleaksReport(historyRun.stdout.toString("utf8"), null);

    // 3b. The current files of the default branch.
    const currentRun = await run(tools.gitleaks, ["dir", work, ...leaksArgs], { env: gitleaksEnv(), timeoutMs: left() });
    if (currentRun.error || currentRun.code !== 0) {
      if (currentRun.error?.message === "timed out") left();
      throw new ScanError("gitleaks could not read the current files.", cleanError(currentRun.stderr));
    }
    const current = parseGitleaksReport(currentRun.stdout.toString("utf8"), work).filter((f) => !f.file.startsWith(".git/"));

    // Who committed each commit, when it differs from the author.
    const shas = [...new Set(history.map((f) => f.commit).filter((c): c is string => !!c))];
    const committers = new Map<string, { name: string; email: string }>();
    for (let i = 0; i < shas.length; i += 200) {
      const log = await git(["log", "--no-walk=unsorted", "--format=%H%x1f%cn%x1f%ce", ...shas.slice(i, i + 200)]);
      if (log.code !== 0) break;
      for (const line of log.stdout.toString("utf8").split("\n")) {
        const [sha, name, email] = line.split("\x1f");
        if (sha && name !== undefined) committers.set(sha, { name, email: email ?? "" });
      }
    }
    for (const f of history) {
      const c = f.commit ? committers.get(f.commit) : undefined;
      if (c) {
        f.committerName = c.name || null;
        f.committerEmail = c.email || null;
      }
    }

    // gitleaks:allow, read from the lines themselves: history from git, current from the files.
    await markAllowedInHistory(history, git);
    for (const f of current) {
      const content = await readFile(join(work, ...f.file.split("/")), "utf8").catch(() => "");
      f.allowedInCode = linesCarryAllow(content, f.startLine, f.endLine);
      if (f.allowedInCode) f.allowedHow = "comment";
    }

    // Findings the repository's .gitleaksignore lists: reported anyway, with who listed them.
    if (ignoreEntries.length > 0) {
      const listedBy = new Map<string, AllowInfo | null>();
      for (const f of [...history, ...current]) {
        const entry = ignoreEntryFor(f, ignoreEntries);
        if (!entry) continue;
        if (!listedBy.has(entry.raw)) {
          const log = await git(["log", "-1", `-S${entry.raw}`, "--format=%H%x1f%an%x1f%cI%x1f%s", "HEAD", "--", ".gitleaksignore"]);
          const [commit, authorName, at, message] = log.stdout.toString("utf8").trim().split("\x1f");
          listedBy.set(
            entry.raw,
            log.code === 0 && commit && authorName !== undefined && at ? { commit, authorName, at, message: (message ?? "").slice(0, 200) } : null,
          );
        }
        if (!f.allowedInCode) {
          f.allowedInCode = true;
          f.allowedHow = "ignore_file";
          f.allowedFrom = listedBy.get(entry.raw) ?? null;
        }
      }
    }

    // Who last added an allow to each file with an allowed current finding.
    const allowedBy = new Map<string, AllowInfo>();
    for (const file of new Set(current.filter((f) => f.allowedInCode).map((f) => f.file))) {
      const log = await git(["log", "-1", `-G${ALLOW_MARK}`, "--format=%H%x1f%an%x1f%cI%x1f%s", "HEAD", "--", file]);
      const [commit, authorName, at, message] = log.stdout.toString("utf8").trim().split("\x1f");
      if (log.code === 0 && commit && authorName !== undefined && at) {
        allowedBy.set(file, { commit, authorName, at, message: (message ?? "").slice(0, 200) });
      }
    }

    return { kind: "scanned", head, headAt, history: earliestPerKey(history), current: earliestPerKey(current), allowedBy, ignoreFiles };
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/** Reads each finding's file at its commit, in one `git cat-file --batch`, and looks for gitleaks:allow. */
async function markAllowedInHistory(found: FoundSecret[], git: (args: string[], input?: string) => Promise<Run>): Promise<void> {
  const wanted = [...new Set(found.filter((f) => f.commit).map((f) => `${f.commit}:${f.file}`))];
  for (let i = 0; i < wanted.length; i += 500) {
    const batch = wanted.slice(i, i + 500);
    const out = await git(["cat-file", "--batch"], batch.join("\n") + "\n");
    if (out.code !== 0) return;
    const contents = splitBatch(out.stdout, batch);
    for (const f of found) {
      const content = f.commit ? contents.get(`${f.commit}:${f.file}`) : undefined;
      if (content !== undefined && linesCarryAllow(content, f.startLine, f.endLine)) {
        f.allowedInCode = true;
        f.allowedHow = "comment";
      }
    }
  }
}

/** Splits `git cat-file --batch` output: "<sha> <type> <size>\n<content>\n" per object, or "<name> missing\n". */
export function splitBatch(stdout: Buffer, names: string[]): Map<string, string> {
  const map = new Map<string, string>();
  let at = 0;
  for (const name of names) {
    const nl = stdout.indexOf(0x0a, at);
    if (nl < 0) break;
    const header = stdout.subarray(at, nl).toString("utf8");
    at = nl + 1;
    const m = /^[0-9a-f]+ (\w+) (\d+)$/.exec(header);
    if (!m) continue; // "missing" or "ambiguous": no content follows.
    const size = Number(m[2]);
    if (m[1] === "blob") map.set(name, stdout.subarray(at, at + size).toString("utf8"));
    at += size + 1;
  }
  return map;
}

/** gitleaks' environment: without GITLEAKS_CONFIG settings that could stand in for our rules. */
function gitleaksEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  delete env.GITLEAKS_CONFIG;
  delete env.GITLEAKS_CONFIG_TOML;
  return env;
}

/**
 * The gitleaks rules file: gitleaks' built-in rules, plus the placeholder words set in
 * Administration as stopwords (a secret containing one is not reported). Words are checked to be
 * letters, digits and . _ - only, so they go into the file as they are.
 */
export function rulesToml(placeholderWords: readonly string[]): string {
  const lines = ['title = "SBOM platform secret scanning"', "", "[extend]", "useDefault = true"];
  const words = placeholderWords.filter((w) => /^[a-z0-9._-]{3,40}$/.test(w));
  if (words.length > 0) {
    lines.push("", "[[allowlists]]", 'description = "Placeholder words set in Administration"', `stopwords = [${words.map((w) => `'${w}'`).join(", ")}]`);
  }
  return lines.join("\n") + "\n";
}

/** `git --version`, for the admin page. */
export async function gitVersion(git: string): Promise<{ version: string | null; problem: string | null }> {
  const r = await run(git, ["--version"], { env: process.env, timeoutMs: 15_000 });
  if (r.error || r.code !== 0) return { version: null, problem: r.error ? "git could not be run." : cleanError(r.stderr) || "git could not be run." };
  return { version: /(\d+\.\d+(?:\.\d+)?)/.exec(r.stdout.toString("utf8"))?.[1] ?? null, problem: null };
}
