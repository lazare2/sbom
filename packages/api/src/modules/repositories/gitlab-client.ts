import http from "node:http";
import https from "node:https";
import type { RepositoryDiagnosisCode, RepositoryHit } from "@sbom/shared";

/**
 * Every call the platform makes to a GitLab server, read-only, through its REST API (v4).
 *
 * Kept light on purpose, so the platform never becomes a load on the server:
 * - At most `MAX_IN_FLIGHT` requests to one server at a time; the rest wait their turn.
 * - Each request gives up after `TIMEOUT_MS`, and an answer larger than `MAX_BODY_BYTES` is cut off.
 * - Searches ask for one page (20 rows) in GitLab's light "simple" form, never everything.
 * - A server that answers 429 (too many requests) is left alone until its Retry-After has passed.
 * - Background work (the look at repositories) waits behind everybody else: its requests start only
 *   when no other request is waiting for a place.
 * - `gitlabFile` alone may download more, up to the limit its caller gives, and has longer for it.
 *
 * It goes through the proxy set with HTTPS_PROXY like every other outbound call, unless the
 * server's host is in NO_PROXY.
 */

const TIMEOUT_MS = 10_000;
const MAX_BODY_BYTES = 2_000_000;
const MAX_IN_FLIGHT = 4;
/** How long a server that said "too many requests" is left alone when it does not say. */
const DEFAULT_BACKOFF_MS = 60_000;

export interface GitlabTarget {
  /** The server's address, without a trailing slash; GitLab under a path (/gitlab) works too. */
  url: string;
  token: string;
  /** Certificates to trust for https; null for the system's own list. */
  ca: string[] | null;
}

export class GitlabError extends Error {
  constructor(
    readonly code: RepositoryDiagnosisCode,
    message: string,
    readonly detail: string | null = null,
    readonly status: number | null = null,
  ) {
    super(message);
  }
}

interface Answer {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: unknown;
  /** The body was not JSON (an HTML page: not a GitLab API). */
  notJson: boolean;
}

// ---- politeness: a queue per server, and a pause after "too many requests" -------------------

const inFlight = new Map<string, number>();
const waiting = new Map<string, Array<() => void>>();
/** Requests of background work: served only when `waiting` is empty. */
const behind = new Map<string, Array<() => void>>();
const pausedUntil = new Map<string, number>();

async function turn(server: string, background: boolean): Promise<() => void> {
  if ((inFlight.get(server) ?? 0) >= MAX_IN_FLIGHT) {
    // The place is handed over by the request that ends, so nobody else can take it in between.
    await new Promise<void>((resolve) => {
      const queues = background ? behind : waiting;
      const queue = queues.get(server) ?? [];
      queue.push(resolve);
      queues.set(server, queue);
    });
  } else {
    inFlight.set(server, (inFlight.get(server) ?? 0) + 1);
  }
  return () => {
    const next = waiting.get(server)?.shift() ?? behind.get(server)?.shift();
    if (next) next();
    else inFlight.set(server, (inFlight.get(server) ?? 1) - 1);
  };
}

/** Until when a server asked to be left alone, or null. */
export function gitlabPausedUntil(url: string): Date | null {
  const until = pausedUntil.get(url.toLowerCase());
  return until && until > Date.now() ? new Date(until) : null;
}

/** For tests: forget every queue and pause. */
export function resetGitlabPoliteness(): void {
  inFlight.clear();
  waiting.clear();
  behind.clear();
  pausedUntil.clear();
}

// ---- one request --------------------------------------------------------------------------------

const UNREACHABLE = new Set(["ECONNREFUSED", "ENOTFOUND", "EHOSTUNREACH", "ENETUNREACH", "EAI_AGAIN", "ECONNRESET"]);
const UNTRUSTED = new Set([
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_GET_ISSUER_CERT",
  "CERT_UNTRUSTED",
]);

function explainNetwork(error: NodeJS.ErrnoException, target: GitlabTarget): GitlabError {
  const code = error.code ?? "";
  const host = new URL(target.url).host;
  if (UNTRUSTED.has(code)) {
    return new GitlabError(
      "tls_untrusted",
      `The certificate of ${host} is not trusted: it is signed by a certificate authority this server does not know.`,
      `${code}: ${error.message}`,
    );
  }
  if (code === "ERR_TLS_CERT_ALTNAME_INVALID") {
    return new GitlabError("tls_failed", `The certificate of ${host} is for a different name.`, error.message);
  }
  if (code === "CERT_HAS_EXPIRED") return new GitlabError("tls_failed", `The certificate of ${host} has expired.`, error.message);
  if (code.startsWith("ERR_SSL") || code.startsWith("ERR_TLS") || /ssl|tls/i.test(error.message)) {
    return new GitlabError("tls_failed", `A secure connection to ${host} could not be made.`, `${code}: ${error.message}`);
  }
  if (UNREACHABLE.has(code)) return new GitlabError("unreachable", `${host} did not answer.`, `${code}: ${error.message}`);
  return new GitlabError("unreachable", `${host} could not be reached.`, `${code || "error"}: ${error.message}`);
}

/** What one request allows: how many bytes, how long, and whether the answer is a file rather than JSON. */
interface Allowed {
  bytes: number;
  ms: number;
  file: boolean;
  /** Waits behind every other request. */
  background?: boolean;
}

export async function gitlabGet(target: GitlabTarget, path: string, query: Record<string, string | number | boolean> = {}, background = false): Promise<Answer> {
  return get(target, path, query, { bytes: MAX_BODY_BYTES, ms: TIMEOUT_MS, file: false, background });
}

/** The answer was larger than its limit. */
export class TooLargeError extends GitlabError {}

/** One file at one commit, as text. Null when the commit does not have it. */
export async function gitlabFile(target: GitlabTarget, repoId: number, commit: string, path: string, maxBytes: number, background = false): Promise<string | null> {
  const answer = await get(target, `/projects/${repoId}/repository/files/${encodeURIComponent(path)}/raw`, { ref: commit }, {
    bytes: maxBytes, ms: 60_000, file: true, background,
  });
  if (answer.status === 404) return null;
  const refused = refusal(answer);
  if (refused) throw refused;
  if (answer.status !== 200) throw new GitlabError("server_error", `GitLab answered with HTTP ${answer.status}.`, null, answer.status);
  return answer.body as string;
}

async function get(target: GitlabTarget, path: string, query: Record<string, string | number | boolean>, allowed: Allowed): Promise<Answer> {
  const server = target.url.toLowerCase();
  const paused = pausedUntil.get(server);
  if (paused && paused > Date.now()) {
    throw new GitlabError(
      "rate_limited",
      `GitLab asked the platform to slow down. Try again in ${Math.ceil((paused - Date.now()) / 1000)} seconds.`,
    );
  }
  const url = new URL(`${target.url}/api/v4${path}`);
  for (const [k, v] of Object.entries(query)) url.searchParams.set(k, String(v));
  const done = await turn(server, allowed.background === true);
  try {
    const answer = await send(url, target, allowed);
    if (answer.status === 429) {
      const after = Number(answer.headers["retry-after"]);
      pausedUntil.set(server, Date.now() + (Number.isFinite(after) && after > 0 ? after * 1000 : DEFAULT_BACKOFF_MS));
      throw new GitlabError("rate_limited", "GitLab asked the platform to slow down (too many requests). Try again in a minute.", null, 429);
    }
    return answer;
  } finally {
    done();
  }
}

function send(url: URL, target: GitlabTarget, allowed: Allowed): Promise<Answer> {
  const secure = url.protocol === "https:";
  const options: https.RequestOptions = {
    method: "GET",
    headers: { "PRIVATE-TOKEN": target.token, Accept: "application/json", "User-Agent": "sbom-platform" },
    // HTTP_PROXY, HTTPS_PROXY and NO_PROXY are handed over explicitly: Node's agents ignore them
    // otherwise. A GitLab inside the network belongs in NO_PROXY.
    agent: secure
      ? new https.Agent({ proxyEnv: process.env, ...(target.ca ? { ca: target.ca } : {}) })
      : new http.Agent({ proxyEnv: process.env }),
  };
  return new Promise((resolve, reject) => {
    // For the whole answer, not for each silence: a server that sends a byte now and then ends too.
    const timer = setTimeout(
      () => req.destroy(new GitlabError("timeout", `${url.host} did not answer within ${allowed.ms / 1000} seconds.`)),
      allowed.ms,
    );
    const req = (secure ? https : http).request(url, options, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > allowed.bytes) {
          req.destroy(new TooLargeError("server_error", "GitLab sent a far larger answer than expected.", `more than ${allowed.bytes} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        if (allowed.file && res.statusCode === 200) {
          resolve({ status: 200, headers: res.headers, body: text, notJson: false });
          return;
        }
        let body: unknown = null;
        let notJson = false;
        try {
          body = text === "" ? null : JSON.parse(text);
        } catch {
          notJson = true;
          body = text.slice(0, 300);
        }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body, notJson });
      });
      res.on("error", reject);
    });
    req.on("close", () => clearTimeout(timer));
    req.on("error", (error) => reject(error instanceof GitlabError ? error : explainNetwork(error, target)));
    req.end();
  });
}

// ---- reading answers ----------------------------------------------------------------------------

/** A refusal in words: 401 and 403 say what is wrong with the token. */
export function refusal(answer: Answer): GitlabError | null {
  const body = (answer.body ?? {}) as { error?: string; error_description?: string; message?: string };
  const said = [body.error, body.error_description, body.message].filter(Boolean).join(": ") || null;
  if (answer.status === 401) {
    if (/expired/i.test(said ?? "")) return new GitlabError("token_expired", "The token has expired.", said, 401);
    if (/revoked/i.test(said ?? "")) return new GitlabError("token_rejected", "The token has been revoked.", said, 401);
    return new GitlabError("token_rejected", "GitLab did not accept the token.", said, 401);
  }
  if (answer.status === 403) {
    return new GitlabError("token_no_read", "The token is not allowed to read through the API.", said, 403);
  }
  if (answer.notJson || answer.status === 404) {
    return new GitlabError("not_gitlab", "No GitLab API answers at this address.", `HTTP ${answer.status}`, answer.status);
  }
  if (answer.status >= 500) return new GitlabError("server_error", `GitLab answered with an error (HTTP ${answer.status}).`, said, answer.status);
  if (answer.status >= 400) return new GitlabError("server_error", `GitLab refused the request (HTTP ${answer.status}).`, said, answer.status);
  return null;
}

/** A project as GitLab lists it, in the "simple" form or the full one. */
interface GitlabProject {
  id: number;
  name: string;
  path_with_namespace: string;
  web_url: string;
  description?: string | null;
  default_branch?: string | null;
  last_activity_at?: string | null;
  /** kind "user": a person's own. */
  namespace?: { kind?: string } | null;
}

export function toHit(p: GitlabProject): RepositoryHit {
  return {
    id: p.id,
    name: p.name,
    path: p.path_with_namespace,
    webUrl: p.web_url,
    description: p.description?.trim() || null,
    defaultBranch: p.default_branch ?? null,
    lastActivityAt: p.last_activity_at ?? null,
  };
}

export function isProject(v: unknown): v is GitlabProject {
  const p = v as GitlabProject | null;
  return !!p && typeof p.id === "number" && typeof p.path_with_namespace === "string" && typeof p.web_url === "string";
}

/** A header as a whole number, or null when missing (GitLab leaves totals out past 10,000). */
export function headerNumber(answer: Answer, name: string): number | null {
  const raw = answer.headers[name];
  const n = Number(Array.isArray(raw) ? raw[0] : raw);
  return raw !== undefined && raw !== "" && Number.isFinite(n) ? n : null;
}
