import http from "node:http";
import https from "node:https";
import { createGunzip } from "node:zlib";
import type { PackageName } from "../../services/scanner/advisories.js";
import type { PublishedVersion } from "../../services/scanner/published.js";
import { composer, goList, depsDev, maven, NotAList, npm, nuget, nugetBase, pythonHtml, pythonJson } from "./formats.js";

/**
 * Every request to a package registry, read-only and one package at a time.
 *
 * Only the configured hosts are asked. A redirect to another host is refused, so a token and a
 * package's name go nowhere else. Goes through HTTPS_PROXY like every other request, unless the host is
 * in NO_PROXY.
 */
export type ListProblem = "unknown" | "refused" | "limited" | "unreachable" | "not-a-list" | "failed";
export class ListError extends Error {
  constructor(readonly code: ListProblem, message: string, readonly retryAfterMs: number | null = null) {
    super(message);
  }
}

export interface RegistryLimits {
  bytes: number;
  ms: number;
}
export const REGISTRY_LIMITS: RegistryLimits = { bytes: 20 * 1024 ** 2, ms: 30_000 };
const MAX_REDIRECTS = 3;

export interface Registry {
  /** Without a slash at the end. */
  url: string;
  user: string | null;
  token: string | null;
  /** Certificates to trust; null for the system's own list. */
  ca: string[] | null;
}
export interface PublicAddresses {
  depsDev: string;
  pypi: string;
  packagist: string;
  go: string;
}

// ---- names ----------------------------------------------------------------------------------------

const NAMES: Record<string, RegExp> = {
  Maven: /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/,
  npm: /^(?:@[A-Za-z0-9~_.-]+\/)?[A-Za-z0-9~_.-]+$/,
  PyPI: /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/,
  NuGet: /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/,
  Packagist: /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/,
  Go: /^[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~+-]+)*$/,
  RubyGems: /^[A-Za-z0-9_.-]+$/,
  "crates.io": /^[A-Za-z0-9_-]+$/,
};
/** Whether it can be a name in its registry at all. Anything else is never put into an address. */
export const isPackageName = (p: PackageName): boolean =>
  p.name.length <= 250 && (NAMES[p.ecosystem]?.test(p.name) ?? false) && !p.name.split(/[/:]/).some((s) => /^\.*$/.test(s));

const SYSTEMS: Record<string, string> = { Maven: "maven", npm: "npm", NuGet: "nuget", RubyGems: "rubygems", "crates.io": "cargo" };
export const publicEcosystems = [...Object.keys(SYSTEMS), "PyPI", "Packagist", "Go"] as const;
export const ownEcosystems = ["Maven", "npm", "PyPI", "NuGet", "Packagist"] as const;
export type OwnEcosystem = (typeof ownEcosystems)[number];

const PYTHON_JSON = "application/vnd.pypi.simple.v1+json";
const pythonName = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");

// ---- one request ------------------------------------------------------------------------------------

interface Answer {
  status: number;
  headers: http.IncomingHttpHeaders;
  text: string;
}
const UNTRUSTED = /^(?:UNABLE_TO_|SELF_SIGNED|DEPTH_ZERO|CERT_|ERR_TLS|ERR_SSL)/;

function send(url: URL, to: Registry, accept: string, limits: RegistryLimits): Promise<Answer> {
  const secure = url.protocol === "https:";
  const headers: Record<string, string> = { Accept: accept, "Accept-Encoding": "gzip", "User-Agent": "sbom-platform" };
  if (to.token) headers.Authorization = to.user ? `Basic ${Buffer.from(`${to.user}:${to.token}`).toString("base64")}` : `Bearer ${to.token}`;
  return new Promise((resolve, reject) => {
    const fail = (error: Error) => {
      reject(error);
      req.destroy();
    };
    // For the whole answer, not for each silence.
    const timer = setTimeout(() => fail(new ListError("unreachable", `${url.host} did not answer within ${limits.ms / 1000} seconds.`)), limits.ms);
    const req = (secure ? https : http).request(url, {
      method: "GET", headers,
      agent: secure ? new https.Agent({ proxyEnv: process.env, ...(to.ca ? { ca: to.ca } : {}) }) : new http.Agent({ proxyEnv: process.env }),
    }, (res) => {
      const packed = /^(?:x-)?gzip$/i.test(String(res.headers["content-encoding"] ?? "").trim());
      const body = packed ? res.pipe(createGunzip()) : res;
      const chunks: Buffer[] = [];
      let size = 0;
      // Counted after unpacking: a small answer can hold gigabytes.
      body.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > limits.bytes) fail(new ListError("failed", `${url.host} sent more than ${Math.floor(limits.bytes / 1024 ** 2)} MB.`));
        else chunks.push(chunk);
      });
      body.on("end", () => {
        clearTimeout(timer);
        resolve({ status: res.statusCode ?? 0, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") });
      });
      body.on("error", () => fail(new ListError("failed", `The answer of ${url.host} broke off.`)));
      res.on("aborted", () => fail(new ListError("failed", `The answer of ${url.host} broke off.`)));
    });
    req.on("close", () => clearTimeout(timer));
    // The message of a network error can hold the address, never the token.
    req.on("error", (e: NodeJS.ErrnoException) =>
      reject(e instanceof ListError ? e : new ListError("unreachable", UNTRUSTED.test(e.code ?? "") ? `The certificate of ${url.host} is not trusted (${e.code}).` : `${url.host} could not be reached (${e.code ?? "no answer"}).`)));
    req.end();
  });
}

function retryAfter(headers: http.IncomingHttpHeaders): number | null {
  const raw = headers["retry-after"];
  if (raw === undefined) return null;
  const ms = /^\d+$/.test(raw) ? Number(raw) * 1000 : new Date(raw).getTime() - Date.now();
  return Number.isFinite(ms) && ms > 0 ? Math.min(ms, 24 * 3_600_000) : null;
}

async function get(address: string, to: Registry, accept: string, limits: RegistryLimits): Promise<{ type: string; text: string }> {
  let url = new URL(address);
  const { origin, host } = url;
  if (origin !== new URL(to.url).origin) throw new ListError("refused", "The address leads to another server than the configured one.");
  for (let i = 0; ; i++) {
    const a = await send(url, to, accept, limits);
    if (a.status >= 300 && a.status < 400 && a.headers.location) {
      const next = URL.canParse(a.headers.location, url) ? new URL(a.headers.location, url) : null;
      if (next?.origin !== origin) throw new ListError("refused", `${host} sends the request on to another server. That is not followed.`);
      if (i >= MAX_REDIRECTS) throw new ListError("failed", `${host} sends the request around in a circle.`);
      url = next;
      continue;
    }
    if (a.status === 200) return { type: String(a.headers["content-type"] ?? "").toLowerCase(), text: a.text };
    if (a.status === 404 || a.status === 410) throw new ListError("unknown", `${host} does not know this package.`);
    if (a.status === 401) throw new ListError("refused", `${host} did not accept the ${to.token ? "token" : "request without a token"} (HTTP 401).`);
    if (a.status === 403) throw new ListError("refused", `${host} refused the request (HTTP 403).`);
    if (a.status === 429) throw new ListError("limited", `${host} asked to slow down (HTTP 429).`, retryAfter(a.headers));
    throw new ListError("failed", `${host} answered with HTTP ${a.status}.`, a.status === 503 ? retryAfter(a.headers) : null);
  }
}

async function getJson(address: string, to: Registry, limits: RegistryLimits, accept = "application/json"): Promise<unknown> {
  const a = await get(address, to, accept, limits);
  if (!a.type.includes("json")) throw new NotAList(`The answer is not JSON but ${a.type.split(";")[0] || "without a type"}. A proxy may have answered instead.`);
  try {
    return JSON.parse(a.text) as unknown;
  } catch {
    throw new NotAList("The answer is broken JSON.");
  }
}

/** Runs one reading, and turns what is not a list into a `ListError`. */
async function reading<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (e) {
    if (e instanceof ListError) throw e;
    if (e instanceof NotAList) throw new ListError("not-a-list", e.message);
    throw new ListError("failed", "The answer could not be read.");
  }
}

// ---- the lists ----------------------------------------------------------------------------------------

/** The Go proxy writes a capital letter as "!" and the small one. */
const goPath = (name: string) => name.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`).split("/").map(encodeURIComponent).join("/").replaceAll("%21", "!");

/** Only the package's name is sent. */
export function publicList(p: PackageName, at: PublicAddresses, limits = REGISTRY_LIMITS): Promise<PublishedVersion[]> {
  const to = (url: string): Registry => ({ url, user: null, token: null, ca: null });
  return reading(async () => {
    if (!isPackageName(p)) throw new ListError("unknown", "This is not a name the registry could have.");
    if (p.ecosystem === "PyPI") return pythonJson(p, await getJson(`${at.pypi}/simple/${encodeURIComponent(pythonName(p.name))}/`, to(at.pypi), limits, PYTHON_JSON));
    if (p.ecosystem === "Packagist") return composer(p, await getJson(`${at.packagist}/p2/${p.name.toLowerCase().split("/").map(encodeURIComponent).join("/")}.json`, to(at.packagist), limits));
    if (p.ecosystem === "Go") {
      // Not api.deps.dev: it lacks versions of one Go module in three, for some those of half a year.
      const a = await get(`${at.go}/${goPath(p.name)}/@v/list`, to(at.go), "text/plain", limits);
      if (!a.type.includes("text/plain")) throw new NotAList(`The answer is not a list but ${a.type.split(";")[0] || "without a type"}. A proxy may have answered instead.`);
      return goList(a.text);
    }
    const system = SYSTEMS[p.ecosystem];
    if (!system) throw new ListError("unknown", "No public list is known for this kind of package.");
    return depsDev(p, await getJson(`${at.depsDev}/v3/systems/${system}/packages/${encodeURIComponent(p.name)}`, to(at.depsDev), limits));
  });
}
/** The host a package's public list is on. */
export const publicHost = (ecosystem: string, at: PublicAddresses): string => new URL(ecosystem === "PyPI" ? at.pypi : ecosystem === "Packagist" ? at.packagist : ecosystem === "Go" ? at.go : at.depsDev).host;

/** `bases` remembers a NuGet feed's own directory for one round. */
export function ownList(p: PackageName, to: Registry, limits = REGISTRY_LIMITS, bases = new Map<string, string>()): Promise<PublishedVersion[]> {
  return reading(async () => {
    if (!isPackageName(p)) throw new ListError("unknown", "This is not a name the repository could have.");
    switch (p.ecosystem) {
      case "Maven": {
        const [group, artifact] = p.name.split(":") as [string, string];
        const a = await get(`${to.url}/${group.split(".").map(encodeURIComponent).join("/")}/${encodeURIComponent(artifact)}/maven-metadata.xml`, to, "application/xml, text/xml", limits);
        if (a.type.includes("html")) throw new NotAList("The answer is a web page, not a maven-metadata.xml. A proxy may have answered instead.");
        return maven(p, a.text);
      }
      case "npm":
        return npm(p, await getJson(`${to.url}/${p.name.replace("/", "%2F")}`, to, limits, "application/vnd.npm.install-v1+json, application/json;q=0.8"));
      case "PyPI": {
        const a = await get(`${to.url}/${encodeURIComponent(pythonName(p.name))}/`, to, `${PYTHON_JSON}, text/html;q=0.5`, limits);
        if (!a.type.includes("json")) return pythonHtml(p, a.text);
        let body: unknown;
        try {
          body = JSON.parse(a.text);
        } catch {
          throw new NotAList("The answer is broken JSON.");
        }
        return pythonJson(p, body);
      }
      case "NuGet": {
        let base = bases.get(to.url);
        if (base === undefined) {
          base = nugetBase(await getJson(/\.json$/i.test(to.url) ? to.url : `${to.url}/index.json`, to, limits)).replace(/\/+$/, "");
          if (!URL.canParse(base)) throw new NotAList("The NuGet service index names an address that is none.");
          bases.set(to.url, base);
        }
        return nuget(p, await getJson(`${base}/${encodeURIComponent(p.name.toLowerCase())}/index.json`, to, limits));
      }
      case "Packagist":
        return composer(p, await getJson(`${to.url}/p2/${p.name.toLowerCase().split("/").map(encodeURIComponent).join("/")}.json`, to, limits));
      default:
        throw new ListError("unknown", "An own repository of this kind is not read.");
    }
  });
}
