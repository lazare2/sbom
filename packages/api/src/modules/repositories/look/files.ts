import { parentPort, Worker, workerData } from "node:worker_threads";

/**
 * What a Dockerfile starts from and which PHP a composer.json asks for: facts only.
 *
 * The files come from anybody who may push to a repository, so they are read in a thread of their
 * own with a limit on time and memory, and only values that look like what they should be leave it: a
 * password in an ARG or a made-up "version" is dropped, never stored. Imports nothing of ours: the
 * thread loads this file by itself.
 */

/** Raised when the reader gets better: every repository is then looked at again. */
export const LOOK_READER = 1;
/** FROM lines kept per Dockerfile. */
const MAX_IMAGES = 50;

export interface FileJob {
  path: string;
  kind: "dockerfile" | "composer";
  text: string;
}
export interface FoundImage {
  image: string | null;
  state: "ok" | "scratch" | "set_by_build" | "unreadable";
  ships: boolean;
  product: string | null;
  version: string | null;
}
export interface FoundFile {
  path: string;
  kind: FileJob["kind"];
  images: FoundImage[];
  php: string | null;
  /** Something in the file could not be understood or was left out. */
  partly: boolean;
}

// ---- in a thread of its own ---------------------------------------------------------------------

/** Null when the thread ran out of time or memory: nothing is known about these files. */
export function readFiles(jobs: FileJob[], limits: { timeoutMs?: number; memoryMb?: number } = {}): Promise<FoundFile[] | null> {
  if (jobs.length === 0) return Promise.resolve([]);
  return new Promise((resolve) => {
    const worker = new Worker(new URL(import.meta.url), {
      workerData: { repositoryFiles: jobs },
      resourceLimits: { maxOldGenerationSizeMb: limits.memoryMb ?? 64 },
      env: {},
      execArgv: [],
    });
    const end = (found: FoundFile[] | null) => {
      clearTimeout(timer);
      resolve(found);
      void worker.terminate();
    };
    const timer = setTimeout(() => end(null), limits.timeoutMs ?? 10_000);
    worker.on("message", (m: { found?: FoundFile[] }) => end(m.found ?? null));
    worker.on("error", () => end(null));
    worker.on("exit", () => end(null));
  });
}

/** The same without a thread: for the thread itself, and tests. */
export function parseFile(job: FileJob): FoundFile {
  const base = { path: job.path, kind: job.kind, images: [], php: null, partly: false };
  const text = job.text.replace(/^\uFEFF/, "");
  if (job.kind === "composer") {
    const php = phpOf(text);
    return { ...base, ...php };
  }
  const { images, partly } = imagesOf(text);
  return { ...base, images, partly };
}

// ---- composer.json ------------------------------------------------------------------------------

const PHP_PART = /^(\^|~|>=|>|<=|<|!=|==|=)?v?\d{1,5}(\.(\d{1,5}|\*|x)){0,3}(-(dev|alpha|beta|rc|stable)\d{0,3})?$/i;

/** A version constraint, or nothing: "^8.1", ">=7.4 <8.3", "7.4 || ^8.0", "8.1 - 8.3". */
export function isPhpConstraint(said: string): boolean {
  if (said.length > 100) return false;
  const parts = said.split(/[\s,|]+/).filter(Boolean);
  // An operator may stand apart from its version: ">= 8.1".
  return parts.some((p) => /\d/.test(p)) && parts.every((p) => PHP_PART.test(p) || /^(-|\*|\^|~|>=|>|<=|<|!=|==|=)$/.test(p));
}

function phpOf(text: string): { php: string | null; partly: boolean } {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return { php: null, partly: true };
  }
  const at = (o: unknown, key: string): unknown => (o && typeof o === "object" && Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined);
  // The platform setting is what packages are chosen for; without it, what the project requires.
  for (const said of [at(at(at(doc, "config"), "platform"), "php"), at(at(doc, "require"), "php")]) {
    if (typeof said !== "string" || said.trim() === "") continue;
    const plain = said.trim();
    return isPhpConstraint(plain) ? { php: plain, partly: false } : { php: null, partly: true };
  }
  return { php: null, partly: false };
}

// ---- Dockerfile ---------------------------------------------------------------------------------

interface Stage {
  name: string | null;
  /** The image, or the earlier stage it continues. */
  from: FoundImage | number;
}

export function imagesOf(text: string): { images: FoundImage[]; partly: boolean } {
  const args = new Map<string, string | null>();
  const stages: Stage[] = [];
  let partly = false;
  for (const line of instructions(text)) {
    const space = line.search(/\s/);
    const word = (space < 0 ? line : line.slice(0, space)).toUpperCase();
    const rest = space < 0 ? "" : line.slice(space).trim();
    if (word === "ARG" && stages.length === 0) {
      for (const said of words(rest)) {
        const eq = said.indexOf("=");
        const name = eq < 0 ? said : said.slice(0, eq);
        if (!/^[A-Za-z_]\w{0,100}$/.test(name)) continue;
        args.set(name, eq < 0 ? (args.get(name) ?? null) : fill(said.slice(eq + 1), args));
      }
    } else if (word === "FROM") {
      if (stages.length >= MAX_IMAGES) {
        partly = true;
        break;
      }
      const said = words(rest).filter((w) => !w.startsWith("--"));
      const name = said.length >= 3 && said[1]!.toLowerCase() === "as" ? said[2]!.toLowerCase() : null;
      stages.push({ name, from: said[0] === undefined ? unreadable() : start(said[0], args, stages) });
    }
  }
  const shipped = stages.length > 0 ? rootOf(stages, stages.length - 1) : -1;
  const images: FoundImage[] = [];
  stages.forEach((stage, i) => {
    if (typeof stage.from === "number") return;
    images.push({ ...stage.from, ships: i === shipped });
    if (stage.from.state === "unreadable") partly = true;
  });
  return { images, partly };
}

/** The stage that names the image a stage is built on, through the stages between. */
function rootOf(stages: Stage[], i: number): number {
  let at = i;
  // Each step goes to an earlier stage, so this ends.
  for (let from = stages[at]!.from; typeof from === "number"; from = stages[at]!.from) at = from;
  return at;
}

const unreadable = (): FoundImage => ({ image: null, state: "unreadable", ships: false, product: null, version: null });

function start(said: string, args: ReadonlyMap<string, string | null>, stages: readonly Stage[]): FoundImage | number {
  const image = fill(said, args);
  if (image === null || image === "") return { ...unreadable(), state: "set_by_build" };
  for (let i = stages.length - 1; i >= 0; i--) if (stages[i]!.name === image.toLowerCase()) return i;
  if (image.toLowerCase() === "scratch") return { ...unreadable(), image: "scratch", state: "scratch" };
  const parts = imageParts(image);
  if (!parts) return unreadable();
  return { image, state: "ok", ships: false, ...knownImage(parts.name, parts.tag) };
}

/**
 * The lines Docker acts on: comments gone, continued lines joined, and the text of heredocs
 * skipped, so a FROM inside a script is not taken for one.
 */
function instructions(text: string): string[] {
  const lines = text.split(/\r\n|\n|\r/);
  let escape = "\\";
  let i = 0;
  // Directives stand before everything else.
  for (; i < lines.length; i++) {
    const said = /^\s*#\s*([a-z]+)\s*=\s*(\S+)\s*$/i.exec(lines[i]!.slice(0, 500));
    if (!said) break;
    if (said[1]!.toLowerCase() === "escape" && said[2] === "`") escape = "`";
  }
  // Where a line with exactly this text next occurs, for the end of a heredoc.
  const places = new Map<string, number[]>();
  lines.forEach((line, n) => {
    const key = line.trim();
    if (key.length > 100) return;
    const list = places.get(key);
    if (list) list.push(n);
    else places.set(key, [n]);
  });
  const out: string[] = [];
  while (i < lines.length) {
    const parts: string[] = [];
    for (; i < lines.length; i++) {
      const line = lines[i]!;
      const plain = line.trim();
      // Comments and empty lines inside a continued instruction do not end it.
      if (plain === "" || plain.startsWith("#")) {
        if (parts.length === 0 || i === lines.length - 1) {
          i++;
          break;
        }
        continue;
      }
      if (plain.endsWith(escape)) {
        parts.push(plain.slice(0, -1));
        continue;
      }
      parts.push(plain);
      i++;
      break;
    }
    if (parts.length === 0) continue;
    const whole = parts.join(" ").trim();
    out.push(whole);
    if (/^(run|copy|add)\s/i.test(whole) && whole.includes("<<")) {
      for (const end of heredocs(whole)) {
        const next = firstFrom(places.get(end) ?? [], i);
        if (next !== undefined) i = next + 1;
      }
    }
  }
  return out;
}

/** The first of these rising numbers that is `from` or more. Halving, as a file can repeat one line very often. */
function firstFrom(rising: readonly number[], from: number): number | undefined {
  let low = 0;
  let high = rising.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (rising[middle]! < from) low = middle + 1;
    else high = middle;
  }
  return rising[low];
}

function heredocs(line: string): string[] {
  const found: string[] = [];
  for (const word of line.split(/\s+/)) {
    const m = /^\d{0,3}<<-?(["']?)([A-Za-z_][\w.-]{0,99})\1$/.exec(word.slice(0, 120));
    if (m) found.push(m[2]!);
  }
  return found;
}

/** Splits at spaces outside quotes, and takes the quotes off. */
function words(text: string): string[] {
  const out: string[] = [];
  let word = "";
  let quote = "";
  let any = false;
  for (const c of text) {
    if (quote) {
      if (c === quote) quote = "";
      else word += c;
    } else if (c === '"' || c === "'") {
      quote = c;
      any = true;
    } else if (/\s/.test(c)) {
      if (word || any) out.push(word);
      word = "";
      any = false;
    } else word += c;
  }
  if (word || any) out.push(word);
  return out;
}

/** Fills in $NAME, ${NAME}, ${NAME:-other} and ${NAME:+other}. Null: only the build knows. */
function fill(said: string, args: ReadonlyMap<string, string | null>, depth = 0): string | null {
  if (depth > 5 || said.length > 2_000) return null;
  let out = "";
  for (let i = 0; i < said.length; ) {
    // Defaults that repeat each other double with every step.
    if (out.length > 2_000) return null;
    if (said[i] !== "$") {
      out += said[i++];
      continue;
    }
    let name: string;
    let rest = "";
    if (said[i + 1] === "{") {
      let open = 1;
      let end = i + 2;
      for (; end < said.length; end++) {
        if (said[end] === "{") open++;
        else if (said[end] === "}" && --open === 0) break;
      }
      if (open !== 0) return null;
      const inside = said.slice(i + 2, end);
      name = /^\w{1,101}/.exec(inside)?.[0] ?? "";
      rest = inside.slice(name.length);
      i = end + 1;
    } else {
      name = /^\w{1,101}/.exec(said.slice(i + 1, i + 110))?.[0] ?? "";
      i += 1 + name.length;
    }
    if (!name) return null;
    const value = args.get(name) ?? null;
    if (rest === "") {
      if (value === null) return null;
      out += value;
      continue;
    }
    const m = /^(:?)([-+])/.exec(rest);
    if (!m) return null;
    const isSet = value !== null && (m[1] === "" || value !== "");
    if (m[2] === "-" && isSet) out += value;
    else if ((m[2] === "-") !== isSet) {
      const other = fill(rest.slice(m[0].length), args, depth + 1);
      if (other === null) return null;
      out += other;
    }
  }
  return out.length > 2_000 ? null : out;
}

// ---- image names --------------------------------------------------------------------------------

/** Text shaped like an access token is never kept, even where a tag may stand. */
const TOKEN = /(gl[a-z]{2,5}-|gh[a-z]_|github_pat_|xox[a-z]-|akia[0-9a-z]{12}|eyj[0-9a-z_-]{10})/i;

/** The parts of a valid image name; null for anything else. */
export function imageParts(image: string): { name: string; tag: string | null } | null {
  if (image.length > 400 || TOKEN.test(image)) return null;
  const at = image.indexOf("@");
  const digest = at < 0 ? null : image.slice(at + 1);
  if (digest !== null && !/^sha(256:[0-9a-f]{64}|512:[0-9a-f]{128})$/.test(digest)) return null;
  const said = at < 0 ? image : image.slice(0, at);
  const colon = said.lastIndexOf(":");
  const tagged = colon > said.lastIndexOf("/");
  const tag = tagged ? said.slice(colon + 1) : null;
  if (tag !== null && !/^\w[\w.-]{0,127}$/.test(tag)) return null;
  const name = tagged ? said.slice(0, colon) : said;
  const parts = name.split("/");
  const first = parts[0]!;
  const host = parts.length > 1 && (first.includes(".") || first.includes(":") || first === "localhost");
  if (host && !/^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$/.test(first)) return null;
  const rest = host ? parts.slice(1) : parts;
  if (rest.length === 0 || !rest.every((p) => /^[a-z0-9][a-z0-9._-]{0,127}$/.test(p))) return null;
  return { name, tag };
}

const DEBIAN: Record<string, string> = { stretch: "9", buster: "10", bullseye: "11", bookworm: "12", trixie: "13" };
const UBUNTU: Record<string, string> = {
  xenial: "16.04", bionic: "18.04", focal: "20.04", jammy: "22.04", lunar: "23.04", mantic: "23.10", noble: "24.04", oracular: "24.10",
  plucky: "25.04", questing: "25.10", resolute: "26.04",
};
/** The last part of an image's name, and the product the support list calls it. OpenJDK and Corretto are not on that list. */
const KNOWN: Record<string, string> = {
  php: "php", node: "node", python: "python", ruby: "ruby", golang: "go", "eclipse-temurin": "java", openjdk: "openjdk",
  amazoncorretto: "corretto", alpine: "alpine", debian: "debian", ubuntu: "ubuntu",
};

/** The product and version of a well-known image, also from a mirror. A name of somebody's own on Docker Hub is not one. */
export function knownImage(name: string, tag: string | null): { product: string | null; version: string | null } {
  const parts = name.toLowerCase().split("/");
  const last = parts.at(-1)!;
  const mirrored = parts.length > 1 && /[.:]|^localhost$/.test(parts[0]!);
  let product: string | null = null;
  if (/(^|\/)dotnet\/(core\/)?(aspnet|runtime|runtime-deps|sdk)$/.test(name.toLowerCase())) product = "dotnet";
  else if (Object.hasOwn(KNOWN, last) && (parts.length === 1 || mirrored || (parts.length === 2 && parts[0] === "library"))) product = KNOWN[last]!;
  return { product, version: product && tag ? versionIn(product, tag) : null };
}

function versionIn(product: string, tag: string): string | null {
  const word = /^[a-z]+/i.exec(tag)?.[0].toLowerCase() ?? "";
  const names = product === "debian" ? DEBIAN : product === "ubuntu" ? UBUNTU : null;
  if (names && Object.hasOwn(names, word)) return names[word]!;
  // "8.2-fpm", "21.0.1_12-jre", "8u392-b08-jdk", "v3.20".
  return /^v?(\d{1,8}(?:\.\d{1,8}){0,3})(?=$|[-_+a-z])/i.exec(tag)?.[1] ?? null;
}

// ---- the thread ---------------------------------------------------------------------------------

const job = (workerData as { repositoryFiles?: FileJob[] } | null)?.repositoryFiles;
if (parentPort && job) parentPort.postMessage({ found: job.map(parseFile) });
