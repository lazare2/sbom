/**
 * Versions by the rules of the registry they come from: which come after which, which are releases,
 * and which spellings mean the same one.
 *
 * Only for lists of published versions. `compareVersions` orders every kind of version well enough to
 * choose between the fixes an advisory names, and is not changed. But it does not know npm's
 * "-canary.1", Go's states between two releases or the file names in old Python lists, and puts them
 * after the release they come before.
 *
 * Ecosystems are named as OSV names them. A version that its registry would not accept has no order.
 */

type Part = number | string;
interface Parsed {
  /** Python and nobody else. */
  epoch: number;
  numbers: number[];
  /** What follows the numbers, in an order of its own per ecosystem. Compared part by part. */
  rest: Part[];
  release: boolean;
  /** An unknown ending of a Maven version, "jre" or "redhat": another build of the same source. */
  build?: string;
}

/** The end of `rest`: where it stands against more parts is part of the parts themselves. */
const compareParts = (a: Part, b: Part): number =>
  typeof a === "number" ? (typeof b === "number" ? a - b : -1) : typeof b === "number" ? 1 : a < b ? -1 : a > b ? 1 : 0;

const numbersOf = (s: string) => s.split(".").map(Number);
const trimZeros = (n: number[]) => {
  let end = n.length;
  while (end > 1 && n[end - 1] === 0) end--;
  return n.slice(0, end);
};

/** `1.2.3-next.1+build`: everything after "-" is a pre-release. */
function semver(raw: string, atLeast: number, atMost: number, lower: boolean): Parsed | null {
  const m = /^[vV=]?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.+-]*)?$/.exec(raw);
  if (!m) return null;
  const numbers = numbersOf(m[1]!);
  if (numbers.length < atLeast || numbers.length > atMost) return null;
  if (m[2] === undefined) return { epoch: 0, numbers, rest: [1], release: true };
  const parts = m[2].split(".").map((p): Part => (/^\d+$/.test(p) ? Number(p) : lower ? p.toLowerCase() : p));
  return { epoch: 0, numbers, rest: [0, ...parts], release: false };
}

const PEP440 =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|preview|pre|a|b|c|rc)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?([-_.]?dev[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/;
function python(raw: string): Parsed | null {
  const m = PEP440.exec(raw.toLowerCase());
  if (!m) return null;
  const pre = m[3] === undefined ? null : { a: 0, alpha: 0, b: 1, beta: 1 }[m[3]] ?? 2;
  const post = m[5] !== undefined ? Number(m[5]) : m[6] !== undefined ? Number(m[7] || 0) : null;
  const dev = m[8] === undefined ? null : Number(m[9] || 0);
  // 1.0.dev1 comes before 1.0a1, 1.0a1 before 1.0, 1.0 before 1.0.post1.
  const stage = pre !== null ? pre : post === null && dev !== null ? -1 : 3;
  return {
    epoch: Number(m[1] ?? 0),
    numbers: trimZeros(numbersOf(m[2]!)),
    rest: [stage, pre === null ? 0 : Number(m[4] || 0), post ?? -1, dev ?? Number.MAX_SAFE_INTEGER, m[10]?.replace(/[-_]/g, ".") ?? ""],
    // A local build ("+cpu") is never published on PyPI.
    release: pre === null && dev === null && m[10] === undefined,
  };
}

function gem(raw: string): Parsed | null {
  if (!/^\d+(?:\.[0-9a-z]+)*(?:-[0-9a-z-]+(?:\.[0-9a-z-]+)*)?$/i.test(raw)) return null;
  const parts = raw.replace(/-/g, ".pre.").match(/\d+|[a-z]+/gi)!.map((p): Part => (/^\d/.test(p) ? Number(p) : p));
  const cut = parts.findIndex((p) => typeof p === "string");
  const numbers = trimZeros((cut < 0 ? parts : parts.slice(0, cut)) as number[]);
  return cut < 0 ? { epoch: 0, numbers, rest: [1], release: true } : { epoch: 0, numbers, rest: [0, ...parts.slice(cut)], release: false };
}

const COMPOSER_STAGES: Record<string, number> = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, rc: 3, stable: 4, patch: 5, pl: 5, p: 5 };
// Between two numbers there is always a sign: were it optional there too, a long number could be split in countless ways.
function composer(raw: string): Parsed | null {
  const m = /^v?(\d+(?:\.\d+){0,3})(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+(?:[.-]\d+)*)?))?([.-]?dev)?(?:\+[^\s]+)?$/i.exec(raw);
  if (!m) return null;
  const stage = m[4] ? 0 : COMPOSER_STAGES[(m[2] ?? "stable").toLowerCase()]!;
  return { epoch: 0, numbers: trimZeros(numbersOf(m[1]!)), rest: [stage, ...((m[3] ?? "").match(/\d+/g) ?? []).map(Number)], release: stage >= 4 };
}

/** Maven's own order: alpha, beta, milestone, rc, snapshot, the release, sp, then unknown words. */
const MAVEN_STAGES: Record<string, number> = { alpha: 0, a: 0, beta: 1, b: 1, milestone: 2, m: 2, rc: 3, cr: 3, snapshot: 4, sp: 6 };
const MAVEN_RELEASE = new Set(["final", "ga", "release"]);
/** Words Maven does not know, and people use for what is no release. Maven sorts them after it. */
const MAVEN_UNFINISHED = /^(?:pre|preview|dev|ea|eap|nightly|canary|next|test|beta|alpha|snap|incubating-snapshot|pr|experimental|draft)$/;
function maven(raw: string): Parsed | null {
  const m = /^v?(\d+(?:\.\d+)*)(?:[-._]?([0-9A-Za-z].*))?$/.exec(raw);
  if (!m) return null;
  const tokens = ((m[2] ?? "").toLowerCase().match(/\d+|[a-z]+/g) ?? []).filter((t) => !MAVEN_RELEASE.has(t));
  const rest: Part[] = [];
  const builds: string[] = [];
  let release = true;
  tokens.forEach((t, i) => {
    if (/^\d/.test(t)) {
      rest.push(Number(t));
      return;
    }
    // "a", "b" and "m" mean a stage only with a number behind: 1.0-b05.
    const stage = t.length > 1 || /^\d/.test(tokens[i + 1] ?? "") ? MAVEN_STAGES[t] : undefined;
    if (stage !== undefined && stage < 5) release = false;
    if (MAVEN_UNFINISHED.test(t)) release = false;
    if (stage === undefined) builds.push(t);
    rest.push(stage ?? 7, ...(stage === undefined ? [t] : []));
  });
  // A number alone, 1.0-2: after the release.
  if (rest.length > 0 && /^\d/.test(tokens[0]!)) rest.unshift(8);
  if (rest.length === 0) rest.push(5);
  return { epoch: 0, numbers: trimZeros(numbersOf(m[1]!)), rest, release, ...(builds.length > 0 ? { build: builds.join("-") } : {}) };
}

const RULES: Record<string, (raw: string) => Parsed | null> = {
  npm: (v) => semver(v, 1, 3, false),
  Go: (v) => semver(v, 1, 3, false),
  "crates.io": (v) => semver(v, 1, 3, false),
  NuGet: (v) => {
    const p = semver(v, 1, 4, true);
    return p && { ...p, numbers: trimZeros(p.numbers) };
  },
  PyPI: python,
  RubyGems: gem,
  Packagist: composer,
  Maven: maven,
};
/** Longer than any real one, and a pattern never sees a longer text. */
const MAX_LENGTH = 200;
/** Lists have thousands of versions and are compared for every finding: each version is read once. */
const READ_ONCE = 100_000;
const read = new Map<string, Parsed | null>();
const parse = (ecosystem: string, version: string): Parsed | null => {
  if (version.length > MAX_LENGTH) return null;
  const key = `${ecosystem}|${version}`;
  const before = read.get(key);
  if (before !== undefined) return before;
  const parsed = RULES[ecosystem]?.(version.trim()) ?? null;
  if (read.size >= READ_ONCE) read.clear();
  read.set(key, parsed);
  return parsed;
};

/** Whether the ecosystem's registry would take it as a version. */
export const isVersionIn = (ecosystem: string, version: string): boolean => parse(ecosystem, version) !== null;

function compareParsed(a: Parsed, b: Parsed): number {
  if (a.epoch !== b.epoch) return a.epoch - b.epoch;
  for (let i = 0; i < Math.max(a.numbers.length, b.numbers.length); i++) {
    const d = (a.numbers[i] ?? 0) - (b.numbers[i] ?? 0);
    if (d !== 0) return d;
  }
  for (let i = 0; i < Math.max(a.rest.length, b.rest.length); i++) {
    const x = a.rest[i];
    const y = b.rest[i];
    if (x === undefined || y === undefined) {
      // The longer one is the later one, as in 1.0-rc < 1.0-rc.1; except Ruby's 1.0.a.b, which nobody writes.
      return x === undefined ? -1 : 1;
    }
    const d = compareParts(x, y);
    if (d !== 0) return d;
  }
  return 0;
}

/** Negative when `a` comes first. Null when one of them has no order here. */
export function compareIn(ecosystem: string, a: string, b: string): number | null {
  const x = parse(ecosystem, a);
  const y = parse(ecosystem, b);
  return x && y ? compareParsed(x, y) : null;
}

/** Zeros at the end are left out by `parse` where the registry leaves them out. */
export function sameVersion(ecosystem: string, a: string, b: string): boolean {
  if (a.trim() === b.trim()) return true;
  const x = parse(ecosystem, a);
  const y = parse(ecosystem, b);
  return x !== null && y !== null && x.numbers.length === y.numbers.length && compareParsed(x, y) === 0;
}

/** A finished version, that somebody may be sent to. `like`: the installed one, whose special build ("-jre") is kept. */
export function isReleaseIn(ecosystem: string, version: string, like: string | null = null): boolean {
  const p = parse(ecosystem, version);
  if (!p || !p.release) return false;
  return p.build === undefined || (like !== null && parse(ecosystem, like)?.build === p.build);
}

/** Go's name for a state of the source code between two releases: v0.58.1-0.20261009181718-2f1f834330b2. */
export const isGoState = (version: string): boolean => /(?:-|\.)\d{14}-[0-9a-f]{12}(?:\+incompatible)?$/.test(version.trim());

/**
 * A date as a version, 20040616: some old Maven packages have them beside 1.10, and they come after every
 * number. They say nothing about which version is the newest.
 */
export function isDateBeside(ecosystem: string, version: string, other: string): boolean {
  const first = (v: string) => parse(ecosystem, v)?.numbers[0] ?? 0;
  return first(version) >= 10_000 && first(other) < 10_000;
}

/** Equal for the same version, or null. For looking one up among many. */
export function versionKey(ecosystem: string, version: string): string | null {
  const p = parse(ecosystem, version);
  return p && JSON.stringify([p.epoch, p.numbers, p.rest]);
}
