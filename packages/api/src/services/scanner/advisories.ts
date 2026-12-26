import type { AffectedPackage, AffectedRange } from "@sbom/shared";
import { osPackageEcosystems } from "@sbom/shared";
import { linkNames } from "./merge.js";

/** One OSV advisory with every package it names. */
export interface AdvisoryRecord {
  id: string;
  cves: string[];
  publishedAt: string | null;
  withdrawnAt: string | null;
  affected: AffectedPackage[];
  /** False when it names more than `MAX_PACKAGES`: no new answer comes from it. */
  complete: boolean;
}

/** Where they are kept (`advisory_affected`). */
export interface AdvisoryStore {
  write(advisories: readonly AdvisoryRecord[], osvBuiltAt: Date): Promise<void>;
  /** Those with one of these names (`byName`), with the OSV data each was last read from. */
  read(names: readonly string[]): Promise<Map<string, Array<AdvisoryRecord & { osvBuiltAt: Date }>>>;
}

/** By id, and by the CVE when it is about exactly one: a shared CVE of several says nothing. */
export function byName<T extends AdvisoryRecord>(advisories: Iterable<T>): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const a of advisories) {
    for (const name of new Set([a.id.toUpperCase(), ...(a.cves.length === 1 ? a.cves : [])])) out.set(name, [...(out.get(name) ?? []), a]);
  }
  return out;
}

/** Every name of a finding that may stand for an advisory: its own, and those of the scanners' answers. */
export const findingNames = (id: string, aliases: readonly string[], sources: ReadonlyArray<{ advisoryId: string }>): string[] =>
  [...new Set([...linkNames(id, aliases), ...sources.map((s) => s.advisoryId)].map((n) => n.toUpperCase()))];

export const advisoriesFor = <T extends AdvisoryRecord>(names: readonly string[], known: ReadonlyMap<string, readonly T[]>): T[] =>
  [...new Map(names.flatMap((n) => known.get(n) ?? []).map((a) => [a.id, a])).values()];

/** Part of OSV's stored answers' rules: an answer without it was given before advisories were kept. */
export const ADVISORY_RULE = "advisories@1";

const MAX_PACKAGES = 200;
/** Of one package. Real advisories have a few dozen at most. */
const MAX_RANGES = 200;
const MAX_LENGTH = 300;

/** The ecosystems whose packages an application chooses. Everything else belongs to a distribution. */
const ECOSYSTEMS: Record<string, string> = {
  maven: "Maven", npm: "npm", nuget: "NuGet", golang: "Go", pypi: "PyPI", composer: "Packagist", cargo: "crates.io", gem: "RubyGems", hex: "Hex", pub: "Pub",
};
const KNOWN = new Set(Object.values(ECOSYSTEMS));

export interface PackageName {
  ecosystem: string;
  name: string;
}

/** The package as OSV names it. Null for a distribution's package and for what OSV has no name for. */
export function osvPackage(purl: string | null): PackageName | null {
  const m = /^pkg:([a-z0-9.+-]+)\/([^@?#]+)/i.exec((purl ?? "").replace(/^(pkg:[^/]+\/)@/, "$1%40"));
  if (!m) return null;
  const type = m[1]!.toLowerCase();
  const ecosystem = ECOSYSTEMS[type];
  if (!ecosystem || (osPackageEcosystems as readonly string[]).includes(type)) return null;
  let path: string;
  try {
    path = decodeURIComponent(m[2]!);
  } catch {
    return null;
  }
  if (type === "maven") {
    const cut = path.lastIndexOf("/");
    return cut < 0 ? null : { ecosystem, name: `${path.slice(0, cut)}:${path.slice(cut + 1)}` };
  }
  return { ecosystem, name: path };
}

/** Names compared as their registry does. */
export function packageNameKey(p: PackageName): string {
  const name = p.ecosystem === "PyPI" ? p.name.toLowerCase().replace(/[-_.]+/g, "-") : p.ecosystem === "Maven" || p.ecosystem === "Go" ? p.name : p.name.toLowerCase();
  return `${p.ecosystem}|${name}`;
}

/** A string that is safe to store and compare: no zero bytes, which PostgreSQL refuses. */
const text = (v: unknown): string | null => (typeof v === "string" && v !== "" && v.length <= MAX_LENGTH && !v.includes("\u0000") ? v : null);
const time = (v: unknown): string | null => {
  const at = typeof v === "string" ? new Date(v) : null;
  return at && !Number.isNaN(at.getTime()) ? at.toISOString() : null;
};

interface RawAffected {
  package?: { ecosystem?: unknown; name?: unknown };
  ranges?: unknown;
}

function rangesOf(raw: unknown): AffectedRange[] {
  const out: AffectedRange[] = [];
  for (const range of Array.isArray(raw) ? (raw as Array<{ type?: unknown; events?: unknown }>) : []) {
    if (range?.type === "GIT") continue;
    let from: string | null | undefined;
    for (const event of Array.isArray(range?.events) ? (range.events as Array<Record<string, unknown>>) : []) {
      const introduced = text(event?.introduced);
      const fixed = text(event?.fixed);
      const last = text(event?.last_affected);
      if (introduced !== null) {
        // Introduced twice without an end between: the first one stays open.
        if (from !== undefined) out.push({ from });
        from = introduced === "0" ? null : introduced;
      } else if (fixed !== null || last !== null) {
        out.push({ from: from ?? null, ...(fixed !== null ? { fixed } : { last: last! }) });
        from = undefined;
      }
    }
    if (from !== undefined) out.push({ from });
  }
  return out;
}

/** Null when it names no application package. */
export function advisoryRecord(raw: { id?: unknown; aliases?: unknown; upstream?: unknown; published?: unknown; withdrawn?: unknown; affected?: unknown }): AdvisoryRecord | null {
  const id = text(raw.id);
  if (id === null) return null;
  const packages = new Map<string, AffectedPackage>();
  let complete = true;
  for (const a of Array.isArray(raw.affected) ? (raw.affected as RawAffected[]) : []) {
    const ecosystem = text(a?.package?.ecosystem);
    const name = text(a?.package?.name);
    if (ecosystem === null || name === null || !KNOWN.has(ecosystem)) continue;
    const key = packageNameKey({ ecosystem, name });
    let found = packages.get(key);
    if (!found) {
      if (packages.size >= MAX_PACKAGES) {
        complete = false;
        continue;
      }
      found = { ecosystem, name, ranges: [] };
      packages.set(key, found);
    }
    found.ranges.push(...rangesOf(a.ranges));
    if (found.ranges.length > MAX_RANGES) {
      found.ranges.length = MAX_RANGES;
      complete = false;
    }
  }
  if (packages.size === 0) return null;
  const names = [id, ...(Array.isArray(raw.aliases) ? raw.aliases : []), ...(Array.isArray(raw.upstream) ? raw.upstream : [])];
  return {
    id,
    cves: [...new Set(names.filter((n): n is string => typeof n === "string" && /^CVE-\d{4}-\d{1,19}$/i.test(n)).map((n) => n.toUpperCase()))].slice(0, 50),
    publishedAt: time(raw.published),
    withdrawnAt: time(raw.withdrawn),
    affected: [...packages.values()],
    complete,
  };
}
