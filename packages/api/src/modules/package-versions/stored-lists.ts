import { sql } from "drizzle-orm";
import type { FixSourceSettings } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { osvPackage, packageNameKey, type PackageName } from "../../services/scanner/advisories.js";
import { publishedVersions, type PackageLists, type Published, type PublishedVersion, type VersionList } from "../../services/scanner/published.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { SettingsService } from "../settings/settings.service.js";

/** The lists of published versions as they are stored. Reading them never asks a registry. */

export type StoredVersion = [string, (string | null)?, string?];
export const toStored = (p: PublishedVersion): StoredVersion => (p.flag ? [p.v, p.at ?? null, p.flag] : p.at ? [p.v, p.at] : [p.v]);
export const fromStored = ([v, at, flag]: StoredVersion): PublishedVersion => ({ v, ...(at ? { at } : {}), ...(flag === "withdrawn" || flag === "unlisted" ? { flag } : {}) });

/** A list is read every week. After two without an answer, a version missing in it says nothing any more. */
const OLD_MS = 14 * 86_400_000;
const CHUNK = 1000;

export type ListsOf = (own: PackageName) => PackageLists;

/** Null while both sources are switched off. */
export async function storedLists(db: Database, settings: SettingsService, purls: Iterable<string | null>, chosen?: FixSourceSettings): Promise<ListsOf | null> {
  const { publicVersions, ownVersions } = chosen ?? (await settings.fixSources());
  if (!publicVersions && !ownVersions) return null;
  const connected = new Set(ownVersions ? Object.entries((await settings.packageRepository()).repositories).flatMap(([kind, r]) => (r ? [kind] : [])) : []);
  const keys = new Set<string>();
  for (const purl of new Set(purls)) {
    const own = osvPackage(purl);
    if (own) keys.add(packageNameKey(own));
  }
  const found = { public: new Map<string, VersionList>(), own: new Map<string, VersionList>() };
  const wanted = [...keys];
  for (let i = 0; i < wanted.length; i += CHUNK) {
    const rows = await db.execute<Row<{ source: "public" | "own"; key: string; asked_for: string[] | null; versions: StoredVersion[]; read_at: Date | string }>>(sql`
      SELECT source, key, asked_for, versions, read_at FROM package_versions
      WHERE key = ANY(${sql.param(wanted.slice(i, i + CHUNK))}::text[]) AND versions IS NOT NULL
        AND source = ANY(${sql.param([...(publicVersions ? ["public"] : []), ...(ownVersions ? ["own"] : [])])}::text[])
    `);
    for (const r of rowsOf(rows)) {
      found[r.source].set(r.key, { versions: r.versions.map(fromStored), askedFor: r.asked_for ?? [], old: Date.now() - new Date(r.read_at).getTime() > OLD_MS });
    }
  }
  return (own) => {
    const key = packageNameKey(own);
    const ownConnected = connected.has(own.ecosystem);
    return { public: found.public.get(key) ?? null, own: ownConnected ? (found.own.get(key) ?? null) : null, ownConnected };
  };
}

/** What the lists say about the package of a purl. Null when it has none. */
export function publishedOf(purl: string | null, lists: ListsOf): Published | null {
  const own = osvPackage(purl);
  if (own === null) return null;
  const of = lists(own);
  const at = /@([^@?#/]+)(?:[?#]|$)/.exec(purl!)?.[1];
  let installed: string | null = null;
  try {
    installed = at ? decodeURIComponent(at) : null;
  } catch {
    // Not a version then.
  }
  const any = (l: VersionList | null): VersionList | null => l && { ...l, askedFor: null };
  return publishedVersions(own, { ...of, public: any(of.public), own: any(of.own) }, installed);
}
