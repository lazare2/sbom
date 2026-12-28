import type { PackageName } from "../../services/scanner/advisories.js";
import { packageNameKey } from "../../services/scanner/advisories.js";
import { isGoState, isVersionIn, versionKey } from "../../services/scanner/ecosystem-versions.js";
import type { PublishedVersion } from "../../services/scanner/published.js";

/**
 * Lists of published versions, as registries and package repositories write them.
 *
 * Every answer is untrusted text. Whatever is not clearly the list of this package is an error and
 * never an empty list: a proxy that blocks an address often answers 200 with a page of its own, and
 * an empty list would say that no version is published.
 */
export class NotAList extends Error {}

export const MAX_VERSIONS = 100_000;
const MAX_VERSION_LENGTH = 200;

type Json = Record<string, unknown>;
const object = (v: unknown, what: string): Json => {
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new NotAList(`The answer is not a list of versions: ${what} is missing.`);
  return v as Json;
};
const array = (v: unknown, what: string): unknown[] => {
  if (!Array.isArray(v)) throw new NotAList(`The answer is not a list of versions: ${what} is missing.`);
  if (v.length > MAX_VERSIONS) throw new NotAList(`The list has more than ${MAX_VERSIONS} entries.`);
  return v;
};
const text = (v: unknown): string | null => (typeof v === "string" && v !== "" && v.length <= MAX_VERSION_LENGTH && !/[\u0000-\u001f<>"\\]/.test(v) ? v : null);
const day = (v: unknown): string | undefined => {
  const at = typeof v === "string" ? new Date(v) : null;
  return at && !Number.isNaN(at.getTime()) ? at.toISOString().slice(0, 10) : undefined;
};
const entry = (v: string, at: string | undefined, flag?: PublishedVersion["flag"]): PublishedVersion => ({ v, ...(at ? { at } : {}), ...(flag ? { flag } : {}) });
function sameName(own: PackageName, name: unknown): void {
  // For Rust "_" and "-" are one name.
  const key = (n: string) => packageNameKey({ ecosystem: own.ecosystem, name: own.ecosystem === "crates.io" ? n.replaceAll("_", "-") : n });
  if (typeof name !== "string" || key(name) !== key(own.name)) throw new NotAList("The answer is about another package.");
}
/** A list without a single version is no answer. */
function some(list: PublishedVersion[]): PublishedVersion[] {
  if (list.length === 0) throw new NotAList("The answer names no version.");
  if (list.length > MAX_VERSIONS) throw new NotAList(`The list has more than ${MAX_VERSIONS} versions.`);
  return list;
}

/** Only here "deprecated" means that the version was taken back. For npm it is a warning, and on NuGet the version is unlisted. */
const TAKEN_BACK = new Set(["PyPI", "crates.io"]);

/** api.deps.dev, GetPackage of its API v3. */
export function depsDev(own: PackageName, body: unknown): PublishedVersion[] {
  const root = object(body, "the package");
  sameName(own, object(root.packageKey, "the package's name").name);
  return some(array(root.versions, "the versions").flatMap((raw) => {
    const r = (raw ?? {}) as Json;
    const version = text((r.versionKey as Json | undefined)?.version);
    if (version === null) return [];
    const old = r.isDeprecated === true;
    const flag = !old ? undefined : TAKEN_BACK.has(own.ecosystem) ? "withdrawn" : own.ecosystem === "NuGet" && /unlisted/i.test(String(r.deprecatedReason ?? "")) ? "unlisted" : undefined;
    return [entry(version, day(r.publishedAt), flag)];
  }));
}

/** The Go proxy's list: one version a line, without dates and without the module's name. */
export function goList(body: string): PublishedVersion[] {
  const lines = body.split(/\r?\n/).filter((l) => l !== "");
  if (!lines.every((l) => /^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/.test(l))) throw new NotAList("The answer is not a list of Go versions. A proxy may have answered instead.");
  return some(lines.filter((l) => !isGoState(l)).map((v) => ({ v })));
}

/** Composer's own format, of Packagist and of package repositories. */
export function composer(own: PackageName, body: unknown): PublishedVersion[] {
  const packages = object(object(body, "the packages").packages, "the packages");
  const name = Object.keys(packages).find((n) => packageNameKey({ ecosystem: own.ecosystem, name: n }) === packageNameKey(own));
  if (name === undefined) throw new NotAList("The answer is about another package.");
  // Version 1 of the format has an object by version, version 2 a list.
  const raw = packages[name];
  const list = Array.isArray(raw) ? raw : Object.values(object(raw, "the versions"));
  return some(array(list, "the versions").flatMap((r) => {
    const version = text((r as Json | null)?.version);
    return version === null ? [] : [entry(version, day((r as Json).time))];
  }));
}

/** npm's package document, short or long. "deprecated" is a warning: the version can still be installed. */
export function npm(own: PackageName, body: unknown): PublishedVersion[] {
  const root = object(body, "the package");
  sameName(own, root.name);
  const time = root.time !== null && typeof root.time === "object" ? (root.time as Json) : {};
  return some(array(Object.keys(object(root.versions, "the versions")), "the versions").flatMap((v) => (text(v) === null ? [] : [entry(v as string, day(time[v as string]))])));
}

/** NuGet's flat container. It names no package: only the address says whose list it is. */
export function nuget(_own: PackageName, body: unknown): PublishedVersion[] {
  return some(array(object(body, "the versions").versions, "the versions").map((v) => {
    if (text(v) === null || !isVersionIn("NuGet", v as string)) throw new NotAList("The answer is not a list of NuGet versions.");
    return entry(v as string, undefined);
  }));
}

/** Where the packages of a NuGet V3 feed are listed. */
export function nugetBase(body: unknown): string {
  for (const r of array(object(body, "the resources").resources, "the resources") as Array<Json | null>) {
    const types = [r?.["@type"]].flat();
    if (types.some((t) => typeof t === "string" && /^PackageBaseAddress\/3/i.test(t)) && typeof r?.["@id"] === "string") return r["@id"];
  }
  throw new NotAList("The NuGet service index names no PackageBaseAddress.");
}

// ---- Python -------------------------------------------------------------------------------------

/** The version a file name holds: "Jinja2-2.10-py2.py3-none-any.whl", "Jinja2-2.10.tar.gz". */
export function versionOfFile(name: string, file: string): string | null {
  // Any run of "-", "_" and "." stands for one of them.
  const parts = name.split(/[-_.]+/).map((p) => p.replace(/[^A-Za-z0-9]/g, ""));
  const start = new RegExp(`^${parts.join("[-_.]+")}-`, "i").exec(file);
  if (!start) return null;
  const rest = file.slice(start[0].length);
  if (/\.whl$/i.test(rest)) return rest.split("-")[0] ?? null;
  const cut = /^(.+?)(?:\.tar\.(?:gz|bz2|xz|z)|\.tgz|\.tbz|\.zip|\.egg|\.exe|\.msi|\.rpm|\.deb|\.dmg)$/i.exec(rest)?.[1];
  // Installers and eggs carry the system or the Python version behind it.
  return cut?.replace(/[-.](?:py\d(?:\.\d+)?|win32|win-amd64|win-arm64|macosx|linux|src|noarch|\d\.noarch).*$/i, "") ?? null;
}

interface PythonFile {
  name: string;
  at: string | undefined;
  yanked: boolean;
}
function fromFiles(own: PackageName, versions: string[] | null, files: PythonFile[]): PublishedVersion[] {
  const found = new Map<string, { v: string; at: string | undefined; files: number; yanked: number }>();
  for (const v of versions ?? []) found.set(versionKey("PyPI", v) ?? v, { v, at: undefined, files: 0, yanked: 0 });
  let unread = 0;
  for (const f of files) {
    const v = versionOfFile(own.name, f.name);
    const key = v === null ? null : versionKey("PyPI", v);
    if (v === null || key === null || (versions !== null && !found.has(key))) {
      unread++;
      continue;
    }
    const e = found.get(key) ?? { v, at: undefined, files: 0, yanked: 0 };
    e.files++;
    if (f.yanked) e.yanked++;
    if (f.at && (!e.at || f.at < e.at)) e.at = f.at;
    found.set(key, e);
  }
  // A version without a file cannot be installed. Said only when every file was understood.
  return some([...found.values()].map((e) => entry(e.v, e.at, (e.files > 0 && e.yanked === e.files) || (e.files === 0 && unread === 0) ? "withdrawn" : undefined)));
}

/** The simple index as JSON (PEP 691 and 700). */
export function pythonJson(own: PackageName, body: unknown): PublishedVersion[] {
  const root = object(body, "the package");
  sameName(own, root.name);
  const files = array(root.files, "the files").flatMap((raw): PythonFile[] => {
    const f = (raw ?? {}) as Json;
    return typeof f.filename === "string" ? [{ name: f.filename.slice(0, 500), at: day(f["upload-time"]), yanked: f.yanked !== undefined && f.yanked !== false }] : [];
  });
  const versions = root.versions === undefined ? null : array(root.versions, "the versions").flatMap((v) => text(v) ?? []);
  return fromFiles(own, versions, files);
}

/** The simple index as a page of links (PEP 503), which every Python repository has. */
export function pythonHtml(own: PackageName, page: string): PublishedVersion[] {
  const files: PythonFile[] = [];
  for (const m of page.matchAll(/<a\s([^>]{1,4000})>([^<]{1,500})<\/a>/gi)) {
    files.push({ name: m[2]!.trim(), at: undefined, yanked: /\sdata-yanked(?:[\s=]|$)/i.test(` ${m[1]!}`) });
    if (files.length > MAX_VERSIONS) throw new NotAList(`The list has more than ${MAX_VERSIONS} entries.`);
  }
  // A page of a proxy or a sign-in form has links too, but none to a file of this package.
  if (!files.some((f) => versionOfFile(own.name, f.name) !== null)) throw new NotAList("The page is not the list of this package's files.");
  return fromFiles(own, null, files);
}

// ---- Maven --------------------------------------------------------------------------------------

/** `maven-metadata.xml`. No XML reader: the format is flat, and a document type or an entity is refused. */
export function maven(own: PackageName, xml: string): PublishedVersion[] {
  if (/<!(?!--)/.test(xml) || xml.includes("&")) throw new NotAList("The XML has a document type or entities, which a list of versions never needs.");
  const plain = xml.replace(/<!--[\s\S]*?-->/g, "");
  if (!/^\uFEFF?\s*(?:<\?xml[^>]*\?>\s*)?<metadata[\s>]/.test(plain)) throw new NotAList("The answer is not a maven-metadata.xml.");
  const one = (tag: string) => new RegExp(`<${tag}>\\s*([^<]{1,300}?)\\s*</${tag}>`).exec(plain)?.[1];
  const [group, artifact] = own.name.split(":");
  if (one("artifactId") !== artifact || (one("groupId") ?? group) !== group) throw new NotAList("The answer is about another package.");
  const list = /<versions>([\s\S]*?)<\/versions>/.exec(plain)?.[1];
  if (list === undefined) throw new NotAList("The answer names no version.");
  const found: PublishedVersion[] = [];
  for (const m of list.matchAll(/<version>\s*([^<]{1,200}?)\s*<\/version>/g)) {
    found.push({ v: m[1]! });
    if (found.length > MAX_VERSIONS) break;
  }
  return some(found);
}
