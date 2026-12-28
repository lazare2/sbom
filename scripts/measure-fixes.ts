/**
 * How often are the answers of `decideFix` right? Not part of the tests: it needs the internet.
 *
 *   cd packages/api && npx tsx ../../scripts/measure-fixes.ts [folder] [CVE archive .tar.gz]
 *
 * It loads OSV's public files, takes advisories whose fix is known, hides the fix, asks the real function and
 * compares. The folder (var/measure) keeps what was loaded. Without a CVE archive in it, it says where to get one.
 */
import { createReadStream, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { basename, join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createWriteStream } from "node:fs";
import unzipper from "unzipper";
import type { AffectedPackage, AffectedRange } from "@sbom/shared";
import { publicEcosystems, publicList } from "../packages/api/src/modules/package-versions/registry-client.js";
import { fromStored, toStored, type StoredVersion } from "../packages/api/src/modules/package-versions/stored-lists.js";
import { advisoryRecord, packageNameKey, type AdvisoryRecord, type PackageName } from "../packages/api/src/services/scanner/advisories.js";
import { CVE_ID, cveRecord, isAbout, type CveRecord } from "../packages/api/src/services/scanner/cve-records.js";
import { decideFix, type FixSources } from "../packages/api/src/services/scanner/decide-fix.js";
import { compareIn, isReleaseIn, versionKey } from "../packages/api/src/services/scanner/ecosystem-versions.js";
import type { PackageLists, PublishedVersion } from "../packages/api/src/services/scanner/published.js";
import { isInside, releaseLine } from "../packages/api/src/services/scanner/ranges.js";

const folder = process.argv[2] ?? join(import.meta.dirname, "../var/measure");
const SAMPLE = Number(process.env.SAMPLE ?? 1000);
const AT = { depsDev: "https://api.deps.dev", pypi: "https://pypi.org", packagist: "https://repo.packagist.org", go: "https://proxy.golang.org" };
const PURL: Record<string, string> = { Maven: "maven", npm: "npm", NuGet: "nuget", Go: "golang", PyPI: "pypi", Packagist: "composer", "crates.io": "cargo", RubyGems: "gem" };
mkdirSync(join(folder, "osv"), { recursive: true });
mkdirSync(join(folder, "lists"), { recursive: true });

/** The same numbers in every run. */
let seed = 20261228;
const random = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32);
const shuffled = <T>(list: readonly T[]): T[] => {
  const a = [...list];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [a[i], a[j]] = [a[j]!, a[i]!];
  }
  return a;
};

// ---- the advisories --------------------------------------------------------------------------------
const cache = join(folder, "advisories.ndjson");
if (!existsSync(cache)) {
  const kept = new Map<string, string>();
  await Promise.all(publicEcosystems.map(async (e) => {
    const zip = join(folder, "osv", `${e}.zip`);
    if (!existsSync(zip)) {
      const res = await fetch(`https://osv-vulnerabilities.storage.googleapis.com/${e}/all.zip`);
      if (!res.ok) throw new Error(`${e}: HTTP ${res.status}`);
      await pipeline(Readable.fromWeb(res.body as never), createWriteStream(zip));
    }
    const dir = await unzipper.Open.file(zip);
    for (const f of dir.files) {
      // Malicious packages have no fixed version.
      if (!f.path.endsWith(".json") || basename(f.path).startsWith("MAL-") || kept.has(f.path)) continue;
      const a = advisoryRecord(JSON.parse((await f.buffer()).toString("utf8")) as object);
      if (a && a.withdrawnAt === null && a.complete) kept.set(f.path, JSON.stringify(a));
    }
  }));
  writeFileSync(cache, [...kept.values()].join("\n"));
}
const advisories = readFileSync(cache, "utf8").split("\n").map((l) => JSON.parse(l) as AdvisoryRecord);
console.log("advisories", advisories.length);

// ---- the vendors' records of their CVEs --------------------------------------------------------------
const records = new Map<string, CveRecord>();
const wanted = new Set(advisories.flatMap((a) => (a.cves.length === 1 ? a.cves : [])));
const cveCache = join(folder, "cve.ndjson");
if (!existsSync(cveCache)) {
  if (!process.argv[3]) throw new Error("Give the archive of https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main as the second argument.");
  const { readArchive } = await import("../packages/api/src/modules/cve-records/archive.js");
  const out: string[] = [];
  await readArchive(process.argv[3], async (batch) => {
    for (const raw of batch) if (typeof raw.id === "string" && CVE_ID.test(raw.id) && wanted.has(raw.id)) out.push(JSON.stringify(raw));
  });
  writeFileSync(cveCache, out.join("\n"));
}
for await (const l of createInterface({ input: createReadStream(cveCache) })) {
  const r = cveRecord(JSON.parse(l) as object);
  if (r) records.set(r.id, r);
}
console.log("CVE records", records.size);

// ---- the cases: one package in one advisory, one of its ranges with a known end -------------------------
interface Case { a: AdvisoryRecord; p: AffectedPackage; r: AffectedRange }
const byPackage = new Map<string, { own: PackageName; cases: Case[] }>();
for (const a of advisories) {
  for (const p of a.affected) {
    if (!PURL[p.ecosystem]) continue;
    for (const r of p.ranges) {
      if (r.fixed === undefined) continue;
      const k = packageNameKey(p);
      const seen = byPackage.get(k) ?? { own: { ecosystem: p.ecosystem, name: p.name }, cases: [] };
      seen.cases.push({ a, p, r });
      byPackage.set(k, seen);
    }
  }
}
const all = shuffled([...byPackage.values()]);

// ---- the lists -----------------------------------------------------------------------------------------
const lists = new Map<string, PublishedVersion[] | null>();
async function listOf(own: PackageName): Promise<PublishedVersion[] | null> {
  const key = packageNameKey(own);
  if (lists.has(key)) return lists.get(key)!;
  const file = join(folder, "lists", `${encodeURIComponent(key).replaceAll("*", "%2A")}.json`);
  let list: PublishedVersion[] | null = null;
  if (existsSync(file)) {
    const stored = JSON.parse(readFileSync(file, "utf8")) as StoredVersion[] | null;
    list = stored && stored.map(fromStored);
  } else {
    try {
      list = await publicList(own, AT);
      writeFileSync(file, JSON.stringify(list.map(toStored)));
    } catch (e) {
      // Only "not known there" is remembered; an error is asked again in the next run.
      if ((e as { code?: string }).code === "unknown") writeFileSync(file, "null");
      else errors.push(`${key}: ${(e as Error).message}`);
    }
  }
  lists.set(key, list);
  return list;
}
const errors: string[] = [];
async function load(packages: readonly PackageName[]) {
  const queue = [...packages];
  await Promise.all(Array.from({ length: 12 }, async () => {
    for (let p = queue.pop(); p; p = queue.pop()) await listOf(p);
  }));
}

// ---- one case ---------------------------------------------------------------------------------------------
type Verdict = "right" | "higher" | "too low";
interface Result { answer: string; verdict: Verdict | null; line: string; own: PackageName; versions: string[]; case: Case }
const asked = new Map<string, PackageLists>();
const sources = (over: Partial<FixSources> = {}): FixSources => ({
  otherPackages: true, malicious: new Set(), records, today: new Date(),
  lists: (own) => {
    const key = packageNameKey(own);
    const l = lists.get(key);
    // One object per package, as on the server: it is indexed once.
    if (!asked.has(key)) asked.set(key, { public: l ? { versions: l, askedFor: null } : null, own: null, ownConnected: false });
    return asked.get(key)!;
  },
  ...over,
});
const sorted = new WeakMap<PublishedVersion[], string[]>();
const skipped = { "no list": 0, "nothing published in the range": 0 };
function ask({ own }: { own: PackageName }, c: Case, using: FixSources, pick: number): Result | null {
  const list = lists.get(packageNameKey(own));
  if (!list) return skipped["no list"]++, null;
  const compare = (x: string, y: string) => compareIn(own.ecosystem, x, y);
  let releases = sorted.get(list);
  if (!releases) sorted.set(list, (releases = list.filter((v) => v.flag !== "withdrawn" && isReleaseIn(own.ecosystem, v.v, null)).map((v) => v.v).sort((x, y) => compare(x, y) ?? 0)));
  const affected = (r: AffectedRange) => releases.filter((v) => isInside(v, r, compare));
  const at = affected(c.r);
  if (at.length === 0) return skipped["nothing published in the range"]++, null;
  const installed = at[Math.floor(pick * at.length)]!;
  /*
    The fix is hidden, and nothing is left that gives it away: only the installed version is known as affected,
    as when the advisory was written before the later ones came out. With "last affected = the last version before
    the fix" no published version could ever be too low, and the measurement could not fail (HIDE=easy shows it).
  */
  const hidden: AffectedRange[] = process.env.HIDE === "easy"
    ? c.p.ranges.flatMap((r) => (r.fixed === undefined ? [r] : affected(r).length > 0 ? [{ from: r.from, last: affected(r).at(-1)! }] : []))
    : [{ from: c.r.from, last: installed }];
  const key = packageNameKey(own);
  const advisory = { ...c.a, affected: c.a.affected.map((p) => (packageNameKey(p) === key ? { ...p, ranges: hidden } : p)) };
  const purl = `pkg:${PURL[own.ecosystem]}/${own.ecosystem === "Maven" ? own.name.replace(":", "/") : own.name.replace("@", "%40")}@${installed}`;
  const d = decideFix({ base: { state: "not-fixed", versions: [] }, described: null, installed, purl, advisories: [advisory] }, using);
  const versions = d.answer === "confirmed" ? d.versions : d.answer === "possible" ? [...new Set([...(d.details?.packages ?? []).flatMap((p) => p.versions), ...(d.details?.record?.versions ?? [])])] : [];
  const low = versions.some((v) => c.p.ranges.some((r) => isInside(v, r, compare)));
  const first = versions[0];
  const verdict: Verdict | null = first === undefined ? null : low ? "too low" : compare(first, c.r.fixed!) === 0 ? "right" : "higher";
  return { answer: d.answer ?? "none", verdict, own, versions, case: c, line: `${c.a.id} ${own.name}@${installed}: said ${versions.join(", ")}, right ${c.r.fixed}` };
}

/** The idea for packages that number their versions on their own: both published in the same versions along the line. */
function sameLine(r: Result): boolean | null {
  const releases = (own: PackageName, line: string) => {
    const l = lists.get(packageNameKey(own));
    return l ? new Set(l.filter((v) => releaseLine(v.v) === line && isReleaseIn(own.ecosystem, v.v, null)).map((v) => versionKey(own.ecosystem, v.v) ?? v.v)) : null;
  };
  const verdicts = r.versions.flatMap((v) => sisters(r).filter((s) => s.ranges.some((x) => x.fixed !== undefined && compareIn(s.ecosystem, x.fixed, v) === 0)).map((s) => {
    const mine = releases(r.own, releaseLine(v));
    const theirs = releases(s, releaseLine(v));
    return mine && theirs ? mine.size === theirs.size && [...mine].every((k) => theirs.has(k)) : null;
  }));
  return verdicts.some((v) => v === true) ? true : verdicts.some((v) => v === false) ? false : null;
}
const sisters = (r: Result) => r.case.a.affected.filter((p) => p.ecosystem === r.own.ecosystem && packageNameKey(p) !== packageNameKey(r.own));

const table = (name: string, results: readonly Result[]) => {
  console.log(`\n== ${name}: ${results.length} cases, ${new Set(results.map((r) => packageNameKey(r.own))).size} packages`);
  const count = (f: (r: Result) => string) => results.reduce<Record<string, number>>((n, r) => ((n[f(r)] = (n[f(r)] ?? 0) + 1), n), {});
  console.log(" answers", count((r) => r.answer));
  for (const answer of ["confirmed", "possible"]) {
    const of = results.filter((r) => r.answer === answer);
    const n = (v: Verdict) => of.filter((r) => r.verdict === v).length;
    const pc = (x: number) => `${x} (${of.length ? ((x / of.length) * 100).toFixed(2) : "0"}%)`;
    console.log(` ${answer.padEnd(9)} ${of.length}: right ${pc(n("right"))}, higher ${pc(n("higher"))}, too low ${pc(n("too low"))}`);
  }
};

// ---- the samples ---------------------------------------------------------------------------------------------
const pick = <T>(l: readonly T[]) => l[Math.floor(random() * l.length)]!;
const A = all.slice(0, SAMPLE).map((p) => ({ p, c: pick(p.cases), at: random() }));
const B = all.slice(SAMPLE, 2 * SAMPLE).map((p) => ({ p, c: pick(p.cases), at: random() }));
/** Every package that could get a confirmed fix at all: the same owner's other package has one, and there is a record. */
const could = all.flatMap((p) => p.cases.map((c) => ({ p, c, at: random() }))).filter(({ p, c }) => {
  if (!["Maven", "npm", "NuGet"].includes(p.own.ecosystem) || c.a.cves.length !== 1 || !records.has(c.a.cves[0]!)) return false;
  const key = packageNameKey(p.own);
  const owner = (n: string) => (p.own.ecosystem === "Maven" ? n.split(":")[0] : p.own.ecosystem === "npm" ? (n.startsWith("@") ? n.split("/")[0] : null) : n.toLowerCase().split(".").slice(0, 2).join("."));
  return c.a.affected.some((q) => packageNameKey(q) !== key && owner(q.name) !== null && owner(q.name) === owner(p.own.name) && q.ranges.some((r) => r.fixed !== undefined));
});
const t = Date.now();
await load([...new Map([...A, ...B, ...could].map(({ p }) => [packageNameKey(p.own), p.own])).values()]);
console.log(`lists ${lists.size}, not known ${[...lists.values()].filter((l) => l === null).length}, errors ${errors.length}, ${((Date.now() - t) / 1000).toFixed(0)} s`);
for (const e of errors.slice(0, 10)) console.log("  ", e);

const run = (cases: typeof A, using = sources()) => cases.flatMap(({ p, c, at }) => ask(p, c, using, at) ?? []);
table("Sample A", run(A));
table("Sample B", run(B));
// PART=1/4: a part of the packages, to run side by side.
const [part, parts] = (process.env.PART ?? "1/1").split("/").map(Number) as [number, number];
const names = [...new Set(could.map(({ p }) => p))];
const mine = new Set(names.filter((_, i) => i % parts === part - 1));
console.log("cases of every package that can be confirmed", could.length);
const every = run(could.filter(({ p }) => mine.has(p)));
table("Every package that can be confirmed, every case", every);
console.log("skipped", skipped);

const confirmed = every.filter((r) => r.answer === "confirmed");
await load([...new Map(confirmed.flatMap(sisters).map((p) => [packageNameKey(p), p])).values()]);
/** GitHub writes both the advisory and some of the records: such a record proves nothing on its own. */
const record = (r: Result) => records.get(r.case.a.cves[0]!)!;
table("Confirmed, record not by GitHub", confirmed.filter((r) => !/^github/i.test(record(r).issuer ?? "")));
table("Confirmed, record not by GitHub, and it does not name this package", confirmed.filter((r) => !/^github/i.test(record(r).issuer ?? "") && !isAbout(record(r), r.own)));
const vaadin = every.filter((r) => /vaadin/i.test(r.own.name));
table("Vaadin", vaadin);
for (const r of vaadin.filter((r) => r.verdict === "too low")) console.log(`  ${r.answer} ${r.line}`);
const together = confirmed.filter((r) => sameLine(r) === true);
table("Confirmed and published in the same versions along the line", together);
console.log(` not known ${confirmed.filter((r) => sameLine(r) === null).length}`);
for (const r of [...confirmed.filter((r) => r.verdict === "too low")]) console.log(`  ${sameLine(r) === true ? "STAYS " : "caught"} ${r.line}`);
