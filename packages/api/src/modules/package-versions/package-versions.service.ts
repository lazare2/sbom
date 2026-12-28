import { sql } from "drizzle-orm";
import {
  OWN_REPOSITORY_LABELS,
  ownRepositoryKinds,
  type OwnRepositoryKind,
  type PackageSourceState,
  type PackageSourceTest,
  type PackageVersionsStatus,
  type TestPackageSource,
  type UpdatePackageRepository,
} from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { trustedCertificates } from "../../lib/ca-certificates.js";
import { BadRequestError } from "../../lib/errors.js";
import { openSecret, sealSecret } from "../../lib/secret-box.js";
import { osvPackage, packageNameKey, type PackageName } from "../../services/scanner/advisories.js";
import { versionsToCheck } from "../../services/scanner/decide-fix.js";
import { publishedVersions, type PublishedVersion } from "../../services/scanner/published.js";
import type { Logger } from "../ingestion/ingestion.service.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import { askForFixes, keptAdvisories, readOtherSources, WORKED_OUT } from "../vulnerabilities/fix-answers.js";
import { isPackageName, ListError, ownList, publicEcosystems, publicHost, publicList, REGISTRY_LIMITS, type PublicAddresses, type Registry, type RegistryLimits } from "./registry-client.js";
import { toStored, type StoredVersion } from "./stored-lists.js";

/**
 * Asks for the published versions of the packages with a fix to check, and keeps the lists.
 *
 * `gather` finds the packages among the stored findings, `ask` reads one list after the other, and the
 * findings of a list that changed are worked out again (`SweepService.workOutFixes`). Never inside an
 * upload or a scan: those use what is stored. Everything is in the database, so a restart goes on.
 *
 * A package's name goes to a public registry only when a public advisory names it: Trivy or OSV reported
 * the finding, Grype did by the package's name, or an OSV advisory in the database is about it. A finding
 * of Xray alone is not enough, it can be the organization's own. Versions and projects are never sent.
 */

export interface StoredPackageRepository {
  caCertificate: string | null;
  repositories: Partial<Record<OwnRepositoryKind, { url: string; user: string | null; tokenSealed: string | null } | null>>;
}

export interface VersionLimits {
  registry: RegistryLimits;
  /** Between two requests to one server. */
  pauseMs: number;
}
const LIMITS: VersionLimits = { registry: REGISTRY_LIMITS, pauseMs: 1000 };

const HEARTBEAT_MS = 60_000;
const STARTUP_DELAY_MS = 120_000;
const GATHER_EVERY_MS = 10 * 60_000;
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const WEEK_MS = 7 * DAY_MS;
const PAGE = 2000;
/** Of one package. More would be a mistake somewhere. */
const MAX_WANTED = 300;
const TAKE = 50;
/** Findings are worked out again at least this often while a round is under way. */
const WORK_OUT_MS = 60_000;
/** So many failures of one server in a row, and it is left alone for a while. */
const GIVE_UP_AFTER = 3;
const LEFT_ALONE_MS = 15 * 60_000;

type Source = "public" | "own";
interface Due {
  key: string;
  ecosystem: string;
  name: string;
  wanted: string[];
}

const PROBES: Record<OwnRepositoryKind, string> = { Maven: "org.apache.commons:commons-lang3", npm: "lodash", PyPI: "requests", NuGet: "Newtonsoft.Json", Packagist: "monolog/monolog" };
const PUBLIC_PROBES: PackageName[] = [{ ecosystem: "npm", name: "lodash" }, { ecosystem: "PyPI", name: "requests" }, { ecosystem: "Packagist", name: "monolog/monolog" }, { ecosystem: "Go", name: "golang.org/x/text" }];

export class PackageVersionsService {
  private timer: NodeJS.Timeout | null = null;
  private gathered = 0;
  /** An hour after the start, then daily. */
  private workedOutAll = Date.now() - 23 * HOUR_MS;
  private round: Promise<void> | null = null;
  private stopped = false;
  private asking = new Set<Source>();
  /** Servers that asked for a pause or failed several times. A pause somebody asked for is kept whatever happens here. */
  private readonly alone = new Map<string, { until: number; askedFor: boolean }>();
  private readonly limits: VersionLimits;
  private readonly addresses: PublicAddresses;

  constructor(
    private readonly deps: {
      db: Database;
      config: Config;
      settings: SettingsService;
      logger: Logger;
      /** Works off the findings whose list changed. */
      changed: () => Promise<unknown>;
      limits?: Partial<VersionLimits>;
    },
  ) {
    this.limits = { ...LIMITS, ...deps.limits };
    const plain = (url: string) => url.replace(/\/+$/, "");
    this.addresses = { depsDev: plain(deps.config.PUBLIC_VERSIONS_URL), pypi: plain(deps.config.PUBLIC_VERSIONS_PYPI_URL), packagist: plain(deps.config.PUBLIC_VERSIONS_PACKAGIST_URL), go: plain(deps.config.PUBLIC_VERSIONS_GO_URL) };
  }

  // ---- when --------------------------------------------------------------------------------------

  start(): void {
    if (this.timer) return;
    this.stopped = false;
    this.timer = setInterval(() => void this.tick(), HEARTBEAT_MS);
    this.timer.unref();
    setTimeout(() => void this.tick(), STARTUP_DELAY_MS).unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    this.stopped = true;
  }

  /** The settings changed: looks for packages now, and asks also the servers that had failed. */
  soon(): void {
    this.gathered = 0;
    for (const [host, a] of this.alone) if (!a.askedFor) this.alone.delete(host);
    void this.tick();
  }

  /** One round at a time; the next heartbeat goes on with what is left. */
  async tick(): Promise<void> {
    if (this.round || this.stopped) return;
    this.round = this.run()
      .catch((err: unknown) => this.deps.logger.warn({ err }, "reading the lists of published versions failed"))
      .finally(() => { this.round = null; });
    await this.round;
  }

  /** For tests: forgets every pause. */
  resetPauses(): void {
    this.alone.clear();
  }

  /** For tests: until nothing is under way. */
  async idle(): Promise<void> {
    while (this.round) await this.round;
  }

  private async on(): Promise<Set<Source>> {
    const chosen = await this.deps.settings.fixSources();
    return new Set<Source>([...(chosen.publicVersions ? (["public"] as const) : []), ...(chosen.ownVersions ? (["own"] as const) : [])]);
  }

  private async run(): Promise<void> {
    const on = await this.on();
    if (on.size === 0 || !(await this.deps.settings.vulnScanningEnabled())) return;
    // Every day once: the days a named version may still be on its way run out without any list changing.
    if (Date.now() - this.workedOutAll > DAY_MS) {
      this.workedOutAll = Date.now();
      await askForFixes(this.deps.db);
      await this.deps.changed();
    }
    try {
      // A first round takes hours: new packages are looked for in between.
      for (let more = true; more && !this.stopped; ) {
        if (Date.now() - this.gathered > GATHER_EVERY_MS) {
          this.gathered = Date.now();
          await this.gather(await this.on());
        }
        more = await this.ask(await this.on());
      }
    } finally {
      this.asking.clear();
      await this.deps.changed();
    }
  }

  // ---- which packages ---------------------------------------------------------------------------

  /** Brings the packages to ask about in line with the stored findings. */
  async gather(on: ReadonlySet<Source>): Promise<void> {
    const { db, settings } = this.deps;
    const started = rowsOf(await db.execute<Row<{ at: string }>>(sql`SELECT clock_timestamp()::text AS at`))[0]!.at;
    const chosen = await settings.fixSources();
    const packages = new Map<string, { own: PackageName; wanted: Set<string>; components: Set<number>; open: boolean }>();
    let after: { component: number; advisory: string } | null = null;
    do {
      const from: typeof after = after;
      const rows: Array<{
        component_id: number | string; vulnerability_id: string; version: string | null; purl: string | null; base_fix_state: "fixed"; base_fix_versions: string[] | null;
        text_fix_version: string | null; advisory_ids: string[] | null; found_by: string[] | null; match_type: string | null;
      }> = rowsOf(await db.execute(sql`
        SELECT cv.component_id, cv.vulnerability_id, c.version, c.purl, cv.base_fix_state, cv.base_fix_versions, cv.text_fix_version, cv.advisory_ids, cv.found_by, cv.match_type
        FROM component_vulnerability cv JOIN component c ON c.id = cv.component_id
        WHERE cv.base_fix_state IS NOT NULL AND cv.base_fix_state <> 'wont-fix' AND ${WORKED_OUT}
          ${from ? sql`AND (cv.component_id, cv.vulnerability_id) > (${from.component}::bigint, ${from.advisory}::text)` : sql``}
        ORDER BY cv.component_id, cv.vulnerability_id LIMIT ${PAGE}
      `));
      const kept = await keptAdvisories(db, settings, rows.flatMap((r) => r.advisory_ids ?? []));
      const sources = await readOtherSources(db, chosen, kept.values());
      for (const r of rows) {
        const own = osvPackage(r.purl);
        if (own === null || !isPackageName(own)) continue;
        const advisories = (r.advisory_ids ?? []).flatMap((id) => kept.get(id) ?? []);
        const wanted = versionsToCheck({ base: { state: r.base_fix_state, versions: r.base_fix_versions ?? [] }, described: r.text_fix_version, installed: r.version, purl: r.purl, advisories }, sources);
        if (wanted.length === 0) continue;
        const key = packageNameKey(own);
        const found = packages.get(key) ?? { own, wanted: new Set<string>(), components: new Set<number>(), open: false };
        for (const v of wanted) if (found.wanted.size < MAX_WANTED) found.wanted.add(v);
        found.components.add(Number(r.component_id));
        found.open ||= isPubliclyNamed(r.found_by ?? [], r.match_type, advisories.some((a) => a.affected.some((p) => packageNameKey(p) === key)));
        packages.set(key, found);
      }
      const last = rows.at(-1);
      after = rows.length < PAGE || !last ? null : { component: Number(last.component_id), advisory: last.vulnerability_id };
    } while (after !== null && !this.stopped);
    if (this.stopped) return;

    const repositories = (await settings.packageRepository()).repositories;
    const rows = [...packages].flatMap(([key, p]) => [
      ...(on.has("public") && p.open && (publicEcosystems as readonly string[]).includes(p.own.ecosystem) ? [{ source: "public", key, ...p }] : []),
      ...(on.has("own") && repositories[p.own.ecosystem as OwnRepositoryKind] ? [{ source: "own", key, ...p }] : []),
    ]);
    for (let i = 0; i < rows.length; i += 200) {
      const values = rows.slice(i, i + 200).map((r) => sql`(${r.source}, ${r.key}, ${r.own.ecosystem}, ${r.own.name}, ${sql.param([...r.components])}::bigint[], ${sql.param([...r.wanted].sort())}::text[], now())`);
      await db.execute(sql`
        INSERT INTO package_versions AS p (source, key, ecosystem, name, component_ids, wanted, gathered_at) VALUES ${sql.join(values, sql`, `)}
        ON CONFLICT (source, key) DO UPDATE SET
          component_ids = EXCLUDED.component_ids, wanted = EXCLUDED.wanted, gathered_at = EXCLUDED.gathered_at,
          -- A version nobody had named when the list was read may be younger than the list.
          next_at = CASE WHEN p.outcome IN ('read', 'unknown') AND NOT EXCLUDED.wanted <@ coalesce(p.asked_for, '{}') THEN least(p.next_at, greatest(now(), p.tried_at + interval '1 hour')) ELSE p.next_at END
      `);
    }
    // Only of the sources that are on: the lists of a source that is switched off wait for it.
    await db.execute(sql`DELETE FROM package_versions WHERE source = ANY(${sql.param([...on])}::text[]) AND gathered_at < ${started}::timestamptz`);
  }

  // ---- asking -------------------------------------------------------------------------------------

  /** True when it stopped before the end, to look for packages again. */
  private async ask(on: ReadonlySet<Source>): Promise<boolean> {
    const hosts: Array<{ source: Source; host: string; ecosystems: string[] }> = [];
    const add = (source: Source, host: string, ecosystem: string) => {
      const found = hosts.find((h) => h.source === source && h.host === host);
      if (found) found.ecosystems.push(ecosystem);
      else hosts.push({ source, host, ecosystems: [ecosystem] });
    };
    if (on.has("public")) for (const e of publicEcosystems) add("public", publicHost(e, this.addresses), e);
    if (on.has("own")) {
      for (const [kind, r] of Object.entries((await this.deps.settings.packageRepository()).repositories)) if (r) add("own", new URL(r.url).host, kind);
    }
    let workedOut = Date.now();
    let working: Promise<unknown> | null = null;
    // One request at a time to each server; the servers beside each other.
    const until = this.gathered + GATHER_EVERY_MS;
    const more = await Promise.all(hosts.map((h) => this.askHost(h, () => {
      if (working !== null || Date.now() - workedOut < WORK_OUT_MS) return;
      workedOut = Date.now();
      working = this.deps.changed().catch((err: unknown) => this.deps.logger.warn({ err }, "fixes not worked out again")).finally(() => { working = null; });
    }, until)));
    await working;
    return more.includes(true);
  }

  private async askHost({ source, host, ecosystems }: { source: Source; host: string; ecosystems: string[] }, between: () => void, until: number): Promise<boolean> {
    const { db } = this.deps;
    const bases = new Map<string, string>();
    let failures = 0;
    for (;;) {
      if ((this.alone.get(`${source} ${host}`)?.until ?? 0) > Date.now()) return false;
      const due = rowsOf(await db.execute<Row<Due>>(sql`
        SELECT key, ecosystem, name, wanted FROM package_versions
        WHERE source = ${source} AND next_at <= now() AND ecosystem = ANY(${sql.param(ecosystems)}::text[]) ORDER BY next_at, key LIMIT ${TAKE}
      `));
      if (due.length === 0) return false;
      for (const p of due) {
        // Read again before every request: nothing more is sent once the switch is off.
        if (this.stopped || !(await this.on()).has(source)) return false;
        if (Date.now() > until) return true;
        this.asking.add(source);
        try {
          const own = { ecosystem: p.ecosystem, name: p.name };
          await this.store(source, p, source === "public" ? await publicList(own, this.addresses, this.limits.registry) : await ownList(own, await this.registry(p.ecosystem as OwnRepositoryKind), this.limits.registry, bases));
          failures = 0;
        } catch (e) {
          if (!(e instanceof ListError)) throw e;
          await this.notRead(source, p, e);
          failures = e.code === "unknown" ? 0 : failures + 1;
          if (e.code === "limited" || failures >= GIVE_UP_AFTER) {
            this.alone.set(`${source} ${host}`, { until: Date.now() + (e.retryAfterMs ?? LEFT_ALONE_MS), askedFor: e.code === "limited" });
            this.deps.logger.warn({ host, message: e.message }, "a source of published versions is left alone for a while");
            return false;
          }
        }
        between();
        await new Promise((r) => setTimeout(r, this.limits.pauseMs));
      }
    }
  }

  private async store(source: Source, p: Due, list: readonly PublishedVersion[]): Promise<void> {
    const versions = list.map(toStored).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    // While a named version is not released yet, every day; else every week, spread over half a day.
    const known = publishedVersions({ ecosystem: p.ecosystem, name: p.name }, { public: { versions: list, askedFor: null }, own: null, ownConnected: false }, null);
    const expected = p.wanted.some((v) => !known.look(v).present && known.newest(v));
    const next = expected ? DAY_MS : WEEK_MS - Math.random() * DAY_MS / 2;
    const json = JSON.stringify(versions satisfies StoredVersion[]);
    await this.deps.db.execute(sql`
      UPDATE package_versions SET
        changed_at = CASE WHEN versions IS DISTINCT FROM ${json}::jsonb OR read_at < now() - interval '14 days' OR NOT ${sql.param(p.wanted)}::text[] <@ coalesce(asked_for, '{}') THEN clock_timestamp() ELSE changed_at END,
        versions = ${json}::jsonb, asked_for = ${sql.param(p.wanted)}::text[], read_at = now(), tried_at = now(), outcome = 'read', message = NULL, tries = 0,
        next_at = now() + ${Math.round(next / 1000)} * interval '1 second'
      WHERE source = ${source} AND key = ${p.key}
    `);
  }

  /** The last list stays, with its date. An error never says that a version is missing. */
  private async notRead(source: Source, p: Due, e: ListError): Promise<void> {
    const wait = e.code === "unknown" ? WEEK_MS - Math.random() * DAY_MS / 2 : (e.retryAfterMs ?? HOUR_MS);
    await this.deps.db.execute(sql`
      UPDATE package_versions SET outcome = ${e.code}, message = ${e.message.slice(0, 500)}, tried_at = now(), tries = tries + 1,
        asked_for = CASE WHEN versions IS NULL THEN ${sql.param(p.wanted)}::text[] ELSE asked_for END,
        next_at = now() + least(${Math.round(wait / 1000)} * interval '1 second' * power(2, least(tries, 5)), greatest(interval '1 day', ${Math.round(wait / 1000)} * interval '1 second'))
      WHERE source = ${source} AND key = ${p.key}
    `);
  }

  // ---- the own repository ---------------------------------------------------------------------------

  private open(sealed: string | null): string | null {
    if (sealed === null) return null;
    const key = this.deps.config.SECRETS_KEY;
    try {
      if (key) return openSecret(sealed, key);
    } catch {
      // Said below.
    }
    throw new ListError("refused", "The stored token cannot be read: SECRETS_KEY is missing or has changed since it was saved.");
  }
  private readonly certificates = (pasted: string | null) => trustedCertificates(this.deps.config.GRYPE_DB_CA_DIR || null, pasted);

  private async registry(kind: OwnRepositoryKind): Promise<Registry> {
    const { caCertificate, repositories } = await this.deps.settings.packageRepository();
    const r = repositories[kind];
    if (!r) throw new ListError("unknown", "No repository is connected for this kind of package any more.");
    return { url: r.url, user: r.user, token: this.open(r.tokenSealed), ca: this.certificates(caCertificate) };
  }

  /** Saves what is sent. A stored token stays with its server: for another address it has to be typed again. */
  async updateRepository(change: UpdatePackageRepository): Promise<{ before: string[]; after: string[] }> {
    const { db, settings, config } = this.deps;
    const result = await db.transaction(async (tx) => {
      const before = await settings.packageRepository(tx);
      const repositories = { ...before.repositories };
      const moved: string[] = [];
      for (const kind of ownRepositoryKinds) {
        const sent = change.repositories?.[kind];
        if (sent === undefined) continue;
        const old = before.repositories[kind] ?? null;
        if (sent?.url !== old?.url) moved.push(kind);
        if (sent === null) {
          delete repositories[kind];
          continue;
        }
        repositories[kind] = { url: sent.url, user: sent.user || null, tokenSealed: this.tokenFor(kind, sent, old, (token) => {
          if (!config.SECRETS_KEY) throw new BadRequestError("SECRETS_KEY is not set on this installation, so the token cannot be stored. Add it to .env and restart, then save again.");
          return sealSecret(token, config.SECRETS_KEY);
        }) };
      }
      const after = { caCertificate: change.caCertificate === undefined ? before.caCertificate : change.caCertificate?.trim() || null, repositories };
      await settings.setPackageRepository(after, tx);
      if (moved.length > 0) {
        // Another repository: its lists say nothing about this one.
        await tx.execute(sql`DELETE FROM package_versions WHERE source = 'own' AND ecosystem = ANY(${sql.param(moved)}::text[])`);
        await askForFixes(tx);
      } else await tx.execute(sql`UPDATE package_versions SET next_at = now() WHERE source = 'own' AND outcome NOT IN ('read', 'unknown')`);
      const said = (s: StoredPackageRepository) => Object.entries(s.repositories).flatMap(([kind, r]) => (r ? [`${kind}: ${r.url}`] : []));
      return { before: said(before), after: said(after) };
    });
    return result;
  }

  private tokenFor(kind: OwnRepositoryKind, sent: { url: string; token?: string | null | undefined }, old: { url: string; tokenSealed: string | null } | null, seal: (token: string) => string): string | null {
    if (sent.token) return seal(sent.token);
    if (sent.token === null || !old?.tokenSealed) return null;
    if (new URL(sent.url).origin !== new URL(old.url).origin) {
      throw new BadRequestError(`The address for ${OWN_REPOSITORY_LABELS[kind]} is on another server now. Type its token again, or remove it.`);
    }
    return old.tokenSealed;
  }

  async test(body: TestPackageSource): Promise<PackageSourceTest> {
    if (body.source === "public") {
      return { results: await Promise.all(PUBLIC_PROBES.map((p) => this.probe(publicHost(p.ecosystem, this.addresses), p, () => publicList(p, this.addresses, this.limits.registry)))) };
    }
    const stored = await this.deps.settings.packageRepository();
    const sealed = this.tokenFor(body.kind, body, stored.repositories[body.kind] ?? null, (token) => token);
    const token = body.token ? body.token : this.open(sealed);
    const to: Registry = { url: body.url, user: body.user || null, token, ca: this.certificates(body.caCertificate === undefined ? stored.caCertificate : body.caCertificate) };
    const probe = { ecosystem: body.kind, name: PROBES[body.kind] };
    return { results: [await this.probe(new URL(body.url).host, probe, () => ownList(probe, to, this.limits.registry))] };
  }

  private async probe(host: string, p: PackageName, read: () => Promise<readonly PublishedVersion[]>): Promise<PackageSourceTest["results"][number]> {
    try {
      return { host, ok: true, message: `The list of ${p.name} was read: ${(await read()).length} versions.` };
    } catch (e) {
      if (!(e instanceof ListError)) throw e;
      // A repository without the package that is asked for as a test. It may have others.
      return { host, ok: false, message: e.code === "unknown" ? `The server answered, but does not know ${p.name}. Check that the address is the one your build tools use for this kind of package.` : e.message };
    }
  }

  // ---- what is known ------------------------------------------------------------------------------

  async status(): Promise<PackageVersionsStatus> {
    const rows = rowsOf(await this.deps.db.execute<Row<Record<string, unknown>>>(sql`
      SELECT source, count(*)::int AS packages,
        count(*) FILTER (WHERE outcome = 'read')::int AS read, count(*) FILTER (WHERE outcome = 'unknown')::int AS unknown,
        count(*) FILTER (WHERE outcome NOT IN ('read', 'unknown'))::int AS failed, count(*) FILTER (WHERE outcome IS NULL)::int AS waiting,
        max(read_at) AS last_read_at, min(next_at) AS next_at,
        (array_agg(message ORDER BY tried_at DESC) FILTER (WHERE outcome NOT IN ('read', 'unknown')))[1] AS message,
        max(tried_at) FILTER (WHERE outcome NOT IN ('read', 'unknown')) AS failed_at
      FROM package_versions GROUP BY source
    `));
    const state = (source: Source): PackageSourceState => {
      const r = rows.find((x) => x.source === source);
      const n = (k: string) => Number(r?.[k] ?? 0);
      const at = (k: string) => toIso((r?.[k] ?? null) as string | null);
      return {
        packages: n("packages"), read: n("read"), unknown: n("unknown"), failed: n("failed"), waiting: n("waiting"), lastReadAt: at("last_read_at"), nextAt: at("next_at"),
        lastError: r?.message ? { message: String(r.message), at: at("failed_at")! } : null, asking: this.asking.has(source),
      };
    };
    const { caCertificate, repositories } = await this.deps.settings.packageRepository();
    return {
      public: state("public"),
      publicHosts: [...new Set([this.addresses.depsDev, this.addresses.pypi, this.addresses.packagist, this.addresses.go].map((u) => new URL(u).host))],
      own: state("own"),
      repositories: ownRepositoryKinds.flatMap((kind) => {
        const r = repositories[kind];
        return r ? [{ kind, url: r.url, user: r.user, tokenConfigured: r.tokenSealed !== null }] : [];
      }),
      caCertificate,
    };
  }
}

/** Whether a public advisory is about this package by its name. Grype can also match by a product's name (CPE), which an in-house package may share. */
export const isPubliclyNamed = (foundBy: readonly string[], matchType: string | null, inAdvisory: boolean): boolean =>
  inAdvisory || foundBy.includes("trivy") || foundBy.includes("osv") || (foundBy.includes("grype") && matchType !== null && !/cpe/i.test(matchType));
