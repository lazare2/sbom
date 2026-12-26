import { sql } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { RepositoryPackagesStatus } from "@sbom/shared";
import { AT, checked, choose, clean, evil, lab, mode, open, php, ready, report, repository } from "./repository-packages-lab.js";
import { npmProject, SERVER } from "./source-lab.js";

vi.setConfig({ testTimeout: 90_000 });

/** Every readable address of the platform answers the same before and after a repository's packages came in. */
describe.skipIf(!SERVER)("packages of repositories and the figures of projects", () => {
  beforeAll(open, 120_000);
  afterAll(() => lab.close(), 60_000);
  beforeEach(clean);

  it("changes no answer, figure or stored fact about projects", async () => {
    repository(1, "shop/web", npmProject({ shared: "1.0.0", own: "1.0.0" }));
    repository(2, "sites/museum", { ...npmProject({ shared: "1.0.0", secretive: "4.2.0", "evil-colors": "1.0.0", clean: "2.0.0" }), ...php({ "twig/twig": "v2.12.0" }) });
    lab.known = {
      shared: { id: "CVE-0000-0010", severity: "medium", fix: "1.1.0" },
      // The same vulnerability, worse in a package only the repository has; and one of its own.
      secretive: { id: "CVE-0000-0010", severity: "critical", kev: true, fix: "5.0.0" },
      "twig/twig": { id: "CVE-0000-0011", severity: "critical", kev: true },
      "deb-lib": { id: "CVE-0000-0012", severity: "low" },
    };
    await evil("evil-colors");
    const { projectId, environmentId, scanId } = await lab.build("web-shop", { shared: "1.0.0", other: "3.0.0" });
    await lab.build("web-shop", { shared: "1.0.0", other: "3.0.1" }, { build_number: "2" });
    await ready();
    await checked();

    const skip = /openapi|\/docs|\/auth\/|admin\/repositories|audit-log|admin\/errors|sign-ins|\/health|\.pdf|\/raw$|oidc|directory|admin\/database/;
    const query = `environment=${environmentId}`;
    const addresses = lab.app.routeTable.list()
      .filter((r) => r.method === "GET" && !skip.test(r.url))
      .map((r) => r.url.replace("/api/v1", "").replace(/^\/scans\/:id/, `/scans/${scanId}`).replace(/\/projects\/:id/, `/projects/${projectId}`).replace(":environment", environmentId))
      .filter((p) => !p.includes(":"))
      .flatMap((p) => [`${p}?${query}`]);
    addresses.push(
      ...["secretive", "twig", "shared", "evil", "clean"].flatMap((n) => [`/components/search?${query}&name=${n}&q=${n}`, `/components/packages?${query}&q=${n}&name=${n}`, `/components/suggest?${query}&q=${n}`, `/vulnerabilities?${query}&search=${n}`, `/find?${query}&q=${n}`, `/malicious?${query}&search=${n}`]),
      ...["secretive", "shared"].flatMap((n) => [`/components/versions?${query}&name=${n}`, `/packages/check?ecosystem=npm&name=${n}&version=4.2.0&${query}`, `/packages/recommendation?ecosystem=npm&name=${n}&version=1.0.0&${query}`, `/components/packages/detail?${query}&name=${n}&ecosystem=npm`]),
      ...["0010", "0011", "0012"].map((n) => `/vulnerabilities/CVE-0000-${n}?${query}`),
    );
    let crowd = 0;
    let from = "";
    const answers = async () => {
      const out: Record<string, string> = {};
      for (const [i, a] of addresses.entries()) {
        // The limit of requests is per address: this is a crowd.
        if (i % 100 === 0) from = `10.0.${++crowd}.1`;
        const res = await lab.app.inject({ method: "GET", url: `/api/v1${a}`, cookies: lab.cookies, remoteAddress: from });
        out[a] = `${res.statusCode} ${res.headers["content-type"]?.toString().includes("json") ? res.body : ""}`;
      }
      return out;
    };
    const facts = async () => ({
      advisories: await lab.all(sql`SELECT id, severity, cvss_base_score, epss_score, known_exploited, cwes, first_seen_at FROM vulnerability v
        WHERE EXISTS (SELECT 1 FROM component_vulnerability cv JOIN scan_component sc ON sc.component_id = cv.component_id WHERE cv.vulnerability_id = v.id) ORDER BY id`),
      scans: await lab.all(sql`SELECT to_jsonb(s) AS s FROM scan s ORDER BY id`),
      spans: await lab.all(sql`SELECT to_jsonb(s) AS s FROM vuln_finding_span s ORDER BY 1`),
      findings: await lab.all(sql`SELECT cv.component_id, cv.vulnerability_id, cv.severity FROM component_vulnerability cv WHERE EXISTS (SELECT 1 FROM scan_component sc WHERE sc.component_id = cv.component_id) ORDER BY 1, 2`),
    });
    await answers();
    const first = await answers();
    const second = await answers();
    // "Generated at" and a document's own number differ each time; the words and numbers must not.
    const plain = (s: string | undefined) => s?.replace(/\d{4}-\d\d-\d\dT[\d:.]+Z|urn:uuid:[\w-]+|sbom-platform\/[\w/-]*[0-9a-f-]{36}/g, "x");
    const steady = addresses.filter((a) => plain(first[a]) === plain(second[a]));
    const works = steady.filter((a) => first[a]!.startsWith("200"));
    expect(addresses.filter((a) => !steady.includes(a)).map((a) => a.split("?")[0])).toEqual([]);
    expect(works.length).toBeGreaterThan(70);
    const before = await facts();

    await mode("chosen");
    await choose(2);
    await checked();
    await lab.app.ctx.sweep.refreshFigures();
    expect(await report(2)).toMatchObject({ state: "read", packages: 5, critical: 2, malicious: 1 });
    expect(await lab.get(AT)).toMatchObject({ onlyInRepositories: 4, checked: 4 } satisfies Partial<RepositoryPackagesStatus>);

    expect(await facts()).toEqual(before);
    const after = await answers();
    const changed = steady.filter((a) => plain(after[a]) !== plain(first[a]));
    expect(Object.fromEntries(changed.map((a) => [a, [first[a]!.slice(0, 600), after[a]!.slice(0, 600)]]))).toEqual({});
    for (const a of works) if (!/[?&](q|search|name)=/.test(a)) for (const word of ["secretive", "evil-colors", "museum", "twig"]) expect(after[a], a).not.toContain(word);
  });
});
