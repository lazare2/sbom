// Fills the demo with projects for source packages: node scripts/fake-gitlab/source-demo.mjs
// Needs the demo API (scripts/demo-api.sh) and the fake GitLab (server.mjs) running. A project that exists is left alone.
import { commit, IMAGE, SOURCE_REPOS } from "./source-repos.mjs";

const BASE = process.env.DEMO_API ?? "http://127.0.0.1:3310";
const GITLAB = "http://host.docker.internal:18929";
if (!/^http:\/\/(127\.0\.0\.1|localhost):3310$/.test(BASE)) throw new Error("This fills the demo only (port 3310).");

const login = await fetch(`${BASE}/api/v1/auth/login`, {
  method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "admin@demo.local", password: "Demo-Password-2026!" }),
});
if (!login.ok) throw new Error(`sign-in: ${login.status} ${await login.text()}`);
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const call = async (method, path, body) => {
  const res = await fetch(`${BASE}/api/v1${path}`, { method, headers: { cookie, ...(body ? { "content-type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
};

const { environments } = await call("GET", "/environments");
const environment = environments.find((e) => e.name === "test") ?? environments[0];
const { servers } = await call("GET", "/admin/repositories/servers");
const server = servers.find((s) => s.url === GITLAB)
  ?? (await call("POST", "/admin/repositories/servers", { kind: "gitlab", name: "GitLab", url: GITLAB, token: ["glpat", "demo", "readonly"].join("-"), caCertificate: "" })).server;
const token = await call("POST", "/admin/ingest-tokens", { name: `source-demo-${Date.now()}`, environmentId: environment.id });
const secret = token.plaintext;

let serial = 0;
async function upload(app, build, { image = IMAGE, repo, at, ...fields } = {}) {
  const form = new FormData();
  const all = {
    app_name: app, build_number: String(build), branch: "main", image_ref: `registry.example.com/${app}:1.${build}.0`,
    ...(repo ? {
      commit_sha: commit(repo, at ?? 1), repository_url: `${GITLAB}/${repo}.git`, version_tag: `v1.${build}.0`,
      image_digest: `sha256:${(commit(repo, at ?? 1) + commit(app, build)).slice(0, 64)}`, build_url: `https://ci.example.com/job/${app}/${build}/`,
    } : {}),
    ...fields,
  };
  for (const [k, v] of Object.entries(all)) form.set(k, v);
  const os = [["libssl3", "3.0.11-1~deb12u2"], ["zlib1g", "1:1.2.13.dfsg-1"]];
  form.set("sbom", new Blob([JSON.stringify({
    bomFormat: "CycloneDX", specVersion: "1.6", version: 1, serialNumber: `urn:demo:${Date.now()}:${serial++}`,
    metadata: { tools: { components: [{ type: "application", name: "syft", version: "1.18.1" }] } },
    components: [
      { "bom-ref": "os", type: "operating-system", name: "debian", version: "12", swid: { tagId: "debian", name: "debian", version: "12" } },
      ...os.map(([name, version]) => ({ type: "library", name, version, purl: `pkg:deb/debian/${name}@${encodeURIComponent(version)}?distro=debian-12` })),
      ...Object.entries(image).map(([name, version]) => ({
        type: "library", name, version, purl: `pkg:npm/${name.replace("@", "%40")}@${version}`,
        properties: [{ name: "syft:location:0:path", value: `/app/node_modules/${name}/package.json` }],
      })),
    ],
  })], { type: "application/json" }), "sbom.json");
  const res = await fetch(`${BASE}/api/v1/scans`, { method: "POST", headers: { authorization: `Bearer ${secret}` }, body: form });
  if (res.status !== 201) throw new Error(`${app} build ${build}: ${res.status} ${await res.text()}`);
  return res.json();
}
/** Waits until a project's current build is read, so that builds follow each other as in life. */
async function read(projectId) {
  for (let i = 0; i < 60; i++) {
    const { status } = await call("GET", `/projects/${projectId}/environments/${environment.id}/source`);
    if (status.state !== "checking") return status.state;
    await new Promise((r) => setTimeout(r, 500));
  }
  return "checking";
}

const link = (projectId, repo) => call("POST", "/admin/repositories/links", { projectId, serverId: server.id, repoId: SOURCE_REPOS.find((r) => r.path === repo).id });

await call("PUT", "/admin/repositories/source/settings", { mode: "all" });
const old = {};
const plans = {
  "admin-console": [[31, old], [32, old], [33, old]],
  "web-shop": [[72, { repo: "storefront/web-shop" }], [73, { repo: "storefront/web-shop", at: 2 }]],
  "partner-site": [[12, { repo: "storefront/partner-site" }]],
  "field-app": [[8, { repo: "mobile/field-app" }]],
  "members-portal": [[150, old], [151, { repo: "identity/members-portal" }], [152, { image: { ...IMAGE, "body-parser": "1.20.3" } }], [153, { repo: "identity/members-portal", at: 2 }], [154, old]],
  "mail-worker": [[5, { repo: "data/mail-worker" }]],
  "news-feed": [[21, { repo: "data/news-feed-next" }]],
  "price-list": [[3, { repo: "platform/price-list" }]],
  "stock-count": [[4, { repo: "platform/stock-count" }]],
};
const LINKS = { "web-shop": "storefront/web-shop", "partner-site": "storefront/partner-site", "field-app": "mobile/field-app", "members-portal": "identity/members-portal", "mail-worker": "data/mail-worker", "news-feed": "data/news-feed", "stock-count": "platform/stock-count" };
for (const [app, builds] of Object.entries(plans)) {
  const known = (await call("GET", `/environments/${environment.id}/projects?pageSize=100&search=${app}`)).items?.some((p) => p.name === app);
  if (known) { console.log(`${app}: exists, left alone`); continue; }
  let first = true;
  for (const [n, options] of builds) {
    const done = await upload(app, n, options);
    if (first) {
      await call("POST", `/admin/projects/${done.projectId}/confirm`, { name: app, attributes: {} }).catch((e) => console.log(String(e)));
      if (LINKS[app]) await link(done.projectId, LINKS[app]);
      first = false;
    }
    console.log(`${app} build ${n}: ${await read(done.projectId)}`);
  }
}
await call("DELETE", `/admin/ingest-tokens/${token.token.id}?permanent=true`).catch(() => undefined);
