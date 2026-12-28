// Fills the demo with projects for the table by package: node scripts/demo-findings.mjs
// Needs the demo API (scripts/demo-api.sh). Made-up projects with real package versions, so the real scanners
// answer for them. A project that exists is left alone; `--again` uploads its next build.
const BASE = process.env.DEMO_API ?? "http://127.0.0.1:3310";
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

const deb = (distro) => (name, version, upstream) => ({
  name, version, purl: `pkg:deb/${distro.split("-")[0]}/${name}@${encodeURIComponent(version)}?arch=amd64&distro=${distro}${upstream ? `&upstream=${encodeURIComponent(upstream)}` : ""}`,
});
const at = (path) => [{ name: "syft:location:0:path", value: path }];
const npm = (name, version, folder = "/app/node_modules") => ({ name, version, purl: `pkg:npm/${name.replace("@", "%40")}@${version}`, properties: at(`${folder}/${name}/package.json`) });
const maven = (group, name, version) => ({ group, name, version, purl: `pkg:maven/${group}/${name}@${version}`, properties: at(`/app/lib/${name}-${version}.jar`) });
const program = (name, version, cpe) => ({ name, version, type: "application", purl: `pkg:generic/${name}@${version}`, cpe: `cpe:2.3:a:${cpe}:${version}:*:*:*:*:*:*:*`, properties: at(`/usr/local/bin/${name}`) });

const u24 = deb("ubuntu-24.04");
const UTIL = "2.39.3-9ubuntu6.7";
const utilLinux = [
  ...["libblkid1", "libmount1", "libsmartcols1", "libuuid1", "mount"].map((n) => u24(n, UTIL, "util-linux")),
  u24("util-linux", UTIL), u24("bsdutils", `1:${UTIL}`, `util-linux@${UTIL}`),
];
const u20 = deb("ubuntu-20.04");
const d12 = deb("debian-12");

/** brings: which package brings in which, as an SBOM records it. */
const PROJECTS = {
  "order-desk": {
    os: ["ubuntu", "24.04", "Ubuntu 24.04.1 LTS"],
    packages: [
      ...utilLinux, u24("libacl1", "2.3.2-1build1", "acl"),
      u24("libc6", "2.39-0ubuntu8.12", "glibc"), u24("libc-bin", "2.39-0ubuntu8.12", "glibc"),
      maven("org.elasticsearch", "elasticsearch", "6.8.23"),
    ],
  },
  "ticket-counter": {
    os: ["debian", "12", "Debian GNU/Linux 12 (bookworm)"],
    packages: [
      d12("libssl3", "3.0.11-1~deb12u2", "openssl"), d12("openssl", "3.0.11-1~deb12u2"), d12("zlib1g", "1:1.2.13.dfsg-1", "zlib"),
      d12("libc6", "2.36-9+deb12u4", "glibc"), d12("libc-bin", "2.36-9+deb12u4", "glibc"), d12("libexpat1", "2.5.0-1", "expat"),
      d12("libtiff6", "4.5.0-6+deb12u1", "tiff"), d12("perl-base", "5.36.0-7+deb12u1", "perl"), d12("login", "1:4.13+dfsg1-1+b1", "shadow@1:4.13+dfsg1-1"),
      program("node", "22.1.0", "nodejs:node.js"),
      npm("tar", "6.2.0", "/usr/local/lib/node_modules/npm/node_modules"), npm("ip", "2.0.0", "/usr/local/lib/node_modules/npm/node_modules"),
      npm("express", "4.17.1"), npm("qs", "6.7.0"), npm("semver", "5.7.1"), npm("semver", "7.3.7", "/app/node_modules/jsonwebtoken/node_modules"), npm("jsonwebtoken", "8.5.1"),
      npm("axios", "0.21.1"), npm("lodash", "4.17.20"), npm("request", "2.88.2"), npm("node-forge", "0.10.0"), npm("ws", "7.4.5"),
      maven("org.springframework", "spring-webmvc", "5.3.20"), maven("org.apache.logging.log4j", "log4j-core", "2.14.1"),
    ],
    brings: { "npm/express@": ["npm/qs@"] },
  },
  "branch-kiosk": {
    os: ["ubuntu", "20.04", "Ubuntu 20.04.6 LTS"],
    packages: [
      u20("libssl1.1", "1.1.1f-1ubuntu2.19", "openssl"), u20("openssl", "1.1.1f-1ubuntu2.19"), u20("libc6", "2.31-0ubuntu9.9", "glibc"), u20("libc-bin", "2.31-0ubuntu9.9", "glibc"),
      u20("tar", "1.30+dfsg-7ubuntu0.20.04.3"), u20("libpcre3", "2:8.39-12ubuntu0.1", "pcre3"), npm("minimist", "1.2.5"),
    ],
  },
  // Fixes named for other packages: one finding of each kind, once OSV's switch is on.
  "parcel-tracker": {
    os: ["ubuntu", "24.04", "Ubuntu 24.04.1 LTS"],
    packages: [
      maven("org.springframework.boot", "spring-boot-autoconfigure", "3.5.14"), maven("org.lz4", "lz4-java", "1.8.0"),
      maven("org.apache.activemq", "artemis-server", "2.40.0"), maven("org.apache.kafka", "kafka_2.11", "2.4.1"),
      npm("xmldom", "0.6.0"), npm("lodash.template", "4.5.0"), npm("ip", "2.0.1"),
      { name: "github.com/argoproj/argo-cd", version: "v1.8.7", purl: "pkg:golang/github.com/argoproj/argo-cd@v1.8.7", properties: at("/app/server") },
    ],
  },
  // Whether a fixed version can be downloaded: one finding of each kind, once both lists of versions are on.
  "returns-desk": {
    os: ["ubuntu", "24.04", "Ubuntu 24.04.1 LTS"],
    packages: [
      maven("org.springframework.boot", "spring-boot-actuator-autoconfigure", "3.5.16"), maven("org.springframework", "spring-webflux", "5.2.2.RELEASE"),
      maven("org.jenkins-ci.plugins", "plain-credentials", "1.8"), maven("org.apache.tomcat", "tomcat-coyote", "8.0.3"),
      maven("org.apache.kafka", "kafka_2.11", "2.3.0"), npm("enclave-vm", "2.7.0"), npm("@sd-jwt/decode", "0.19.0"), npm("xmldom", "0.6.0"), npm("ip", "2.0.1"), npm("@example/labels", "4.1.0"),
      { name: "dolibarr/dolibarr", version: "15.0.3", purl: "pkg:composer/dolibarr/dolibarr@15.0.3", properties: at("/app/composer.lock") },
      { name: "github.com/argoproj/argo-cd", version: "v1.8.7", purl: "pkg:golang/github.com/argoproj/argo-cd@v1.8.7", properties: at("/app/server") },
    ],
  },
  // "No common version": fixes are named, but none is known to clear every vulnerability that has one.
  "config-center": {
    os: ["ubuntu", "24.04", "Ubuntu 24.04.1 LTS"],
    packages: [
      maven("com.ctrip.framework.apollo", "apollo", "2.0.1"),
      { name: "github.com/git-lfs/git-lfs", version: "v3.0.0", purl: "pkg:golang/github.com/git-lfs/git-lfs@v3.0.0", properties: at("/usr/bin/git-lfs") },
    ],
  },
  // The status "KEV without a fix", and "Nothing to do" with something to decide.
  "door-badges": { os: ["ubuntu", "20.04", "Ubuntu 20.04.6 LTS"], packages: [u20("libbrotli1", "1.0.7-6ubuntu0.1", "brotli"), u20("libacl1", "2.2.53-6", "acl")] },
  "meeting-lights": { os: ["ubuntu", "24.04", "Ubuntu 24.04.1 LTS"], packages: [...utilLinux, u24("libacl1", "2.3.2-1build1", "acl")] },
};

const again = process.argv.includes("--again");
const { environments } = await call("GET", "/environments");
const environment = environments.find((e) => e.name === "test") ?? environments[0];
const token = await call("POST", "/admin/ingest-tokens", { name: `demo-findings-${Date.now()}`, environmentId: environment.id });
for (const [app, { os: [name, version, pretty], packages, brings = {} }] of Object.entries(PROJECTS)) {
  const found = (await call("GET", `/environments/${environment.id}/projects?pageSize=100&search=${app}`)).items?.find((p) => p.name === app);
  const known = found !== undefined;
  if (known && !again) { console.log(`${app}: exists, left alone`); continue; }
  const components = packages.map((p) => ({ type: "library", "bom-ref": p.purl, ...p }));
  const refs = (part) => components.filter((c) => c.purl.includes(part)).map((c) => c.purl);
  const form = new FormData();
  for (const [k, v] of Object.entries({ app_name: app, build_number: String(known ? Math.floor(Date.now() / 1000) : 1), branch: "main", image_ref: `registry.example.com/${app}:1.0.0` })) form.set(k, v);
  form.set("sbom", new Blob([JSON.stringify({
    bomFormat: "CycloneDX", specVersion: "1.6", version: 1, serialNumber: `urn:demo:${app}:${Date.now()}`,
    metadata: { tools: { components: [{ type: "application", name: "syft", version: "1.18.1" }] } },
    components: [
      { "bom-ref": "os", type: "operating-system", name, version, description: pretty, swid: { tagId: name, name, version }, properties: [{ name: "syft:distro:id", value: name }, { name: "syft:distro:prettyName", value: pretty }, { name: "syft:distro:versionID", value: version }] },
      ...components,
    ],
    dependencies: Object.entries(brings).flatMap(([from, to]) => refs(from).map((ref) => ({ ref, dependsOn: to.flatMap(refs) }))),
  })], { type: "application/json" }), "sbom.json");
  const res = await fetch(`${BASE}/api/v1/scans`, { method: "POST", headers: { authorization: `Bearer ${token.plaintext}` }, body: form });
  if (res.status !== 201) throw new Error(`${app}: ${res.status} ${await res.text()}`);
  const done = await res.json();
  await call("POST", `/admin/projects/${done.projectId}/confirm`, { name: app, attributes: {} }).catch((e) => console.log(String(e)));
  console.log(`${app}: uploaded`);
}
await call("DELETE", `/admin/ingest-tokens/${token.token.id}?permanent=true`).catch(() => undefined);
