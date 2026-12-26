// A fake GitLab for testing GitLab links and secret scanning in the demo: node scripts/fake-gitlab/server.mjs
// (port 18929; the demo API reaches it as http://host.docker.internal:18929). Token "glpat-demo-readonly".
// Git downloads are served from repos/ (made by make-repos.sh, not in git) through Git for Windows'
// git-http-backend. Each name lives in one team group;
// "sandbox" holds copies of a few. One repository is archived, one marked for deletion.
import http from "node:http";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { SOURCE_REPOS } from "./source-repos.mjs";
import { headOf, LOOK_REPOS, lookOf, treeOf } from "./look-repos.mjs";
const REPOS = path.join(path.dirname(fileURLToPath(import.meta.url)), "repos");
const GIT_CORE = "C:/Program Files/Git/ucrt64/libexec/git-core";
const GIT_BIN = "C:/Program Files/Git/ucrt64/bin";
// Git over HTTP (smart protocol) for repositories that exist under repos/, through git-http-backend.
function gitHttp(req, res, pathname, search) {
  const auth = String(req.headers.authorization ?? "");
  const pass = auth.startsWith("Basic ") ? Buffer.from(auth.slice(6), "base64").toString().split(":").slice(1).join(":") : "";
  if (pass !== "glpat-demo-readonly") { res.writeHead(401, { "www-authenticate": 'Basic realm="GitLab"' }); return res.end("HTTP Basic: Access denied"); }
  const child = spawn(path.join(GIT_CORE, "git-http-backend.exe"), [], { env: {
    ...process.env, PATH: `${GIT_BIN};${GIT_CORE};${process.env.PATH}`, GIT_PROJECT_ROOT: REPOS, GIT_HTTP_EXPORT_ALL: "1",
    PATH_INFO: pathname, REQUEST_METHOD: req.method, QUERY_STRING: search.replace(/^\?/, ""),
    CONTENT_TYPE: req.headers["content-type"] ?? "", HTTP_CONTENT_ENCODING: req.headers["content-encoding"] ?? "",
    GIT_PROTOCOL: req.headers["git-protocol"] ?? "", REMOTE_USER: "svc-sbom-reader", REMOTE_ADDR: "127.0.0.1",
    ...(req.headers["content-length"] ? { CONTENT_LENGTH: req.headers["content-length"] } : {}) } });
  req.pipe(child.stdin);
  let head = Buffer.alloc(0), sent = false;
  child.stdout.on("data", (chunk) => {
    if (sent) return res.write(chunk);
    head = Buffer.concat([head, chunk]);
    const end = head.indexOf("\r\n\r\n");
    if (end < 0) return;
    const headers = {}; let status = 200;
    for (const line of head.subarray(0, end).toString().split("\r\n")) {
      const i = line.indexOf(":"); const k = line.slice(0, i).trim(); const v = line.slice(i + 1).trim();
      if (k.toLowerCase() === "status") status = Number(v.split(" ")[0]); else headers[k] = v;
    }
    res.writeHead(status, headers); sent = true; res.write(head.subarray(end + 4));
  });
  child.stderr.on("data", (d) => console.log("backend:", String(d).trim()));
  child.on("close", () => res.end());
}
const groups = ["payments", "storefront", "platform", "data", "identity", "mobile"];
const names = ["billing-service", "ingress-router", "ops-dashboards", "analytics-store", "session-cache", "reporting-worker", "auth-gateway", "orders-api", "search-indexer", "customer-portal", "fraud-rules-engine", "notification-relay", "identity-provider", "static-assets", "legacy-billing-portal", "event-bus", "marketing-site", "partner-portal", "ledger-db", "checkout-web", "catalogue-service", "pricing-engine", "invoice-renderer", "billing-reconciler", "billing-exports", "billing-ui", "cart-service", "shipping-api", "payments-api", "payments-worker", "risk-scoring-svc", "legacy-reporting", "metrics-collector", "edge-proxy", "orders-db", "webhooks-dispatcher", "ml-feature-store"];
const projects = [];
let id = 4100;
const add = (g, n, extra = {}) => {
  const day = 1 + (id % 17);
  projects.push({ id, name: n, path_with_namespace: `${g}/${n}`, web_url: `https://gitlab.corp.example/${g}/${n}`,
    description: id % 3 === 0 ? null : `${n.replace(/-/g, " ")} for the ${g} team`, default_branch: id % 5 === 0 ? "master" : "main",
    last_activity_at: `2026-${id % 2 ? "11" : "12"}-${String(day).padStart(2, "0")}T09:00:00Z`, archived: false, ...extra });
  id++;
};
names.forEach((n, i) => add(groups[i % groups.length], n,
  n === "legacy-reporting" ? { archived: true } : n === "orders-db" ? { marked_for_deletion_on: "2027-01-07" } : {}));
for (const n of ["billing-service", "checkout-web", "identity-provider", "payments-worker", "event-bus"]) add("sandbox", n, { description: "Experiments" });
for (let i = 0; i < 120; i++) add(groups[i % 6], `tool-${String(i).padStart(3, "0")}`);
for (const r of SOURCE_REPOS) {
  projects.push({ id: r.id, name: r.path.split("/").pop(), path_with_namespace: r.path, web_url: `https://gitlab.corp.example/${r.path}`,
    description: "Lock files for source packages", default_branch: "main", last_activity_at: "2026-12-20T09:00:00Z", archived: false });
}
for (const r of LOOK_REPOS) {
  projects.push({ id: r.id, name: r.path.split("/").pop(), path_with_namespace: r.path, web_url: `https://gitlab.corp.example/${r.path}`, description: null,
    default_branch: r.files ? "main" : null, empty_repo: r.files === null, last_activity_at: `${r.at}T09:00:00Z`, archived: false, namespace: { kind: r.personal ? "user" : "group" } });
}
/** The files of a made-up repository at a commit; a branch name means the newest one. */
const filesOf = (id, ref) => {
  const r = SOURCE_REPOS.find((x) => x.id === id);
  return r && (r.commits.get(ref) ?? (/^[0-9a-f]{40}$/.test(ref) ? undefined : [...r.commits.values()].at(-1)));
};
/** The newest commit of a repository's branch. */
const newestOf = (id) => [...(SOURCE_REPOS.find((x) => x.id === id)?.commits.keys() ?? [])].at(-1) ?? headOf(id);
/** For trying things out: /_mood?answer=429 (or 401, 500), /_mood?wait=300 (ms per answer); /_mood ends it. */
let mood = { answer: 0, wait: 0 };
let count = 0;
http.createServer(async (req, res) => {
  count++;
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/_mood") {
    mood = { answer: Number(url.searchParams.get("answer") ?? 0), wait: Number(url.searchParams.get("wait") ?? 0) };
    return res.end(JSON.stringify(mood));
  }
  if (mood.wait) await new Promise((done) => setTimeout(done, mood.wait));
  console.log(`#${count} ${req.method} ${url.pathname}${url.search}`);
  if (/\.git\/(info\/refs|git-upload-pack)$/.test(url.pathname)) return gitHttp(req, res, url.pathname, url.search);
  const json = (s, b, h = {}) => { res.writeHead(s, { "content-type": "application/json", ...h }); res.end(JSON.stringify(b)); };
  if (req.headers["private-token"] !== "glpat-demo-readonly") return json(401, { message: "401 Unauthorized" });
  if (mood.answer) return json(mood.answer, { message: String(mood.answer) }, mood.answer === 429 ? { "retry-after": "90" } : {});
  const p = url.pathname.replace(/^\/api\/v4/, "");
  if (p === "/version") return json(200, { version: "17.6.1-ee" });
  if (p === "/personal_access_tokens/self") return json(200, { scopes: ["read_api", "read_repository"], expires_at: "2027-12-31" });
  if (p === "/user") return json(200, { username: "svc-sbom-reader" });
  // Groups: the team groups, "sandbox", and one subgroup (platform/tools holds platform's tool-*).
  const groupList = [...groups, "sandbox", "platform/tools", "sites"].map((g, i) => ({ id: 70 + i, full_path: g, full_name: g.replace("/", " / ") }));
  if (p === "/groups") return json(200, groupList.filter((g) => g.full_path.includes((url.searchParams.get("search") ?? "").toLowerCase())), { "x-next-page": "" });
  const inGroup = p.match(/^\/groups\/(\d+)\/projects$/);
  if (inGroup) {
    const g = groupList.find((x) => x.id === Number(inGroup[1]));
    if (!g) return json(404, { message: "404 Group Not Found" });
    const per = Number(url.searchParams.get("per_page") ?? 20), page = Number(url.searchParams.get("page") ?? 1);
    const hits = projects.filter((x) => !x.archived && (g.full_path === "platform/tools" ? /^platform\/tool-/.test(x.path_with_namespace) : x.path_with_namespace.startsWith(`${g.full_path}/`)));
    return json(200, hits.slice((page - 1) * per, page * per), { "x-total": String(hits.length), "x-next-page": page * per < hits.length ? String(page + 1) : "" });
  }
  const oneGroup = p.match(/^\/groups\/(\d+)$/);
  if (oneGroup) {
    const g = groupList.find((x) => x.id === Number(oneGroup[1]));
    return g ? json(200, g) : json(404, { message: "404 Group Not Found" });
  }
  if (p === "/projects") {
    const q = (url.searchParams.get("search") ?? "").toLowerCase();
    const per = Number(url.searchParams.get("per_page") ?? 20), page = Number(url.searchParams.get("page") ?? 1);
    const archived = url.searchParams.get("archived");
    const hits = projects.filter((x) => x.name.includes(q) && (archived === null || String(x.archived) === archived));
    const slice = hits.slice((page - 1) * per, page * per);
    return json(200, slice, { "x-total": String(hits.length), "x-next-page": page * per < hits.length ? String(page + 1) : "" });
  }
  const look = p.match(/^\/projects\/(\d+)\/(languages|repository\/.+)$/);
  if (look && lookOf(Number(look[1])).closed) return json(403, { message: "403 Forbidden" });
  if (look?.[2] === "languages") return json(200, lookOf(Number(look[1]), filesOf(Number(look[1]), "main")).languages);
  if (look?.[2] === "repository/commits") return json(200, lookOf(Number(look[1])).files === null ? [] : [{ id: newestOf(Number(look[1])) }]);
  const commit = p.match(/^\/projects\/(\d+)\/repository\/commits\/([0-9a-f]+)$/);
  if (commit) {
    const repo = projects.find((x) => x.id === Number(commit[1]));
    const source = SOURCE_REPOS.find((x) => x.id === Number(commit[1]));
    if (source) return source.commits.has(commit[2]) ? json(200, { id: commit[2] }) : json(404, { message: "404 Commit Not Found" });
    // Built commits live in the team repository, never in the sandbox copy.
    return repo && !repo.path_with_namespace.startsWith("sandbox/") ? json(200, { id: commit[2] }) : json(404, { message: "404 Commit Not Found" });
  }
  const tree = p.match(/^\/projects\/(\d+)\/repository\/tree$/);
  if (tree) {
    const id = Number(tree[1]);
    const ref = url.searchParams.get("ref") ?? "main";
    const files = filesOf(id, ref) ?? (SOURCE_REPOS.some((x) => x.id === id) ? undefined : lookOf(id).files);
    if (!files) return json(404, { message: "404 Tree Not Found" });
    const all = treeOf(files, url.searchParams.get("path") ?? "", url.searchParams.get("recursive") === "true");
    const per = Number(url.searchParams.get("per_page") ?? 20), page = Number(url.searchParams.get("page") ?? 1);
    return json(200, all.slice((page - 1) * per, page * per), { "x-next-page": page * per < all.length ? String(page + 1) : "" });
  }
  const raw = p.match(/^\/projects\/(\d+)\/repository\/files\/([^/]+)\/raw$/);
  if (raw) {
    const id = Number(raw[1]);
    const files = filesOf(id, url.searchParams.get("ref") ?? "main") ?? (SOURCE_REPOS.some((x) => x.id === id) ? undefined : lookOf(id).files);
    const text = files?.[decodeURIComponent(raw[2])];
    if (text === undefined) return json(404, { message: "404 File Not Found" });
    res.writeHead(200, { "content-type": "text/plain" });
    return res.end(text);
  }
  const m = p.match(/^\/projects\/([^/]+)$/);
  const key = m ? decodeURIComponent(m[1]) : null;
  const one = projects.find((x) => String(x.id) === key || x.path_with_namespace === key);
  if (!one) return json(404, { message: "404 Project Not Found" });
  const stats = url.searchParams.get("statistics") === "true" ? { statistics: { repository_size: existsSync(path.join(REPOS, one.path_with_namespace + ".git")) ? 48_000 + one.id : 0 } } : {};
  return json(200, { ...one, ...stats });
}).listen(18929, "0.0.0.0", () => console.log(`fake GitLab on 18929 with ${projects.length} repositories`));
