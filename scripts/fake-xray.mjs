/**
 * A small stand-in for JFrog Xray, for the demo and by-hand tests: it knows the version call, the
 * dependency scan and the issue record, answers slowly, and reports one made-up flaw for every
 * tenth package. Never a source of real findings.
 *
 *   node scripts/fake-xray.mjs                       port 18930, 5 s per request + 60 s per 1,000 packages
 *   FAKE_XRAY_SECONDS_PER_1000=240 node scripts/fake-xray.mjs
 *
 * In the demo, connect to http://host.docker.internal:18930 with any user name and token.
 * `POST /down` makes it answer 503 until `POST /up`.
 */
import http from "node:http";

const port = Number(process.env.FAKE_XRAY_PORT ?? 18930);
const perThousand = Number(process.env.FAKE_XRAY_SECONDS_PER_1000 ?? 60);
const start = Number(process.env.FAKE_XRAY_START_SECONDS ?? 5);
const scans = new Map();
let down = false;
let next = 1;

const hash = (s) => [...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7);

http
  .createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const path = req.url.split("?")[0];
    const send = (status, value) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(value));
    };
    if (req.method === "POST" && (path === "/down" || path === "/up")) {
      down = path === "/down";
      return send(200, { down });
    }
    if (down) return send(503, { error: "Service unavailable" });
    if (path.endsWith("/api/v1/system/version")) return send(200, { xray_version: "3.150.0", xray_revision: "fake" });
    if (req.method === "POST" && path.endsWith("/api/v1/scan/graph")) {
      const nodes = (JSON.parse(body).nodes ?? []).map((n) => n.component_id);
      const id = `fake-${next++}`;
      const seconds = start + (nodes.length / 1000) * perThousand;
      scans.set(id, { nodes, readyAt: Date.now() + seconds * 1000 });
      console.log(`${new Date().toISOString().slice(11, 19)} scan ${id}: ${nodes.length} packages, ${Math.round(seconds)} s`);
      return send(201, { scan_id: id });
    }
    const scan = scans.get(path.split("/").pop());
    if (path.includes("/api/v1/scan/graph/") && scan) {
      if (Date.now() < scan.readyAt) return send(202, { status: "pending" });
      const vulnerabilities = scan.nodes
        .filter((n) => hash(n) % 10 === 0)
        .map((n) => ({
          issue_id: `XRAY-${900000 + (hash(n) % 90000)}`,
          summary: "Made-up flaw from the fake Xray",
          severity: ["Low", "Medium", "High"][hash(n) % 3],
          cves: [],
          components: { [n]: { fixed_versions: [] } },
          references: ["https://example.org/fake-xray"],
        }));
      return send(200, { status: "completed", vulnerabilities });
    }
    if (path.includes("/api/v2/events/")) return send(200, { id: path.split("/").pop(), malicious_package: "False", components: [], sources: [] });
    return send(404, { error: "not found" });
  })
  .listen(port, () => console.log(`fake Xray on http://localhost:${port}, ${start} s per request + ${perThousand} s per 1,000 packages`));
