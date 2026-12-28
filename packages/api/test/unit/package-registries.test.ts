import http from "node:http";
import type { AddressInfo } from "node:net";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { versionOfFile } from "../../src/modules/package-versions/formats.js";
import { isPackageName, ListError, ownList, publicList, type Registry } from "../../src/modules/package-versions/registry-client.js";

/** A made-up registry: `answer` decides, `asked` is what arrived. */
let answer: (req: http.IncomingMessage, res: http.ServerResponse) => void;
const asked: Array<{ url: string; auth: string | undefined; host: string }> = [];
const elsewhere: string[] = [];
const server = http.createServer((req, res) => {
  asked.push({ url: req.url!, auth: req.headers.authorization, host: req.headers.host! });
  answer(req, res);
});
const other = http.createServer((req, res) => {
  elsewhere.push(`${req.url} ${req.headers.authorization ?? ""}`);
  res.end("{}");
});
let url = "";
let otherUrl = "";
const listen = (s: http.Server) => new Promise<string>((done) => s.listen(0, "127.0.0.1", () => done(`http://127.0.0.1:${(s.address() as AddressInfo).port}`)));
beforeAll(async () => { url = await listen(server); otherUrl = await listen(other); });
afterAll(() => { server.closeAllConnections(); server.close(); other.close(); });
beforeEach(() => { asked.length = 0; elsewhere.length = 0; });

const TOKEN = ["made", "up", "token"].join("-");
const own = (more: Partial<Registry> = {}): Registry => ({ url: `${url}/repo`, user: null, token: TOKEN, ca: null, ...more });
const at = () => ({ depsDev: url, pypi: url, packagist: url, go: url });
const says = (body: unknown, type = "application/json", status = 200, headers: Record<string, string> = {}) => {
  answer = (_req, res) => { res.writeHead(status, { "content-type": type, ...headers }); res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body)); };
};
const P = {
  maven: { ecosystem: "Maven", name: "org.example:lib" }, npm: { ecosystem: "npm", name: "@acme/lib" }, pypi: { ecosystem: "PyPI", name: "Ex_ample.lib" },
  nuget: { ecosystem: "NuGet", name: "Example.Lib" }, composer: { ecosystem: "Packagist", name: "acme/lib" }, go: { ecosystem: "Go", name: "example.org/lib" }, rust: { ecosystem: "crates.io", name: "lib" },
};
const plain = (l: ReadonlyArray<{ v: string; flag?: string }>) => l.map((p) => (p.flag ? `${p.v} ${p.flag}` : p.v));
const problem = (p: Promise<unknown>): Promise<ListError> => p.then(() => { throw new Error("no error"); }, (e: ListError) => { expect(e).toBeInstanceOf(ListError); return e; });
const deps = (name: string, versions: Array<[string, string?]>) => ({
  packageKey: { system: "X", name },
  versions: versions.map(([version, reason]) => ({ versionKey: { name, version }, publishedAt: "2026-01-02T03:04:05Z", isDeprecated: reason !== undefined, ...(reason ? { deprecatedReason: reason } : {}) })),
});
const XML = (versions: string[], artifact = "lib") => `<?xml version="1.0" encoding="UTF-8"?>\n<metadata modelVersion="1.1.0">\n  <groupId>org.example</groupId>\n  <artifactId>${artifact}</artifactId>\n  <versioning><latest>9</latest><versions>\n${versions.map((v) => `    <version>${v}</version>`).join("\n")}\n</versions></versioning></metadata>`;

describe("the public lists", () => {
  it("api.deps.dev: only the name is sent, and deprecated means something else for each", async () => {
    says(deps("@acme/lib", [["1.0.0", "use another"], ["1.0.1"]]));
    expect(await publicList(P.npm, at())).toEqual([{ v: "1.0.0", at: "2026-01-02" }, { v: "1.0.1", at: "2026-01-02" }]);
    expect(asked).toEqual([{ url: "/v3/systems/npm/packages/%40acme%2Flib", auth: undefined, host: new URL(url).host }]);
    says(deps("example.lib", [["1.0.0", "Unlisted"], ["1.0.1", "legacy"]]));
    expect(plain(await publicList(P.nuget, at()))).toEqual(["1.0.0 unlisted", "1.0.1"]);
    says(deps("lib", [["1.0.0", "yanked"], ["1.0.1"]]));
    expect(plain(await publicList(P.rust, at()))).toEqual(["1.0.0 withdrawn", "1.0.1"]);
  });
  it("Go: the proxy's plain list, a capital letter as it wants it, and no states of the source code", async () => {
    says("v1.0.0\nv1.0.1-0.20210220113218-6d2fbf2eea42\nv2.0.0+incompatible\nv1.1.0-rc.1\n", "text/plain; charset=UTF-8");
    expect(plain(await publicList({ ecosystem: "Go", name: "example.org/Acme/lib/v2" }, at()))).toEqual(["v1.0.0", "v2.0.0+incompatible", "v1.1.0-rc.1"]);
    expect(asked[0]!.url).toBe("/example.org/!acme/lib/v2/@v/list");
    for (const body of ["", "Blocked by your organization", "v1.0.0\n<html>", "1.0.0"]) {
      says(body, "text/plain");
      expect((await problem(publicList(P.go, at()))).code).toBe("not-a-list");
    }
  });
  it("PyPI: versions, dates, what was withdrawn, and file names that are no versions", async () => {
    const file = (filename: string, yanked: boolean | string = false, time = "2026-03-04T05:06:07.123456Z") => ({ filename, yanked, "upload-time": time });
    says({ meta: { "api-version": "1.1" }, name: "ex-ample-lib", versions: ["0.9", "1.0", "1.1", "1.2"], files: [
      file("ex_ample.lib-0.9.tar.gz"), file("ex_ample_lib-1.0-py2.py3-none-any.whl", "broken"), file("ex-ample-lib-1.0.tar.gz", "broken"),
      file("ex_ample_lib-1.1-py3-none-any.whl", true), file("ex-ample-lib-1.1.zip", false, "2026-03-03T00:00:00Z"),
    ] }, "application/vnd.pypi.simple.v1+json");
    expect(await publicList(P.pypi, at())).toEqual([{ v: "0.9", at: "2026-03-04" }, { v: "1.0", at: "2026-03-04", flag: "withdrawn" }, { v: "1.1", at: "2026-03-03" }, { v: "1.2", flag: "withdrawn" }]);
    expect(asked[0]!.url).toBe("/simple/ex-ample-lib/");
  });
  it("a version without a file is kept when one file was not understood", async () => {
    says({ name: "ex-ample-lib", versions: ["1.0", "1.2"], files: [{ filename: "ex-ample-lib-1.0.tar.gz" }, { filename: "strange.bin" }] });
    expect(plain(await publicList(P.pypi, at()))).toEqual(["1.0", "1.2"]);
  });
  it("Packagist", async () => {
    says({ packages: { "acme/lib": [{ version: "v2.0.0", time: "2026-01-01T00:00:00+00:00" }, { version: "1.0.0" }] }, minified: "composer/2.0" });
    expect(await publicList(P.composer, at())).toEqual([{ v: "v2.0.0", at: "2026-01-01" }, { v: "1.0.0" }]);
    expect(asked[0]!.url).toBe("/p2/acme/lib.json");
  });
});

describe("the organization's own repository", () => {
  it("Maven, npm, PyPI as JSON and as a page, NuGet, Composer", async () => {
    says(XML(["1.0", "1.1.Final"]), "text/xml");
    expect(plain(await ownList(P.maven, own()))).toEqual(["1.0", "1.1.Final"]);
    expect(asked[0]).toMatchObject({ url: "/repo/org/example/lib/maven-metadata.xml", auth: `Bearer ${TOKEN}` });
    says({ name: "@acme/lib", versions: { "1.0.0": {}, "1.0.1": { deprecated: "old" } } }, "application/vnd.npm.install-v1+json");
    expect(plain(await ownList(P.npm, own({ user: "reader" })))).toEqual(["1.0.0", "1.0.1"]);
    expect(asked[1]).toMatchObject({ url: "/repo/@acme%2Flib", auth: `Basic ${Buffer.from(`reader:${TOKEN}`).toString("base64")}` });
    says(`<!DOCTYPE html><html><body><a href="../../x/ex_ample_lib-1.0.tar.gz#sha256=1">ex_ample_lib-1.0.tar.gz</a><a href="y" data-yanked="">ex_ample_lib-1.1-py3-none-any.whl</a></body></html>`, "text/html");
    expect(plain(await ownList(P.pypi, own()))).toEqual(["1.0", "1.1 withdrawn"]);
    says({ packages: { "acme/lib": { "1.0.0": { version: "1.0.0" } } } });
    expect(plain(await ownList(P.composer, own()))).toEqual(["1.0.0"]);
  });
  it("NuGet through its service index, on the same server only", async () => {
    let base = `${url}/repo/flat/`;
    answer = (req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(req.url!.endsWith("/v3/index.json") ? { version: "3.0.0", resources: [{ "@id": base, "@type": "PackageBaseAddress/3.0.0" }] } : { versions: ["1.0.0", "2.0.0-beta"] }));
    };
    const bases = new Map<string, string>();
    for (let i = 0; i < 2; i++) expect(plain(await ownList(P.nuget, own({ url: `${url}/repo/v3/index.json` }), undefined, bases))).toEqual(["1.0.0", "2.0.0-beta"]);
    expect(asked.map((a) => a.url)).toEqual(["/repo/v3/index.json", "/repo/flat/example.lib/index.json", "/repo/flat/example.lib/index.json"]);
    base = `${otherUrl}/flat/`;
    expect((await problem(ownList(P.nuget, own({ url: `${url}/repo/v3/index.json` })))).code).toBe("refused");
    expect(elsewhere).toEqual([]);
  });
});

describe("what is not a list is an error, never an empty one", () => {
  const PAGE = "<html><head><title>Blocked</title></head><body><a href='/help'>Your organization has blocked this address</a></body></html>";
  it("a proxy's page with status 200, for every kind", async () => {
    for (const type of ["text/html; charset=utf-8", "application/json", "application/xml"]) {
      says(PAGE, type);
      for (const p of [P.npm, P.nuget, P.go, P.pypi, P.composer]) expect((await problem(publicList(p, at()))).code).toBe("not-a-list");
      for (const p of [P.maven, P.npm, P.pypi, P.nuget, P.composer]) expect((await problem(ownList(p, own()))).code).toBe("not-a-list");
    }
  });
  it("JSON of another form, of another package, or without versions", async () => {
    for (const body of [null, [], {}, "text", { versions: [] }, { name: "other", versions: { "1.0.0": {} } }, deps("other", [["1.0.0"]]), deps("@acme/lib", []), { packages: { "other/lib": [{ version: "1.0.0" }] } }, { packages: { "acme/lib": [] } }, { name: "other", files: [], versions: ["1"] }]) {
      says(JSON.stringify(body));
      for (const p of [P.npm, P.pypi, P.composer]) expect([body, (await problem(publicList(p, at()))).code]).toEqual([body, "not-a-list"]);
      expect((await problem(ownList(P.npm, own()))).code).toBe("not-a-list");
    }
    for (const body of [{ versions: ["<b>"] }, { versions: "1.0" }, { versions: [1] }]) {
      answer = (req, res) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(req.url!.endsWith("/index.json") && !req.url!.includes("flat") ? { resources: [{ "@id": `${url}/flat`, "@type": "PackageBaseAddress/3.0.0" }] } : body)); };
      expect((await problem(ownList(P.nuget, own()))).code).toBe("not-a-list");
    }
  });
  it("XML with a document type, with entities, or of another package", async () => {
    for (const xml of [
      XML(["1.0"]).replace("<metadata", `<!DOCTYPE metadata [<!ENTITY a "aaaa"><!ENTITY b SYSTEM "file:///etc/passwd">]><metadata`),
      XML(["&lt;1.0"]), XML(["1.0"], "other"), XML([]), "<metadata></metadata>", "<html><metadata>", "",
    ]) {
      says(xml, "application/xml");
      expect((await problem(ownList(P.maven, own()))).code).toBe("not-a-list");
    }
  });
  it("more than 100,000 versions", async () => {
    const many = Array.from({ length: 100_001 }, (_, i) => `1.0.${i}`);
    says(XML(many), "application/xml");
    expect((await problem(ownList(P.maven, own()))).code).toBe("not-a-list");
    says({ name: "@acme/lib", versions: Object.fromEntries(many.map((v) => [v, {}])) });
    expect((await problem(ownList(P.npm, own()))).code).toBe("not-a-list");
  });
});

describe("refusals and limits", () => {
  it.each([[401, "refused"], [403, "refused"], [404, "unknown"], [410, "unknown"], [429, "limited"], [500, "failed"], [503, "failed"]] as const)("HTTP %s", async (status, code) => {
    says("{}", "application/json", status, { "retry-after": "120" });
    const e = await problem(ownList(P.npm, own()));
    expect(e.code).toBe(code);
    if (status === 429) expect(e.retryAfterMs).toBe(120_000);
    expect(JSON.stringify([e.message, e.stack, e])).not.toContain(TOKEN);
  });
  it("a redirect stays on the server, and the token with it", async () => {
    answer = (req, res) => { if (req.url === "/moved") { res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ name: "@acme/lib", versions: { "1.0.0": {} } })); } else { res.writeHead(302, { location: "/moved" }); res.end(); } };
    expect(plain(await ownList(P.npm, own()))).toEqual(["1.0.0"]);
    for (const location of [`${otherUrl}/x`, otherUrl.replace("http://", "//"), "https://127.0.0.1/x", "::"]) {
      answer = (_req, res) => { res.writeHead(302, { location }); res.end(); };
      const e = await problem(ownList(P.npm, own()));
      expect([location, e.code]).toEqual([location, location === "::" ? e.code : "refused"]);
      expect(e.message).not.toContain(TOKEN);
    }
    answer = (_req, res) => { res.writeHead(302, { location: "/again" }); res.end(); };
    expect((await problem(ownList(P.npm, own()))).code).toBe("failed");
    expect(elsewhere).toEqual([]);
  });
  it("gives up on silence, a trickle, a flood and a packed flood", async () => {
    const limits = { bytes: 200_000, ms: 300 };
    answer = () => undefined;
    expect((await problem(ownList(P.npm, own(), limits))).code).toBe("unreachable");
    answer = (_req, res) => { res.writeHead(200, { "content-type": "application/json" }); const t = setInterval(() => res.write(" "), 50); res.on("close", () => clearInterval(t)); };
    expect((await problem(ownList(P.npm, own(), limits))).code).toBe("unreachable");
    says(" ".repeat(300_000));
    expect((await problem(ownList(P.npm, own(), limits))).code).toBe("failed");
    says(gzipSync(" ".repeat(50_000_000)), "application/json", 200, { "content-encoding": "gzip" });
    expect((await problem(ownList(P.npm, own(), limits))).message).toContain("more than");
    says(gzipSync(JSON.stringify({ name: "@acme/lib", versions: { "1.0.0": {} } })), "application/json", 200, { "content-encoding": "gzip" });
    expect(plain(await ownList(P.npm, own()))).toEqual(["1.0.0"]);
    says("not gzip", "application/json", 200, { "content-encoding": "gzip" });
    expect((await problem(ownList(P.npm, own(), limits))).code).toBe("failed");
    expect((await problem(ownList(P.npm, own({ url: "http://127.0.0.1:1" }), limits))).code).toBe("unreachable");
  });
  it("sends nothing for a name no registry has", async () => {
    const bad = [["npm", "../../admin"], ["npm", "a b"], ["npm", "@a/../b"], ["Maven", "a:..:b"], ["Maven", "nogroup"], ["Maven", "..:x"], ["Packagist", "x"], ["Go", "a//b"], ["Go", "../x"], ["PyPI", "a?b"], ["NuGet", "a/b"], ["Hex", "phoenix"], ["npm", "x".repeat(300)]];
    for (const [ecosystem, name] of bad) {
      expect([name, isPackageName({ ecosystem: ecosystem!, name: name! })]).toEqual([name, false]);
      expect((await problem(publicList({ ecosystem: ecosystem!, name: name! }, at()))).code).toBe("unknown");
    }
    expect(asked).toEqual([]);
  });
});

it.each([
  ["Jinja2", "Jinja2-2.10-py2.py3-none-any.whl", "2.10"], ["jinja2", "Jinja2-2.10.tar.gz", "2.10"], ["pyjwt", "PyJWT-0.1.1.win32.exe", "0.1.1"], ["pyjwt", "PyJWT-0.1.1-py2.5.egg", "0.1.1"],
  ["zope.interface", "zope_interface-5.0-cp39-cp39-macosx_10_9_x86_64.whl", "5.0"], ["foo", "foo-bar-1.0.tar.gz", "bar-1.0"], ["foo", "bar-1.0.tar.gz", null],
])("the version of %s in %s", (name, file, version) => expect(versionOfFile(name, file)).toBe(version));
