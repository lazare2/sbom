import { readFileSync, writeFileSync } from "node:fs";
import { afterAll, expect, it } from "vitest";
import { buildApp } from "../../src/app.js";
import { loadConfig } from "../../src/config.js";
import type { RouteMeta } from "../../src/modules/openapi/route-catalog.js";

/**
 * docs/api.md lists every address the server has. `npm run docs:api` rewrites the list.
 */
const DOC = new URL("../../../../docs/api.md", import.meta.url);
const START = "<!-- routes:start -->";
const END = "<!-- routes:end -->";

const WHO: Record<RouteMeta["auth"], string> = {
  public: "anyone",
  session: "signed in (browser only)",
  user: "signed in",
  admin: "administrators",
  ingest: "pipeline token",
};

const app = await buildApp({
  config: loadConfig({
    NODE_ENV: "test",
    LOG_LEVEL: "silent",
    // Port 1: never a real database.
    DATABASE_URL: "postgres://sbom:sbom@127.0.0.1:1/sbom_test",
    SESSION_SECRET: "t".repeat(48),
    PUBLIC_URL: "http://localhost:5173",
  }),
});
afterAll(() => app.close());

function routeTables(): string {
  const byTag = new Map<string, string[]>();
  for (const { method, url } of app.routeTable.list()) {
    const meta = app.routeCatalog[`${method} ${url}`];
    if (!meta) continue; // openapi-coverage.test.ts reports these.
    const path = url.replace(/^\/api\/v1(?=\/)/, "");
    const cell = meta.summary.replaceAll("|", "\\|");
    byTag.set(meta.tag, [...(byTag.get(meta.tag) ?? []), `| \`${method} ${path}\` | ${cell} | ${WHO[meta.auth]} |`]);
  }
  return [...byTag]
    .sort(([a], [b]) => a.localeCompare(b, "en"))
    .map(([tag, rows]) => [`### ${tag}`, "", "| Address | What it does | Who |", "|---|---|---|", ...rows].join("\n"))
    .join("\n\n");
}

it("docs/api.md lists every address (npm run docs:api)", async () => {
  await app.ready();
  const raw = readFileSync(DOC, "utf8");
  const text = raw.replaceAll("\r\n", "\n");
  const from = text.indexOf(START) + START.length;
  const to = text.indexOf(END);
  expect(from).toBeGreaterThan(START.length);
  expect(to).toBeGreaterThan(from);
  const wanted = `\n${routeTables()}\n`;

  if (process.env.UPDATE_API_DOC) {
    const next = text.slice(0, from) + wanted + text.slice(to);
    writeFileSync(DOC, raw.includes("\r\n") ? next.replaceAll("\n", "\r\n") : next);
    return;
  }
  expect(text.slice(from, to), "docs/api.md is out of date: run npm run docs:api").toBe(wanted);
});
