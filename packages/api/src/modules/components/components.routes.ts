import { requireScope, selectedScopes } from "../environments/scope.js";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import {
  bulkSearchBodySchema,
  bulkSearchQuerySchema,
  componentSearchQuerySchema,
  componentSuggestQuerySchema,
  packageDetailQuerySchema,
  packageSearchQuerySchema,
  idParamSchema,
} from "@sbom/shared";
import { NotFoundError } from "../../lib/errors.js";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import { renderBulkXlsx } from "./bulk-xlsx.js";

/**
 * Rows the Excel export will include on its Matches sheet.
 *
 * A spreadsheet is the one consumer that wants the whole result set rather than a
 * page of it, but "whole" still needs a ceiling - a 1000-entry list against a
 * large estate could otherwise build a workbook in memory that nobody can open.
 * Exceeding it is stated on the sheet rather than silently trimmed.
 */
const XLSX_MATCH_CAP = 20_000;

/** Global cross-project component search. Read-only, any authenticated user. */
export async function componentRoutes(fastify: FastifyInstance): Promise<void> {
  const { components, bulkSearch, packageSearch } = fastify.ctx;

  fastify.addHook("preHandler", fastify.requireAuth);

  fastify.get("/search", async (request, reply) => {
    const query = parseOrThrow(componentSearchQuerySchema, request.query, "Query");
    /*
      The one search that spans estates on purpose. An unreachable environment named in
      the selection is refused by selectedScopes rather than quietly dropped.
    */
    const scopes = await selectedScopes(request, query.environments);
    return reply.send(await components.search(query, scopes));
  });

  /**
   * Package-first search: one row per package per estate, with where it is used.
   * Spans the estates selected exactly like /search, and refuses an unreachable one the same way.
   */
  fastify.get("/packages", async (request, reply) => {
    const query = parseOrThrow(packageSearchQuerySchema, request.query, "Query");
    const scopes = await selectedScopes(request, query.environments);
    const vulnEnabled = await fastify.ctx.settings.vulnScanningEnabled();
    return reply.send(await packageSearch.search(query, scopes, vulnEnabled));
  });

  /** One package in one estate: its versions and every project that uses or used it. */
  fastify.get("/packages/detail", async (request, reply) => {
    const query = parseOrThrow(packageDetailQuerySchema, request.query, "Query");
    const [scope] = await selectedScopes(request, [query.environment]);
    if (!scope) throw new NotFoundError("Environment");
    const vulnEnabled = await fastify.ctx.settings.vulnScanningEnabled();
    return reply.send(await packageSearch.detail(query, scope, vulnEnabled));
  });

  fastify.get(
    "/suggest",
    {
      // Fires on keystrokes, so it gets a higher ceiling than the default but is
      // still bounded - a held-down key should not become a load generator.
      config: { rateLimit: { max: 600, timeWindow: "1 minute" } },
    },
    async (request, reply) => {
      const query = parseOrThrow(componentSuggestQuerySchema, request.query, "Query");
      const scopes = await selectedScopes(request, undefined);
      return reply.send({ suggestions: await components.suggest(query, scopes) });
    },
  );

  fastify.get("/ecosystems", async (request, reply) => {
    const scopes = await selectedScopes(request, undefined);
    return reply.send({ ecosystems: await components.listEcosystems(scopes) });
  });

  /** Every known version of a package, with how many projects ship each. */
  fastify.get("/versions", async (request, reply) => {
    const { name } = parseOrThrow(
      z.object({ name: z.string().trim().min(1).max(255) }),
      request.query,
      "Query",
    );
    const scopes = await selectedScopes(request, undefined);
    return reply.send({ name, versions: await components.listVersions(name, scopes) });
  });

  // --- bulk package list search --------------------------------------------

  /**
   * Search a pasted list of packages.
   *
   * POST rather than GET because a list of several hundred packages does not fit
   * in a request line - nginx caps it around 8 KB. The response carries a
   * `queryId` for the saved list, which is what gives the results an address
   * despite the body-bearing request.
   */
  fastify.post("/bulk-search", async (request, reply) => {
    const body = parseOrThrow(bulkSearchBodySchema, request.body, "Body");
    const { input, ...query } = body;
    return reply.send(
      await bulkSearch.submit({
        input,
        query,
        userId: getUser(request).id,
        scope: await requireScope(request),
        // Spans environments like the one-package search; rows say which one each is from.
        scopes: await selectedScopes(request, query.environments),
        vulnScanningEnabled: await fastify.ctx.settings.vulnScanningEnabled(),
      }),
    );
  });

  /**
   * Re-run a saved list.
   *
   * Recomputed on every open rather than served from a cache: which projects
   * ship a package changes with every scan, and a stored answer behind a permanent
   * link would be stale data wearing a current URL.
   */
  fastify.get("/bulk-search/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(bulkSearchQuerySchema, request.query, "Query");
    const result = await bulkSearch.rerun({
      queryId: id,
      query,
      scopes: await selectedScopes(request, query.environments),
      vulnScanningEnabled: await fastify.ctx.settings.vulnScanningEnabled(),
    });
    // The raw text goes back too, so opening a shared link repopulates the input
    // box - including the lines that failed to parse, which are the ones the
    // recipient will want to fix.
    return reply.send({ ...result, input: await bulkSearch.savedInput(id) });
  });

  /** Recently used lists, so a colleague's audit is one click away rather than a re-paste. */
  fastify.get("/bulk-search", async (request, reply) => {
    const { limit } = parseOrThrow(
      z.object({ limit: z.coerce.number().int().min(1).max(50).default(10) }),
      request.query,
      "Query",
    );
    return reply.send({ lists: await bulkSearch.recentLists(limit) });
  });

  /**
   * The results as a real .xlsx workbook.
   *
   * A GET on the saved list, which is the payoff for persisting it: the download
   * is a plain link the browser handles, with no need to re-post the body or
   * synthesise a blob URL on the client.
   */
  fastify.get("/bulk-search/:id/export.xlsx", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(bulkSearchQuerySchema, request.query, "Query");

    const scopes = await selectedScopes(request, query.environments);
    const vulnScanningEnabled = await fastify.ctx.settings.vulnScanningEnabled();
    // The workbook is the screen's results: the package rows by line, whatever view is open.
    const result = await bulkSearch.rerun({ queryId: id, query: { ...query, view: "rollup" }, scopes, vulnScanningEnabled });
    const { entries } = bulkSearch.parse(await bulkSearch.savedInput(id));
    const matches = await bulkSearch.allMatches(entries, query, XLSX_MATCH_CAP, scopes);

    const user = getUser(request);
    const workbook = await renderBulkXlsx({
      result,
      matches: matches.items,
      matchesTruncated: matches.truncated,
      generatedAt: new Date(),
      generatedBy: user.email,
      listUrl: `${fastify.ctx.config.PUBLIC_URL}/search/list/${id}`,
      vulnScanningEnabled: await fastify.ctx.settings.vulnScanningEnabled(),
    });

    const stamp = new Date().toISOString().slice(0, 10);
    return reply
      .header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
      // `attachment`: a browser cannot render a workbook inline, so offering to
      // preview it would just be a failed navigation.
      .header("Content-Disposition", `attachment; filename="package-list-${stamp}.xlsx"`)
      .header("Content-Length", String(workbook.length))
      .header("Cache-Control", "no-store")
      .send(workbook);
  });
}
