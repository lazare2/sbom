import { describe, expect, it } from "vitest";
import type { FastifyRequest } from "fastify";
import { requireScope } from "../../src/modules/environments/scope.js";
import { BadRequestError } from "../../src/lib/errors.js";

/** A request that never reaches the database: the check comes before any lookup. */
function requestWith(query: Record<string, unknown>): FastifyRequest {
  return { query, server: { ctx: {} } } as unknown as FastifyRequest;
}

describe("there is no default environment", () => {
  it("refuses a read that names no environment", async () => {
    await expect(requireScope(requestWith({}))).rejects.toBeInstanceOf(BadRequestError);
  });

  it("refuses an empty or blank environment as if none were named", async () => {
    await expect(requireScope(requestWith({ environment: "" }))).rejects.toBeInstanceOf(BadRequestError);
    await expect(requireScope(requestWith({ environment: "   " }))).rejects.toBeInstanceOf(BadRequestError);
  });

  it("says how to name one", async () => {
    await expect(requireScope(requestWith({}))).rejects.toThrow(/\?environment=/);
  });
});
