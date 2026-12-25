import { spawn, type ChildProcess } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { DatabaseMoveResult, DatabaseMovingDetails } from "@sbom/shared";
import { getConfig, type Config } from "./config.js";
import { activeClientConfig, readActive, readPending, removePending, writePending, writeResult } from "./db/connection-file.js";
import { explainConnectError, looksLikeLostDatabase, openClient, readDatabaseId } from "./db/database-check.js";
import { MoveRefused, moveDatabase, MoveStopped, setLocalAside } from "./db/database-move.js";
import { RESTART_EXIT_CODE } from "./restart.js";

/*
  Starts the platform in the server image: waits for the database, applies migrations, seeds, and
  runs the server as a child process.

  It exists because two things need the platform to be up while the server is not. While the
  database cannot be reached, people get a clear answer instead of a broken page. And a move of the
  database runs here, with the server stopped, so nothing can be written during the copy.
*/

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RETRY_MS = 10_000;

const log = (msg: string, extra: object = {}) => console.log(JSON.stringify({ level: 30, time: Date.now(), name: "start", msg, ...extra }));

let child: ChildProcess | undefined;
let stopping = false;
let wake: () => void = () => undefined;
const sleep = (ms: number) => new Promise<void>((resolve) => {
  const timer = setTimeout(resolve, ms);
  wake = () => { clearTimeout(timer); resolve(); };
});

function run(script: string): Promise<number> {
  return new Promise((resolve) => {
    child = spawn(process.execPath, [path.join(HERE, script)], { stdio: "inherit", env: { ...process.env, SBOM_SUPERVISED: "1" } });
    child.once("error", () => resolve(1));
    child.once("exit", (code, signal) => {
      child = undefined;
      resolve(code ?? (signal ? 1 : 0));
    });
    if (stopping) child.kill("SIGTERM");
  });
}

/** What is answered while the server is not running. No names: everybody can read it. */
type Holding = { code: "database_unavailable"; message: string; details: { lastTriedAt: string } }
  | { code: "database_moving"; message: string; details: DatabaseMovingDetails };

class HoldingServer {
  private server: Server | undefined;
  state: Holding | undefined;
  onStop: ((token: string) => boolean) | undefined;

  constructor(private readonly config: Config) {}

  async open(): Promise<void> {
    if (this.server) return;
    const server = createServer((request, response) => {
      const send = (status: number, body: unknown) => {
        // The connection closes with the answer, so a pipeline does not first send its whole file.
        response.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", connection: "close", ...(status === 503 ? { "retry-after": "30" } : {}) });
        response.end(JSON.stringify(body));
      };
      const url = (request.url ?? "").split("?")[0];
      if (url === "/health") return send(200, { status: "ok", uptimeSeconds: Math.round(process.uptime()) });
      if (url === "/health/ready") return send(503, { status: "unready", checks: { database: "error" } });
      if (url === "/api/v1/database-move/stop" && request.method === "POST") {
        let body = "";
        request.on("data", (part: Buffer) => { if (body.length < 1000) body += part.toString("utf8"); });
        request.on("end", () => {
          let token = "";
          try { token = String((JSON.parse(body) as { token?: unknown }).token ?? ""); } catch { /* refused below */ }
          if (this.onStop?.(token)) return send(200, { stopped: true });
          send(403, { error: { code: "forbidden", message: "The move cannot be stopped from here." } });
        });
        return;
      }
      send(503, { error: this.state });
    });
    server.requestTimeout = 30_000;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen({ port: this.config.API_PORT, host: this.config.API_HOST }, resolve);
    });
    this.server = server;
  }

  async close(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    if (!server) return;
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  }
}

/** Null when the platform can start on its database, or why it cannot. */
async function databaseProblem(config: Config): Promise<string | null> {
  try {
    const active = readActive(config);
    const client = await openClient(activeClientConfig(config));
    try {
      if (!active) return null;
      // An emptied or exchanged database would otherwise be filled as a new, empty platform.
      return (await readDatabaseId(client)) === active.databaseId ? null : "The database answers, but it does not hold this platform's data.";
    } finally {
      await client.end().catch(() => undefined);
    }
  } catch (err) {
    const external = (() => { try { return readActive(config)?.connection; } catch { return undefined; } })();
    return external ? explainConnectError(err, external).text : err instanceof Error ? err.message || String((err as { code?: string }).code) : String(err);
  }
}

async function carryOutMove(config: Config, holding: HoldingServer): Promise<void> {
  const pending = readPending(config);
  if (!pending) return;
  const began = Date.now();
  const finish = (r: Pick<DatabaseMoveResult, "ok" | "message"> & Partial<DatabaseMoveResult>) => {
    writeResult(config, { to: pending.to, finishedAt: new Date().toISOString(), seconds: Math.round((Date.now() - began) / 1000), tables: 0, rows: 0, ...r });
    removePending(config);
    log("database move ended", { ok: r.ok, message: r.message });
  };
  if (pending.started) {
    // The machine or the container went down in the middle. The other database undid everything.
    const switched = pending.to === "external" ? readActive(config) !== null : readActive(config) === null;
    finish(switched ? { ok: true, message: null } : { ok: false, message: "The move was interrupted by a restart. Nothing was changed." });
    return;
  }
  writePending(config, { ...pending, started: true });

  const abort = new AbortController();
  let canStop = true;
  holding.onStop = (token) => {
    const given = createHash("sha256").update(token).digest();
    if (!canStop || !timingSafeEqual(given, Buffer.from(pending.stopTokenHash, "hex"))) return false;
    abort.abort();
    return true;
  };
  const show = (details: DatabaseMovingDetails) => {
    if (details.step === "switch") canStop = false;
    holding.state = { code: "database_moving", message: "The platform is moving its data and will be back soon. Try again in a few minutes.", details };
  };
  show({ step: "prepare", tablesDone: 0, tablesTotal: 0, percent: 0 });
  await holding.open();
  log("database move started", { to: pending.to });
  stopMove = () => { if (canStop) abort.abort(); };
  try {
    const { tables, rows } = await moveDatabase(config, pending, { onProgress: show, signal: abort.signal });
    finish({ ok: true, message: null, tables, rows });
  } catch (err) {
    if (stopping) {
      // Asked to shut down, not to give up: reported as interrupted at the next start.
      return;
    }
    console.error("[start] database move failed:", err);
    finish({
      ok: false,
      message: err instanceof MoveStopped ? "Stopped, as asked." : err instanceof MoveRefused ? err.message : reasonOf(err, pending),
    });
  } finally {
    holding.onStop = undefined;
    stopMove = () => undefined;
  }
}

let stopMove: () => void = () => undefined;

function reasonOf(err: unknown, pending: { to: string; connection?: Parameters<typeof explainConnectError>[1] }): string {
  const code = (err as { code?: string }).code ?? "";
  if (code === "53100") return "The disk of the database server is full.";
  if (code !== "ENOTFOUND" && code !== "ECONNREFUSED" && looksLikeLostDatabase(err)) return "The connection to one of the two databases was lost during the move. Nothing was changed.";
  if (pending.connection) return explainConnectError(err, pending.connection).text;
  return err instanceof Error ? err.message : String(err);
}

async function main(): Promise<void> {
  const config = getConfig();
  const holding = new HoldingServer(config);
  const shutdown = (signal: NodeJS.Signals) => {
    stopping = true;
    stopMove();
    child?.kill(signal);
    wake();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);

  while (!stopping) {
    // A broken file is reported by the check below, like any other reason there is no database.
    await carryOutMove(config, holding).catch((err: unknown) => console.error("[start] database move:", err));
    if (stopping) break;

    for (let problem = await databaseProblem(config); problem !== null && !stopping; problem = await databaseProblem(config)) {
      log("the database cannot be used; trying again in 10 seconds", { reason: problem });
      holding.state = {
        code: "database_unavailable",
        message: "The platform cannot reach its database. Try again in a few minutes.",
        details: { lastTriedAt: new Date().toISOString() },
      };
      await holding.open();
      await sleep(RETRY_MS);
    }
    if (stopping) break;

    if (config.PLATFORM_CONFIG_DIR && readActive(config)) {
      await setLocalAside(config)
        .then((name) => { if (name) log("the previous database on this server was set aside", { name }); })
        .catch((err: unknown) => console.error("[start] could not set the previous local database aside:", err));
    }

    await holding.close();
    let code = await run("db/migrate.js");
    if (code === 0) code = await run("db/seed.js");
    if (code === 0) code = await run("server.js");
    if (stopping) process.exit(code);
    if (code === RESTART_EXIT_CODE) continue;
    // Lost the database in between: wait for it. Anything else ends the container, as an error should.
    if (code !== 0 && (await databaseProblem(config)) !== null) continue;
    process.exit(code);
  }
  await holding.close();
  process.exit(0);
}

main().catch((err: unknown) => {
  console.error("failed to start:", err);
  process.exit(1);
});
