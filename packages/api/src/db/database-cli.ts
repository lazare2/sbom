import { createInterface } from "node:readline";
import { getConfig } from "../config.js";
import { databaseCertificates, readActive, writeActive, type ExternalConnection } from "./connection-file.js";
import { testDatabase } from "./database-check.js";
import { previousDatabases, reopenPreviousDatabase } from "./database-move.js";

/*
  The database connection from the command line, for when nobody can sign in. Run through
  deploy/linux/database.sh, inside the API container.

    status        where the data is and whether that works
    change        another address, user, password or certificate for the same database
    use-previous  back to the previous database on this server, without what was added since
    env           the connection for backup.sh and restore.sh, one KEY=base64 per line; nothing when local
*/

const config = getConfig();
const say = (text: string) => process.stdout.write(`${text}\n`);

// One reader for all questions: answers that are piped in arrive together.
const lines: string[] = [];
let waiting: ((line: string) => void) | undefined;
let hidden = false;
let closed = false;
function startReading(): () => void {
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: process.stdin.isTTY === true });
  const writer = rl as unknown as { _writeToOutput?: (text: string) => void };
  const original = writer._writeToOutput?.bind(rl);
  // The password is not shown while it is typed.
  if (original) writer._writeToOutput = (text) => { if (!hidden || /[\r\n]/.test(text)) original(text); };
  rl.on("line", (line) => {
    if (waiting) { const w = waiting; waiting = undefined; w(line); } else lines.push(line);
  });
  rl.on("close", () => { closed = true; waiting?.(""); });
  return () => rl.close();
}
async function ask(question: string, secret = false): Promise<string> {
  process.stdout.write(question);
  hidden = secret;
  const answer = lines.shift() ?? (closed ? "" : await new Promise<string>((resolve) => { waiting = resolve; }));
  hidden = false;
  return answer.trim();
}

function show(result: Awaited<ReturnType<typeof testDatabase>>): void {
  for (const c of result.checks) say(`  ${c.ok ? "ok    " : "FAILED"}  ${c.name}: ${c.text}`);
}

async function status(): Promise<number> {
  const active = readActive(config);
  if (!active) {
    say("The database is on this server.");
    return 0;
  }
  const c = active.connection;
  say(`The database is on another server: ${c.database} on ${c.host}:${c.port}, user ${c.user}, since ${active.since.slice(0, 10)}.`);
  const result = await testDatabase(config, c, { databaseId: active.databaseId });
  show(result);
  return result.ok ? 0 : 1;
}

async function change(): Promise<number> {
  const active = readActive(config);
  if (!active) {
    say("The database is on this server, so there is no connection to change.");
    return 1;
  }
  const old = active.connection;
  const close = startReading();
  try {
    say("Press Enter to keep what is in brackets.");
    const or = async (label: string, value: string) => (await ask(`  ${label} [${value}]: `)) || value;
    const host = await or("Server", old.host);
    const port = Number(await or("Port", String(old.port)));
    const database = await or("Database", old.database);
    const user = await or("User", old.user);
    const password = (await ask("  Password [unchanged]: ", true)) || old.password;
    say("");
    const pem: string[] = [];
    if (/^y/i.test(await ask("  Paste a new CA certificate? [no]: "))) {
      say("  Paste it, ending with an empty line:");
      for (let line = await ask(""); line !== ""; line = await ask("")) pem.push(line);
    }
    const next: ExternalConnection = { host, port, database, user, password, caCertificate: pem.length > 0 ? pem.join("\n") : old.caCertificate };
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      say("The port must be a number from 1 to 65535. Nothing was changed.");
      return 1;
    }
    const result = await testDatabase(config, next, { databaseId: active.databaseId });
    show(result);
    if (!result.ok) {
      say("Nothing was changed.");
      return 1;
    }
    writeActive(config, { ...active, connection: next });
    say("Saved.");
    return 0;
  } finally {
    close();
  }
}

async function usePrevious(): Promise<number> {
  if (!readActive(config)) {
    say("The database is already on this server.");
    return 1;
  }
  const newest = (await previousDatabases(config))[0];
  if (!newest) {
    say("There is no previous database on this server. Restore a backup instead.");
    return 1;
  }
  say(`The previous database is as it was on ${newest.movedAt.slice(0, 16).replace("T", " ")} UTC.`);
  say("Everything added since then stays on the other server and will NOT be here.");
  const close = startReading();
  const answer = await ask("Type yes to go back to it: ");
  close();
  if (answer !== "yes") {
    say("Nothing was changed.");
    return 1;
  }
  await reopenPreviousDatabase(config);
  say("Done.");
  return 0;
}

function env(): number {
  const active = readActive(config);
  if (!active) return 0;
  const c = active.connection;
  const values = {
    PGHOST: c.host, PGPORT: String(c.port), PGDATABASE: c.database, PGUSER: c.user, PGPASSWORD: c.password,
    DATABASE_ID: active.databaseId, CA: databaseCertificates(config, c).join("\n"),
  };
  for (const [name, value] of Object.entries(values)) say(`${name}=${Buffer.from(value).toString("base64")}`);
  say("END=");
  return 0;
}

const command = { status, change, "use-previous": usePrevious, env }[process.argv[2] ?? ""];
if (!command) {
  say("Usage: database-cli.js status | change | use-previous | env");
  process.exitCode = 2;
} else {
  Promise.resolve(command())
    // Only after everything is written: a pipe takes 64 KB at a time, and exiting drops the rest.
    .then((code) => process.stdout.write("", () => process.exit(code)))
    .catch((err: unknown) => {
      process.stderr.write(`${err instanceof Error ? err.message || String((err as { code?: string }).code) : String(err)}\n`);
      process.exit(1);
    });
}
