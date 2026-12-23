// Rewrites the list of addresses in docs/api.md from the server's own routes.
// The same test that checks the list writes it, so the two cannot disagree.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const result = spawnSync("npx vitest run test/unit/api-doc.test.ts", {
  cwd: fileURLToPath(new URL("../packages/api", import.meta.url)),
  env: { ...process.env, UPDATE_API_DOC: "1" },
  stdio: "inherit",
  shell: true,
});
process.exit(result.status ?? 1);
