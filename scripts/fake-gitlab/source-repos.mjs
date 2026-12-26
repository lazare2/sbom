// Made-up repositories with lock files, for source packages in the demo. The fake GitLab (server.mjs) serves
// them; source-demo.mjs uploads builds made from them.
import { createHash } from "node:crypto";

/** The commit id of a made-up commit. */
export const commit = (repo, n) => createHash("sha1").update(`${repo} ${n}`).digest("hex");

/** What the image of a web project carries. */
export const IMAGE = { express: "4.19.2", "body-parser": "1.20.2", debug: "4.3.4", ms: "2.1.2" };

/** Bundled into the page the browser loads, so only the lock file knows them. A few are old on purpose. */
const BUNDLED = {
  axios: "0.21.1", lodash: "4.17.20", minimist: "1.2.5", "node-forge": "0.10.0", moment: "2.29.1", "follow-redirects": "1.14.7",
  "@popperjs/core": "2.11.8", "@remix-run/router": "1.15.0", classnames: "2.5.1", clsx: "2.1.0", "date-fns": "3.3.1", dequal: "2.0.3",
  "dom-helpers": "5.2.1", "fast-deep-equal": "3.1.3", history: "5.3.0", immer: "10.0.3", "js-tokens": "4.0.0", "loose-envify": "1.4.0",
  nanoid: "3.3.7", "object-assign": "4.1.1", "prop-types": "15.8.1", react: "18.2.0", "react-dom": "18.2.0", "react-is": "16.13.1",
  "react-router": "6.22.0", "react-router-dom": "6.22.0", redux: "5.0.1", reselect: "5.1.0", scheduler: "0.23.0",
  "tiny-invariant": "1.3.1", "use-sync-external-store": "1.2.0", uuid: "9.0.1", zustand: "4.5.0",
};
/** A malicious package used for building only: found once "Build Packages" is on (made up, as is its report). */
const EVIL_TOOLS = { "demo-evil-bundler": "2.0.1" };
const TOOLS = { eslint: "8.56.0", prettier: "3.2.5", vite: "5.1.0", vitest: "1.2.2" };

const npm = (packages, folder = "", dev = TOOLS) => {
  const at = folder ? `${folder}/` : "";
  const entries = (list, extra) => Object.entries(list).map(([n, version]) => [`node_modules/${n}`, { version, ...extra }]);
  return {
    [`${at}package.json`]: JSON.stringify({ name: folder || "app", dependencies: packages, devDependencies: dev }, null, 2),
    [`${at}package-lock.json`]: JSON.stringify(
      { name: folder || "app", lockfileVersion: 3, packages: { "": { name: folder || "app" }, ...Object.fromEntries([...entries(packages, {}), ...entries(dev, { dev: true })]) } },
      null,
      2,
    ),
  };
};
const yarn = (packages, folder) => ({
  [`${folder}/package.json`]: JSON.stringify({ name: folder, dependencies: packages }, null, 2),
  [`${folder}/yarn.lock`]: `# yarn lockfile v1\n\n${Object.entries(packages).map(([n, v]) => `"${n}@^${v}":\n  version "${v}"\n`).join("\n")}`,
});
const WEB = { ...IMAGE, ...BUNDLED };
const other = { "README.md": "Example\n", "src/index.js": "export {};\n", Dockerfile: "FROM node:22-alpine AS build\nRUN npm ci\nFROM nginx:1.29-alpine\nCOPY --from=build /app /app\n" };

/** id, path, and the files at each commit. */
export const SOURCE_REPOS = [
  { id: 5001, path: "storefront/web-shop", commits: [{ ...other, ...npm(WEB) }, { ...other, ...npm({ ...WEB, axios: "1.8.4", lodash: "4.17.21" }, "", { ...TOOLS, ...EVIL_TOOLS }) }] },
  { id: 5002, path: "storefront/partner-site", commits: [{ ...other, ...npm({ ...IMAGE, lodash: "4.17.20" }, "frontend"), ...yarn({ commander: "12.0.0" }, "tools") }] },
  { id: 5003, path: "mobile/field-app", commits: [{ ...other, "package.json": "{}", "package-lock.json": JSON.stringify({ name: "field-app", lockfileVersion: 9, packages: {} }) }] },
  { id: 5004, path: "identity/members-portal", commits: [{ ...other, ...npm(WEB) }, { ...other, ...npm({ ...WEB, minimist: "1.2.8" }) }] },
  { id: 5005, path: "data/mail-worker", commits: [other] },
  { id: 5006, path: "data/news-feed", commits: [{ ...other, ...npm(WEB, "", { ...TOOLS, ...EVIL_TOOLS }) }] },
  { id: 5007, path: "data/news-feed-next", commits: [{ ...other, ...npm(WEB) }] },
  { id: 5008, path: "platform/price-list", commits: [{ ...other, ...npm(WEB) }] },
  { id: 5009, path: "platform/stock-count", commits: [{ ...other, "package.json": "{}" }] },
].map((r) => ({ ...r, commits: new Map(r.commits.map((files, i) => [commit(r.path, i + 1), files])) }));
