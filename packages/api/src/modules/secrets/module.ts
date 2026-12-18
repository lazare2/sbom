import { setSecretScanningSchema } from "@sbom/shared";
import type { AppContext } from "../../context.js";
import type { PlatformModule } from "../platform/module.js";
import { secretScanningAdminRoutes } from "./secrets.routes.js";
import { SecretScanningService } from "./secrets.service.js";

let built: SecretScanningService | null = null;

function service(): SecretScanningService {
  if (!built) throw new Error("secret scanning services are not built yet");
  return built;
}

/**
 * Secret scanning: finds hard-coded passwords, keys and tokens in GitLab repositories with
 * gitleaks. Off by default. This version ships the program and the switch; scanning comes later.
 */
export const secretsModule: PlatformModule = {
  id: "secrets",
  name: "Secret Scanning",
  description: "Finds passwords, keys and tokens committed to GitLab repositories, with gitleaks. Scanning itself comes in a later version.",

  toggle: {
    enabled: () => service().enabled(),
    setEnabled: (_ctx, enabled, actor) => service().setEnabled(enabled, actor),
    settingsPath: "/admin/scanners/secrets",
  },

  services: (ctx: AppContext) => {
    built = new SecretScanningService({ db: ctx.db, config: ctx.config, audit: ctx.audit });
    return built;
  },

  routes: [{ prefix: "/admin/secrets", access: "admin", plugin: secretScanningAdminRoutes(service) }],

  routeDocs: {
    "GET /api/v1/admin/secrets": {
      summary: "Whether secret scanning is on, and whether the server has gitleaks (where, which version).",
      tag: "Secret scanning",
      auth: "admin",
      notes: "gitleaks is looked for as the scanners are: GITLEAKS_PATH, then var/bin, then PATH. The answer is kept a minute.",
    },
    "PUT /api/v1/admin/secrets/enabled": {
      summary: "Switches secret scanning on or off.",
      tag: "Secret scanning",
      auth: "admin",
      body: setSecretScanningSchema,
      notes: "The same switch as Administration > Modules. Audited as module.switch.",
    },
  },
};
