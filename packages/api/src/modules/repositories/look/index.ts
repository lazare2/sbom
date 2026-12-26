import type { AppContext } from "../../../context.js";
import type { RepositoryCheckService } from "../check.service.js";
import type { RepositoryLinksService } from "../links.service.js";
import type { RepositoryServersService } from "../repositories.service.js";
import { source } from "../../source/index.js";
import { RepositoryPackagesService } from "../packages/packages.service.js";
import { RepositoryListService } from "./list.service.js";
import { LookRounds } from "./round.service.js";
import { LookSettings } from "./settings.js";

/** Which repositories no project checks, and what their Dockerfiles start from. Part of the repositories module. */
export interface RepositoryLookParts {
  settings: LookSettings;
  rounds: LookRounds;
  list: RepositoryListService;
  servers: RepositoryServersService;
  packages: RepositoryPackagesService;
}

let built: RepositoryLookParts | null = null;

export function buildLook(ctx: AppContext, servers: RepositoryServersService, links: RepositoryLinksService, check: RepositoryCheckService): RepositoryLookParts {
  const settings = new LookSettings({ db: ctx.db, audit: ctx.audit });
  const packages = new RepositoryPackagesService({
    db: ctx.db,
    audit: ctx.audit,
    look: settings,
    rated: () => built!.list.rated(),
    checkPackages: () => {
      ctx.vulnWorker.requestSweepAfterIngest();
      ctx.maliciousWorker.requestSweepAfterIngest();
    },
    buildPackages: async () => ({ on: (await source().build.settings.get()).on, active: await source().build.settings.active() }),
    wake: (serverIds) => rounds.wake(serverIds),
    xrayOn: async () => (await ctx.settings.vulnScanners()).xray,
  });
  const rounds: LookRounds = new LookRounds({ db: ctx.db, audit: ctx.audit, servers, links, settings, packages, logger: ctx.logger });
  servers.setAfterConnection((serverId) => {
    rounds.connectionWorks(serverId).catch((err: unknown) => ctx.logger.warn({ err, serverId }, "could not note that a GitLab connection changed"));
  });
  built = { settings, rounds, servers, packages, list: new RepositoryListService({ db: ctx.db, servers, links, check, settings, rounds, packages, platform: ctx.settings }) };
  return built;
}

export function look(): RepositoryLookParts {
  if (!built) throw new Error("repository look services are not built yet");
  return built;
}
