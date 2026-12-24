import type { AppContext } from "../../context.js";
import type { RepositoryLinksService } from "../repositories/links.service.js";
import type { RepositoryServersService } from "../repositories/repositories.service.js";
import { SourceAdminService } from "./admin.service.js";
import { SourceReader } from "./reader.service.js";
import { SourceSettings } from "./settings.js";
import { SourceService } from "./source.service.js";

/**
 * Source packages: what a project's lock file lists, read from GitLab and added to its builds.
 * Part of the repositories module, which builds it and runs its job.
 */
export interface Source {
  service: SourceService;
  admin: SourceAdminService;
  settings: SourceSettings;
}

let built: Source | null = null;

export function buildSource(ctx: AppContext, servers: RepositoryServersService, links: RepositoryLinksService): Source {
  const settings = new SourceSettings({ db: ctx.db, audit: ctx.audit });
  const reader = new SourceReader({ db: ctx.db, blobStore: ctx.blobStore, connection: (id) => servers.connection(id) });
  const service = new SourceService({
    db: ctx.db,
    audit: ctx.audit,
    servers,
    links,
    reader,
    settings,
    checkPackages: () => {
      ctx.vulnWorker.requestSweepAfterIngest();
      ctx.maliciousWorker.requestSweepAfterIngest();
    },
    logger: ctx.logger,
  });
  links.setAfterChange((projectId) => {
    service.linksChanged(projectId).catch((err: unknown) => ctx.logger.warn({ err, projectId }, "could not look at a project's source again"));
  });
  built = { service, settings, admin: new SourceAdminService({ db: ctx.db, servers, links, reader, settings }) };
  return built;
}

/** After an upload was answered. Does nothing in a server without the repositories module. */
export function readSourceOf(scanId: string): void {
  built?.service.afterUpload(scanId);
}

export function source(): Source {
  if (!built) throw new Error("source services are not built yet");
  return built;
}
