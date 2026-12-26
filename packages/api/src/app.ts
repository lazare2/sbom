import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import multipart from "@fastify/multipart";
import rateLimit from "@fastify/rate-limit";
import Fastify, { type FastifyInstance } from "fastify";
import { getConfig, type Config } from "./config.js";
import type { BuildContextOverrides } from "./context.js";
import { sha256Hex } from "./lib/crypto.js";
import { LIST_DETAIL_HEADER, runWithListDetail } from "./lib/list-detail.js";
import { adminRoutes } from "./modules/admin/admin.routes.js";
import { projectInstanceRoutes } from "./modules/projects/project-instances.routes.js";
import { attributeRoutes } from "./modules/attributes/attributes.routes.js";
import { authRoutes } from "./modules/auth/auth.routes.js";
import { componentRoutes } from "./modules/components/components.routes.js";
import {
  environmentRoutes,
  environmentAdminRoutes,
} from "./modules/environments/environment.routes.js";
import { exportRoutes } from "./modules/exports/export.routes.js";
import { projectRoutes } from "./modules/projects/projects.routes.js";
import { databaseAdminRoutes } from "./modules/database/database.routes.js";
import { dashboardRoutes } from "./modules/dashboard/dashboard.routes.js";
import { healthRoutes } from "./modules/health/health.routes.js";
import { ingestionRoutes } from "./modules/ingestion/ingestion.routes.js";
import { RouteCollector } from "./modules/openapi/route-collector.js";
import { ROUTE_CATALOG, type RouteMeta } from "./modules/openapi/route-catalog.js";
import { addProjectIds } from "./modules/projects/project-address.js";
import { PLATFORM_MODULES } from "./modules/platform/index.js";
import { moduleAdminRoutes, moduleRoutes } from "./modules/platform/module.routes.js";
import { openapiRoutes } from "./modules/openapi/openapi.routes.js";
import { manualUploadRoutes } from "./modules/ingestion/manual-upload.routes.js";
import { ModuleDisabledError } from "./modules/platform/module-disabled.js";
import { scanRoutes } from "./modules/scans/scans.routes.js";
import { authPlugin } from "./plugins/auth.plugin.js";
import { contextPlugin } from "./plugins/context.plugin.js";
import { errorHandlerPlugin } from "./plugins/error-handler.plugin.js";

export interface BuildAppOptions extends BuildContextOverrides {
  config?: Config;
}

/**
 * Builds the Fastify instance without starting it, so tests can drive it through
 * `app.inject()` and the server bootstrap can own listening and shutdown.
 */
export async function buildApp(options: BuildAppOptions = {}): Promise<FastifyInstance> {
  const config = options.config ?? getConfig();

  const app = Fastify({
    logger: {
      level: config.LOG_LEVEL,
      // Never log a credential, a session cookie, or a reset link.
      redact: {
        paths: [
          "req.headers.authorization",
          "req.headers.cookie",
          "res.headers['set-cookie']",
          "body.password",
          "body.newPassword",
          "body.currentPassword",
          "body.token",
        ],
        censor: "[redacted]",
      },
      ...(config.isProduction ? {} : { transport: undefined }),
    },
    // Sits behind nginx in the compose deployment, so trust the proxy's
    // X-Forwarded-* headers - otherwise every client IP logs as the proxy's and
    // rate limiting buckets the whole organization together.
    trustProxy: true,
    // Ingest SBOMs are large; the multipart plugin enforces the real limit per
    // file, this is the JSON-body ceiling for the rest of the API.
    bodyLimit: 1024 * 1024,
  });

  /*
    Collects the route table as it is built, so the OpenAPI document is generated from what
    the server actually registered rather than from a list somebody maintains alongside it.

    Registered before anything else so it sees every route, including the ones added inside
    nested scopes.
  */
  const routeCollector = new RouteCollector();
  app.addHook("onRoute", (route) => {
    routeCollector.add({ method: route.method, url: route.url });
  });
  // Decorated so the OpenAPI routes can read the table they are describing, and so a test can
  // assert that every route in it is documented.
  app.decorate("routeTable", routeCollector);

  /*
    The API documentation: the central catalog plus what each module documents for its own
    addresses. Merged once here, so the document and its coverage test read the same thing.
  */
  const modules = options.modules ?? PLATFORM_MODULES;
  const routeCatalog: Record<string, RouteMeta> = { ...ROUTE_CATALOG };
  for (const module of modules) {
    for (const [key, meta] of Object.entries(module.routeDocs ?? {})) {
      if (key in routeCatalog) throw new Error(`module "${module.id}" documents ${key} twice`);
      routeCatalog[key] = meta;
    }
  }
  app.decorate("routeCatalog", routeCatalog);

  // Every answer that names an instance also names its project and environment.
  app.addHook("preSerialization", async (request, _reply, payload) => {
    try {
      await addProjectIds(app.ctx.db, payload);
    } catch (err) {
      // The answer is complete without them, and a write behind it has already happened.
      request.log.warn({ err }, "could not add project ids to a response");
    }
    return payload;
  });

  // A request the caller gave up on never logs "request completed", and without a line of its own
  // it reads as one the server is stuck on.
  app.addHook("onRequestAbort", async (request) => {
    request.log.info("request cancelled by the caller");
  });

  // --- security & parsing ---------------------------------------------------
  await app.register(helmet, {
    // The API serves JSON only - the SPA is served by nginx (or Vite in dev),
    // which owns its own CSP. Enabling one here would only apply to error pages.
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: "same-site" },
  });

  await app.register(cors, {
    // In the compose deployment the SPA is same-origin behind nginx and CORS is
    // unused. In development the Vite dev server is on another port, so the
    // public URL has to be allowed explicitly - with credentials, since auth is
    // a cookie.
    origin: [config.PUBLIC_URL, ...config.CORS_ORIGINS],
    credentials: true,
    methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
  });

  await app.register(cookie, {
    secret: config.SESSION_SECRET,
    parseOptions: { path: "/" },
  });

  await app.register(multipart, {
    limits: {
      fileSize: config.INGEST_MAX_SBOM_BYTES,
      files: 1,
      // app_name, commit_sha, build_number, pipeline_id, image_ref, branch, plus
      // room for CI templates that add fields we don't read yet.
      fields: 20,
      fieldSize: 8192,
    },
  });

  await app.register(rateLimit, {
    global: true,
    max: 300,
    timeWindow: "1 minute",
    // Health checks and the ingest endpoint set their own limits.
    allowList: () => false,
  });

  /*
    Lists inside a response are cut for the screen ("and 30 more"); an export asks for them
    whole with X-List-Detail: full. Run as the request's async context, the way
    @fastify/request-context does, so every service the handler calls sees it.
  */
  app.addHook("onRequest", (request, _reply, done) => {
    runWithListDetail(request.headers[LIST_DETAIL_HEADER] === "full", done);
  });

  // --- project wiring --------------------------------------------------
  await app.register(errorHandlerPlugin);
  await app.register(contextPlugin, {
    ...(options.db ? { db: options.db } : {}),
    ...(options.blobStore ? { blobStore: options.blobStore } : {}),
    ...(options.scanner ? { scanner: options.scanner } : {}),
    ...(options.cveLimits ? { cveLimits: options.cveLimits } : {}),
    modules,
    config,
  });
  await app.register(authPlugin);

  // --- routes ---------------------------------------------------------------
  await app.register(healthRoutes);

  await app.register(
    async (api) => {
      /*
        The OpenAPI document and the reference page. Registered first and deliberately public:
        the document describes the API's shape, not its contents, and keeping it behind a
        session would make it unreadable to exactly the tooling that consumes it.
      */
      await api.register(openapiRoutes, { prefix: "" });

      await api.register(authRoutes, { prefix: "/auth" });

      // Read APIs. Each of these applies `requireAuth` to its own scope, so a
      // session is required; the ingest scope below is deliberately separate so
      // its bearer-token auth and these session guards can never cross over.
      await api.register(projectInstanceRoutes);
      // Manual SBOM upload. Session-authenticated like the reads above, but a
      // write, so it lives in its own scope rather than in
      // the read-only projects plugin.
      await api.register(manualUploadRoutes);
      /*
        The estates themselves. Readable by any signed-in user, because the header switcher
        loads it on every page and a read-only account that cannot see its own environments
        cannot navigate at all. It returns only what the caller was granted.
      */
      await api.register(environmentRoutes, { prefix: "/environments" });
      await api.register(projectRoutes, { prefix: "/projects" });
      await api.register(scanRoutes, { prefix: "/scans" });
      await api.register(componentRoutes, { prefix: "/components" });
      /*
        Its own prefix rather than a query parameter on the existing read routes. An export is
        a file with a filename and a media type, not another representation of a JSON list,
        and hanging it off the project's own address would mean one URL whose response was sometimes
        a page of a paginated list and sometimes a download.
      */
      await api.register(exportRoutes, { prefix: "/exports" });
      await api.register(attributeRoutes, { prefix: "/attribute-definitions" });
      await api.register(dashboardRoutes, { prefix: "/dashboard" });

      /*
        Which modules exist and which are on: read by the menu on every page, and switched on
        Administration -> Modules.
      */
      await api.register(moduleRoutes, { prefix: "/modules" });
      await api.register(moduleAdminRoutes, { prefix: "/admin/modules" });

      /*
        Each module's own addresses, from the module list rather than named here. Admin routes
        get `requireAdmin` from the frame, in a scope of their own, so a module cannot forget it.
      */
      for (const module of modules) {
        for (const routes of module.routes ?? []) {
          if (routes.access === "admin") {
            await api.register(
              async (scoped) => {
                scoped.addHook("preHandler", scoped.requireAdmin);
                await scoped.register(routes.plugin);
              },
              { prefix: routes.prefix },
            );
          } else if (routes.gated && module.toggle) {
            const toggle = module.toggle;
            await api.register(
              async (scoped) => {
                // Signed in first: a switched-off module is not something to tell a stranger.
                scoped.addHook("preHandler", scoped.requireAuth);
                scoped.addHook("preHandler", async () => {
                  if (!(await toggle.enabled(scoped.ctx))) throw new ModuleDisabledError(module.name);
                });
                await scoped.register(routes.plugin);
              },
              { prefix: routes.prefix },
            );
          } else {
            await api.register(routes.plugin, { prefix: routes.prefix });
          }
        }
      }

      // Write APIs. Guarded as a whole scope by `requireAdmin`, so a route
      // added to that file is protected whether or not its author thought about it.
      await api.register(adminRoutes, { prefix: "/admin" });
      await api.register(databaseAdminRoutes, { prefix: "/admin/database" });
      // `environmentAdminRoutes` applies `requireAdmin` in
      // its own scope rather than inheriting it from where it happens to be registered.
      await api.register(environmentAdminRoutes, { prefix: "/admin/environments" });

      await api.register(
        async (scoped) => {
          // The ingest endpoint authenticates with a shared CI bearer token, not
          // a user session, and is bucketed per token rather than per IP: CI
          // runners commonly share a NAT address, so IP buckets would make one
          // busy runner throttle everyone else's builds.
          scoped.addHook("onRoute", (route) => {
            route.config = {
              ...route.config,
              rateLimit: {
                ...(typeof route.config?.rateLimit === "object" ? route.config.rateLimit : {}),
                keyGenerator: (request) => {
                  const header = request.headers.authorization;
                  return header ? `ingest:${sha256Hex(header)}` : `ingest-anon:${request.ip}`;
                },
              },
            };
          });
          await scoped.register(ingestionRoutes);
        },
        { prefix: "" },
      );
    },
    { prefix: "/api/v1" },
  );

  return app;
}
