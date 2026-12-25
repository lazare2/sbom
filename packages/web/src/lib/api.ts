import type { ApiErrorBody } from "@sbom/shared";

/**
 * Typed fetch wrapper for the API.
 *
 * Requests go to a relative `/api/v1` path, never an absolute origin: the Vite
 * dev server proxies it and nginx serves it in production, so the app is
 * same-origin in both and the session cookie needs no CORS special-casing.
 */
const BASE = "/api/v1";

/*
 * The estate every request is about.
 *
 * Held in a module variable rather than threaded through each call, because the alternative
 * is adding an argument to roughly ninety call sites and relying on nobody ever forgetting
 * one. A request that goes out without it is refused by the API (there is no default
 * environment). Setting it in one place means it cannot be omitted.
 *
 * Endpoints that are not estate-scoped -- the session, user administration, the
 * vulnerability database -- ignore the parameter, so sending it everywhere costs nothing and
 * removes the need for a list of which paths need it and which do not. Such a list would be
 * wrong the first time somebody adds a scoped endpoint without updating it.
 */
let currentEnvironmentId: string | null = null;

/** The environment selected at the top. Set before any page renders. */
export function currentEnvironment(): string {
  if (currentEnvironmentId === null) throw new Error("no environment selected yet");
  return currentEnvironmentId;
}

export function setRequestEnvironment(id: string | null): void {
  currentEnvironmentId = id;
}

/**
 * A path that already names an environment, in itself or as a parameter, keeps it. Package search is the one caller that
 * does: it selects estates explicitly, and overwriting that with the header's selection
 * would silently narrow a deliberately cross-estate search back to one.
 */
export function withEnvironment(path: string): string {
  if (currentEnvironmentId === null) return path;
  if (/[?&]environments?=|\/environments\/[^/?]+(\/|\?|$)/.test(path)) return path;
  const separator = path.includes("?") ? "&" : "?";
  return `${path}${separator}environment=${encodeURIComponent(currentEnvironmentId)}`;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, body: ApiErrorBody | null, fallback: string) {
    super(body?.error?.message ?? fallback);
    this.name = "ApiError";
    this.status = status;
    this.code = body?.error?.code ?? "unknown";
    this.details = body?.error?.details;
  }

  /** Field-level messages from a 400, keyed by field path. */
  get fieldErrors(): Record<string, string[]> {
    if (this.details && typeof this.details === "object" && !Array.isArray(this.details)) {
      // Some errors carry other details (a time, progress): those are no field messages.
      return Object.fromEntries(
        Object.entries(this.details).filter((e): e is [string, string[]] => Array.isArray(e[1])),
      );
    }
    return {};
  }
}

/*
  The platform has no database for the moment: it is down, or its data is being moved. Told to
  whoever listens (components/NoDatabase.tsx) from every answer, so no page has to know about it.
*/
const NO_DATABASE = new Set(["database_unavailable", "database_moving"]);
let noDatabase: ((error: ApiError) => void) | undefined;
export function onNoDatabase(listener: ((error: ApiError) => void) | undefined): void {
  noDatabase = listener;
}
function failed(status: number, body: ApiErrorBody | null): ApiError {
  const message = `Request failed with status ${status}`;
  if (status === 401) return new UnauthenticatedError(status, body, message);
  const error = new ApiError(status, body, message);
  if (NO_DATABASE.has(error.code)) noDatabase?.(error);
  return error;
}

/** Raised on a 401 so the auth layer can distinguish "logged out" from a real failure. */
export class UnauthenticatedError extends ApiError {}

interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
  /** Every list inside the rows whole, not cut for the screen (X-List-Detail: full). For exports. */
  fullLists?: boolean;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, signal, fullLists } = options;

  const response = await fetch(`${BASE}${withEnvironment(path)}`, {
    method,
    // Sends and accepts the session cookie.
    credentials: "same-origin",
    headers: {
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      ...(fullLists ? { "X-List-Detail": "full" } : {}),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(signal ? { signal } : {}),
  });

  if (response.status === 204) return undefined as T;

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    throw failed(response.status, (parsed as ApiErrorBody | null) ?? null);
  }

  return parsed as T;
}

/** Drops undefined/empty values so they don't appear as `?x=` in the URL. */
export function toQueryString(params: Record<string, unknown>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) {
      // Repeated key, matching the API's array query convention.
      for (const entry of value) {
        if (entry !== undefined && entry !== null && entry !== "") search.append(key, String(entry));
      }
    } else {
      search.set(key, String(value));
    }
  }
  const qs = search.toString();
  return qs ? `?${qs}` : "";
}

/**
 * POSTs `multipart/form-data`, for the manual SBOM upload.
 *
 * Deliberately does NOT set `Content-Type`: the browser has to write it itself so
 * it can append the generated boundary. Setting it by hand produces a body the
 * server cannot split, and the failure looks like a malformed SBOM rather than a
 * header mistake.
 *
 * Otherwise it reuses `request`'s error handling by going through the same status
 * and envelope logic, so an ApiError from an upload carries `code` and `details`
 * exactly like every other call - which the duplicate-SBOM 409 relies on.
 */
async function upload<T>(path: string, form: FormData): Promise<T> {
  const response = await fetch(`${BASE}${withEnvironment(path)}`, {
    method: "POST",
    credentials: "same-origin",
    body: form,
  });

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    throw failed(response.status, (parsed as ApiErrorBody | null) ?? null);
  }

  return parsed as T;
}

export const api = {
  get: <T>(path: string, signal?: AbortSignal) => request<T>(path, signal ? { signal } : {}),
  /** A GET whose lists come back whole, for an export. */
  getFull: <T>(path: string) => request<T>(path, { fullLists: true }),
  post: <T>(path: string, body?: unknown) => request<T>(path, { method: "POST", body }),
  patch: <T>(path: string, body?: unknown) => request<T>(path, { method: "PATCH", body }),
  put: <T>(path: string, body?: unknown) => request<T>(path, { method: "PUT", body }),
  delete: <T>(path: string) => request<T>(path, { method: "DELETE" }),
  /**
   * DELETE carrying a body, for a destruction that has to be confirmed.
   *
   * Separate from `delete` rather than an optional argument, so that the ordinary case
   * stays a one-word call and the exception is visible at the call site.
   */
  deleteWithBody: <T>(path: string, body: unknown) => request<T>(path, { method: "DELETE", body }),
  upload,
};
