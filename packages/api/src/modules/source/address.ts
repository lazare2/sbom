/**
 * Addresses pipelines send: a repository in any of the ways git writes them, and a build's page.
 * They are kept without anything secret, and a repository is only looked for on a connected server.
 */

/** An http(s) address without user name, password, query and fragment. Null when it is not one. */
export function plainWebAddress(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const url = new URL(raw.trim());
    if ((url.protocol !== "https:" && url.protocol !== "http:") || !url.hostname) return null;
    url.username = url.password = url.search = url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

/**
 * A repository address as it is stored: without credentials, query and fragment. What cannot be
 * understood is kept as sent, minus everything that could be a password.
 */
export function plainRepositoryAddress(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const said = raw.trim();
  if (said === "") return null;
  if (/^https?:\/\//i.test(said)) {
    const web = plainWebAddress(said);
    // new URL adds a slash to a bare host only; a path stays as it was sent.
    if (web) return web;
  }
  const cut = said.split(/[?#]/)[0]!;
  const scheme = /^([a-z][a-z0-9+.-]*:\/\/)([^/]*)(.*)$/i.exec(cut);
  if (scheme) return `${scheme[1]}${scheme[2]!.replace(/^.*@/, "")}${scheme[3]}`;
  // git@host:group/name.git: the name before @ is the same for everybody. Anything longer may not be.
  return cut.replace(/^(?!git@)[^/]*@/i, "");
}

export interface RepositoryAddress {
  host: string;
  /** Without the leading slash and .git. */
  path: string;
}

/** https://host/group/name.git, ssh://git@host:22/group/name.git or git@host:group/name.git. */
export function repositoryAddress(raw: string | null | undefined): RepositoryAddress | null {
  if (!raw) return null;
  const said = raw.trim();
  let host: string;
  let path: string;
  const short = /^(?:[^@/\s]+@)?([^:/\s]+):(?!\/\/)(.+)$/.exec(said);
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(said)) {
    try {
      const url = new URL(said);
      host = url.hostname;
      path = decodeURIComponent(url.pathname);
    } catch {
      return null;
    }
  } else if (short) [host, path] = [short[1]!, short[2]!];
  else return null;
  path = path.split(/[?#]/)[0]!.replace(/\/-\/.*$/, "").replace(/^\/+|\/+$/g, "").replace(/\.git$/i, "");
  return host && path ? { host: host.toLowerCase(), path } : null;
}

/** The path as the server knows it, when the address is on that server; GitLab may live under a path of its own. */
export function pathOnServer(address: RepositoryAddress, serverUrl: string): string | null {
  const server = new URL(serverUrl);
  if (server.hostname.toLowerCase() !== address.host) return null;
  const base = server.pathname.replace(/^\/+|\/+$/g, "").toLowerCase();
  return base && address.path.toLowerCase().startsWith(`${base}/`) ? address.path.slice(base.length + 1) : address.path;
}

/** `sha256:` and 64 hexadecimal digits, in lower case. */
export function imageDigest(raw: string | null | undefined): string | null {
  const said = raw?.trim().toLowerCase() ?? "";
  return /^sha256:[0-9a-f]{64}$/.test(said) ? said : null;
}

/** A commit's full id. GitLab also answers for branch names and short ids, which may move or be ambiguous. */
export const isFullCommit = (sha: string): boolean => /^([0-9a-f]{40}|[0-9a-f]{64})$/i.test(sha);
