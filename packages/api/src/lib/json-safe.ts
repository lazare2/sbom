/**
 * A copy of a value that PostgreSQL can store as jsonb.
 *
 * jsonb refuses the null character (U+0000) anywhere in a string, and the whole write fails with
 * "unsupported Unicode escape sequence". Text from outside sometimes carries one: Active Directory
 * ends its error messages with it ("0000202B: RefErr: ... Code: 0xa" followed by U+0000). Saving
 * a connection test that quoted such a message failed, and the administrator saw a server error
 * instead of the directory's answer. The character means nothing to a reader, so it is dropped.
 */
export function jsonSafe<T>(value: T): T {
  if (typeof value === "string") return value.replace(/\u0000/g, "") as T;
  if (Array.isArray(value)) return value.map((v) => jsonSafe(v)) as T;
  if (value !== null && typeof value === "object" && !(value instanceof Date)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = jsonSafe(v);
    return out as T;
  }
  return value;
}
