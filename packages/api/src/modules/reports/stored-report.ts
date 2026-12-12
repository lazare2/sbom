/**
 * A stored report in today's field names.
 *
 * A report is kept as it was generated, and those up to 0.7.6 were written when a project in one
 * environment was called an application. Read through this, they open like any other; the stored
 * copy is not changed.
 */
export function currentFieldNames<T>(stored: T): T {
  return rename(stored) as T;
}

function rename(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(rename);
  if (value === null || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(value)) {
    const name = currentName(key);
    // Never over a field the report already has under the current name.
    out[name !== key && name in value ? key : name] = rename(child);
  }
  return out;
}

function currentName(key: string): string {
  return key
    .replace("applicationId", "instanceId")
    .replace("ApplicationId", "InstanceId")
    .replace("application", "project")
    .replace("Application", "Project");
}
