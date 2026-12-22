import { sql } from "drizzle-orm";
import { SECRET_TEST_PATH_PATTERN, type SecretRules } from "@sbom/shared";

/** A file path for a GitLab address: each part encoded, slashes kept. */
function filePath(file: string): string {
  return file.split("/").map(encodeURIComponent).join("/");
}

export function lineUrl(webUrl: string, ref: string, file: string, start: number, end: number): string {
  return `${webUrl}/-/blob/${encodeURIComponent(ref)}/${filePath(file)}#L${start}${end > start ? `-${end}` : ""}`;
}

/**
 * Why the rules hide a finding (alias f): a rule turned off, a skipped path, or a test folder;
 * NULL when shown. Patterns are matched by PostgreSQL, case-insensitive.
 */
export function hiddenCase(rules: SecretRules) {
  return sql`CASE
    WHEN f.rule_id IN (SELECT json_array_elements_text(${JSON.stringify(rules.disabledRules)}::json)) THEN 'rule'
    WHEN EXISTS (SELECT 1 FROM json_array_elements_text(${JSON.stringify(rules.skipPaths)}::json) p(v) WHERE f.file ~* p.v) THEN 'path'
    WHEN ${rules.skipTestFolders} AND f.file ~* ${SECRET_TEST_PATH_PATTERN} THEN 'test_folder'
    ELSE NULL END`;
}

export function formatMb(bytes: number): string {
  const mb = bytes / 1024 / 1024;
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${Math.round(mb).toLocaleString("en-US")} MB`;
}
