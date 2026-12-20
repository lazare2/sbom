-- Programs compiled into images (0.11.0). Data only: no table or column changes, nothing removed.
-- 1. PHP under the names Syft gives it in the official images is a runtime (runtime image side,
--    Inventory runtimes, "Runs on"), like node and python already are.
UPDATE "component"
SET "kind" = 'runtime'
WHERE "kind" = 'library'
  AND lower("name") IN ('php-cli', 'php-fpm', 'libphp')
  AND (lower("ecosystem") IN ('generic', 'binary') OR lower(coalesce("purl", '')) LIKE 'pkg:generic/%');
--> statement-breakpoint
-- 2. Builds that hold such a program list PHP among their runtimes, as new uploads will.
UPDATE "scan" s
SET "runtimes" = (
  SELECT jsonb_agg(r ORDER BY r->>'name')
  FROM jsonb_array_elements(coalesce(s."runtimes", '[]'::jsonb) || jsonb_build_array(jsonb_build_object('name', 'php', 'version', p.version))) r
)
FROM (
  SELECT DISTINCT ON (sc."scan_id") sc."scan_id", c."version"
  FROM "scan_component" sc
  JOIN "component" c ON c."id" = sc."component_id"
  WHERE c."kind" = 'runtime' AND lower(c."name") IN ('php-cli', 'php-fpm', 'libphp')
  ORDER BY sc."scan_id", c."version" DESC NULLS LAST
) p
WHERE s."id" = p."scan_id"
  AND NOT coalesce(s."runtimes", '[]'::jsonb) @> '[{"name":"php"}]'::jsonb;
--> statement-breakpoint
-- 3. Check programs found as files once more: Grype now gets their CPE and Xray knows more of
--    their names. Only these packages are queued again, not the whole estate.
UPDATE "component"
SET "vuln_scanned_at" = NULL
WHERE lower("ecosystem") IN ('generic', 'binary') OR lower(coalesce("purl", '')) LIKE 'pkg:generic/%';
