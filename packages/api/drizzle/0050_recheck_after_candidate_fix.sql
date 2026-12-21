-- 0.11.1: 0.11.0 checked recommended upgrade versions with ids that only meant something inside
-- that check, and read and wrote stored scanner answers by them: a candidate version could take
-- the answer of an unrelated stored package with the same number, and overwrite it. Fixed in the
-- code; this clears what it may have left. Only caches are deleted (stored scanner answers and
-- checked candidate versions); every finding stays on screen until the next sweep, which checks
-- every package again with every scanner and replaces them.
DELETE FROM "component_scan_result";--> statement-breakpoint
DELETE FROM "fix_candidate_check";--> statement-breakpoint
UPDATE "component" SET "vuln_db_built_at" = NULL WHERE "vuln_db_built_at" IS NOT NULL;
