-- 0.12.0: secret hints show the first and last four characters of a long secret (two of a
-- medium one). The secret is never stored, so old hints can only be redone by reading the code
-- again: every repository forgets where its scans stopped and is queued for one full scan (its
-- whole history and current files, on every branch it is scanned on). Findings, decisions and
-- branches are kept; the scan updates each finding's hint as it meets it again. Scheduled scans
-- keep to the time window, if one is set.
UPDATE "secret_repository_branch" SET "last_commit" = NULL, "last_commit_at" = NULL;--> statement-breakpoint
UPDATE "secret_repository" SET "last_commit" = NULL, "last_commit_at" = NULL;--> statement-breakpoint
INSERT INTO "secret_scan_run" ("repository_id", "trigger")
SELECT sr."id", 'scheduled' FROM "secret_repository" sr
 WHERE sr."in_scope"
   AND NOT EXISTS (SELECT 1 FROM "secret_scan_run" r WHERE r."repository_id" = sr."id" AND r."status" IN ('waiting', 'running'));
