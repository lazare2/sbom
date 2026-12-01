ALTER TABLE "application" ADD COLUMN "created_by_user_id" uuid;--> statement-breakpoint
ALTER TABLE "application" ADD COLUMN "created_by_label" text;--> statement-breakpoint
ALTER TABLE "application" ADD CONSTRAINT "application_created_by_user_id_user_id_fk" FOREIGN KEY ("created_by_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
-- Backfill: admin-created applications are in the audit trail; take the creator from there.
UPDATE "application" a SET "created_by_user_id" = l."actor_user_id", "created_by_label" = l."actor_email"
FROM "audit_log" l
WHERE l."action" = 'application.create' AND l."target_type" = 'application' AND l."target_id" = a."id"::text
  AND a."created_by_label" IS NULL;--> statement-breakpoint
-- Backfill: an application whose first scan came from CI was created by that scan.
UPDATE "application" a SET "created_by_label" = CASE WHEN s."ingest_token_name" IS NOT NULL THEN 'CI scan (' || s."ingest_token_name" || ')' ELSE 'CI scan' END
FROM (SELECT DISTINCT ON ("application_id") "application_id", "source", "ingest_token_name" FROM "scan" ORDER BY "application_id", "created_at") s
WHERE s."application_id" = a."id" AND s."source" = 'ci' AND a."created_by_label" IS NULL;
