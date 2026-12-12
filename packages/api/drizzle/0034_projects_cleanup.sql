ALTER TABLE "squad_application" DISABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "tribe_application" DISABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "user_application" DISABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "user_environment" DISABLE ROW LEVEL SECURITY;--> statement-breakpoint
DROP TABLE "squad_application" CASCADE;--> statement-breakpoint
DROP TABLE "tribe_application" CASCADE;--> statement-breakpoint
DROP TABLE "user_application" CASCADE;--> statement-breakpoint
DROP TABLE "user_environment" CASCADE;--> statement-breakpoint
ALTER TABLE "application_group" DROP CONSTRAINT "application_group_environment_id_environment_id_fk";
--> statement-breakpoint
ALTER TABLE "application_group_member" DROP CONSTRAINT "application_group_member_application_id_application_id_fk";
--> statement-breakpoint
ALTER TABLE "malicious_acknowledgement" DROP CONSTRAINT "malicious_acknowledgement_application_id_application_id_fk";
--> statement-breakpoint
ALTER TABLE "project_visit" DROP CONSTRAINT "project_visit_application_id_application_id_fk";
--> statement-breakpoint
ALTER TABLE "vulnerability_suppression" DROP CONSTRAINT "vulnerability_suppression_environment_id_environment_id_fk";
--> statement-breakpoint
ALTER TABLE "vulnerability_suppression" DROP CONSTRAINT "vulnerability_suppression_application_id_application_id_fk";
--> statement-breakpoint
DROP INDEX "application_group_environment_idx";--> statement-breakpoint
DROP INDEX "application_group_member_application_idx";--> statement-breakpoint
DROP INDEX "malicious_ack_app_uniq";--> statement-breakpoint
DROP INDEX "malicious_ack_application_idx";--> statement-breakpoint
DROP INDEX "vulnerability_suppression_env_idx";--> statement-breakpoint
DROP INDEX "vulnerability_suppression_application_idx";--> statement-breakpoint
DROP INDEX "application_group_name_lower_uniq";--> statement-breakpoint
DROP INDEX "malicious_ack_global_uniq";--> statement-breakpoint
ALTER TABLE "application" ALTER COLUMN "project_id" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "application_group_member" ALTER COLUMN "project_id" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "project_visit" ALTER COLUMN "project_id" SET NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "application_project_env_uniq" ON "application" USING btree ("project_id","environment_id");--> statement-breakpoint
CREATE INDEX "application_group_member_project_idx" ON "application_group_member" USING btree ("project_id");--> statement-breakpoint
CREATE UNIQUE INDEX "malicious_ack_project_uniq" ON "malicious_acknowledgement" USING btree ("malicious_package_id","project_id") WHERE project_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX "malicious_ack_project_idx" ON "malicious_acknowledgement" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX "vulnerability_suppression_project_idx" ON "vulnerability_suppression" USING btree ("project_id");--> statement-breakpoint
CREATE UNIQUE INDEX "application_group_name_lower_uniq" ON "application_group" USING btree (lower("name"));--> statement-breakpoint
CREATE UNIQUE INDEX "malicious_ack_global_uniq" ON "malicious_acknowledgement" USING btree ("malicious_package_id") WHERE project_id IS NULL;--> statement-breakpoint
ALTER TABLE "application_group_member" DROP CONSTRAINT "application_group_member_pkey";
--> statement-breakpoint
ALTER TABLE "project_visit" DROP CONSTRAINT "project_visit_pkey";
--> statement-breakpoint
ALTER TABLE "application_group" DROP COLUMN "environment_id";--> statement-breakpoint
ALTER TABLE "application_group_member" DROP COLUMN "application_id";--> statement-breakpoint
ALTER TABLE "malicious_acknowledgement" DROP COLUMN "application_id";--> statement-breakpoint
ALTER TABLE "project_visit" DROP COLUMN "application_id";--> statement-breakpoint
ALTER TABLE "vulnerability_suppression" DROP COLUMN "environment_id";--> statement-breakpoint
ALTER TABLE "vulnerability_suppression" DROP COLUMN "application_id";--> statement-breakpoint
ALTER TABLE "application_group_member" ADD CONSTRAINT "application_group_member_pkey" PRIMARY KEY("group_id","project_id");--> statement-breakpoint
ALTER TABLE "project_visit" ADD CONSTRAINT "project_visit_pkey" PRIMARY KEY("user_id","project_id");