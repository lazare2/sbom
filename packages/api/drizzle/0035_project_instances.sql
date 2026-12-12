-- Names only: what was called an application is one project in one environment. No row changes.
ALTER TABLE "application" RENAME TO "project_instance";--> statement-breakpoint
ALTER TABLE "application_alias" RENAME TO "project_alias";--> statement-breakpoint
ALTER TABLE "application_group" RENAME TO "project_group";--> statement-breakpoint
ALTER TABLE "application_group_member" RENAME TO "project_group_member";--> statement-breakpoint
ALTER INDEX "application_name_lower_uniq" RENAME TO "project_instance_name_lower_uniq";--> statement-breakpoint
ALTER INDEX "application_project_env_uniq" RENAME TO "project_instance_project_env_uniq";--> statement-breakpoint
ALTER INDEX "application_environment_idx" RENAME TO "project_instance_environment_idx";--> statement-breakpoint
ALTER INDEX "application_status_idx" RENAME TO "project_instance_status_idx";--> statement-breakpoint
ALTER INDEX "application_last_scan_at_idx" RENAME TO "project_instance_last_scan_at_idx";--> statement-breakpoint
ALTER INDEX "application_attributes_gin" RENAME TO "project_instance_attributes_gin";--> statement-breakpoint
ALTER TABLE "project_alias" RENAME COLUMN "application_id" TO "instance_id";--> statement-breakpoint
ALTER INDEX "application_alias_name_lower_uniq" RENAME TO "project_alias_name_lower_uniq";--> statement-breakpoint
ALTER INDEX "application_alias_app_idx" RENAME TO "project_alias_instance_idx";--> statement-breakpoint
ALTER INDEX "application_group_name_lower_uniq" RENAME TO "project_group_name_lower_uniq";--> statement-breakpoint
ALTER INDEX "application_group_member_project_idx" RENAME TO "project_group_member_project_idx";--> statement-breakpoint
ALTER TABLE "malicious_alert_sent" RENAME COLUMN "application_id" TO "instance_id";--> statement-breakpoint
ALTER TABLE "scan" RENAME COLUMN "application_id" TO "instance_id";--> statement-breakpoint
ALTER INDEX "scan_application_created_idx" RENAME TO "scan_instance_created_idx";--> statement-breakpoint
ALTER INDEX "scan_application_sha_idx" RENAME TO "scan_instance_sha_idx";--> statement-breakpoint
ALTER TABLE "scan_component" RENAME COLUMN "application_id" TO "instance_id";--> statement-breakpoint
ALTER INDEX "scan_component_application_idx" RENAME TO "scan_component_instance_idx";--> statement-breakpoint
ALTER TABLE "scan_vuln_summary" RENAME COLUMN "application_id" TO "instance_id";--> statement-breakpoint
ALTER INDEX "scan_vuln_summary_application_idx" RENAME TO "scan_vuln_summary_instance_idx";--> statement-breakpoint
ALTER TABLE "user" RENAME COLUMN "application_access_restricted" TO "project_access_restricted";--> statement-breakpoint
ALTER TABLE "vuln_finding_span" RENAME COLUMN "application_id" TO "instance_id";--> statement-breakpoint
ALTER TABLE "vuln_snapshot_day" RENAME COLUMN "application_id" TO "instance_id";--> statement-breakpoint
ALTER TABLE "vuln_snapshot_day" RENAME COLUMN "application_name" TO "project_name";--> statement-breakpoint
ALTER TABLE "project_instance" RENAME CONSTRAINT "application_pkey" TO "project_instance_pkey";--> statement-breakpoint
ALTER TABLE "project_instance" RENAME CONSTRAINT "application_environment_id_environment_id_fk" TO "project_instance_environment_id_environment_id_fk";--> statement-breakpoint
ALTER TABLE "project_instance" RENAME CONSTRAINT "application_project_id_project_id_fk" TO "project_instance_project_id_project_id_fk";--> statement-breakpoint
ALTER TABLE "project_instance" RENAME CONSTRAINT "application_latest_scan_id_scan_id_fk" TO "project_instance_latest_scan_id_scan_id_fk";--> statement-breakpoint
ALTER TABLE "project_instance" RENAME CONSTRAINT "application_created_by_user_id_user_id_fk" TO "project_instance_created_by_user_id_user_id_fk";--> statement-breakpoint
ALTER TABLE "project_alias" RENAME CONSTRAINT "application_alias_pkey" TO "project_alias_pkey";--> statement-breakpoint
ALTER TABLE "project_alias" RENAME CONSTRAINT "application_alias_environment_id_environment_id_fk" TO "project_alias_environment_id_environment_id_fk";--> statement-breakpoint
ALTER TABLE "project_alias" RENAME CONSTRAINT "application_alias_application_id_application_id_fk" TO "project_alias_instance_id_project_instance_id_fk";--> statement-breakpoint
ALTER TABLE "project_alias" RENAME CONSTRAINT "application_alias_created_by_user_id_user_id_fk" TO "project_alias_created_by_user_id_user_id_fk";--> statement-breakpoint
ALTER TABLE "project_group" RENAME CONSTRAINT "application_group_pkey" TO "project_group_pkey";--> statement-breakpoint
ALTER TABLE "project_group_member" RENAME CONSTRAINT "application_group_member_group_id_application_group_id_fk" TO "project_group_member_group_id_project_group_id_fk";--> statement-breakpoint
ALTER TABLE "project_group_member" RENAME CONSTRAINT "application_group_member_project_id_project_id_fk" TO "project_group_member_project_id_project_id_fk";--> statement-breakpoint
ALTER TABLE "project_group_member" RENAME CONSTRAINT "application_group_member_pkey" TO "project_group_member_pkey";--> statement-breakpoint
ALTER TABLE "malicious_alert_sent" RENAME CONSTRAINT "malicious_alert_sent_application_id_application_id_fk" TO "malicious_alert_sent_instance_id_project_instance_id_fk";--> statement-breakpoint
ALTER TABLE "scan" RENAME CONSTRAINT "scan_application_id_application_id_fk" TO "scan_instance_id_project_instance_id_fk";--> statement-breakpoint
ALTER TABLE "scan_component" RENAME CONSTRAINT "scan_component_application_id_application_id_fk" TO "scan_component_instance_id_project_instance_id_fk";--> statement-breakpoint
ALTER TABLE "scan_vuln_summary" RENAME CONSTRAINT "scan_vuln_summary_application_id_application_id_fk" TO "scan_vuln_summary_instance_id_project_instance_id_fk";--> statement-breakpoint
ALTER TABLE "squad_group" RENAME CONSTRAINT "squad_group_group_id_application_group_id_fk" TO "squad_group_group_id_project_group_id_fk";--> statement-breakpoint
ALTER TABLE "user_group" RENAME CONSTRAINT "user_group_group_id_application_group_id_fk" TO "user_group_group_id_project_group_id_fk";
