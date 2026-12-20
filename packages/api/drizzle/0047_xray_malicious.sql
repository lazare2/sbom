-- Xray as a second source of malicious-package reports: the issue cache, and which source each report and finding came from (existing rows are OpenSSF's). Only additions.
CREATE TABLE "xray_issue" (
	"id" text PRIMARY KEY NOT NULL,
	"malicious" boolean DEFAULT false NOT NULL,
	"status" text DEFAULT 'ok' NOT NULL,
	"issue_kind" integer,
	"summary" text,
	"description" text,
	"severity" text,
	"package_type" text,
	"package_names" text[] DEFAULT '{}' NOT NULL,
	"vulnerable_versions" text[] DEFAULT '{}' NOT NULL,
	"references" text[] DEFAULT '{}' NOT NULL,
	"source_ids" text[] DEFAULT '{}' NOT NULL,
	"created_at" timestamp with time zone,
	"modified_at" timestamp with time zone,
	"fetched_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "component_malicious" ADD COLUMN "source" text DEFAULT 'ossf' NOT NULL;--> statement-breakpoint
ALTER TABLE "malicious_package" ADD COLUMN "origin" text DEFAULT 'ossf' NOT NULL;--> statement-breakpoint
CREATE INDEX "xray_issue_fetched_idx" ON "xray_issue" USING btree ("fetched_at");--> statement-breakpoint
CREATE INDEX "xray_issue_malicious_idx" ON "xray_issue" USING btree ("id") WHERE malicious;