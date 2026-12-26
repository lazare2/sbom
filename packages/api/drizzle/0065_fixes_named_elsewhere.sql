CREATE TABLE "advisory_affected" (
	"id" text PRIMARY KEY NOT NULL,
	"cves" text[] DEFAULT '{}' NOT NULL,
	"published_at" timestamp with time zone,
	"withdrawn_at" timestamp with time zone,
	"affected" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"complete" boolean DEFAULT true NOT NULL,
	"osv_built_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "base_fix_state" text;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "base_fix_versions" text[];--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "text_fix_version" text;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "advisory_ids" text[];--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "fix_answer" text;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "fix_details" jsonb;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "fix_boundaries" text[];--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "fix_ranges" jsonb;--> statement-breakpoint
ALTER TABLE "fix_candidate_check" ADD COLUMN "rules" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
CREATE INDEX "advisory_affected_name_idx" ON "advisory_affected" USING btree (upper("id"));--> statement-breakpoint
CREATE INDEX "advisory_affected_cves_idx" ON "advisory_affected" USING gin ("cves");