-- 0.11.0: each scanner's own answer per package, so a new database re-runs only that scanner.
-- Adds two tables only; existing data is untouched. The first sweep after the upgrade fills them.
CREATE TABLE "component_scan_result" (
	"component_id" bigint NOT NULL,
	"scanner" text NOT NULL,
	"db_built_at" timestamp with time zone NOT NULL,
	"rules" text DEFAULT '' NOT NULL,
	"findings" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"checked_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "component_scan_result_pkey" PRIMARY KEY("component_id","scanner")
);
--> statement-breakpoint
CREATE TABLE "scanner_advisory_text" (
	"scanner" text NOT NULL,
	"vulnerability_id" text NOT NULL,
	"description" text,
	"summary" text,
	"urls" text[] DEFAULT '{}' NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "scanner_advisory_text_pkey" PRIMARY KEY("scanner","vulnerability_id")
);
--> statement-breakpoint
ALTER TABLE "component_scan_result" ADD CONSTRAINT "component_scan_result_component_id_component_id_fk" FOREIGN KEY ("component_id") REFERENCES "public"."component"("id") ON DELETE cascade ON UPDATE no action;