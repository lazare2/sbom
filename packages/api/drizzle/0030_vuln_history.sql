CREATE TABLE "vuln_finding_span" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"environment_id" uuid NOT NULL,
	"application_id" uuid NOT NULL,
	"vulnerability_id" text NOT NULL,
	"package_ecosystem" text NOT NULL,
	"package_name" text NOT NULL,
	"component_id" bigint,
	"package_version" text,
	"severity" text NOT NULL,
	"known_exploited" boolean DEFAULT false NOT NULL,
	"opened_on" date NOT NULL,
	"closed_on" date,
	"closed_reason" text,
	"backfilled" boolean DEFAULT false NOT NULL
);
--> statement-breakpoint
CREATE TABLE "vuln_snapshot_day" (
	"snapshot_on" date NOT NULL,
	"environment_id" uuid NOT NULL,
	"application_id" uuid NOT NULL,
	"application_name" text NOT NULL,
	"status" text NOT NULL,
	"scan_id" uuid,
	"last_scan_at" timestamp with time zone,
	"critical" integer DEFAULT 0 NOT NULL,
	"high" integer DEFAULT 0 NOT NULL,
	"medium" integer DEFAULT 0 NOT NULL,
	"low" integer DEFAULT 0 NOT NULL,
	"negligible" integer DEFAULT 0 NOT NULL,
	"unknown" integer DEFAULT 0 NOT NULL,
	"known_exploited" integer DEFAULT 0 NOT NULL,
	"db_built_at" timestamp with time zone,
	"backfilled" boolean DEFAULT false NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "vuln_snapshot_day_pkey" PRIMARY KEY("snapshot_on","application_id")
);
--> statement-breakpoint
ALTER TABLE "vuln_finding_span" ADD CONSTRAINT "vuln_finding_span_environment_id_environment_id_fk" FOREIGN KEY ("environment_id") REFERENCES "public"."environment"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "vuln_snapshot_day" ADD CONSTRAINT "vuln_snapshot_day_environment_id_environment_id_fk" FOREIGN KEY ("environment_id") REFERENCES "public"."environment"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "vuln_finding_span_open_uq" ON "vuln_finding_span" USING btree ("application_id","vulnerability_id","package_ecosystem","package_name") WHERE "vuln_finding_span"."closed_on" is null;--> statement-breakpoint
CREATE INDEX "vuln_finding_span_opened_idx" ON "vuln_finding_span" USING btree ("environment_id","opened_on");--> statement-breakpoint
CREATE INDEX "vuln_finding_span_closed_idx" ON "vuln_finding_span" USING btree ("environment_id","closed_on");--> statement-breakpoint
CREATE INDEX "vuln_finding_span_app_idx" ON "vuln_finding_span" USING btree ("application_id");--> statement-breakpoint
CREATE INDEX "vuln_snapshot_day_env_idx" ON "vuln_snapshot_day" USING btree ("environment_id","snapshot_on");