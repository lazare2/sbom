-- Source packages: what a project's lock file lists, read from GitLab and added to its builds.
--
-- Only adds: new tables, and columns that are empty or have a fixed default, so no stored row is
-- rewritten. Builds from before have no row in scan_source, which means "not checked"; every package they
-- have was seen in the image.
CREATE TABLE "scan_source" (
	"scan_id" uuid PRIMARY KEY NOT NULL,
	"state" text NOT NULL,
	"reason" text,
	"detail" text,
	"server_id" uuid,
	"repo_id" bigint,
	"repo_path" text,
	"candidates" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"lock_files" text[] DEFAULT '{}' NOT NULL,
	"method" text,
	"package_count" integer,
	"source_only_count" integer,
	"may_include_dev" boolean DEFAULT false NOT NULL,
	"left_out" jsonb,
	"incomplete" boolean DEFAULT false NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"next_attempt_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "source_choice" (
	"project_id" uuid NOT NULL,
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"paths" text[] NOT NULL,
	"image_only" boolean DEFAULT false NOT NULL,
	"chosen_by_user_id" uuid,
	"chosen_by_email" text,
	"chosen_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "source_choice_pkey" PRIMARY KEY("project_id","server_id","repo_id")
);
--> statement-breakpoint
CREATE TABLE "source_lock_file" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"commit_sha" text NOT NULL,
	"path" text NOT NULL,
	"reader" integer NOT NULL,
	"kind" text NOT NULL,
	"blob_key" text NOT NULL,
	"package_count" integer NOT NULL,
	"may_include_dev" boolean NOT NULL,
	"left_out" jsonb NOT NULL,
	"read_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "source_lock_file_pkey" PRIMARY KEY("server_id","repo_id","commit_sha","path")
);
--> statement-breakpoint
CREATE TABLE "source_project" (
	"project_id" uuid PRIMARY KEY NOT NULL,
	"added_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "scan" ADD COLUMN "image_digest" text;--> statement-breakpoint
ALTER TABLE "scan" ADD COLUMN "version_tag" text;--> statement-breakpoint
ALTER TABLE "scan" ADD COLUMN "build_url" text;--> statement-breakpoint
ALTER TABLE "scan_component" ADD COLUMN "in_image" boolean DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE "scan_component" ADD COLUMN "source_paths" text[];--> statement-breakpoint
ALTER TABLE "vuln_finding_span" ADD COLUMN "in_source" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "vuln_finding_span" ADD COLUMN "came_into_view" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "vuln_finding_span" ADD COLUMN "fixed_unseen_on" date;--> statement-breakpoint
ALTER TABLE "vuln_snapshot_day" ADD COLUMN "source_method" text;--> statement-breakpoint
ALTER TABLE "scan_source" ADD CONSTRAINT "scan_source_scan_id_scan_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scan"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_source" ADD CONSTRAINT "scan_source_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "source_choice" ADD CONSTRAINT "source_choice_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "source_choice" ADD CONSTRAINT "source_choice_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "source_choice" ADD CONSTRAINT "source_choice_chosen_by_user_id_user_id_fk" FOREIGN KEY ("chosen_by_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "source_lock_file" ADD CONSTRAINT "source_lock_file_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "source_project" ADD CONSTRAINT "source_project_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "scan_source_due_idx" ON "scan_source" USING btree ("next_attempt_at") WHERE "scan_source"."state" = 'checking';--> statement-breakpoint
CREATE INDEX "vuln_snapshot_day_source_idx" ON "vuln_snapshot_day" USING btree ("instance_id","snapshot_on") WHERE "vuln_snapshot_day"."source_method" IS NOT NULL;