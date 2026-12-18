-- Secret scanning: repositories in scope, the scan queue, and findings (a hash and a masked hint, never the secret). Only additions.
CREATE TABLE "secret_finding" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"rule_id" text NOT NULL,
	"description" text DEFAULT '' NOT NULL,
	"file" text NOT NULL,
	"start_line" integer NOT NULL,
	"end_line" integer NOT NULL,
	"start_column" integer NOT NULL,
	"end_column" integer NOT NULL,
	"commit" text,
	"commit_message" text,
	"committed_at" timestamp with time zone,
	"author_name" text,
	"author_email" text,
	"committer_name" text,
	"committer_email" text,
	"secret_hash" text NOT NULL,
	"hint" text NOT NULL,
	"entropy" double precision,
	"in_current" boolean,
	"allowed_in_code" boolean DEFAULT false NOT NULL,
	"allowed_commit" text,
	"allowed_author_name" text,
	"allowed_at" timestamp with time zone,
	"allowed_message" text,
	"allowed_how" text,
	"hidden_by" text,
	"status" text DEFAULT 'open' NOT NULL,
	"status_reason" text,
	"status_by_user_id" uuid,
	"status_by_email" text,
	"status_at" timestamp with time zone,
	"status_everywhere" boolean DEFAULT false NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "secret_repository" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"web_url" text NOT NULL,
	"default_branch" text,
	"last_commit" text,
	"last_commit_at" timestamp with time zone,
	"last_scan_at" timestamp with time zone,
	"last_status" text,
	"last_error" text,
	"in_scope" boolean DEFAULT true NOT NULL,
	"ignore_files" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "secret_scan_run" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"trigger" text NOT NULL,
	"status" text DEFAULT 'waiting' NOT NULL,
	"requested_by_user_id" uuid,
	"queued_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone,
	"head_commit" text,
	"new_findings" integer,
	"error" text
);
--> statement-breakpoint
ALTER TABLE "secret_finding" ADD CONSTRAINT "secret_finding_repository_id_secret_repository_id_fk" FOREIGN KEY ("repository_id") REFERENCES "public"."secret_repository"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_finding" ADD CONSTRAINT "secret_finding_status_by_user_id_user_id_fk" FOREIGN KEY ("status_by_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_repository" ADD CONSTRAINT "secret_repository_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_scan_run" ADD CONSTRAINT "secret_scan_run_repository_id_secret_repository_id_fk" FOREIGN KEY ("repository_id") REFERENCES "public"."secret_repository"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_scan_run" ADD CONSTRAINT "secret_scan_run_requested_by_user_id_user_id_fk" FOREIGN KEY ("requested_by_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "secret_finding_uniq" ON "secret_finding" USING btree ("repository_id","rule_id","file","secret_hash");--> statement-breakpoint
CREATE INDEX "secret_finding_hash_idx" ON "secret_finding" USING btree ("secret_hash");--> statement-breakpoint
CREATE INDEX "secret_finding_status_idx" ON "secret_finding" USING btree ("status");--> statement-breakpoint
CREATE UNIQUE INDEX "secret_repository_uniq" ON "secret_repository" USING btree ("server_id","repo_id");--> statement-breakpoint
CREATE INDEX "secret_scan_run_repo_idx" ON "secret_scan_run" USING btree ("repository_id","queued_at");--> statement-breakpoint
CREATE INDEX "secret_scan_run_status_idx" ON "secret_scan_run" USING btree ("status");