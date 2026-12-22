CREATE TABLE "secret_one_off_finding" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"scan_id" uuid NOT NULL,
	"rule_id" text NOT NULL,
	"file" text NOT NULL,
	"start_line" integer NOT NULL,
	"end_line" integer NOT NULL,
	"commit" text,
	"committed_at" timestamp with time zone,
	"author_name" text,
	"author_email" text,
	"hint" text NOT NULL,
	"in_current" boolean NOT NULL,
	"allowed_how" text,
	"hidden_by" text
);
--> statement-breakpoint
CREATE TABLE "secret_one_off_scan" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"web_url" text NOT NULL,
	"branch" text,
	"head_commit" text,
	"status" text DEFAULT 'waiting' NOT NULL,
	"requested_by_user_id" uuid,
	"requested_by_email" text,
	"queued_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone,
	"error" text
);
--> statement-breakpoint
ALTER TABLE "secret_one_off_finding" ADD CONSTRAINT "secret_one_off_finding_scan_id_secret_one_off_scan_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."secret_one_off_scan"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_one_off_scan" ADD CONSTRAINT "secret_one_off_scan_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_one_off_scan" ADD CONSTRAINT "secret_one_off_scan_requested_by_user_id_user_id_fk" FOREIGN KEY ("requested_by_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "secret_one_off_finding_scan_idx" ON "secret_one_off_finding" USING btree ("scan_id");--> statement-breakpoint
CREATE INDEX "secret_one_off_scan_status_idx" ON "secret_one_off_scan" USING btree ("status","queued_at");