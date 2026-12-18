-- Projects linked to repositories, link suggestions, and two optional upload fields on builds. Only additions.
CREATE TABLE "project_repository" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"name" text NOT NULL,
	"web_url" text NOT NULL,
	"state" text DEFAULT 'ok' NOT NULL,
	"origin" text DEFAULT 'manual' NOT NULL,
	"linked_by_user_id" uuid,
	"linked_at" timestamp with time zone DEFAULT now() NOT NULL,
	"checked_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "repository_link_suggestion" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"name" text NOT NULL,
	"web_url" text NOT NULL,
	"reason" text NOT NULL,
	"commit_sha" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"dismissed_at" timestamp with time zone,
	"dismissed_by_user_id" uuid
);
--> statement-breakpoint
ALTER TABLE "scan" ADD COLUMN "repository_id" text;--> statement-breakpoint
ALTER TABLE "scan" ADD COLUMN "repository_url" text;--> statement-breakpoint
ALTER TABLE "project_repository" ADD CONSTRAINT "project_repository_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project_repository" ADD CONSTRAINT "project_repository_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project_repository" ADD CONSTRAINT "project_repository_linked_by_user_id_user_id_fk" FOREIGN KEY ("linked_by_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_link_suggestion" ADD CONSTRAINT "repository_link_suggestion_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_link_suggestion" ADD CONSTRAINT "repository_link_suggestion_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_link_suggestion" ADD CONSTRAINT "repository_link_suggestion_dismissed_by_user_id_user_id_fk" FOREIGN KEY ("dismissed_by_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "project_repository_uniq" ON "project_repository" USING btree ("project_id","server_id","repo_id");--> statement-breakpoint
CREATE INDEX "project_repository_repo_idx" ON "project_repository" USING btree ("server_id","repo_id");--> statement-breakpoint
CREATE UNIQUE INDEX "repository_link_suggestion_uniq" ON "repository_link_suggestion" USING btree ("project_id","server_id","repo_id");