CREATE TABLE "repository_base_image" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"position" integer NOT NULL,
	"image" text,
	"state" text NOT NULL,
	"ships" boolean NOT NULL,
	"product" text,
	"version" text,
	CONSTRAINT "repository_base_image_pkey" PRIMARY KEY("server_id","repo_id","path","position")
);
--> statement-breakpoint
CREATE TABLE "repository_look" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"web_url" text NOT NULL,
	"state" text NOT NULL,
	"reasons" text[] DEFAULT '{}' NOT NULL,
	"gone" text,
	"reader" integer NOT NULL,
	"branch" text,
	"commit_sha" text,
	"activity_at" timestamp with time zone,
	"languages" text[] DEFAULT '{}' NOT NULL,
	"gitlab_languages" jsonb,
	"dockerfile_count" integer DEFAULT 0 NOT NULL,
	"php_asked" text[] DEFAULT '{}' NOT NULL,
	"skipped_folders" text[] DEFAULT '{}' NOT NULL,
	"requests" integer DEFAULT 0 NOT NULL,
	"looked_at" timestamp with time zone,
	"tried_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_error" text,
	CONSTRAINT "repository_look_pkey" PRIMARY KEY("server_id","repo_id")
);
--> statement-breakpoint
CREATE TABLE "repository_round" (
	"server_id" uuid PRIMARY KEY NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone,
	"first_done_at" timestamp with time zone,
	"manual" boolean DEFAULT false NOT NULL,
	"requests" integer DEFAULT 0 NOT NULL,
	"problem" text,
	"problem_text" text,
	"problem_since" timestamp with time zone,
	"paused_until" timestamp with time zone,
	"archived" integer,
	"token_expires_on" date
);
--> statement-breakpoint
ALTER TABLE "repository_list" ADD COLUMN "first_listed_at" timestamp with time zone DEFAULT now() NOT NULL;--> statement-breakpoint
ALTER TABLE "repository_list" ADD COLUMN "default_branch" text;--> statement-breakpoint
ALTER TABLE "repository_list" ADD COLUMN "last_activity_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "repository_list" ADD COLUMN "personal" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "repository_base_image" ADD CONSTRAINT "repository_base_image_look_fk" FOREIGN KEY ("server_id","repo_id") REFERENCES "public"."repository_look"("server_id","repo_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_look" ADD CONSTRAINT "repository_look_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_round" ADD CONSTRAINT "repository_round_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "repository_base_image_product_idx" ON "repository_base_image" USING btree ("product");--> statement-breakpoint
UPDATE "repository_list" SET "first_listed_at" = "listed_at";--> statement-breakpoint
-- The next listing (daily as before) fills the new columns.
UPDATE "repository_server" SET "listed_at" = NULL;
