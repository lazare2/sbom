CREATE TABLE "cve_record_change" (
	"cve_id" text PRIMARY KEY NOT NULL,
	"load_id" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "cve_record_load" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"started_at" timestamp with time zone DEFAULT now() NOT NULL,
	"finished_at" timestamp with time zone,
	"trigger" text NOT NULL,
	"outcome" text,
	"message" text,
	"source_url" text,
	"reader" integer NOT NULL,
	"records_published" integer,
	"records_kept" integer,
	"records_changed" integer,
	"files_unreadable" integer,
	"files_too_large" integer,
	"actor_user_id" uuid,
	"actor_email" text
);
--> statement-breakpoint
CREATE TABLE "cve_record_new" (
	"cve_id" text PRIMARY KEY NOT NULL,
	"published_at" timestamp with time zone,
	"updated_at" timestamp with time zone,
	"issuer" text,
	"products" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "cve_record" (
	"cve_id" text PRIMARY KEY NOT NULL,
	"published_at" timestamp with time zone,
	"updated_at" timestamp with time zone,
	"issuer" text,
	"products" jsonb NOT NULL
);
--> statement-breakpoint
ALTER TABLE "cve_record_load" ADD CONSTRAINT "cve_record_load_actor_user_id_user_id_fk" FOREIGN KEY ("actor_user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "cve_record_load_running_uq" ON "cve_record_load" USING btree ((true)) WHERE "cve_record_load"."finished_at" IS NULL;