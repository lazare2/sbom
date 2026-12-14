-- Directory: squad groups found by a rule wait for approval; squad members remember how they got
-- there. Existing data is kept: members of squads linked today came from their group.
CREATE TABLE "directory_group_candidate" (
	"group_id" text PRIMARY KEY NOT NULL,
	"group_name" text NOT NULL,
	"group_dn" text NOT NULL,
	"description" text,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"dismissed_at" timestamp with time zone,
	"dismissed_by" uuid
);
--> statement-breakpoint
ALTER TABLE "squad_directory_link" ADD COLUMN "origin" text DEFAULT 'manual' NOT NULL;--> statement-breakpoint
ALTER TABLE "squad_directory_link" ADD COLUMN "status" text DEFAULT 'ok' NOT NULL;--> statement-breakpoint
ALTER TABLE "squad_directory_link" ADD COLUMN "status_since" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "squad_member" ADD COLUMN "source" text DEFAULT 'manual' NOT NULL;--> statement-breakpoint
ALTER TABLE "directory_group_candidate" ADD CONSTRAINT "directory_group_candidate_dismissed_by_user_id_fk" FOREIGN KEY ("dismissed_by") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
UPDATE "squad_member" SET "source" = 'directory'
 WHERE "squad_id" IN (SELECT "squad_id" FROM "squad_directory_link");
