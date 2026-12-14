-- Directory: each linked squad's AD members as the last sync read them, also those with no
-- account yet. A new table; filled by the next sync.
CREATE TABLE "squad_directory_member" (
	"squad_id" uuid NOT NULL,
	"directory_id" text NOT NULL,
	"email" text,
	"name" text,
	"login" text,
	"enabled" boolean DEFAULT true NOT NULL,
	"seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "squad_directory_member_pkey" PRIMARY KEY("squad_id","directory_id")
);
--> statement-breakpoint
ALTER TABLE "squad_directory_member" ADD CONSTRAINT "squad_directory_member_squad_id_squad_id_fk" FOREIGN KEY ("squad_id") REFERENCES "public"."squad"("id") ON DELETE cascade ON UPDATE no action;