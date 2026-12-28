CREATE TABLE "package_versions" (
	"source" text NOT NULL,
	"key" text NOT NULL,
	"ecosystem" text NOT NULL,
	"name" text NOT NULL,
	"component_ids" bigint[] DEFAULT '{}' NOT NULL,
	"wanted" text[] DEFAULT '{}' NOT NULL,
	"asked_for" text[],
	"versions" jsonb,
	"read_at" timestamp with time zone,
	"outcome" text,
	"message" text,
	"tried_at" timestamp with time zone,
	"tries" integer DEFAULT 0 NOT NULL,
	"next_at" timestamp with time zone DEFAULT now() NOT NULL,
	"gathered_at" timestamp with time zone DEFAULT now() NOT NULL,
	"changed_at" timestamp with time zone,
	CONSTRAINT "package_versions_pkey" PRIMARY KEY("source","key")
);
--> statement-breakpoint
CREATE INDEX "package_versions_next_idx" ON "package_versions" USING btree ("source","next_at");