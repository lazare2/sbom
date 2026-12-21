-- 0.12.0: every repository each GitLab server lists, refreshed at most once a day, so link
-- suggestions are scored locally (names and paths only). Additions only.
CREATE TABLE "repository_list" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"name" text NOT NULL,
	"web_url" text NOT NULL,
	"listed_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "repository_list_server_id_repo_id_pk" PRIMARY KEY("server_id","repo_id")
);
--> statement-breakpoint
ALTER TABLE "repository_link_suggestion" ADD COLUMN "match" text;--> statement-breakpoint
ALTER TABLE "repository_server" ADD COLUMN "listed_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "repository_list" ADD CONSTRAINT "repository_list_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;