-- 0.12.0: secret scanning reads branches per environment. Two new tables; nothing existing is
-- changed or removed. Every repository keeps its place on its default branch (so the next scan
-- still reads only newer commits), and every existing finding is recorded on that branch.
CREATE TABLE "secret_finding_branch" (
	"finding_id" uuid NOT NULL,
	"branch" text NOT NULL,
	"in_current" boolean,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "secret_finding_branch_pkey" PRIMARY KEY("finding_id","branch")
);
--> statement-breakpoint
CREATE TABLE "secret_repository_branch" (
	"repository_id" uuid NOT NULL,
	"branch" text NOT NULL,
	"last_commit" text,
	"last_commit_at" timestamp with time zone,
	"last_scan_at" timestamp with time zone,
	"scanned" boolean DEFAULT true NOT NULL,
	CONSTRAINT "secret_repository_branch_pkey" PRIMARY KEY("repository_id","branch")
);
--> statement-breakpoint
ALTER TABLE "secret_finding_branch" ADD CONSTRAINT "secret_finding_branch_finding_id_secret_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."secret_finding"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "secret_repository_branch" ADD CONSTRAINT "secret_repository_branch_repository_id_secret_repository_id_fk" FOREIGN KEY ("repository_id") REFERENCES "public"."secret_repository"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "secret_finding_branch_branch_idx" ON "secret_finding_branch" USING btree ("branch");
--> statement-breakpoint
INSERT INTO "secret_repository_branch" ("repository_id", "branch", "last_commit", "last_commit_at", "last_scan_at", "scanned")
SELECT "id", "default_branch", "last_commit", "last_commit_at", "last_scan_at", true
  FROM "secret_repository" WHERE "default_branch" IS NOT NULL;--> statement-breakpoint
INSERT INTO "secret_finding_branch" ("finding_id", "branch", "in_current", "first_seen_at", "last_seen_at")
SELECT f."id", sr."default_branch", f."in_current", f."first_seen_at", f."last_seen_at"
  FROM "secret_finding" f JOIN "secret_repository" sr ON sr."id" = f."repository_id"
 WHERE sr."default_branch" IS NOT NULL;
