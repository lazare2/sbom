CREATE TABLE "project" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "squad_project" (
	"squad_id" uuid NOT NULL,
	"project_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "squad_project_pkey" PRIMARY KEY("squad_id","project_id")
);
--> statement-breakpoint
CREATE TABLE "tribe_project" (
	"tribe_id" uuid NOT NULL,
	"project_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "tribe_project_pkey" PRIMARY KEY("tribe_id","project_id")
);
--> statement-breakpoint
CREATE TABLE "user_project" (
	"user_id" uuid NOT NULL,
	"project_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "user_project_pkey" PRIMARY KEY("user_id","project_id")
);
--> statement-breakpoint
ALTER TABLE "application" ADD COLUMN "project_id" uuid;--> statement-breakpoint
ALTER TABLE "application_group_member" ADD COLUMN "project_id" uuid;--> statement-breakpoint
ALTER TABLE "environment" ADD COLUMN "stage_order" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "environment" ADD COLUMN "is_production" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "malicious_acknowledgement" ADD COLUMN "project_id" uuid;--> statement-breakpoint
ALTER TABLE "project_visit" ADD COLUMN "project_id" uuid;--> statement-breakpoint
ALTER TABLE "vulnerability_suppression" ADD COLUMN "project_id" uuid;--> statement-breakpoint
ALTER TABLE "squad_project" ADD CONSTRAINT "squad_project_squad_id_squad_id_fk" FOREIGN KEY ("squad_id") REFERENCES "public"."squad"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "squad_project" ADD CONSTRAINT "squad_project_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tribe_project" ADD CONSTRAINT "tribe_project_tribe_id_tribe_id_fk" FOREIGN KEY ("tribe_id") REFERENCES "public"."tribe"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tribe_project" ADD CONSTRAINT "tribe_project_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_project" ADD CONSTRAINT "user_project_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "user_project" ADD CONSTRAINT "user_project_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "project_name_lower_uniq" ON "project" USING btree (lower("name"));--> statement-breakpoint
CREATE INDEX "squad_project_project_idx" ON "squad_project" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX "tribe_project_project_idx" ON "tribe_project" USING btree ("project_id");--> statement-breakpoint
CREATE INDEX "user_project_project_idx" ON "user_project" USING btree ("project_id");--> statement-breakpoint
ALTER TABLE "application" ADD CONSTRAINT "application_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "application_group_member" ADD CONSTRAINT "application_group_member_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "malicious_acknowledgement" ADD CONSTRAINT "malicious_acknowledgement_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "project_visit" ADD CONSTRAINT "project_visit_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "vulnerability_suppression" ADD CONSTRAINT "vulnerability_suppression_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
-- Backfill: one project per application name, case-insensitively. The earliest application gives the spelling.
INSERT INTO "project" ("name", "created_at", "updated_at")
SELECT DISTINCT ON (lower("name")) "name", "created_at", now() FROM "application" ORDER BY lower("name"), "created_at";--> statement-breakpoint
UPDATE "application" a SET "project_id" = p."id" FROM "project" p WHERE lower(p."name") = lower(a."name");--> statement-breakpoint
-- Grants move from one estate's application to the project, which reaches every estate.
INSERT INTO "user_project" ("user_id", "project_id", "created_at")
SELECT ua."user_id", a."project_id", min(ua."created_at") FROM "user_application" ua JOIN "application" a ON a."id" = ua."application_id"
 -- An account's own grant only counted in an environment it could open. One that had no effect must not start to.
 WHERE EXISTS (SELECT 1 FROM "user_environment" ue WHERE ue."user_id" = ua."user_id" AND ue."environment_id" = a."environment_id")
 GROUP BY 1, 2;--> statement-breakpoint
DELETE FROM "user_group" ug USING "application_group" g
 WHERE g."id" = ug."group_id"
   AND NOT EXISTS (SELECT 1 FROM "user_environment" ue WHERE ue."user_id" = ug."user_id" AND ue."environment_id" = g."environment_id");--> statement-breakpoint
-- Limits by environment end here. An account that could read everything, but only in some
-- environments, must not wake up reading all of them: it keeps the projects it could see, as grants.
INSERT INTO "user_project" ("user_id", "project_id", "created_at")
SELECT DISTINCT u."id", a."project_id", now()
  FROM "user" u
  JOIN "user_environment" ue ON ue."user_id" = u."id"
  JOIN "application" a ON a."environment_id" = ue."environment_id"
 WHERE u."role" <> 'admin' AND NOT u."application_access_restricted"
   AND EXISTS (SELECT 1 FROM "environment" e WHERE NOT EXISTS (
         SELECT 1 FROM "user_environment" x WHERE x."user_id" = u."id" AND x."environment_id" = e."id"))
ON CONFLICT DO NOTHING;--> statement-breakpoint
UPDATE "user" u SET "application_access_restricted" = TRUE
 WHERE u."role" <> 'admin' AND NOT u."application_access_restricted"
   AND EXISTS (SELECT 1 FROM "environment" e WHERE NOT EXISTS (
         SELECT 1 FROM "user_environment" x WHERE x."user_id" = u."id" AND x."environment_id" = e."id"));--> statement-breakpoint
INSERT INTO "squad_project" ("squad_id", "project_id", "created_at")
SELECT sa."squad_id", a."project_id", min(sa."created_at") FROM "squad_application" sa JOIN "application" a ON a."id" = sa."application_id" GROUP BY 1, 2;--> statement-breakpoint
INSERT INTO "tribe_project" ("tribe_id", "project_id", "created_at")
SELECT ta."tribe_id", a."project_id", min(ta."created_at") FROM "tribe_application" ta JOIN "application" a ON a."id" = ta."application_id" GROUP BY 1, 2;--> statement-breakpoint
-- Groups become platform-wide. Same-named groups from different estates merge into the oldest one.
CREATE TEMP TABLE "group_merge" ON COMMIT DROP AS
SELECT g."id" AS "from_id", s."id" AS "to_id"
  FROM "application_group" g
  JOIN LATERAL (SELECT k."id" FROM "application_group" k WHERE lower(k."name") = lower(g."name") ORDER BY k."created_at", k."id" LIMIT 1) s ON TRUE
 WHERE s."id" <> g."id";--> statement-breakpoint
INSERT INTO "application_group_member" ("group_id", "application_id", "created_at")
SELECT m."to_id", gm."application_id", gm."created_at" FROM "application_group_member" gm JOIN "group_merge" m ON m."from_id" = gm."group_id"
ON CONFLICT DO NOTHING;--> statement-breakpoint
INSERT INTO "user_group" ("user_id", "group_id", "created_at")
SELECT ug."user_id", m."to_id", ug."created_at" FROM "user_group" ug JOIN "group_merge" m ON m."from_id" = ug."group_id"
ON CONFLICT DO NOTHING;--> statement-breakpoint
INSERT INTO "squad_group" ("squad_id", "group_id", "created_at")
SELECT sg."squad_id", m."to_id", sg."created_at" FROM "squad_group" sg JOIN "group_merge" m ON m."from_id" = sg."group_id"
ON CONFLICT DO NOTHING;--> statement-breakpoint
DELETE FROM "application_group" WHERE "id" IN (SELECT "from_id" FROM "group_merge");--> statement-breakpoint
UPDATE "application_group_member" gm SET "project_id" = a."project_id" FROM "application" a WHERE a."id" = gm."application_id";--> statement-breakpoint
DELETE FROM "application_group_member" x USING "application_group_member" y
 WHERE x."group_id" = y."group_id" AND x."project_id" = y."project_id" AND x."ctid" > y."ctid";--> statement-breakpoint
-- Accepted risks and acknowledgements now cover the project in every estate.
UPDATE "vulnerability_suppression" s SET "project_id" = a."project_id" FROM "application" a WHERE a."id" = s."application_id";--> statement-breakpoint
UPDATE "malicious_acknowledgement" k SET "project_id" = a."project_id" FROM "application" a WHERE a."id" = k."application_id";--> statement-breakpoint
DELETE FROM "malicious_acknowledgement" x USING "malicious_acknowledgement" y
 WHERE x."project_id" IS NOT NULL AND x."malicious_package_id" = y."malicious_package_id" AND x."project_id" = y."project_id"
   AND (x."updated_at", x."id") < (y."updated_at", y."id");--> statement-breakpoint
UPDATE "project_visit" v SET "project_id" = a."project_id" FROM "application" a WHERE a."id" = v."application_id";--> statement-breakpoint
DELETE FROM "project_visit" x USING "project_visit" y
 WHERE x."user_id" = y."user_id" AND x."project_id" = y."project_id" AND (x."visited_at", x."application_id") < (y."visited_at", y."application_id");--> statement-breakpoint
-- An estate named like production is marked so, and placed last; the rest keep their creation order.
UPDATE "environment" SET "is_production" = TRUE WHERE lower("name") IN ('production', 'prod', 'prd');--> statement-breakpoint
UPDATE "environment" e SET "stage_order" = o."n" * 10 FROM (SELECT "id", row_number() OVER (ORDER BY "is_production", "created_at", "id") AS "n" FROM "environment") o WHERE o."id" = e."id";
