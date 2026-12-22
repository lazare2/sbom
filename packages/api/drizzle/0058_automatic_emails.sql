CREATE TABLE "automatic_email" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"template_id" uuid NOT NULL,
	"environment_id" uuid,
	"environment_name" text NOT NULL,
	"enabled" boolean DEFAULT false NOT NULL,
	"users_mode" text DEFAULT 'none' NOT NULL,
	"squads_mode" text DEFAULT 'none' NOT NULL,
	"tribes_mode" text DEFAULT 'none' NOT NULL,
	"send_time" text,
	"weekdays_only" boolean DEFAULT false NOT NULL,
	"skip_empty" boolean DEFAULT true NOT NULL,
	"include_existing" boolean DEFAULT true NOT NULL,
	"enabled_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "automatic_email_alert_sent" (
	"automatic_email_id" uuid NOT NULL,
	"recipient_key" text NOT NULL,
	"finding" text NOT NULL,
	"project_id" uuid NOT NULL,
	"sent_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "automatic_email_alert_sent_pkey" PRIMARY KEY("automatic_email_id","recipient_key","finding","project_id")
);
--> statement-breakpoint
CREATE TABLE "automatic_email_message" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"automatic_email_id" uuid,
	"email_name" text NOT NULL,
	"template_name" text NOT NULL,
	"environment_id" uuid,
	"environment_name" text NOT NULL,
	"recipient_key" text NOT NULL,
	"recipient_name" text NOT NULL,
	"address" text,
	"period_key" text NOT NULL,
	"period_from" date,
	"period_to" date,
	"status" text DEFAULT 'queued' NOT NULL,
	"reason" text,
	"attempts" integer DEFAULT 0 NOT NULL,
	"next_attempt_at" timestamp with time zone,
	"expires_at" timestamp with time zone,
	"findings" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "automatic_email_recipient" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"automatic_email_id" uuid NOT NULL,
	"excluded" boolean DEFAULT false NOT NULL,
	"user_id" uuid,
	"squad_id" uuid,
	"tribe_id" uuid,
	"address" text,
	CONSTRAINT "automatic_email_recipient_one_target" CHECK (num_nonnulls("automatic_email_recipient"."user_id", "automatic_email_recipient"."squad_id", "automatic_email_recipient"."tribe_id", "automatic_email_recipient"."address") = 1)
);
--> statement-breakpoint
CREATE TABLE "email_template" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"builtin_key" text,
	"type" text NOT NULL,
	"name" text NOT NULL,
	"scope" text DEFAULT 'environment' NOT NULL,
	"subject" text,
	"blocks" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
DROP INDEX "report_run_monthly_period_key";--> statement-breakpoint
ALTER TABLE "report_run" ADD COLUMN "access_key" text DEFAULT 'all' NOT NULL;--> statement-breakpoint
ALTER TABLE "user" ADD COLUMN "notification_email" text;--> statement-breakpoint
ALTER TABLE "user" ADD COLUMN "notification_email_source" text;--> statement-breakpoint
ALTER TABLE "user" ADD COLUMN "daily_summary_opt_out" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "automatic_email" ADD CONSTRAINT "automatic_email_template_id_email_template_id_fk" FOREIGN KEY ("template_id") REFERENCES "public"."email_template"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email" ADD CONSTRAINT "automatic_email_environment_id_environment_id_fk" FOREIGN KEY ("environment_id") REFERENCES "public"."environment"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email_alert_sent" ADD CONSTRAINT "automatic_email_alert_sent_automatic_email_id_automatic_email_id_fk" FOREIGN KEY ("automatic_email_id") REFERENCES "public"."automatic_email"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email_alert_sent" ADD CONSTRAINT "automatic_email_alert_sent_project_id_project_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."project"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email_message" ADD CONSTRAINT "automatic_email_message_automatic_email_id_automatic_email_id_fk" FOREIGN KEY ("automatic_email_id") REFERENCES "public"."automatic_email"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email_recipient" ADD CONSTRAINT "automatic_email_recipient_automatic_email_id_automatic_email_id_fk" FOREIGN KEY ("automatic_email_id") REFERENCES "public"."automatic_email"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email_recipient" ADD CONSTRAINT "automatic_email_recipient_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email_recipient" ADD CONSTRAINT "automatic_email_recipient_squad_id_squad_id_fk" FOREIGN KEY ("squad_id") REFERENCES "public"."squad"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automatic_email_recipient" ADD CONSTRAINT "automatic_email_recipient_tribe_id_tribe_id_fk" FOREIGN KEY ("tribe_id") REFERENCES "public"."tribe"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "automatic_email_name_lower_uniq" ON "automatic_email" USING btree (lower("name"));--> statement-breakpoint
CREATE INDEX "automatic_email_environment_idx" ON "automatic_email" USING btree ("environment_id");--> statement-breakpoint
CREATE INDEX "automatic_email_template_idx" ON "automatic_email" USING btree ("template_id");--> statement-breakpoint
CREATE UNIQUE INDEX "automatic_email_message_period_uniq" ON "automatic_email_message" USING btree ("automatic_email_id","recipient_key","period_key");--> statement-breakpoint
CREATE INDEX "automatic_email_message_due_idx" ON "automatic_email_message" USING btree ("next_attempt_at") WHERE "automatic_email_message"."status" = 'queued';--> statement-breakpoint
CREATE INDEX "automatic_email_message_created_idx" ON "automatic_email_message" USING btree ("created_at" DESC NULLS LAST);--> statement-breakpoint
CREATE UNIQUE INDEX "automatic_email_recipient_user_uniq" ON "automatic_email_recipient" USING btree ("automatic_email_id","user_id");--> statement-breakpoint
CREATE UNIQUE INDEX "automatic_email_recipient_squad_uniq" ON "automatic_email_recipient" USING btree ("automatic_email_id","squad_id");--> statement-breakpoint
CREATE UNIQUE INDEX "automatic_email_recipient_tribe_uniq" ON "automatic_email_recipient" USING btree ("automatic_email_id","tribe_id");--> statement-breakpoint
CREATE UNIQUE INDEX "automatic_email_recipient_address_uniq" ON "automatic_email_recipient" USING btree ("automatic_email_id","address");--> statement-breakpoint
CREATE UNIQUE INDEX "email_template_builtin_uniq" ON "email_template" USING btree ("builtin_key");--> statement-breakpoint
CREATE UNIQUE INDEX "email_template_name_lower_uniq" ON "email_template" USING btree (lower("name"));--> statement-breakpoint
CREATE UNIQUE INDEX "report_run_monthly_period_key" ON "report_run" USING btree ("environment_id","kind","period_start","access_key") WHERE kind = 'monthly';--> statement-breakpoint
INSERT INTO "email_template" ("builtin_key", "type", "name") VALUES
  ('monthly_report', 'monthly_report', 'Monthly Report'),
  ('daily_summary', 'daily_summary', 'Daily Summary'),
  ('exploited_vulnerability', 'exploited_vulnerability', 'Exploited Vulnerability'),
  ('malicious_package', 'malicious_package', 'Malicious Package');
--> statement-breakpoint
-- The monthly report as it was set up: its subject and text move to the built-in template.
UPDATE "email_template" t
SET "subject" = coalesce(nullif(s."value"->>'subjectTemplate', ''), 'Dependency and vulnerability report - {{period}}'),
    "blocks" = jsonb_build_array(
      jsonb_build_object('id', 'text', 'type', 'text', 'enabled', true,
        'options', jsonb_build_object('text', s."value"->>'bodyTemplate')),
      jsonb_build_object('id', 'report_pdf', 'type', 'report_pdf', 'enabled', true, 'options', '{}'::jsonb))
FROM "setting" s
WHERE t."builtin_key" = 'monthly_report' AND s."key" = 'report.delivery'
  AND jsonb_typeof(s."value"->'recipients') = 'array' AND jsonb_array_length(s."value"->'recipients') > 0
  AND coalesce(s."value"->>'bodyTemplate', '') <> '';
--> statement-breakpoint
-- One Monthly Report per environment, to the same addresses. enabled_at lies in the past so that a
-- report that is due but could not be sent yet still goes out.
INSERT INTO "automatic_email" ("name", "template_id", "environment_id", "environment_name", "enabled", "send_time", "skip_empty", "enabled_at")
SELECT 'Monthly Report - ' || e."name", t."id", e."id", e."name",
       coalesce((s."value"->>'enabled')::boolean, false),
       lpad(coalesce(s."value"->>'sendHour', '9'), 2, '0') || ':00', false, now() - interval '40 days'
FROM "setting" s
CROSS JOIN "environment" e
JOIN "email_template" t ON t."builtin_key" = 'monthly_report'
WHERE s."key" = 'report.delivery'
  AND jsonb_typeof(s."value"->'recipients') = 'array' AND jsonb_array_length(s."value"->'recipients') > 0;
--> statement-breakpoint
INSERT INTO "automatic_email" ("name", "template_id", "environment_id", "environment_name", "enabled", "enabled_at")
SELECT 'Malicious Package - ' || e."name", t."id", e."id", e."name",
       coalesce((s."value"->>'alertsEnabled')::boolean, false), now()
FROM "setting" s
CROSS JOIN "environment" e
JOIN "email_template" t ON t."builtin_key" = 'malicious_package'
WHERE s."key" = 'malicious.detection'
  AND jsonb_typeof(s."value"->'alertRecipients') = 'array' AND jsonb_array_length(s."value"->'alertRecipients') > 0;
--> statement-breakpoint
INSERT INTO "automatic_email_recipient" ("automatic_email_id", "address")
SELECT DISTINCT a."id", lower(trim(r.address))
FROM "automatic_email" a
JOIN "email_template" t ON t."id" = a."template_id"
JOIN "setting" s ON s."key" = CASE t."builtin_key" WHEN 'monthly_report' THEN 'report.delivery' ELSE 'malicious.detection' END
CROSS JOIN LATERAL jsonb_array_elements_text(
  s."value"->CASE t."builtin_key" WHEN 'monthly_report' THEN 'recipients' ELSE 'alertRecipients' END) AS r(address);
--> statement-breakpoint
-- Monthly reports already sent: recorded as sent, so no period goes out twice.
INSERT INTO "automatic_email_message" ("automatic_email_id", "email_name", "template_name", "environment_id", "environment_name",
  "recipient_key", "recipient_name", "address", "period_key", "period_from", "period_to", "status", "attempts", "created_at", "finished_at")
SELECT a."id", a."name", t."name", a."environment_id", a."environment_name",
       'address:' || r."address", r."address", r."address", rr."period_label",
       (rr."period_start" AT TIME ZONE rr."time_zone")::date, (rr."period_end" AT TIME ZONE rr."time_zone")::date - 1,
       'sent', 1, rr."sent_at", rr."sent_at"
FROM "automatic_email" a
JOIN "email_template" t ON t."id" = a."template_id" AND t."builtin_key" = 'monthly_report'
JOIN "automatic_email_recipient" r ON r."automatic_email_id" = a."id"
JOIN "report_run" rr ON rr."environment_id" = a."environment_id" AND rr."kind" = 'monthly' AND rr."sent_at" IS NOT NULL
ON CONFLICT DO NOTHING;
--> statement-breakpoint
-- Malicious packages already announced: every present recipient has been told.
INSERT INTO "automatic_email_alert_sent" ("automatic_email_id", "recipient_key", "finding", "project_id", "sent_at")
SELECT a."id", 'address:' || r."address", ms."malicious_package_id", pi."project_id", min(ms."sent_at")
FROM "malicious_alert_sent" ms
JOIN "project_instance" pi ON pi."id" = ms."instance_id"
JOIN "automatic_email" a ON a."environment_id" = pi."environment_id"
JOIN "email_template" t ON t."id" = a."template_id" AND t."builtin_key" = 'malicious_package'
JOIN "automatic_email_recipient" r ON r."automatic_email_id" = a."id"
GROUP BY a."id", r."address", ms."malicious_package_id", pi."project_id"
ON CONFLICT DO NOTHING;
