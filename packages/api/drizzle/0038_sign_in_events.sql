-- Sign-ins: every sign-in attempt for Admin > Users > Sign-ins, kept 90 days. A new table.
CREATE TABLE "sign_in_event" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"at" timestamp with time zone DEFAULT now() NOT NULL,
	"user_id" uuid,
	"login" text NOT NULL,
	"method" text NOT NULL,
	"outcome" text NOT NULL,
	"account_created" boolean DEFAULT false NOT NULL,
	"squads_added" text[] DEFAULT '{}'::text[] NOT NULL,
	"ip_address" text,
	"user_agent" text
);
--> statement-breakpoint
ALTER TABLE "sign_in_event" ADD CONSTRAINT "sign_in_event_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "sign_in_event_at_idx" ON "sign_in_event" USING btree ("at");--> statement-breakpoint
CREATE INDEX "sign_in_event_user_idx" ON "sign_in_event" USING btree ("user_id");