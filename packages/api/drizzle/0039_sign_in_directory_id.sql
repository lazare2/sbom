-- Sign-ins: the AD person an AD password attempt was for, so the attempt limit counts per person. Adds a column.
ALTER TABLE "sign_in_event" ADD COLUMN "directory_id" text;--> statement-breakpoint
CREATE INDEX "sign_in_event_directory_idx" ON "sign_in_event" USING btree ("directory_id","at");