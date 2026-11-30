CREATE TABLE "tribe_manager" (
	"tribe_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "tribe_manager_pkey" PRIMARY KEY("tribe_id","user_id")
);
--> statement-breakpoint
ALTER TABLE "tribe_manager" ADD CONSTRAINT "tribe_manager_tribe_id_tribe_id_fk" FOREIGN KEY ("tribe_id") REFERENCES "public"."tribe"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tribe_manager" ADD CONSTRAINT "tribe_manager_user_id_user_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "tribe_manager_user_idx" ON "tribe_manager" USING btree ("user_id");