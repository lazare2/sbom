CREATE TABLE "build_list" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"hash" text NOT NULL,
	"package_count" integer NOT NULL,
	"used_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "build_list_hash_unique" UNIQUE("hash")
);
--> statement-breakpoint
CREATE TABLE "build_list_package" (
	"list_id" bigint NOT NULL,
	"package_id" bigint NOT NULL,
	CONSTRAINT "build_list_package_pkey" PRIMARY KEY("list_id","package_id")
);
--> statement-breakpoint
CREATE TABLE "build_lock_file" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"commit_sha" text NOT NULL,
	"path" text NOT NULL,
	"reader" integer NOT NULL,
	"list_id" bigint,
	"read_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "build_lock_file_pkey" PRIMARY KEY("server_id","repo_id","commit_sha","path")
);
--> statement-breakpoint
CREATE TABLE "build_package" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"ecosystem" text NOT NULL,
	"name" text NOT NULL,
	"version" text NOT NULL,
	"mal_feed_built_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "build_package_malicious" (
	"package_id" bigint NOT NULL,
	"malicious_package_id" text NOT NULL,
	"match_mode" text NOT NULL,
	"matched_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "build_package_malicious_pkey" PRIMARY KEY("package_id","malicious_package_id")
);
--> statement-breakpoint
CREATE TABLE "repository_build_malicious_seen" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"package_id" bigint NOT NULL,
	"seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"seen_by" text NOT NULL,
	"note" text,
	CONSTRAINT "repository_build_malicious_seen_pkey" PRIMARY KEY("server_id","repo_id","package_id")
);
--> statement-breakpoint
CREATE TABLE "scan_build_list" (
	"scan_id" uuid NOT NULL,
	"path" text NOT NULL,
	"list_id" bigint,
	CONSTRAINT "scan_build_list_pkey" PRIMARY KEY("scan_id","path")
);
--> statement-breakpoint
CREATE TABLE "scan_build_malicious" (
	"scan_id" uuid NOT NULL,
	"package_id" bigint NOT NULL,
	"paths" text[] NOT NULL,
	"found_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "scan_build_malicious_pkey" PRIMARY KEY("scan_id","package_id")
);
--> statement-breakpoint
CREATE TABLE "scan_build_packages" (
	"scan_id" uuid PRIMARY KEY NOT NULL,
	"state" text,
	"reason" text,
	"detail" text,
	"reader" integer,
	"attempts" integer DEFAULT 0 NOT NULL,
	"next_attempt_at" timestamp with time zone,
	"again_at" timestamp with time zone,
	"read_at" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "repository_lock_file" ADD COLUMN "build_list_id" bigint;--> statement-breakpoint
ALTER TABLE "repository_packages" ADD COLUMN "build_reader" integer;--> statement-breakpoint
ALTER TABLE "build_list_package" ADD CONSTRAINT "build_list_package_list_id_build_list_id_fk" FOREIGN KEY ("list_id") REFERENCES "public"."build_list"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "build_list_package" ADD CONSTRAINT "build_list_package_package_id_build_package_id_fk" FOREIGN KEY ("package_id") REFERENCES "public"."build_package"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "build_lock_file" ADD CONSTRAINT "build_lock_file_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "build_lock_file" ADD CONSTRAINT "build_lock_file_list_id_build_list_id_fk" FOREIGN KEY ("list_id") REFERENCES "public"."build_list"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "build_package_malicious" ADD CONSTRAINT "build_package_malicious_package_id_build_package_id_fk" FOREIGN KEY ("package_id") REFERENCES "public"."build_package"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "build_package_malicious" ADD CONSTRAINT "build_package_malicious_malicious_package_id_malicious_package_id_fk" FOREIGN KEY ("malicious_package_id") REFERENCES "public"."malicious_package"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_build_malicious_seen" ADD CONSTRAINT "repository_build_malicious_seen_package_id_build_package_id_fk" FOREIGN KEY ("package_id") REFERENCES "public"."build_package"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_build_malicious_seen" ADD CONSTRAINT "repository_build_malicious_seen_packages_fk" FOREIGN KEY ("server_id","repo_id") REFERENCES "public"."repository_packages"("server_id","repo_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_build_list" ADD CONSTRAINT "scan_build_list_scan_id_scan_build_packages_scan_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scan_build_packages"("scan_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_build_list" ADD CONSTRAINT "scan_build_list_list_id_build_list_id_fk" FOREIGN KEY ("list_id") REFERENCES "public"."build_list"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_build_malicious" ADD CONSTRAINT "scan_build_malicious_scan_id_scan_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scan"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_build_malicious" ADD CONSTRAINT "scan_build_malicious_package_id_build_package_id_fk" FOREIGN KEY ("package_id") REFERENCES "public"."build_package"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_build_packages" ADD CONSTRAINT "scan_build_packages_scan_id_scan_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scan"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "build_list_package_package_idx" ON "build_list_package" USING btree ("package_id");--> statement-breakpoint
CREATE INDEX "build_lock_file_list_idx" ON "build_lock_file" USING btree ("list_id");--> statement-breakpoint
CREATE UNIQUE INDEX "build_package_name_idx" ON "build_package" USING btree ("ecosystem","name","version");--> statement-breakpoint
CREATE INDEX "build_package_waiting_idx" ON "build_package" USING btree ("id") WHERE "build_package"."mal_feed_built_at" IS NULL;--> statement-breakpoint
CREATE INDEX "build_package_malicious_report_idx" ON "build_package_malicious" USING btree ("malicious_package_id");--> statement-breakpoint
CREATE INDEX "scan_build_list_list_idx" ON "scan_build_list" USING btree ("list_id");--> statement-breakpoint
CREATE INDEX "scan_build_malicious_package_idx" ON "scan_build_malicious" USING btree ("package_id");--> statement-breakpoint
CREATE INDEX "scan_build_packages_due_idx" ON "scan_build_packages" USING btree ("next_attempt_at") WHERE "scan_build_packages"."next_attempt_at" IS NOT NULL;--> statement-breakpoint
ALTER TABLE "repository_lock_file" ADD CONSTRAINT "repository_lock_file_build_list_id_build_list_id_fk" FOREIGN KEY ("build_list_id") REFERENCES "public"."build_list"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "repository_lock_file_build_list_idx" ON "repository_lock_file" USING btree ("build_list_id");