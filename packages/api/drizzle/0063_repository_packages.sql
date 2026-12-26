CREATE TABLE "repository_component" (
	"component_id" bigint PRIMARY KEY NOT NULL,
	"added_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "repository_lock_file" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"path" text NOT NULL,
	"manager" text NOT NULL,
	"problem" text,
	"package_count" integer DEFAULT 0 NOT NULL,
	"may_include_dev" boolean DEFAULT false NOT NULL,
	"left_out" jsonb,
	CONSTRAINT "repository_lock_file_pkey" PRIMARY KEY("server_id","repo_id","path")
);
--> statement-breakpoint
CREATE TABLE "repository_malicious_seen" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"component_id" bigint NOT NULL,
	"seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"seen_by" text NOT NULL,
	"note" text,
	CONSTRAINT "repository_malicious_seen_pkey" PRIMARY KEY("server_id","repo_id","component_id")
);
--> statement-breakpoint
CREATE TABLE "repository_package" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"component_id" bigint NOT NULL,
	"paths" text[] NOT NULL,
	CONSTRAINT "repository_package_pkey" PRIMARY KEY("server_id","repo_id","component_id")
);
--> statement-breakpoint
CREATE TABLE "repository_packages" (
	"server_id" uuid NOT NULL,
	"repo_id" bigint NOT NULL,
	"choice" text,
	"auto" boolean DEFAULT false NOT NULL,
	"state" text,
	"reasons" text[] DEFAULT '{}' NOT NULL,
	"reader" integer,
	"branch" text,
	"commit_sha" text,
	"package_count" integer DEFAULT 0 NOT NULL,
	"read_at" timestamp with time zone,
	"again" boolean DEFAULT false NOT NULL,
	"ended_at" timestamp with time zone,
	CONSTRAINT "repository_packages_pkey" PRIMARY KEY("server_id","repo_id")
);
--> statement-breakpoint
ALTER TABLE "repository_component" ADD CONSTRAINT "repository_component_component_id_component_id_fk" FOREIGN KEY ("component_id") REFERENCES "public"."component"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_lock_file" ADD CONSTRAINT "repository_lock_file_packages_fk" FOREIGN KEY ("server_id","repo_id") REFERENCES "public"."repository_packages"("server_id","repo_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_malicious_seen" ADD CONSTRAINT "repository_malicious_seen_package_fk" FOREIGN KEY ("server_id","repo_id","component_id") REFERENCES "public"."repository_package"("server_id","repo_id","component_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_package" ADD CONSTRAINT "repository_package_component_id_component_id_fk" FOREIGN KEY ("component_id") REFERENCES "public"."component"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_package" ADD CONSTRAINT "repository_package_packages_fk" FOREIGN KEY ("server_id","repo_id") REFERENCES "public"."repository_packages"("server_id","repo_id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "repository_packages" ADD CONSTRAINT "repository_packages_server_id_repository_server_id_fk" FOREIGN KEY ("server_id") REFERENCES "public"."repository_server"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "repository_package_component_idx" ON "repository_package" USING btree ("component_id");