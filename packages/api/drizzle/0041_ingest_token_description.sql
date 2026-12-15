-- CI tokens: a description, in the administrator's words. Adds a nullable column; existing tokens get none.
ALTER TABLE "ingest_token" ADD COLUMN "description" text;
