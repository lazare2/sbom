-- Up to 0.14.0 a finding could name a fix older than the installed version ("9.0.125" for a package at
-- 11.0.29), and said "fix unknown" when only the description names it. Every package is put together
-- again from the stored answers of the scanners. Nothing is scanned or asked again, and the present
-- findings stay visible meanwhile.
UPDATE "component" SET "vuln_db_built_at" = NULL WHERE "vuln_db_built_at" IS NOT NULL;
