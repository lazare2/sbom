-- The built-in template says KEV like the rest of the platform. A name someone chose is kept, and so
-- is the old one when another template already uses the new name.
UPDATE "email_template" SET "name" = 'KEV Alert', "updated_at" = now()
WHERE "builtin_key" = 'exploited_vulnerability' AND "name" = 'Exploited Vulnerability'
  AND NOT EXISTS (SELECT 1 FROM "email_template" WHERE lower("name") = 'kev alert');
