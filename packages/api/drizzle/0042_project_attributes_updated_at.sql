-- When a project's attributes last changed, shown on the project's Attributes card. Adds a column and
-- fills it; nothing existing changes. Builds and other edits do not move it.
ALTER TABLE "project" ADD COLUMN "attributes_updated_at" timestamp with time zone DEFAULT now() NOT NULL;
--> statement-breakpoint

-- For existing projects the best date known: the last audited edit that changed the attributes
-- (application.update up to 0.7.6, project_instance.update since), or the 0.9.0 upgrade when it had
-- to align attributes that differed between environments; else the day the project was created.
UPDATE project p
   SET attributes_updated_at = GREATEST(p.created_at, COALESCE((
         SELECT max(l.created_at)
           FROM audit_log l
          WHERE (
                  l.action IN ('application.update', 'project_instance.update')
                  AND l.target_id IN (SELECT i.id::text FROM project_instance i WHERE i.project_id = p.id)
                  AND (l.metadata -> 'before' -> 'attributes') IS DISTINCT FROM (l.metadata -> 'after' -> 'attributes')
                )
             OR (
                  l.action = 'project.unify'
                  AND l.target_id = p.id::text
                  AND jsonb_typeof(l.metadata -> 'before') = 'array'
                  AND (SELECT count(DISTINCT x -> 'attributes') FROM jsonb_array_elements(l.metadata -> 'before') x) > 1
                )
       ), p.created_at));
