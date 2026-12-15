-- Projects are platform-wide: every project is in every environment, with one status and one set
-- of attributes. Only scans, scan results and findings stay per environment.
-- Data only, no column changes. Where environments disagreed, the old values are written to the
-- audit log before they are made equal, so nothing is lost silently.

-- 1. The one value per project.
--    Status: active if active anywhere; else inactive if inactive anywhere; else unconfirmed.
--    Attributes: per key, the value from the environment with the newest scan that has one.
CREATE TEMP TABLE project_unified AS
SELECT p.id AS project_id,
       CASE
         WHEN bool_or(i.status = 'active') THEN 'active'
         WHEN bool_or(i.status = 'inactive') THEN 'inactive'
         ELSE 'pending_confirmation'
       END AS status,
       coalesce((
         SELECT jsonb_object_agg(x.key, x.value)
           FROM (
             SELECT DISTINCT ON (kv.key) kv.key, kv.value
               FROM project_instance i2, jsonb_each(i2.attributes) kv
              WHERE i2.project_id = p.id AND kv.value <> 'null'::jsonb
              ORDER BY kv.key, i2.last_scan_at DESC NULLS LAST, i2.updated_at DESC
           ) x
       ), '{}'::jsonb) AS attributes
  FROM project p
  JOIN project_instance i ON i.project_id = p.id
 GROUP BY p.id;
--> statement-breakpoint

-- 2. The audit trail: every project whose environments did not already agree, with what each had.
INSERT INTO audit_log (environment_id, actor_user_id, actor_email, action, target_type, target_id, metadata)
SELECT NULL, NULL, 'upgrade', 'project.unify', 'project', p.id::text,
       jsonb_build_object(
         'name', p.name,
         'reason', 'Projects became platform-wide: one status and one set of attributes in every environment.',
         'before', (
           SELECT jsonb_agg(jsonb_build_object('environment', e.name, 'status', i.status, 'attributes', i.attributes)
                            ORDER BY e.stage_order)
             FROM project_instance i JOIN environment e ON e.id = i.environment_id
            WHERE i.project_id = p.id
         ),
         'after', jsonb_build_object('status', u.status, 'attributes', u.attributes)
       )
  FROM project p
  JOIN project_unified u ON u.project_id = p.id
 WHERE EXISTS (
   SELECT 1 FROM project_instance i
    WHERE i.project_id = p.id AND (i.status <> u.status OR i.attributes <> u.attributes)
 );
--> statement-breakpoint

-- 3. Make every environment of a project read the same.
UPDATE project_instance i
   SET status = u.status, attributes = u.attributes, updated_at = now()
  FROM project_unified u
 WHERE u.project_id = i.project_id
   AND (i.status <> u.status OR i.attributes <> u.attributes);
--> statement-breakpoint

-- 4. Add each project to the environments it is missing from. No scans: those stay per environment.
INSERT INTO project_instance (environment_id, project_id, name, status, attributes, created_by_label)
SELECT e.id, p.id, p.name, u.status, u.attributes, 'upgrade'
  FROM project p
  JOIN project_unified u ON u.project_id = p.id
 CROSS JOIN environment e
 WHERE NOT EXISTS (
   SELECT 1 FROM project_instance i WHERE i.project_id = p.id AND i.environment_id = e.id
 )
ON CONFLICT DO NOTHING;
--> statement-breakpoint

-- 5. Aliases are platform-wide too: each one now leads to the project in every environment.
--    An alias name already used for another project in some environment is left as it is there.
INSERT INTO project_alias (environment_id, alias_name, instance_id, created_by_user_id, created_at)
SELECT DISTINCT ON (i.environment_id, lower(a.alias_name))
       i.environment_id, a.alias_name, i.id, a.created_by_user_id, a.created_at
  FROM project_alias a
  JOIN project_instance src ON src.id = a.instance_id
  JOIN project_instance i ON i.project_id = src.project_id
 WHERE NOT EXISTS (
   SELECT 1 FROM project_alias b
    WHERE b.environment_id = i.environment_id AND lower(b.alias_name) = lower(a.alias_name)
 )
 ORDER BY i.environment_id, lower(a.alias_name), a.created_at
ON CONFLICT DO NOTHING;
--> statement-breakpoint

DROP TABLE project_unified;
