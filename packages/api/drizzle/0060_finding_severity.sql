-- Severity was kept once per advisory and overwritten by whichever package was stored last, so one
-- project's scan changed the severities of another. It now belongs to the finding.
--
-- Filled from what is already stored: nothing is scanned or asked again, and nothing is removed.
-- Frozen figures (superseded_counts, vuln_snapshot_day, sent reports) are left as they are.
SET LOCAL work_mem = '128MB';--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "severity" text DEFAULT 'unknown' NOT NULL;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "cvss_base_score" double precision;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "cvss_vector" text;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "known_exploited" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "epss_score" double precision;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "epss_percentile" double precision;--> statement-breakpoint
ALTER TABLE "component_vulnerability" ADD COLUMN "cwes" text[] DEFAULT '{}' NOT NULL;--> statement-breakpoint
ALTER TABLE "scanner_advisory_text" ADD COLUMN "description_built_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "scanner_advisory_text" ADD COLUMN "summary_built_at" timestamp with time zone;--> statement-breakpoint
-- Per finding: the highest severity its scanners gave (source_details), and the CVSS, EPSS, KEV and
-- CWEs of those scanners' stored answers. The same rules as mergeGroup in merge.ts.
CREATE TEMP TABLE "finding_fill" ON COMMIT DROP AS
WITH answer AS (
  SELECT r.component_id, r.scanner, f->>'vulnerabilityId' AS advisory_id,
         (f->>'cvssBaseScore')::double precision AS score, f->>'cvssVector' AS vector,
         (f->>'knownExploited')::boolean AS kev,
         (f->>'epssScore')::double precision AS epss, (f->>'epssPercentile')::double precision AS percentile,
         CASE WHEN jsonb_typeof(f->'cwes') = 'array' AND f->'cwes' <> '[]'::jsonb THEN f->'cwes' END AS cwes
  FROM component_scan_result r CROSS JOIN LATERAL jsonb_array_elements(r.findings) AS f
), said AS (
  SELECT cv.component_id, cv.vulnerability_id, s->>'scanner' AS scanner, s->>'advisoryId' AS advisory_id, n,
         coalesce(array_position(ARRAY['unknown','negligible','low','medium','high','critical'], s->>'severity'), 1) AS rank
  FROM component_vulnerability cv CROSS JOIN LATERAL jsonb_array_elements(cv.source_details) WITH ORDINALITY AS d(s, n)
)
SELECT s.component_id, s.vulnerability_id,
       (ARRAY['unknown','negligible','low','medium','high','critical'])[max(s.rank)] AS severity,
       (array_agg(a.score ORDER BY s.rank DESC, s.n) FILTER (WHERE a.score IS NOT NULL))[1] AS score,
       (array_agg(a.vector ORDER BY s.rank DESC, s.n) FILTER (WHERE a.score IS NOT NULL))[1] AS vector,
       bool_or(a.kev) AS kev,
       max(a.epss) AS epss,
       (array_agg(a.percentile ORDER BY a.epss DESC NULLS LAST))[1] AS percentile,
       jsonb_agg(a.cwes) FILTER (WHERE a.cwes IS NOT NULL) AS cwes,
       count(a.advisory_id) > 0 AS answered
FROM said s
LEFT JOIN answer a ON a.component_id = s.component_id AND a.scanner = s.scanner AND a.advisory_id = s.advisory_id
GROUP BY s.component_id, s.vulnerability_id;--> statement-breakpoint
ANALYZE "finding_fill";--> statement-breakpoint
-- A finding without stored answers keeps what its advisory said until it is next checked.
UPDATE component_vulnerability cv SET
  severity = coalesce(f.severity, v.severity),
  cvss_base_score = CASE WHEN f.answered THEN f.score ELSE v.cvss_base_score END,
  cvss_vector = CASE WHEN f.answered THEN f.vector ELSE v.cvss_vector END,
  known_exploited = CASE WHEN f.answered THEN coalesce(f.kev, false) ELSE v.known_exploited END,
  epss_score = CASE WHEN f.answered THEN f.epss ELSE v.epss_score END,
  epss_percentile = CASE WHEN f.answered THEN f.percentile ELSE v.epss_percentile END,
  cwes = CASE WHEN f.answered THEN coalesce((
      SELECT array_agg(DISTINCT w ORDER BY w) FROM jsonb_array_elements(f.cwes) AS one, jsonb_array_elements_text(one) AS w
    ), '{}'::text[]) ELSE v.cwes END
FROM component_vulnerability self
JOIN vulnerability v ON v.id = self.vulnerability_id
LEFT JOIN finding_fill f ON f.component_id = self.component_id AND f.vulnerability_id = self.vulnerability_id
WHERE cv.component_id = self.component_id AND cv.vulnerability_id = self.vulnerability_id;--> statement-breakpoint
-- What is shared about an advisory, from all its findings; as refreshAdvisories in sweep.service.ts.
WITH facts AS (
  SELECT cv.vulnerability_id AS id,
         (ARRAY['unknown','negligible','low','medium','high','critical'])[max(r.rank)] AS severity,
         (array_agg(cv.cvss_base_score ORDER BY r.rank DESC, cv.cvss_base_score DESC NULLS LAST, cv.cvss_vector)
            FILTER (WHERE cv.cvss_base_score IS NOT NULL OR cv.cvss_vector IS NOT NULL))[1] AS score,
         (array_agg(cv.cvss_vector ORDER BY r.rank DESC, cv.cvss_base_score DESC NULLS LAST, cv.cvss_vector)
            FILTER (WHERE cv.cvss_base_score IS NOT NULL OR cv.cvss_vector IS NOT NULL))[1] AS vector,
         max(cv.epss_score) AS epss,
         (array_agg(cv.epss_percentile ORDER BY cv.epss_score DESC NULLS LAST, cv.epss_percentile DESC NULLS LAST))[1] AS percentile,
         bool_or(cv.known_exploited) AS kev
  FROM component_vulnerability cv
  CROSS JOIN LATERAL (SELECT array_position(ARRAY['unknown','negligible','low','medium','high','critical'], cv.severity) AS rank) r
  GROUP BY cv.vulnerability_id
), weaknesses AS (
  SELECT cv.vulnerability_id AS id, array_agg(DISTINCT w ORDER BY w) AS cwes
  FROM component_vulnerability cv CROSS JOIN LATERAL unnest(cv.cwes) AS w GROUP BY cv.vulnerability_id
)
UPDATE vulnerability v SET
  severity = f.severity, cvss_base_score = f.score, cvss_vector = f.vector, known_exploited = f.kev,
  epss_score = coalesce(f.epss, v.epss_score),
  epss_percentile = CASE WHEN f.epss IS NULL THEN v.epss_percentile ELSE f.percentile END,
  cwes = coalesce(w.cwes, '{}'::text[]), updated_at = now()
FROM facts f LEFT JOIN weaknesses w ON w.id = f.id
WHERE v.id = f.id;--> statement-breakpoint
-- Asks the API to recount every build once it runs (recountAfterUpgrade); removed when it is done.
INSERT INTO "setting" ("key", "value") VALUES ('vulnerabilities.recount', 'true'::jsonb) ON CONFLICT ("key") DO NOTHING;
