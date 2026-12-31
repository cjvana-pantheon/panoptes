-- What an operator's decision on a runtime detection or behavioral insight was based on.
--
-- Ingest keeps updating these rows after a decision: it moves updated_at, raises or replaces
-- severity, and extends last_seen_at. None of those can say when the decision was made or how
-- severe the row was at the time, so activity that returned or got worse stayed hidden behind
-- the old status.
--
-- All three columns stay null until the next decision. Rows decided earlier fall back to
-- updated_at and severity, the closest record they have.
--
-- Least-privilege role contract: the existing table-level grants to panoptes_app cover these
-- columns. panoptes_scanner and PUBLIC keep zero privileges.

alter table public.edr_detections
  -- When edr.detection_update last set the status, and the severity it was set at.
  add column triaged_at timestamptz,
  add column triaged_severity text check (
    triaged_severity in ('info', 'low', 'medium', 'high', 'critical')
  );

alter table public.behavioral_insights
  -- The severity when behavior.insight_review last set the status.
  add column reviewed_severity text check (
    reviewed_severity in ('info', 'low', 'medium', 'high', 'critical')
  );
