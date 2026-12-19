-- The newest validated local observation can be an error. Keep its time
-- across retirement and recovery without advancing the last successful read.
-- Existing and direct-only feeds have no known local observation.
alter table provider_feeds add column last_snapshot_at timestamptz;
