-- 0097_evidence_reminders.sql
-- The deadline that people were last reminded of. A new deadline makes the item due for a reminder again.

alter table public.case_evidence_preservations add column reminded_for timestamptz;
