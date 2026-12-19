-- Existing links continue to create local sessions. Access sessions have
-- a separate binding and require a current assertion on every request.
alter table sessions add column access_subject_hash text
  check (access_subject_hash ~ '^[0-9a-f]{64}$');

-- A revoked browser grant must not be renewable from a pre-change assertion.
alter table accounts add column access_valid_after timestamptz;
