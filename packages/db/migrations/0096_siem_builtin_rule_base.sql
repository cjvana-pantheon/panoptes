-- The built-in rule that a siem_correlation_rules row was copied from or saved over.
--
-- The first match on a built-in rule copies it into this table to count its matches. That copy
-- then replaced the rule in every later release, as if an administrator had saved it. While a row
-- still equals builtin_base, nobody has changed it, and the version in the running release
-- applies. The enabled flag is not part of the comparison, so a paused rule stays paused and
-- still gets new versions.
--
-- The column is null for custom rules and for rows that an earlier release wrote. The application
-- recognizes unchanged copies among those by the versions those releases shipped.
--
-- Least-privilege role contract: the existing table-level grants to panoptes_app cover this
-- column. panoptes_scanner and PUBLIC keep zero privileges.

alter table public.siem_correlation_rules
  add column builtin_base jsonb check (jsonb_typeof(builtin_base) = 'object');
