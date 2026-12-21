-- Sanitized failure diagnostics and call-ID correlation indexes for investigator_runs.
--
-- Never stores raw provider prompts, responses, or error text. Every failure_category
-- value comes from a closed allowlist of sanitized diagnostic codes so operators can
-- distinguish wire output failures, local normalization/validation rejections, provider
-- refusals, and lease/staleness lifecycle events.

alter table investigator_runs
  add column failure_category text
    check (failure_category in (
      'wire_not_json',
      'wire_schema',
      'wire_empty',
      'wire_truncated',
      'wire_filtered',
      'citation_out_of_range',
      'verdict_unsupported',
      'prose_redacted_empty',
      'prose_format_invalid',
      'prose_too_long',
      'schema_invalid',
      'provider_unavailable',
      'provider_rate_limited',
      'provider_budget',
      'provider_timeout',
      'provider_refused',
      'stale_evidence',
      'lease_expired',
      'interrupted'
    ));

-- Ensure call-ID correlation lookups stay indexed (already created in 0058).
create index if not exists investigator_model_call_idx
  on investigator_runs (model_call_id)
  where model_call_id is not null;

-- Speed up recent failure_breakdown rollups on server and local runs.
create index investigator_failure_category_idx
  on investigator_runs (runner_kind, started_at desc, id desc)
  where failure_category is not null;
