-- Worker-owned checkpoints for explicitly configured, read-only provider activity.
-- No credential, arbitrary error string, URL or provider paging token is stored here.
-- Deactivated targets keep their checkpoints in case their scope is later restored.
create table provider_feeds (
  source text primary key check (length(source) between 1 and 100),
  provider text not null check (provider in ('github', 'netlify', 'supabase', 'cloudflare', 'stripe')),
  label text not null check (length(label) between 1 and 160),
  current_scope boolean not null default true,
  configured boolean not null default false,
  created_at timestamptz not null,
  next_attempt_at timestamptz not null,
  lease_id uuid,
  last_attempt_at timestamptz,
  last_ok_at timestamptz,
  last_error text check (last_error in (
    'invalid_setting', 'not_permitted', 'plan_required', 'rate_limited', 'not_found',
    'http_error', 'unreachable', 'too_large', 'malformed', 'window_full'
  )),
  collected_through timestamptz,
  last_usable_at timestamptz,
  last_received integer not null default 0 check (last_received >= 0),
  last_inserted integer not null default 0 check (last_inserted between 0 and last_received),
  inserted_total bigint not null default 0 check (inserted_total >= 0),
  deployment_state text check (deployment_state in (
    'requested', 'pending', 'success', 'failure', 'inactive', 'published', 'unpublished'
  )),
  deployment_environment text check (deployment_environment in (
    'production', 'staging', 'preview', 'other'
  )),
  deployment_at timestamptz,
  commit_sha text check (length(commit_sha) in (40,64)),
  previous_sha text check (length(previous_sha) in (40,64)),
  check (not configured or current_scope),
  check (source = 'provider-' || provider or source ~ ('^provider-' || provider || '-[0-9a-f]{16}$'))
);

-- Change history is summarized in the append-only audit log, with zero additional
-- index entries for ordinary capability traffic.
create index provider_changes_idx on audit_log (at desc, id desc)
  where capability = 'providers.collect' and actor_kind = 'system';
