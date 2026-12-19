-- Synthetic generic reference migration for the PostgreSQL `security_monitor` read-only schema.
-- Defines the 25 built-in SaaS / Supabase views consumed by Panoptes's monitor collector.
-- App-specific views can be added in your database and registered via PANOPTES_MONITOR_EXTRA_VIEWS
-- or PANOPTES_MONITOR_CONFIG_PATH without modifying Panoptes.

CREATE SCHEMA IF NOT EXISTS security_monitor;

CREATE OR REPLACE VIEW security_monitor.auth_audit_entries AS
SELECT
  id,
  created_at,
  ip_address,
  payload ->> 'action' AS action,
  payload ->> 'actor_id' AS actor_id,
  payload ->> 'log_type' AS log_type
FROM auth.audit_log_entries;

CREATE OR REPLACE VIEW security_monitor.auth_sessions AS
SELECT
  id,
  user_id,
  created_at,
  updated_at,
  refreshed_at,
  not_after,
  aal::text AS aal,
  host(ip) AS ip_address,
  user_agent
FROM auth.sessions;

CREATE OR REPLACE VIEW security_monitor.auth_users AS
SELECT
  id,
  email,
  created_at,
  last_sign_in_at,
  banned_until,
  deleted_at
FROM auth.users;

CREATE OR REPLACE VIEW security_monitor.organizations AS
SELECT
  id,
  created_at,
  owner_user_id
FROM public.organizations;

CREATE OR REPLACE VIEW security_monitor.subscriptions AS
SELECT
  id,
  user_id,
  organization_id,
  tier,
  status,
  paused_at,
  created_at,
  updated_at
FROM public.subscriptions;

CREATE OR REPLACE VIEW security_monitor.admin_users AS
SELECT
  user_id,
  role,
  created_at
FROM public.admin_users;

CREATE OR REPLACE VIEW security_monitor.organization_members AS
SELECT
  id,
  organization_id,
  user_id,
  role,
  created_at,
  updated_at
FROM public.organization_members;

CREATE OR REPLACE VIEW security_monitor.project_members AS
SELECT
  id,
  project_id,
  user_id,
  role,
  added_by,
  created_at,
  updated_at,
  expires_at
FROM public.project_members;

CREATE OR REPLACE VIEW security_monitor.organization_invites AS
SELECT
  id,
  organization_id,
  role,
  status,
  invited_by,
  created_at,
  expires_at,
  accepted_at
FROM public.organization_invites;

CREATE OR REPLACE VIEW security_monitor.project_invites AS
SELECT
  id,
  project_id,
  role,
  status,
  invited_by,
  created_at,
  expires_at,
  accepted_at
FROM public.project_invites;

CREATE OR REPLACE VIEW security_monitor.admin_ai_allowance_actions AS
SELECT
  id,
  request_id,
  grant_id,
  action,
  changed_by,
  created_at
FROM public.admin_ai_allowance_actions;

CREATE OR REPLACE VIEW security_monitor.admin_credit_actions AS
SELECT
  id,
  request_id,
  user_id,
  organization_id,
  action,
  changed_by,
  created_at
FROM public.admin_credit_actions;

CREATE OR REPLACE VIEW security_monitor.admin_subscription_actions AS
SELECT
  id,
  subscription_id,
  user_id,
  organization_id,
  action,
  changed_by,
  created_at
FROM public.admin_subscription_actions;

CREATE OR REPLACE VIEW security_monitor.admin_trial_extensions AS
SELECT
  id,
  user_id,
  previous_ends_at,
  new_ends_at,
  changed_by,
  created_at
FROM public.admin_trial_extensions;

CREATE OR REPLACE VIEW security_monitor.enterprise_access_audit AS
SELECT
  request_id,
  grant_id,
  organization_id,
  action,
  operator_role,
  changed_by,
  created_at
FROM public.enterprise_access_audit;

CREATE OR REPLACE VIEW security_monitor.app_config_changes AS
SELECT
  id,
  setting_name,
  changed_by,
  created_at
FROM public.app_config_changes;

CREATE OR REPLACE VIEW security_monitor.agent_credentials AS
SELECT
  id,
  user_id,
  organization_id,
  project_id,
  scopes,
  audience,
  expires_at,
  last_used_at,
  revoked_at,
  created_at
FROM public.agent_api_keys;

CREATE OR REPLACE VIEW security_monitor.agent_requests AS
SELECT
  id,
  agent_credential_id,
  user_id,
  organization_id,
  project_id,
  op,
  http_status,
  error_kind,
  dry_run,
  surface,
  created_at
FROM public.agent_request_log;

CREATE OR REPLACE VIEW security_monitor.rate_limit_attempts AS
SELECT
  id,
  address,
  subject_kind,
  user_id,
  endpoint_name,
  attempt_count,
  window_start,
  created_at
FROM public.rate_limit_attempts;

CREATE OR REPLACE VIEW security_monitor.agent_rate_limit_attempts AS
SELECT
  id,
  agent_credential_id,
  op_class,
  attempt_count,
  window_start,
  expires_at,
  created_at
FROM public.agent_rate_limit_attempts;

CREATE OR REPLACE VIEW security_monitor.catalog_rls_status AS
SELECT
  n.nspname::text AS table_schema,
  c.relname::text AS table_name,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced,
  (SELECT count(*)::integer FROM pg_policy p WHERE p.polrelid = c.oid) AS policy_count
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p');

CREATE OR REPLACE VIEW security_monitor.catalog_definer_functions AS
SELECT
  n.nspname::text AS function_schema,
  p.proname::text AS function_name,
  pg_get_function_identity_arguments(p.oid)::text AS identity_args,
  EXISTS (
    SELECT 1 FROM unnest(coalesce(p.proconfig, ARRAY[]::text[])) cfg WHERE cfg LIKE 'search_path=%'
  ) AS has_search_path,
  has_function_privilege('anon', p.oid, 'EXECUTE') AS anon_execute,
  has_function_privilege('authenticated', p.oid, 'EXECUTE') AS authenticated_execute,
  EXISTS (
    SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
    WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'
  ) AS public_execute
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public' AND p.prosecdef;

CREATE OR REPLACE VIEW security_monitor.webhook_receipts AS
SELECT
  provider,
  event_id,
  event_type,
  status,
  attempts,
  received_at,
  processed_at,
  updated_at
FROM internal.webhook_receipts;

CREATE OR REPLACE VIEW security_monitor.cron_jobs AS
SELECT
  jobid,
  jobname,
  schedule,
  active,
  nodename,
  database,
  username
FROM cron.job;

CREATE OR REPLACE VIEW security_monitor.share_lookup_events AS
SELECT
  id,
  occurred_at,
  share_family,
  outcome,
  token_hash_prefix,
  client_address
FROM internal.share_lookup_events;
