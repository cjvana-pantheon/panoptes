-- Panoptes PostgreSQL / Supabase Security Monitor Template
--
-- Copyright (c) 2026 Panoptes Contributors
-- SPDX-License-Identifier: MIT
--
-- Permission is hereby granted, free of charge, to any person obtaining a copy
-- of this software and associated documentation files (the "Software"), to deal
-- in the Software without restriction, including without limitation the rights
-- to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
-- copies of the Software, and to permit persons to whom the Software is
-- furnished to do so, subject to the following conditions:
--
-- The above copyright notice and this permission notice shall be included in all
-- copies or substantial portions of the Software.
--
-- THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
-- IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
-- FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
-- AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
-- LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
-- OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
-- SOFTWARE.
--
-- =============================================================================
-- OVERVIEW & SECURITY INVARIANTS
-- =============================================================================
-- This migration template creates a least-privilege `security_monitor` schema
-- and a NOLOGIN group role (`panoptes_monitor_reader`) for Panoptes database
-- posture and telemetry collection.
--
-- Security model:
--   1. `panoptes_monitor_reader` holds NO role attributes (no SUPERUSER,
--      CREATEDB, CREATEROLE, REPLICATION, or BYPASSRLS) and NO grants on any
--      application base tables.
--   2. Views in `security_monitor` execute with their owner's privileges (the
--      migration owner, typically `postgres`), so `panoptes_monitor_reader` can
--      read only the narrow allowlisted columns exposed by each view.
--   3. Views expose IDs, timestamps, actors, actions, outcomes, and caller IP
--      addresses only. Never expose raw tokens, password hashes, API key
--      secrets, webhook payloads, SQL/cron command text, or free-form user
--      content in `security_monitor`.
--   4. Do NOT add `security_monitor` or `security_monitor_internal` to exposed
--      PostgREST / Data API schemas.
--
-- Out-of-band login role creation (run manually by the database owner; NEVER
-- commit passwords into git):
--
--   CREATE ROLE panoptes_collector LOGIN
--     PASSWORD '<strong-random-password>'
--     NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
--     IN ROLE panoptes_monitor_reader;
--   ALTER ROLE panoptes_collector SET default_transaction_read_only = on;
--   ALTER ROLE panoptes_collector SET statement_timeout = '15s';
--
-- Then point Panoptes at a direct (non-pooled) TLS PostgreSQL URL for
-- `panoptes_collector` via PANOPTES_MONITOR_DATABASE_URL.

-- =============================================================================
-- SECTION 1: LEAST-PRIVILEGE ROLE AND SCHEMAS (UNIVERSAL POSTGRESQL & SUPABASE)
-- =============================================================================

-- Roles are cluster-wide, so migrations must handle replays idempotently.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'panoptes_monitor_reader'
  ) THEN
    CREATE ROLE panoptes_monitor_reader
      NOLOGIN NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END $$;

-- Enforce least-privilege role attributes and read-only session defaults.
ALTER ROLE panoptes_monitor_reader
  NOLOGIN NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE panoptes_monitor_reader SET default_transaction_read_only = on;
ALTER ROLE panoptes_monitor_reader SET statement_timeout = '15s';

CREATE SCHEMA IF NOT EXISTS security_monitor;
CREATE SCHEMA IF NOT EXISTS security_monitor_internal;

COMMENT ON SCHEMA security_monitor IS
  'Narrow read-only security posture and telemetry views for Panoptes (panoptes_monitor_reader only). Never expose via Data API.';
COMMENT ON SCHEMA security_monitor_internal IS
  'Private helper functions and append-only telemetry backing tables for security_monitor views. Never expose via Data API.';

-- Revoke schema access from PUBLIC and (when present on Supabase) client roles.
REVOKE ALL ON SCHEMA security_monitor FROM PUBLIC;
REVOKE ALL ON SCHEMA security_monitor_internal FROM PUBLIC;

DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
      EXECUTE format('REVOKE ALL ON SCHEMA security_monitor FROM %I', r);
      EXECUTE format('REVOKE ALL ON SCHEMA security_monitor_internal FROM %I', r);
      EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA security_monitor REVOKE ALL ON TABLES FROM %I', r);
    END IF;
  END LOOP;
END $$;

GRANT USAGE ON SCHEMA security_monitor TO panoptes_monitor_reader;

ALTER DEFAULT PRIVILEGES IN SCHEMA security_monitor REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA security_monitor GRANT SELECT ON TABLES TO panoptes_monitor_reader;

-- =============================================================================
-- SECTION 2: STANDARD CATALOG POSTURE VIEWS (UNIVERSAL POSTGRESQL & SUPABASE)
-- =============================================================================

-- 2.1 Row-Level Security posture across every public base and partitioned table.
CREATE OR REPLACE VIEW security_monitor.catalog_rls_status AS
SELECT
  n.nspname::text AS table_schema,
  c.relname::text AS table_name,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced,
  (
    SELECT count(*)::integer
    FROM pg_catalog.pg_policy p
    WHERE p.polrelid = c.oid
  ) AS policy_count
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p');

COMMENT ON VIEW security_monitor.catalog_rls_status IS
  'Row-level security flags and policy counts for every public base table (read by panoptes_monitor_reader).';

-- 2.2 SECURITY DEFINER routine inventory: search_path pinning and client EXECUTE grants,
-- without exposing function source bodies. Handles both vanilla PostgreSQL and Supabase roles.
CREATE OR REPLACE VIEW security_monitor.catalog_definer_functions AS
SELECT
  n.nspname::text AS function_schema,
  p.proname::text AS function_name,
  pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
  EXISTS (
    SELECT 1
    FROM unnest(COALESCE(p.proconfig, ARRAY[]::text[])) AS cfg
    WHERE cfg LIKE 'search_path=%'
  ) AS has_search_path,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'anon')
      THEN pg_catalog.has_function_privilege('anon', p.oid, 'EXECUTE')
    ELSE false
  END AS anon_execute,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'authenticated')
      THEN pg_catalog.has_function_privilege('authenticated', p.oid, 'EXECUTE')
    ELSE false
  END AS authenticated_execute,
  pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE') AS public_execute
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND p.prosecdef
  AND p.prokind IN ('f', 'p');

COMMENT ON VIEW security_monitor.catalog_definer_functions IS
  'search_path pinning and execute grant posture for public SECURITY DEFINER routines, without source text.';

-- 2.3 Guarded pg_cron job inventory without a pg_depend link on cron.job.
-- Reading cron.job via dynamic SQL avoids blocking managed Postgres upgrades that drop and
-- recreate pg_cron, and omits the command column so embedded headers or Vault calls never leak.
CREATE OR REPLACE FUNCTION security_monitor_internal.list_cron_jobs()
RETURNS TABLE (
  jobid bigint,
  jobname text,
  schedule text,
  active boolean,
  nodename text,
  database text,
  username text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF pg_catalog.to_regclass('cron.job') IS NULL THEN
    RETURN;
  END IF;

  RETURN QUERY EXECUTE
    'SELECT j.jobid, j.jobname, j.schedule, j.active, j.nodename, j.database, j.username FROM cron.job j ORDER BY j.jobid';
END;
$$;

COMMENT ON FUNCTION security_monitor_internal.list_cron_jobs() IS
  'Read-only dynamic helper for security_monitor.cron_jobs; avoids pg_cron upgrade dependency and omits command text.';

REVOKE ALL ON FUNCTION security_monitor_internal.list_cron_jobs() FROM PUBLIC;
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
      EXECUTE format('REVOKE ALL ON FUNCTION security_monitor_internal.list_cron_jobs() FROM %I', r);
    END IF;
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION security_monitor_internal.list_cron_jobs() TO panoptes_monitor_reader;

CREATE OR REPLACE VIEW security_monitor.cron_jobs AS
SELECT
  j.jobid,
  j.jobname,
  j.schedule,
  j.active,
  j.nodename,
  j.database,
  j.username
FROM security_monitor_internal.list_cron_jobs() j;

COMMENT ON VIEW security_monitor.cron_jobs IS
  'pg_cron job inventory (name, schedule, active state, target metadata) without command text.';

-- =============================================================================
-- SECTION 3: APPEND-ONLY PUBLIC SHARE-TOKEN LOOKUP TELEMETRY (READY TO USE)
-- =============================================================================
-- Records public share-link lookup outcomes using a 12-hex SHA-256 prefix only
-- (never raw tokens or full hashes) so Panoptes can detect token-guessing and
-- scraping bursts without storing secret material.

CREATE TABLE IF NOT EXISTS security_monitor_internal.share_lookup_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  share_family text NOT NULL CHECK (char_length(btrim(share_family)) BETWEEN 1 AND 128),
  outcome text NOT NULL CHECK (outcome IN ('ok', 'miss', 'expired', 'revoked', 'rate_limited')),
  token_hash_prefix text NOT NULL CHECK (token_hash_prefix ~ '^[0-9a-f]{12}$'),
  client_address inet
);

CREATE INDEX IF NOT EXISTS share_lookup_events_occurred_at_idx
  ON security_monitor_internal.share_lookup_events (occurred_at DESC, id);

CREATE INDEX IF NOT EXISTS share_lookup_events_family_outcome_idx
  ON security_monitor_internal.share_lookup_events (share_family, outcome, occurred_at DESC);

ALTER TABLE security_monitor_internal.share_lookup_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE security_monitor_internal.share_lookup_events FROM PUBLIC;

CREATE OR REPLACE FUNCTION security_monitor_internal.refuse_share_lookup_event_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  RAISE EXCEPTION 'share_lookup_events is append-only' USING ERRCODE = '42501';
END;
$$;

REVOKE ALL ON FUNCTION security_monitor_internal.refuse_share_lookup_event_change() FROM PUBLIC;

DROP TRIGGER IF EXISTS share_lookup_events_append_only
  ON security_monitor_internal.share_lookup_events;
CREATE TRIGGER share_lookup_events_append_only
  BEFORE UPDATE OR DELETE ON security_monitor_internal.share_lookup_events
  FOR EACH ROW
  EXECUTE FUNCTION security_monitor_internal.refuse_share_lookup_event_change();

DROP TRIGGER IF EXISTS share_lookup_events_no_truncate
  ON security_monitor_internal.share_lookup_events;
CREATE TRIGGER share_lookup_events_no_truncate
  BEFORE TRUNCATE ON security_monitor_internal.share_lookup_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION security_monitor_internal.refuse_share_lookup_event_change();

CREATE OR REPLACE VIEW security_monitor.share_lookup_events AS
SELECT
  e.id,
  e.occurred_at,
  e.share_family,
  e.outcome,
  e.token_hash_prefix,
  host(e.client_address) AS client_address
FROM security_monitor_internal.share_lookup_events e;

COMMENT ON VIEW security_monitor.share_lookup_events IS
  'Append-only public share-token lookup outcomes (12-hex SHA-256 prefix only, never raw tokens).';

-- =============================================================================
-- SECTION 4: EXAMPLE SAAS / SUPABASE TELEMETRY VIEWS
-- =============================================================================
-- Uncomment or adapt the views below to match your application's schema.
-- Panoptes tolerates missing views cleanly and reports which views are active.
--
-- 4.1 Supabase Auth views (enable when `auth.audit_log_entries` and
-- `auth.sessions` exist in your project):
--
-- CREATE OR REPLACE VIEW security_monitor.auth_audit_entries AS
-- SELECT
--   e.id,
--   e.created_at,
--   e.ip_address,
--   e.payload ->> 'action' AS action,
--   e.payload ->> 'actor_id' AS actor_id,
--   e.payload ->> 'log_type' AS log_type
-- FROM auth.audit_log_entries e;
--
-- CREATE OR REPLACE VIEW security_monitor.auth_sessions AS
-- SELECT
--   s.id,
--   s.user_id,
--   s.created_at,
--   s.updated_at,
--   s.refreshed_at,
--   s.not_after,
--   s.aal::text AS aal,
--   host(s.ip) AS ip_address,
--   s.user_agent
-- FROM auth.sessions s;
--
-- CREATE OR REPLACE VIEW security_monitor.auth_users AS
-- SELECT
--   u.id,
--   u.email,
--   u.created_at,
--   u.last_sign_in_at,
--   u.banned_until,
--   u.deleted_at
-- FROM auth.users u;
--
-- 4.2 Multi-tenant organization and membership views (adapt table/column names
-- to match your SaaS schema):
--
-- CREATE OR REPLACE VIEW security_monitor.organizations AS
-- SELECT
--   o.id,
--   o.created_at,
--   (
--     SELECT m.user_id
--     FROM public.organization_members m
--     WHERE m.organization_id = o.id
--       AND m.role = 'owner'
--     ORDER BY m.created_at, m.user_id
--     LIMIT 1
--   ) AS owner_user_id
-- FROM public.organizations o;
--
-- CREATE OR REPLACE VIEW security_monitor.organization_members AS
-- SELECT
--   m.id,
--   m.organization_id,
--   m.user_id,
--   m.role::text AS role,
--   m.created_at,
--   m.updated_at
-- FROM public.organization_members m;
--
-- 4.3 Webhook receipt metadata (omit raw JSON payloads, signatures, error
-- details, lease tokens, and customer email addresses):
--
-- CREATE OR REPLACE VIEW security_monitor.webhook_receipts AS
-- SELECT
--   r.provider::text AS provider,
--   r.provider_event_id::text AS event_id,
--   r.event_type::text AS event_type,
--   r.status::text AS status,
--   r.attempts::integer AS attempts,
--   r.received_at,
--   r.processed_at,
--   r.updated_at
-- FROM public.webhook_receipts r;

-- =============================================================================
-- SECTION 5: FINAL LOCKDOWN GRANTS ON ALL VIEWS IN `security_monitor`
-- =============================================================================

REVOKE ALL ON ALL TABLES IN SCHEMA security_monitor FROM PUBLIC;
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
      EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA security_monitor FROM %I', r);
    END IF;
  END LOOP;
END $$;

GRANT SELECT ON ALL TABLES IN SCHEMA security_monitor TO panoptes_monitor_reader;
