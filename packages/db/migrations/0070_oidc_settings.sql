-- Live database-backed OIDC SSO configuration and AES-256-GCM encrypted client secret.
--
-- Both singleton tables are excluded from logical backups (scripts/backup.mjs):
-- oidc_settings holds the server-only multi-replica state_cookie_key, and
-- oidc_client_secrets holds the AES-256-GCM encrypted OIDC client secret.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT, UPDATE, DELETE (no TRUNCATE).
-- - panoptes_scanner: zero privileges.

create table oidc_settings (
  singleton boolean primary key default true check (singleton = true),
  enabled boolean not null default false,
  issuer text not null check (
    length(issuer) between 1 and 2048
    and issuer = btrim(issuer)
    and issuer ~ '^https://'
  ),
  client_id text not null check (
    length(client_id) between 1 and 256
    and client_id = btrim(client_id)
    and client_id !~ '[[:space:]]'
  ),
  label text not null default 'SSO' check (
    length(label) between 1 and 48
    and label = btrim(label)
    and label ~ '^[ -~]{1,48}$'
    and label !~ '[<>]'
  ),
  allowed_domains text[] not null default '{}' check (
    cardinality(allowed_domains) <= 200
    and array_position(allowed_domains, null) is null
    and array_position(allowed_domains, '') is null
  ),
  allowed_emails text[] not null default '{}' check (
    cardinality(allowed_emails) <= 500
    and array_position(allowed_emails, null) is null
    and array_position(allowed_emails, '') is null
  ),
  admin_groups text[] not null default '{}' check (
    cardinality(admin_groups) <= 100
    and array_position(admin_groups, null) is null
    and array_position(admin_groups, '') is null
  ),
  scopes text not null default 'openid email profile' check (
    length(scopes) between 6 and 512
    and scopes = btrim(scopes)
  ),
  state_cookie_key text not null check (
    state_cookie_key ~ '^[0-9a-f]{64}$'
  ),
  updated_by_account_id uuid references accounts (id) on delete set null,
  updated_at timestamptz not null default now(),
  check (
    not enabled
    or cardinality(allowed_domains) > 0
    or cardinality(allowed_emails) > 0
  )
);

create table oidc_client_secrets (
  singleton boolean primary key default true check (singleton = true)
    references oidc_settings (singleton) on delete cascade,
  ciphertext text not null check (
    length(ciphertext) between 40 and 8192
    and ciphertext ~ '^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]+$'
  ),
  secret_masked text not null check (
    length(secret_masked) between 4 and 64
  ),
  secret_fingerprint text not null check (
    secret_fingerprint ~ '^[0-9a-f]{64}$'
  ),
  updated_at timestamptz not null default now()
);

revoke all on oidc_settings, oidc_client_secrets from public, panoptes_scanner;

grant select, insert, update, delete on oidc_settings, oidc_client_secrets to panoptes_app;
revoke truncate on oidc_settings, oidc_client_secrets from panoptes_app;
