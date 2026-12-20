-- Local authentication credentials: scrypt passwords, WebAuthn passkeys,
-- and short-lived single-use WebAuthn challenges.
--
-- Least-privilege role contract:
-- - panoptes_app: CRUD (without TRUNCATE) on account_passwords and account_passkeys;
--   SELECT/INSERT/DELETE (without UPDATE or TRUNCATE) on webauthn_challenges.
-- - panoptes_scanner: zero privileges on all three credential tables.

create table account_passwords (
  account_id uuid primary key references accounts (id) on delete cascade,
  password_hash text not null check (
    length(password_hash) between 32 and 512
    and password_hash ~ '^scrypt\$[0-9]+\$[0-9]+\$[0-9]+\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$'
  ),
  updated_at timestamptz not null default now()
);

create table account_passkeys (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references accounts (id) on delete cascade,
  credential_id text not null unique check (
    length(credential_id) between 1 and 1400
    and credential_id ~ '^[A-Za-z0-9_-]+$'
  ),
  public_key_spki bytea not null check (octet_length(public_key_spki) between 32 and 4096),
  algorithm integer not null check (algorithm in (-7, -8, -257)),
  sign_count bigint not null default 0 check (sign_count >= 0),
  transports text[] not null default '{}' check (
    cardinality(transports) <= 16
    and array_position(transports, null) is null
    and array_position(transports, '') is null
  ),
  label text not null check (
    length(label) <= 80
    and length(btrim(label)) between 1 and 80
  ),
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);

create index account_passkeys_account_created_idx
  on account_passkeys (account_id, created_at desc);

create table webauthn_challenges (
  id uuid primary key default gen_random_uuid(),
  challenge text not null unique check (
    length(challenge) between 32 and 128
    and challenge ~ '^[A-Za-z0-9_-]+$'
  ),
  kind text not null check (kind in ('register', 'authenticate')),
  account_id uuid references accounts (id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  check (
    (kind = 'register' and account_id is not null)
    or (kind = 'authenticate' and account_id is null)
  )
);

create index webauthn_challenges_expires_at_idx
  on webauthn_challenges (expires_at, id);

create index webauthn_challenges_account_id_idx
  on webauthn_challenges (account_id)
  where account_id is not null;

revoke all on account_passwords, account_passkeys, webauthn_challenges
  from public, panoptes_scanner;

grant select, insert, update, delete on account_passwords, account_passkeys to panoptes_app;
revoke truncate on account_passwords, account_passkeys from panoptes_app;

grant select, insert, delete on webauthn_challenges to panoptes_app;
revoke update, truncate on webauthn_challenges from panoptes_app;
