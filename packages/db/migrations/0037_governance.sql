-- A review includes only the internal inventory UUIDs explicitly selected by an operator.
create table governance_scope (
  singleton boolean primary key default true check (singleton),
  identity_ids uuid[] not null default '{}' check (cardinality(identity_ids) <= 250),
  review_days integer not null default 90 check (review_days between 1 and 365),
  version integer not null default 1 check (version > 0),
  changed_by uuid not null references accounts,
  changed_at timestamptz not null default now()
);

-- The ledger holds hashes of review subjects and their material attributes. It never
-- needs a second copy of the identities, their rights or the application schema.
create table governance_reviews (
  id bigserial primary key,
  kind text not null check (kind in ('grant','data')),
  subject text not null check (subject ~ '^[a-f0-9]{64}$'),
  revision text not null check (revision ~ '^[a-f0-9]{64}$'),
  decision text not null check (decision in (
    'keep','remove_requested','automatic','unclassified','credential','credential_derived',
    'payment','contact','network','business_figures','user_content','file_reference',
    'membership','sharing'
  )),
  reason text not null check (char_length(btrim(reason)) between 1 and 1000),
  reviewer_id uuid not null references accounts,
  reviewed_at timestamptz not null default now(),
  expires_at timestamptz,
  check ((kind = 'grant') = (decision in ('keep','remove_requested'))),
  check ((kind = 'grant') = (expires_at is not null)),
  check (expires_at is null or expires_at > reviewed_at)
);

create index governance_latest on governance_reviews(kind,subject,id desc);
revoke delete on governance_scope from panoptes_app;
revoke update, delete on governance_reviews from panoptes_app;
