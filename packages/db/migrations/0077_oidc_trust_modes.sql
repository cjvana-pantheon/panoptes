-- Configurable OIDC trust modes (allowlist, existing_accounts, idp_groups, issuer)
-- and allowed_groups for member access mapping without email-domain allowlists.
--
-- Defaults preserve 100% backwards-compatible fail-closed allowlist behavior for
-- existing installations. Least-privilege role grants from 0070_oidc_settings.sql
-- remain unchanged (panoptes_app CRUD without TRUNCATE; panoptes_scanner none).

alter table oidc_settings
  add column trust_mode text not null default 'allowlist' check (
    trust_mode in ('allowlist', 'existing_accounts', 'idp_groups', 'issuer')
  ),
  add column allowed_groups text[] not null default '{}' check (
    cardinality(allowed_groups) <= 100
    and array_position(allowed_groups, null) is null
    and array_position(allowed_groups, '') is null
  ),
  drop constraint oidc_settings_check,
  add constraint oidc_settings_trust_policy_check check (
    not enabled
    or (
      trust_mode = 'allowlist'
      and (cardinality(allowed_domains) > 0 or cardinality(allowed_emails) > 0)
    )
    or (
      trust_mode = 'idp_groups'
      and (cardinality(allowed_groups) > 0 or cardinality(admin_groups) > 0)
    )
    or trust_mode in ('existing_accounts', 'issuer')
  );
