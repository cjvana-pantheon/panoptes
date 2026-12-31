-- 0098_host_controls_and_checks.sql
-- Temporary controls that no WAF runs, and who last checked that a control works.

alter table public.finding_mitigations
  drop constraint finding_mitigations_mitigation_kind_check,
  add constraint finding_mitigations_mitigation_kind_check check (
    mitigation_kind in (
      'waf_rule',
      'rate_limit',
      'edge_block',
      'feature_flag',
      'network_acl',
      'seccomp_profile',
      'host_firewall',
      'k8s_network_policy'
    )
  ),
  add constraint finding_mitigations_host_provider_check check (
    mitigation_kind not in ('seccomp_profile', 'host_firewall', 'k8s_network_policy')
    or provider = 'other'
  ),
  add column checked_at timestamptz,
  add column checked_by_account_id uuid references public.accounts (id) on delete set null,
  add column check_evidence text check (
    check_evidence is null or length(btrim(check_evidence)) between 1 and 2000
  ),
  add constraint finding_mitigations_checked_meta_check check (
    (checked_at is null) = (check_evidence is null)
    and (checked_by_account_id is null or checked_at is not null)
  );
