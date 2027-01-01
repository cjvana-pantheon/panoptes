-- 0100_network_flow_and_vault_sources.sql
-- Lets SIEM events and hourly rollups come from network flow logs and Vault audit logs.

-- NOT VALID skips a scan of every stored event while the tables are locked. Each stored row already
-- passed the old check, which allowed fewer values, and new rows are checked as usual.
alter table public.siem_events
  drop constraint siem_events_source_type_check,
  add constraint siem_events_source_type_check check (
    source_type in (
      'ocsf',
      'cef',
      'syslog',
      'cloud_audit',
      'waf_http',
      'k8s_audit',
      'dns_query',
      'scm_audit',
      'network_flow',
      'vault_audit',
      'ebpf_edr',
      'app_activity',
      'custom'
    )
  ) not valid;

alter table public.siem_rollups_hourly
  drop constraint siem_rollups_hourly_source_type_check,
  add constraint siem_rollups_hourly_source_type_check check (
    source_type in (
      'ocsf',
      'cef',
      'syslog',
      'cloud_audit',
      'waf_http',
      'k8s_audit',
      'dns_query',
      'scm_audit',
      'network_flow',
      'vault_audit',
      'ebpf_edr',
      'app_activity',
      'custom'
    )
  ) not valid;
