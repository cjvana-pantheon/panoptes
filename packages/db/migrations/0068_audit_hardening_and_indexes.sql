-- Wave 2 Security & Reliability Audit Hardening:
-- 1. Keyset & lookup indexes for PTaaS engagements, CTEM risk ranking, PQC TLS probes,
--    posture checks, alert sink deliveries, SBOM snapshots, PQC crypto assets, and cloud resources.
-- 2. Partial unique deduplication indexes on alert_sink_deliveries for multi-replica safety.
-- 3. Allow 'cloudflare' in cloud_accounts and cloud_resources provider constraints.

-- ===========================================================================
-- 1. Missing Query & Keyset Indexes
-- ===========================================================================
create index findings_engagement_id_idx
  on findings ((evidence ->> 'engagement_id'))
  where evidence ? 'engagement_id';

create index ctem_risk_scores_composite_finding_idx
  on ctem_risk_scores (composite_score desc, finding_id asc);

create index pqc_tls_probes_host_port_probed_idx
  on pqc_tls_probes (hostname, port, probed_at desc, id desc);

create index pqc_tls_probes_probed_idx
  on pqc_tls_probes (probed_at desc, id desc);

create index posture_checks_checked_idx
  on posture_checks (checked_at desc, id desc);

create index alert_sink_deliveries_delivered_idx
  on alert_sink_deliveries (delivered_at desc, id desc);

create index sbom_snapshots_created_idx
  on sbom_snapshots (created_at desc, id desc);

create index pqc_crypto_assets_observed_idx
  on pqc_crypto_assets (observed_at desc, id desc);

create index pqc_crypto_assets_finding_idx
  on pqc_crypto_assets (finding_id)
  where finding_id is not null;

create index cloud_resources_last_seen_idx
  on cloud_resources (last_seen_at desc, id desc);

-- ===========================================================================
-- 2. Multi-Replica Alert Sink Delivery Deduplication
-- ===========================================================================
-- Keep 'queued' (created by sinks.test) and 'sent' (appended by worker dispatch)
-- uniquely indexed separately so append-only queued -> sent transitions succeed
-- while duplicate concurrent sends for the same (sink_id, dedup_key) are impossible.
create unique index alert_sink_deliveries_sent_dedup_uidx
  on alert_sink_deliveries (sink_id, dedup_key)
  where status = 'sent';

create unique index alert_sink_deliveries_queued_dedup_uidx
  on alert_sink_deliveries (sink_id, dedup_key)
  where status = 'queued';

-- ===========================================================================
-- 3. Allow 'cloudflare' in Cloud Posture Provider Constraints
-- ===========================================================================
alter table cloud_accounts
  drop constraint cloud_accounts_provider_check,
  add constraint cloud_accounts_provider_check check (
    provider in ('aws', 'gcp', 'azure', 'cloudflare', 'kubernetes', 'ssh_host')
  );

alter table cloud_resources
  drop constraint cloud_resources_provider_check,
  add constraint cloud_resources_provider_check check (
    provider in ('aws', 'gcp', 'azure', 'cloudflare', 'kubernetes', 'ssh_host')
  );
