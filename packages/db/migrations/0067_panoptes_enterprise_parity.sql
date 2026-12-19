-- Wave 2 Enterprise Defensive Parity Schema:
-- 1. Cloud / Instance / Host & Kubernetes Posture (CSPM / CWPP / KSPM / Host CIS)
-- 2. SBOM & CBOM Snapshots (Syft CycloneDX 1.7 / SPDX 2.3)
-- 3. Post-Quantum Cryptography (PQC) Crypto-Agility Inventory & Live TLS 1.3 Probes
-- 4. Expanded Compliance Frameworks (7 frameworks), Remediation SLAs & Audit Exports
-- 5. Pentest / Audit Engagements & Proof-of-Fix Retest Lifecycle (PTaaS)
-- 6. CTEM Blast-Radius Scores, Defensive STRIDE Threat Models & MITRE ATT&CK Coverage
-- 7. Multi-LLM Provider Support (OpenRouter, Anthropic, OpenAI, Gemini, Ollama)
-- 8. Multi-Channel Alert & Ticketing Sinks (Discord, Slack, PagerDuty, Linear, Jira, HMAC Webhook)
-- 9. Extended Provider Feeds, Assets, Findings, History & Intake Format Constraints
-- 10. Least-Privilege Grants (panoptes_app & panoptes_scanner)

-- ===========================================================================
-- 1. Cloud / Instance / Host & Kubernetes Posture
-- ===========================================================================
create table cloud_accounts (
  id uuid primary key default gen_random_uuid(),
  provider text not null check (provider in ('aws', 'gcp', 'azure', 'kubernetes', 'ssh_host')),
  account_key text not null check (valid_identifier(account_key)),
  display_name text not null check (length(btrim(display_name)) between 1 and 160),
  environment text not null default 'production'
    check (environment in ('production', 'staging', 'development', 'shared')),
  scope_config jsonb not null default '{}'::jsonb check (jsonb_typeof(scope_config) = 'object'),
  enabled boolean not null default true,
  last_scanned_at timestamptz,
  last_status text not null default 'not_run' check (last_status in ('ok', 'partial', 'error', 'not_run')),
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (provider, account_key)
);

create table cloud_resources (
  id uuid primary key default gen_random_uuid(),
  cloud_account_id uuid not null references cloud_accounts (id) on delete cascade,
  asset_id uuid references assets (id) on delete set null,
  provider text not null check (provider in ('aws', 'gcp', 'azure', 'kubernetes', 'ssh_host')),
  resource_kind text not null check (resource_kind in (
    'vm_instance', 'storage_bucket', 'iam_role', 'iam_user', 'iam_policy',
    'security_group', 'database_instance', 'k8s_cluster', 'k8s_namespace',
    'k8s_workload', 'k8s_rbac', 'host_os', 'docker_daemon'
  )),
  resource_uid text not null check (length(btrim(resource_uid)) between 1 and 400),
  name text not null check (length(btrim(name)) between 1 and 300),
  region text check (region is null or length(btrim(region)) between 1 and 80),
  exposure text not null default 'unknown'
    check (exposure in ('public', 'authenticated', 'private', 'unknown')),
  crown_jewel boolean not null default false,
  tags jsonb not null default '{}'::jsonb check (jsonb_typeof(tags) = 'object'),
  posture_attrs jsonb not null default '{}'::jsonb check (jsonb_typeof(posture_attrs) = 'object'),
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  unique (cloud_account_id, resource_kind, resource_uid)
);
create index cloud_resources_provider_exposure_idx
  on cloud_resources (provider, exposure, crown_jewel, last_seen_at desc);

create table posture_checks (
  id uuid primary key default gen_random_uuid(),
  cloud_account_id uuid references cloud_accounts (id) on delete cascade,
  cloud_resource_id uuid references cloud_resources (id) on delete cascade,
  repo_id uuid references repos (id) on delete cascade,
  engine text not null check (engine in ('cspm', 'kspm', 'host_cis', 'trivy_config', 'owasp_llm_mcp')),
  check_id text not null check (valid_identifier(check_id)),
  title text not null check (length(btrim(title)) between 1 and 300),
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  status text not null check (status in ('pass', 'fail', 'warn', 'error', 'skipped')),
  finding_id uuid references findings (id) on delete set null,
  evidence jsonb not null default '{}'::jsonb check (jsonb_typeof(evidence) = 'object'),
  checked_at timestamptz not null default now()
);
create index posture_checks_account_checked_idx on posture_checks (cloud_account_id, checked_at desc);
create index posture_checks_engine_status_idx on posture_checks (engine, status, checked_at desc);

-- ===========================================================================
-- 2. SBOM & CBOM Snapshots (Syft CycloneDX 1.7 / SPDX 2.3)
-- ===========================================================================
create table sbom_snapshots (
  id uuid primary key default gen_random_uuid(),
  repo_id uuid references repos (id) on delete cascade,
  branch text check (branch is null or length(branch) between 1 and 100),
  commit_sha text check (commit_sha is null or commit_sha ~ '^[0-9a-f]{7,64}$'),
  image_ref text check (image_ref is null or length(image_ref) between 1 and 400),
  format text not null check (format in ('cyclonedx_1_7', 'spdx_2_3', 'cbom_cyclonedx_1_7')),
  generator text not null check (generator in ('syft', 'panoptes_inventory', 'panoptes_pqc')),
  generator_version text not null check (length(btrim(generator_version)) between 1 and 64),
  digest_sha256 text not null check (digest_sha256 ~ '^[0-9a-f]{64}$'),
  component_count integer not null default 0 check (component_count >= 0),
  license_summary jsonb not null default '{}'::jsonb check (jsonb_typeof(license_summary) = 'object'),
  vuln_summary jsonb not null default '{}'::jsonb check (jsonb_typeof(vuln_summary) = 'object'),
  document jsonb not null check (jsonb_typeof(document) = 'object'),
  created_at timestamptz not null default now()
);
create index sbom_snapshots_repo_branch_idx on sbom_snapshots (repo_id, branch, format, created_at desc);

-- ===========================================================================
-- 3. Post-Quantum Cryptography (PQC) Crypto-Agility Inventory & TLS Probes
-- ===========================================================================
create table pqc_crypto_assets (
  id uuid primary key default gen_random_uuid(),
  repo_id uuid references repos (id) on delete cascade,
  branch text check (branch is null or length(branch) between 1 and 100),
  source_path text not null check (length(btrim(source_path)) between 1 and 1000),
  line_number integer check (line_number is null or line_number >= 1),
  asset_type text not null check (asset_type in ('algorithm', 'certificate', 'key', 'protocol', 'jwt', 'library')),
  algorithm text not null check (length(btrim(algorithm)) between 1 and 120),
  key_size_bits integer check (key_size_bits is null or key_size_bits between 1 and 65536),
  primitive text not null check (primitive in ('kem', 'signature', 'symmetric', 'hash', 'kdf', 'tls', 'unknown')),
  pqc_status text not null check (pqc_status in ('quantum_safe', 'hybrid_ready', 'vulnerable_2030', 'deprecated_now')),
  cnsa2_target text check (cnsa2_target is null or length(btrim(cnsa2_target)) <= 120),
  rule_id text check (rule_id is null or valid_identifier(rule_id)),
  finding_id uuid references findings (id) on delete set null,
  observed_at timestamptz not null default now(),
  unique (repo_id, branch, source_path, asset_type, algorithm)
);
create index pqc_crypto_assets_status_idx on pqc_crypto_assets (pqc_status, repo_id, observed_at desc);

create table pqc_tls_probes (
  id uuid primary key default gen_random_uuid(),
  domain_id uuid references domains (id) on delete cascade,
  hostname text not null check (length(btrim(hostname)) between 1 and 255),
  port integer not null default 443 check (port between 1 and 65535),
  tls_version text check (tls_version is null or length(tls_version) <= 32),
  cipher_suite text check (cipher_suite is null or length(cipher_suite) <= 120),
  key_exchange_group text check (key_exchange_group is null or length(key_exchange_group) <= 64),
  key_exchange_code integer check (key_exchange_code is null or key_exchange_code between 0 and 65535),
  pqc_hybrid_negotiated boolean not null default false,
  cert_sig_alg text check (cert_sig_alg is null or length(cert_sig_alg) <= 80),
  cert_key_alg text check (cert_key_alg is null or length(cert_key_alg) <= 80),
  cert_key_bits integer check (cert_key_bits is null or cert_key_bits >= 0),
  cnsa2_verdict text not null check (cnsa2_verdict in ('compliant', 'hybrid_ready', 'classical_only', 'legacy_insecure', 'error')),
  error text check (error is null or length(error) <= 1000),
  probed_at timestamptz not null default now()
);
create index pqc_tls_probes_host_idx on pqc_tls_probes (hostname, probed_at desc);

-- ===========================================================================
-- 4. Compliance Frameworks (7 Frameworks), SLAs & Audit Evidence Exports
-- ===========================================================================
alter table control_rule_mappings
  drop constraint control_rule_mappings_framework_check,
  add constraint control_rule_mappings_framework_check check (
    framework in ('soc2', 'iso27001', 'nist_csf_2', 'cis', 'owasp_asvs', 'owasp_llm', 'cnsa2_pqc')
  );

alter table control_rule_mappings
  drop constraint control_rule_mappings_finding_source_check,
  add constraint control_rule_mappings_finding_source_check check (
    finding_source is null
    or finding_source in (
      'scanner', 'intel', 'deep_analysis', 'detection', 'posture', 'pentest', 'pqc', 'cloud_posture'
    )
  );

create table compliance_sla_rules (
  id uuid primary key default gen_random_uuid(),
  framework text check (
    framework is null
    or framework in ('soc2', 'iso27001', 'nist_csf_2', 'cis', 'owasp_asvs', 'owasp_llm', 'cnsa2_pqc')
  ),
  severity text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  remediate_within_hours integer not null check (remediate_within_hours between 1 and 8760),
  retest_within_hours integer not null default 72 check (retest_within_hours between 1 and 2160),
  escalate_at_pct integer not null default 80 check (escalate_at_pct between 10 and 99),
  updated_by uuid references accounts (id) on delete set null,
  updated_at timestamptz not null default now(),
  unique nulls not distinct (framework, severity)
);

-- Seed sensible enterprise defaults (framework IS NULL = global default).
insert into compliance_sla_rules (framework, severity, remediate_within_hours, retest_within_hours) values
  (null, 'critical', 72, 24),
  (null, 'high', 336, 72),
  (null, 'medium', 720, 168),
  (null, 'low', 2160, 336),
  (null, 'info', 4320, 720)
on conflict do nothing;

create table compliance_evidence_exports (
  id uuid primary key default gen_random_uuid(),
  framework text not null check (
    framework in ('soc2', 'iso27001', 'nist_csf_2', 'cis', 'owasp_asvs', 'owasp_llm', 'cnsa2_pqc', 'all')
  ),
  format text not null check (format in ('json', 'csv', 'markdown', 'oscal_summary')),
  digest_sha256 text not null check (digest_sha256 ~ '^[0-9a-f]{64}$'),
  summary jsonb not null check (jsonb_typeof(summary) = 'object'),
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now()
);
create index compliance_evidence_exports_recent_idx on compliance_evidence_exports (created_at desc);

-- ===========================================================================
-- 5. Pentest / Audit Engagements & Proof-of-Fix Retest Lifecycle (PTaaS)
-- ===========================================================================
create table pentest_engagements (
  id uuid primary key default gen_random_uuid(),
  title text not null check (length(btrim(title)) between 1 and 200),
  vendor_or_team text not null check (length(btrim(vendor_or_team)) between 1 and 160),
  methodology text not null check (methodology in (
    'white_box', 'gray_box', 'black_box', 'architecture_review', 'cloud_audit', 'llm_red_team_report'
  )),
  scope_summary text not null check (length(btrim(scope_summary)) between 1 and 1000),
  target_repos text[] not null default '{}',
  target_domains text[] not null default '{}',
  status text not null default 'planned' check (status in ('planned', 'in_progress', 'remediation', 'retesting', 'closed')),
  started_at timestamptz,
  ended_at timestamptz,
  report_digest_sha256 text check (report_digest_sha256 is null or report_digest_sha256 ~ '^[0-9a-f]{64}$'),
  intake_report_id uuid references intake_reports (id) on delete set null,
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index pentest_engagements_status_idx on pentest_engagements (status, created_at desc);

create table pentest_retests (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid references pentest_engagements (id) on delete cascade,
  finding_id uuid not null references findings (id) on delete cascade,
  verification_mode text not null check (verification_mode in (
    'static_scan', 'passive_probe', 'posture_check', 'manual_attestation'
  )),
  scan_job_id uuid references scan_jobs (id) on delete set null,
  status text not null default 'requested'
    check (status in ('requested', 'running', 'verified_fixed', 'still_vulnerable', 'inconclusive')),
  requested_by uuid references accounts (id) on delete set null,
  verified_by uuid references accounts (id) on delete set null,
  evidence_summary text check (evidence_summary is null or length(btrim(evidence_summary)) <= 2000),
  evidence_digest_sha256 text check (evidence_digest_sha256 is null or evidence_digest_sha256 ~ '^[0-9a-f]{64}$'),
  requested_at timestamptz not null default now(),
  completed_at timestamptz
);
create index pentest_retests_finding_idx on pentest_retests (finding_id, requested_at desc);
create index pentest_retests_engagement_idx on pentest_retests (engagement_id, status, requested_at desc);

-- ===========================================================================
-- 6. CTEM Blast-Radius, Defensive STRIDE Threat Models & MITRE ATT&CK Coverage
-- ===========================================================================
create table ctem_risk_scores (
  finding_id uuid primary key references findings (id) on delete cascade,
  composite_score numeric(5,2) not null check (composite_score between 0 and 100),
  blast_radius_nodes integer not null default 0 check (blast_radius_nodes >= 0),
  reachable_crown_jewels integer not null default 0 check (reachable_crown_jewels >= 0),
  crown_jewel_weight numeric(4,2) not null default 1.0 check (crown_jewel_weight between 1.0 and 5.0),
  exposure_multiplier numeric(4,2) not null default 1.0 check (exposure_multiplier between 1.0 and 3.0),
  sla_due_at timestamptz,
  sla_breached boolean not null default false,
  factors jsonb not null default '{}'::jsonb check (jsonb_typeof(factors) = 'object'),
  computed_at timestamptz not null default now()
);
create index ctem_risk_scores_rank_idx on ctem_risk_scores (composite_score desc, sla_breached desc);

create table threat_model_snapshots (
  id uuid primary key default gen_random_uuid(),
  scope_kind text not null check (scope_kind in ('workspace', 'repo', 'service', 'cloud_account')),
  scope_key text not null check (valid_identifier(scope_key)),
  generator text not null check (generator in ('deterministic', 'deterministic_plus_llm')),
  model_call_id uuid references model_calls (id) on delete set null,
  stride_matrix jsonb not null check (jsonb_typeof(stride_matrix) = 'object'),
  tabletop_scenarios jsonb not null default '[]'::jsonb check (jsonb_typeof(tabletop_scenarios) = 'array'),
  llm_mcp_audit jsonb not null default '{}'::jsonb check (jsonb_typeof(llm_mcp_audit) = 'object'),
  evidence_hash text not null check (evidence_hash ~ '^[0-9a-f]{64}$'),
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now()
);
create index threat_model_snapshots_scope_idx on threat_model_snapshots (scope_kind, scope_key, created_at desc);

create table mitre_coverage_snapshots (
  id uuid primary key default gen_random_uuid(),
  framework_version text not null default 'enterprise-v16' check (length(btrim(framework_version)) between 1 and 40),
  covered_techniques integer not null check (covered_techniques >= 0),
  partial_techniques integer not null check (partial_techniques >= 0),
  blind_spot_techniques integer not null check (blind_spot_techniques >= 0),
  matrix jsonb not null check (jsonb_typeof(matrix) = 'object'),
  created_at timestamptz not null default now()
);
create index mitre_coverage_snapshots_recent_idx on mitre_coverage_snapshots (created_at desc);

-- ===========================================================================
-- 7. Multi-LLM Provider Support (OpenRouter, Anthropic, OpenAI, Gemini, Ollama)
-- ===========================================================================
alter table model_provider_secrets
  drop constraint model_provider_secrets_provider_check,
  add constraint model_provider_secrets_provider_check check (
    provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama')
  ),
  drop constraint model_provider_secrets_key_masked_check,
  add constraint model_provider_secrets_key_masked_check check (
    length(key_masked) between 4 and 64
  ),
  add column endpoint_url text check (endpoint_url is null or (endpoint_url ~ '^https?://[^\s]+$' and length(endpoint_url) <= 500)),
  add column zdr_enforced boolean not null default true,
  add column default_model text check (default_model is null or length(btrim(default_model)) between 1 and 190),
  add column metadata jsonb not null default '{}'::jsonb check (jsonb_typeof(metadata) = 'object');

alter table model_settings
  add column active_provider text not null default 'openrouter'
    check (active_provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama')),
  add column provider_status jsonb not null default '{}'::jsonb
    check (jsonb_typeof(provider_status) = 'object');

alter table model_calls
  add column provider text not null default 'openrouter'
    check (provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama'));
create index model_calls_provider_reserved_idx on model_calls (provider, reserved_at desc);

-- Keep provider immutable after reservation alongside profile, purpose, and router.
create or replace function public.guard_model_call()
returns trigger
language plpgsql
set search_path = pg_catalog
as $$
begin
  if old.state = 'reserved' and new.state <> 'reserved' then
    return new;
  end if;
  if new.id = old.id
     and new.provider = old.provider
     and new.profile = old.profile
     and new.purpose = old.purpose
     and new.router = old.router
     and new.requested_models = old.requested_models
     and new.reserved_micros = old.reserved_micros
     and new.actor_kind = old.actor_kind
     and new.actor_id is not distinct from old.actor_id
     and new.reserved_at = old.reserved_at then
    if old.state = 'settled' and old.error_class = 'abandoned' and old.cost_source = 'bound'
       and new.state = 'settled' and new.cost_source = 'reported'
       and (new.cost_micros <= old.cost_micros or new.error_class = 'cost_over_bound') then
      return new;
    end if;
    if old.state = 'settled'
       and (old.error_class = 'abandoned' or old.error_class is null)
       and old.cost_source = 'bound'
       and new.state = 'settled' and new.cost_source = 'bound'
       and new.cost_micros >= old.cost_micros
       and (new.cost_micros = old.cost_micros or new.error_class = 'cost_over_bound')
       and new.error_class in ('cost_over_bound', 'unexpected_model') then
      return new;
    end if;
  end if;
  raise exception 'a model call records its outcome once';
end;
$$;

-- ===========================================================================
-- 8. Multi-Channel Alert & Ticketing Sinks
-- ===========================================================================
create table alert_sinks (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('discord', 'slack', 'pagerduty', 'linear', 'jira', 'webhook')),
  name text not null check (length(btrim(name)) between 1 and 120),
  enabled boolean not null default false,
  min_severity text not null default 'high' check (min_severity in ('info', 'low', 'medium', 'high', 'critical')),
  topics text[] not null default array['finding', 'alert', 'case_opened', 'overdue'],
  target_config jsonb not null default '{}'::jsonb check (jsonb_typeof(target_config) = 'object'),
  last_delivery_at timestamptz,
  last_error text check (last_error is null or length(last_error) <= 500),
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (kind, name)
);

-- Encrypted sink credentials (webhook URLs, API tokens, HMAC-SHA256 signing secrets).
-- Omitted from backups; zero privileges for panoptes_scanner.
create table alert_sink_secrets (
  sink_id uuid primary key references alert_sinks (id) on delete cascade,
  key_version smallint not null default 1 check (key_version = 1),
  iv bytea not null check (octet_length(iv) = 12),
  ciphertext bytea not null check (octet_length(ciphertext) between 1 and 4096),
  auth_tag bytea not null check (octet_length(auth_tag) = 16),
  secret_masked text not null check (length(secret_masked) between 4 and 64),
  secret_fingerprint text not null check (secret_fingerprint ~ '^[0-9a-f]{64}$'),
  updated_at timestamptz not null default now(),
  updated_by uuid references accounts (id) on delete set null
);

create table alert_sink_deliveries (
  id uuid primary key default gen_random_uuid(),
  sink_id uuid not null references alert_sinks (id) on delete cascade,
  notice_id uuid references inbox_notices (id) on delete set null,
  subject_kind text not null check (subject_kind in ('finding', 'alert', 'case', 'notice', 'test', 'autoupdate')),
  subject_id uuid,
  dedup_key text not null check (length(btrim(dedup_key)) between 1 and 255),
  status text not null check (status in ('queued', 'sent', 'failed', 'rate_limited', 'skipped')),
  http_status integer check (http_status is null or http_status between 100 and 599),
  external_ref text check (external_ref is null or length(external_ref) <= 300),
  attempts smallint not null default 1 check (attempts between 1 and 5),
  error_class text check (error_class is null or length(error_class) <= 64),
  delivered_at timestamptz not null default now()
);
create index alert_sink_deliveries_sink_idx on alert_sink_deliveries (sink_id, delivered_at desc);
create index alert_sink_deliveries_dedup_idx on alert_sink_deliveries (sink_id, dedup_key);

-- ===========================================================================
-- 9. Extend Existing Constraints (findings, history, assets, providers, intake)
-- ===========================================================================
alter table findings
  drop constraint findings_source_check,
  add constraint findings_source_check check (
    source in (
      'scanner', 'intel', 'deep_analysis', 'detection', 'posture',
      'pentest', 'pqc', 'cloud_posture'
    )
  );

alter table report_finding_history
  drop constraint report_finding_history_source_check,
  add constraint report_finding_history_source_check check (
    source in (
      'scanner', 'intel', 'deep_analysis', 'detection', 'posture',
      'pentest', 'pqc', 'cloud_posture'
    )
  );

alter table assets
  drop constraint assets_kind_check,
  add constraint assets_kind_check check (
    kind in (
      'repo', 'branch', 'package', 'action_pin', 'container_image', 'runtime',
      'database_object', 'edge_function', 'site', 'domain', 'account', 'pull_request',
      'cloud_account', 'vm_instance', 'storage_bucket', 'iam_principal',
      'k8s_cluster', 'k8s_workload', 'host', 'llm_endpoint', 'mcp_server'
    )
  );

alter table provider_feeds
  drop constraint provider_feeds_provider_check,
  add constraint provider_feeds_provider_check check (
    provider in (
      'github', 'netlify', 'supabase', 'cloudflare', 'stripe', 'dependabot',
      'aws', 'gcp', 'azure', 'gitlab', 'vercel', 'okta', 'auth0',
      'google_workspace', 'sentry', 'datadog'
    )
  );

alter table intake_reports
  drop constraint intake_reports_format_check,
  add constraint intake_reports_format_check check (
    format in (
      'issues', 'sarif', 'cyclonedx', 'opengrep',
      'burp', 'zap', 'nuclei', 'trivy', 'csv', 'markdown'
    )
  );

-- ===========================================================================
-- 10. Least-Privilege Grants (panoptes_app & panoptes_scanner)
-- ===========================================================================
-- panoptes_app: standard CRUD on mutable config/tracking tables; append-only on history tables.
grant select, insert, update on cloud_accounts, cloud_resources, compliance_sla_rules,
  pentest_engagements, pentest_retests, ctem_risk_scores, alert_sinks to panoptes_app;
revoke delete, truncate on cloud_accounts, cloud_resources, compliance_sla_rules,
  pentest_engagements, pentest_retests, ctem_risk_scores, alert_sinks from panoptes_app;

grant select, insert, update, delete on alert_sink_secrets, pqc_crypto_assets to panoptes_app;
revoke truncate on alert_sink_secrets, pqc_crypto_assets from panoptes_app;

grant select, insert on posture_checks, sbom_snapshots, pqc_tls_probes,
  compliance_evidence_exports, threat_model_snapshots, mitre_coverage_snapshots,
  alert_sink_deliveries to panoptes_app;
revoke update, delete, truncate on posture_checks, sbom_snapshots, pqc_tls_probes,
  compliance_evidence_exports, threat_model_snapshots, mitre_coverage_snapshots,
  alert_sink_deliveries from panoptes_app;

-- panoptes_scanner: strictly scoped to scanner-owned tables; ZERO access to alert_sink_secrets
-- or non-scanner tables.
grant select on cloud_accounts, compliance_sla_rules to panoptes_scanner;
grant update (last_scanned_at, last_status, updated_at) on cloud_accounts to panoptes_scanner;
grant select, insert, update on cloud_resources, ctem_risk_scores to panoptes_scanner;
grant select, insert, update, delete on pqc_crypto_assets to panoptes_scanner;
grant select, insert on posture_checks, sbom_snapshots, pqc_tls_probes to panoptes_scanner;
revoke update, delete, truncate on posture_checks, sbom_snapshots, pqc_tls_probes
  from panoptes_scanner;
grant select, update (status, scan_job_id, evidence_summary, evidence_digest_sha256, completed_at)
  on pentest_retests to panoptes_scanner;
revoke all on alert_sinks, alert_sink_secrets, alert_sink_deliveries,
  compliance_evidence_exports, pentest_engagements, threat_model_snapshots,
  mitre_coverage_snapshots
  from panoptes_scanner;
