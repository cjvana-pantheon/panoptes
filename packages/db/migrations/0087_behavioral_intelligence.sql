-- Behavioral Intelligence storage: subject behavioral profiles, multi-actor campaigns,
-- and explainable ML + statistical behavioral insights.
--
-- Untrusted subject identifiers, titles, summaries, indicators, and evidence payloads are
-- stored as raw data and wrapped by @panoptes/core TableRecord projections on read.
--
-- Least-privilege role contract:
-- - panoptes_app (API and worker runtime): SELECT, INSERT, UPDATE (no DELETE or TRUNCATE).
-- - panoptes_scanner: zero privileges.

create table public.behavioral_profiles (
  id uuid primary key default gen_random_uuid(),
  source text not null check (
    length(btrim(source)) between 1 and 100 and source !~ '[[:cntrl:]]'
  ),
  subject_kind text not null check (
    subject_kind in ('user', 'api_key', 'share_link', 'network', 'target')
  ),
  subject_id text not null check (
    length(btrim(subject_id)) between 1 and 300 and subject_id !~ '[[:cntrl:]]'
  ),
  window_name text not null check (
    window_name in ('24h', '7d', '30d', '90d')
  ),
  anomaly_score integer not null check (anomaly_score between 0 and 100),
  ml_pattern_class text not null check (
    ml_pattern_class in (
      'benign_routine',
      'credential_stuffing_spray',
      'impossible_travel_hijack',
      'privilege_escalation_chain',
      'data_exfiltration_staging',
      'lateral_token_abuse',
      'persistence_backdoor_install',
      'defense_evasion_tamper',
      'automated_scraping_beaconing',
      'supply_chain_deploy_abuse',
      'webhook_replay_flood',
      'insider_slow_burn_drift',
      'waf_evasion_origin_probe',
      'container_runtime_escape',
      'cloud_iam_control_plane_takeover',
      'ai_agent_mcp_abuse'
    )
  ),
  ml_confidence double precision not null check (
    ml_confidence >= 0 and ml_confidence <= 1
  ),
  autoencoder_error double precision not null check (
    autoencoder_error >= 0 and autoencoder_error < 'Infinity'::double precision
  ),
  epistemic_uncertainty double precision not null default 0 check (
    epistemic_uncertainty >= 0 and epistemic_uncertainty <= 1
  ),
  mahalanobis_distance double precision not null default 0 check (
    mahalanobis_distance >= 0 and mahalanobis_distance < 'Infinity'::double precision
  ),
  feature_vector jsonb not null check (jsonb_typeof(feature_vector) = 'object'),
  top_attributions jsonb not null default '[]'::jsonb check (
    jsonb_typeof(top_attributions) = 'array'
  ),
  baseline_deviations jsonb not null default '{}'::jsonb check (
    jsonb_typeof(baseline_deviations) = 'object'
  ),
  counterfactuals jsonb not null default '[]'::jsonb check (
    jsonb_typeof(counterfactuals) = 'array'
  ),
  model_version text not null check (
    length(btrim(model_version)) between 1 and 64 and model_version !~ '[[:cntrl:]]'
  ),
  event_count integer not null check (event_count >= 0),
  computed_at timestamptz not null default now(),
  unique (source, subject_kind, subject_id, window_name)
);

create index behavioral_profiles_score_idx
  on public.behavioral_profiles (anomaly_score desc, computed_at desc);

create index behavioral_profiles_class_score_idx
  on public.behavioral_profiles (ml_pattern_class, anomaly_score desc);

create table public.behavioral_campaigns (
  id uuid primary key default gen_random_uuid(),
  campaign_key text not null unique check (
    length(btrim(campaign_key)) between 1 and 200 and campaign_key !~ '[[:cntrl:]]'
  ),
  source text not null check (
    length(btrim(source)) between 1 and 100 and source !~ '[[:cntrl:]]'
  ),
  pattern_class text not null check (
    pattern_class in (
      'benign_routine',
      'credential_stuffing_spray',
      'impossible_travel_hijack',
      'privilege_escalation_chain',
      'data_exfiltration_staging',
      'lateral_token_abuse',
      'persistence_backdoor_install',
      'defense_evasion_tamper',
      'automated_scraping_beaconing',
      'supply_chain_deploy_abuse',
      'webhook_replay_flood',
      'insider_slow_burn_drift',
      'waf_evasion_origin_probe',
      'container_runtime_escape',
      'cloud_iam_control_plane_takeover',
      'ai_agent_mcp_abuse'
    )
  ),
  severity text not null check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  status text not null default 'active' check (
    status in ('active', 'monitoring', 'resolved')
  ),
  title text not null check (
    length(btrim(title)) between 1 and 300 and title !~ '[[:cntrl:]]'
  ),
  summary text not null check (length(btrim(summary)) between 1 and 4000),
  confidence double precision not null check (
    confidence >= 0 and confidence <= 1
  ),
  shared_indicators jsonb not null default '{}'::jsonb check (
    jsonb_typeof(shared_indicators) = 'object'
  ),
  actor_keys text[] not null default '{}',
  insight_count integer not null default 0 check (insight_count >= 0),
  first_seen_at timestamptz not null,
  last_seen_at timestamptz not null,
  updated_at timestamptz not null default now(),
  constraint behavioral_campaigns_seen_order_check check (last_seen_at >= first_seen_at)
);

create index behavioral_campaigns_status_sev_idx
  on public.behavioral_campaigns (status, severity, last_seen_at desc);

create table public.behavioral_insights (
  id uuid primary key default gen_random_uuid(),
  fingerprint text not null unique check (
    length(btrim(fingerprint)) between 1 and 128 and fingerprint !~ '[[:cntrl:]]'
  ),
  source text not null check (
    length(btrim(source)) between 1 and 100 and source !~ '[[:cntrl:]]'
  ),
  subject_kind text not null check (
    subject_kind in ('user', 'api_key', 'share_link', 'network', 'target')
  ),
  subject_id text not null check (
    length(btrim(subject_id)) between 1 and 300 and subject_id !~ '[[:cntrl:]]'
  ),
  pattern_class text not null check (
    pattern_class in (
      'benign_routine',
      'credential_stuffing_spray',
      'impossible_travel_hijack',
      'privilege_escalation_chain',
      'data_exfiltration_staging',
      'lateral_token_abuse',
      'persistence_backdoor_install',
      'defense_evasion_tamper',
      'automated_scraping_beaconing',
      'supply_chain_deploy_abuse',
      'webhook_replay_flood',
      'insider_slow_burn_drift',
      'waf_evasion_origin_probe',
      'container_runtime_escape',
      'cloud_iam_control_plane_takeover',
      'ai_agent_mcp_abuse'
    )
  ),
  severity text not null check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  status text not null default 'open' check (
    status in ('open', 'acknowledged', 'dismissed', 'promoted_to_case')
  ),
  anomaly_score integer not null check (anomaly_score between 0 and 100),
  ml_confidence double precision not null check (
    ml_confidence >= 0 and ml_confidence <= 1
  ),
  autoencoder_error double precision not null check (
    autoencoder_error >= 0 and autoencoder_error < 'Infinity'::double precision
  ),
  epistemic_uncertainty double precision not null default 0 check (
    epistemic_uncertainty >= 0 and epistemic_uncertainty <= 1
  ),
  mahalanobis_distance double precision not null default 0 check (
    mahalanobis_distance >= 0 and mahalanobis_distance < 'Infinity'::double precision
  ),
  markov_surprise double precision not null default 0 check (
    markov_surprise >= 0 and markov_surprise <= 1
  ),
  beaconing_score double precision not null default 0 check (
    beaconing_score >= 0 and beaconing_score <= 1
  ),
  kill_chain_stages text[] not null default '{}',
  mitre_techniques text[] not null default '{}',
  title text not null check (
    length(btrim(title)) between 1 and 300 and title !~ '[[:cntrl:]]'
  ),
  summary text not null check (length(btrim(summary)) between 1 and 4000),
  feature_attributions jsonb not null default '[]'::jsonb check (
    jsonb_typeof(feature_attributions) = 'array'
  ),
  counterfactuals jsonb not null default '[]'::jsonb check (
    jsonb_typeof(counterfactuals) = 'array'
  ),
  evidence jsonb not null default '{}'::jsonb check (jsonb_typeof(evidence) = 'object'),
  event_ids bigint[] not null default '{}',
  model_version text not null check (
    length(btrim(model_version)) between 1 and 64 and model_version !~ '[[:cntrl:]]'
  ),
  case_id uuid references public.cases (id) on delete set null,
  campaign_id uuid references public.behavioral_campaigns (id) on delete set null,
  first_seen_at timestamptz not null,
  last_seen_at timestamptz not null,
  reviewed_by_account_id uuid references public.accounts (id),
  reviewed_at timestamptz,
  review_note text check (
    review_note is null or length(btrim(review_note)) between 1 and 2000
  ),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint behavioral_insights_seen_order_check check (last_seen_at >= first_seen_at)
);

create index behavioral_insights_status_score_idx
  on public.behavioral_insights (status, anomaly_score desc, last_seen_at desc);

create index behavioral_insights_subject_idx
  on public.behavioral_insights (subject_kind, subject_id, last_seen_at desc);

create index behavioral_insights_case_idx
  on public.behavioral_insights (case_id)
  where case_id is not null;

create index behavioral_insights_campaign_idx
  on public.behavioral_insights (campaign_id)
  where campaign_id is not null;

revoke all on public.behavioral_profiles, public.behavioral_campaigns, public.behavioral_insights
  from public, panoptes_app, panoptes_scanner;
grant select, insert, update on public.behavioral_profiles, public.behavioral_campaigns, public.behavioral_insights
  to panoptes_app;
revoke delete, truncate on public.behavioral_profiles, public.behavioral_campaigns, public.behavioral_insights
  from panoptes_app;
