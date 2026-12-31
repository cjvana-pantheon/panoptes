import * as values from '@panoptes/core';
import { expect, it } from 'vitest';
import { withRuntimeTestDb } from './testing.js';

// Check the installed constraints, including final alterations by later migrations.
// Activity action names are extensible. Only the listed fields use closed sets.
const fields: Record<string, readonly string[]> = {
  'accounts.role': values.ACCOUNT_ROLES,
  'provider_feeds.provider': values.PROVIDER_NAMES,
  'dependabot_alerts.state': values.DEPENDABOT_STATES,
  'dependabot_alerts.severity': values.dependabotAlertSchema.shape.severity.options,
  'api_tokens.scopes': values.SCOPES,
  'audit_log.actor_kind': values.ACTOR_KINDS,
  'audit_log.outcome': values.AUDIT_OUTCOMES,
  'audit_log.error_code': values.ERROR_CODES,
  'assets.kind': values.ASSET_KINDS,
  'findings.status': values.FINDING_STATUSES,
  'findings.severity': values.SEVERITIES,
  'findings.source': values.FINDING_SOURCES,
  'finding_comments.author_kind': values.ACTOR_KINDS,
  'jobs.state': values.JOB_STATES,
  'events.actor_kind': values.EVENT_ACTOR_KINDS,
  'events.outcome': values.EVENT_OUTCOMES,
  'events.address_lists': values.ADDRESS_LISTS,
  'identities.kind': values.IDENTITY_KINDS,
  'address_list_entries.list': values.ADDRESS_LISTS,
  'address_list_entries.source': values.ADDRESS_SOURCES,
  'address_sources.source': values.ADDRESS_SOURCES,
  'address_sources.last_outcome': values.ADDRESS_SOURCE_OUTCOMES,
  'address_sources.last_class': values.ADDRESS_SOURCE_CLASSES,
  'detections.kind': values.DETECTION_KINDS,
  'detections.severity': values.SEVERITIES,
  'detection_versions.created_by_kind': values.ACTOR_KINDS,
  'alerts.state': values.ALERT_STATES,
  'alerts.severity': values.SEVERITIES,
  'alerts.actor_kind': values.EVENT_ACTOR_KINDS,
  'cases.status': values.CASE_STATUSES,
  'cases.verdict': values.CASE_VERDICTS,
  'cases.severity': values.SEVERITIES,
  'cases.written_by_kind': values.ACTOR_KINDS,
  'case_notes.author_kind': values.ACTOR_KINDS,
  'analysis_items.kind': values.ANALYSIS_KINDS,
  'analysis_items.state': values.ANALYSIS_STATES,
  'analysis_items.verdict': values.ANALYSIS_VERDICTS,
  'analysis_items.completed_by_kind': values.ACTOR_KINDS,
  'response_actions.state': values.RESPONSE_ACTION_STATES,
  'response_actions.proposed_by_kind': values.ACTOR_KINDS,
  'reference_lists.value_type': values.LIST_VALUE_TYPES,
  'reference_lists.created_by_kind': values.ACTOR_KINDS,
  'reference_list_entries.added_by_kind': values.ACTOR_KINDS,
  'hunts.state': values.HUNT_STATES,
  'hunts.started_by_kind': values.ACTOR_KINDS,
  'hunt_matches.severity': values.SEVERITIES,
  'report_finding_history.transition': values.REPORT_TRANSITIONS,
  'report_finding_history.source': values.FINDING_SOURCES,
  'report_finding_history.severity': values.SEVERITIES,
  'model_settings.key_check': values.MODEL_KEY_CHECKS,
  'model_settings.key_limit_reset': values.MODEL_KEY_RESETS,
  'model_settings.active_provider': values.MODEL_PROVIDERS,
  'model_calls.provider': values.MODEL_PROVIDERS,
  'model_calls.profile': values.MODEL_PROFILES,
  'model_calls.router': values.MODEL_ROUTERS,
  'model_calls.state': values.MODEL_CALL_STATES,
  'model_calls.cost_source': values.MODEL_COST_SOURCES,
  'model_calls.error_class': values.MODEL_CALL_ERRORS,
  'model_calls.actor_kind': values.ACTOR_KINDS,
  'model_provider_secrets.provider': values.MODEL_PROVIDERS,
  'scan_jobs.state': values.JOB_STATES,
  'scan_engine_runs.engine': values.SCANNER_ENGINES,
  'scan_engine_runs.outcome': values.SCAN_ENGINE_RUN_OUTCOMES,
  'inventory_items.ecosystem': values.INVENTORY_ECOSYSTEMS,
  'inventory_items.kind': values.INVENTORY_KINDS,
  'inventory_items.scope': values.DEPENDENCY_SCOPES,
  'investigator_runs.runner_kind': values.RUNNER_KINDS,
  'investigator_runs.failure_category': values.RUN_FAILURE_CATEGORIES,
  'security_searches.requested_targets': values.SEARCH_TARGETS,
  'security_searches.state': values.SEARCH_STATES,
  'security_searches.mode': values.SEARCH_MODES,
  'security_searches.fallback_reason': values.SEARCH_FALLBACK_REASONS,
  'intel_items.severity': values.SEVERITIES,
  'intel_items.review_state': values.INTEL_REVIEW_STATES,
  'intel_matches.ecosystem': values.INVENTORY_ECOSYSTEMS,
  'intel_matches.state': values.INTEL_MATCH_STATES,
  'intel_signals.exploit_sources': values.EXPLOIT_SOURCES,
  'registry_versions.ecosystem': values.REGISTRY_ECOSYSTEMS,
  'registry_versions.outcome': values.REGISTRY_OUTCOMES,
  'registry_versions.not_run_class': values.REGISTRY_CLASSES,
  'registry_versions.removed': values.REGISTRY_REMOVALS,
  'supply_seen.ecosystem': values.REGISTRY_ECOSYSTEMS,
  'release_notes.outcome': values.REGISTRY_OUTCOMES,
  'release_notes.not_run_class': values.REGISTRY_CLASSES,
  'image_refs.outcome': values.REGISTRY_OUTCOMES,
  'image_refs.not_run_class': values.IMAGE_CLASSES,
  'image_digests.outcome': values.REGISTRY_OUTCOMES,
  'image_digests.not_run_class': values.IMAGE_CLASSES,
  'chains.status': values.CHAIN_STATUSES,
  'chains.kind': values.CHAIN_KINDS,
  'chains.severity': values.SEVERITIES,
  'chains.triaged_by_kind': values.ACTOR_KINDS,
  'chains.live_state': values.CHAIN_LIVE_STATES,
  'graph_target_marks.marked_by_kind': values.ACTOR_KINDS,
  'pull_requests.state': values.PULL_REQUEST_STATES,
  'pull_requests.review_state': values.REVIEW_READ_STATES,
  'domains.added_by_kind': values.ACTOR_KINDS,
  'discovered_hosts.resolution': values.HOST_RESOLUTIONS,
  'discovered_hosts.not_run_class': values.DISCOVERY_CLASSES,
  'discovered_repos.visibility': values.REPO_VISIBILITIES,
  'discovery_runs.kind': values.DISCOVERY_KINDS,
  'discovery_runs.outcome': values.DISCOVERY_OUTCOMES,
  'discovery_runs.not_run_class': values.DISCOVERY_CLASSES,
  'activity_sources.label': values.MONITOR_SOURCE_LABELS,
  'activity_sources.last_outcome': values.COLLECTION_OUTCOMES,
  'activity_sources.last_error_class': values.SOURCE_ERROR_CLASSES,
  'activity_sources.tls': values.SOURCE_TLS,
  'activity_sources.catalog_outcome': values.CATALOG_OUTCOMES,
  'activity_sources.catalog_error_class': values.SOURCE_ERROR_CLASSES,
  'activity_views.error_class': values.SOURCE_ERROR_CLASSES,
  'deep_audit_runs.mode': values.DEEP_AUDIT_MODES,
  'deep_audit_runs.state': values.DEEP_AUDIT_RUN_STATES,
  'deep_audit_runs.model_profile': values.MODEL_PROFILES,
  'deep_audit_runs.trigger_source': values.DEEP_AUDIT_TRIGGER_SOURCES,
  'ci_gate_policies.fail_on': values.CI_GATE_FAIL_ON_LEVELS,
  'ci_gate_policies.llm_audit_mode': values.CI_LLM_AUDIT_MODES,
  'ci_gate_policies.llm_audit_block_on': values.CI_LLM_AUDIT_BLOCK_ON,
  'deep_audit_units.status': values.DEEP_AUDIT_UNIT_STATUSES,
  'deep_audit_findings.verdict': values.DEEP_AUDIT_VERDICTS,
  'deep_audit_findings.severity': values.SEVERITIES,
  'deep_audit_findings.confidence': values.DEEP_AUDIT_CONFIDENCES,
  'ciem_snapshots.source': values.CIEM_SOURCES,
  'ciem_access_entries.principal_kind': values.CIEM_PRINCIPAL_KINDS,
  'ciem_access_entries.resource_kind': values.CIEM_RESOURCE_KINDS,
  'ciem_access_entries.privilege': values.CIEM_PRIVILEGES,
  'data_classifications.resource_kind': values.DSPM_RESOURCE_KINDS,
  'data_classifications.data_class': values.DSPM_DATA_CLASSES,
  'data_classifications.exposure': values.DSPM_EXPOSURES,
  'data_classifications.encryption': values.DSPM_ENCRYPTIONS,
  'data_classifications.source': values.DSPM_SOURCES,
  'hosted_baselines.provider': values.HOSTED_PROVIDERS,
  'hosted_drift_checks.provider': values.HOSTED_PROVIDERS,
  'hosted_drift_checks.status': values.HOSTED_CHECK_STATUSES,
  'control_rule_mappings.framework': values.COMPLIANCE_FRAMEWORKS,
  'control_rule_mappings.finding_source': values.FINDING_SOURCES,
  'control_changes.evidence_kind': values.CONTROL_EVIDENCE_KINDS,
  'control_changes.drill_outcome': values.CONTROL_DRILL_OUTCOMES,
  'control_drills.framework': values.COMPLIANCE_FRAMEWORKS,
  'control_drills.drill_kind': values.CONTROL_DRILL_KINDS,
  'control_drills.outcome': values.CONTROL_DRILL_OUTCOMES,
  'finding_suppressions.action': values.SUPPRESSION_ACTIONS,
  'finding_suppressions.target_severity': values.SUPPRESSION_TARGET_SEVERITIES,
  'deployed_commits.environment': values.DEPLOYED_ENVIRONMENTS,
  'deployed_commits.provider': values.DEPLOYED_COMMIT_PROVIDERS,
  'desktop_release_feeds.last_status': values.DESKTOP_FEED_STATUSES,
  'desktop_release_checks.status': values.DESKTOP_FEED_STATUSES,
  'finding_remediation_briefs.created_by_kind': values.ACTOR_KINDS,
  'intake_reports.format': values.INTAKE_FORMATS,
  'cloud_accounts.provider': [...values.CLOUD_POSTURE_PROVIDERS, 'cloudflare'],
  'cloud_accounts.environment': values.CLOUD_ENVIRONMENTS,
  'cloud_accounts.last_status': values.CLOUD_SCAN_STATUSES,
  'cloud_resources.provider': [...values.CLOUD_POSTURE_PROVIDERS, 'cloudflare'],
  'cloud_resources.resource_kind': values.CLOUD_RESOURCE_KINDS,
  'cloud_resources.exposure': values.CLOUD_EXPOSURES,
  'posture_checks.engine': values.POSTURE_CHECK_ENGINES,
  'posture_checks.severity': values.SEVERITIES,
  'posture_checks.status': values.POSTURE_CHECK_STATUSES,
  'sbom_snapshots.format': values.SBOM_FORMATS,
  'sbom_snapshots.generator': values.SBOM_GENERATORS,
  'pqc_crypto_assets.asset_type': values.PQC_ASSET_TYPES,
  'pqc_crypto_assets.primitive': values.PQC_PRIMITIVES,
  'pqc_crypto_assets.pqc_status': values.PQC_STATUSES,
  'pqc_tls_probes.cnsa2_verdict': values.PQC_TLS_VERDICTS,
  'compliance_sla_rules.framework': values.COMPLIANCE_FRAMEWORKS,
  'compliance_sla_rules.severity': values.SEVERITIES,
  'compliance_evidence_exports.framework': values.COMPLIANCE_EXPORT_FRAMEWORKS,
  'compliance_evidence_exports.format': values.COMPLIANCE_EXPORT_FORMATS,
  'pentest_engagements.methodology': values.PENTEST_METHODOLOGIES,
  'pentest_engagements.status': values.PENTEST_ENGAGEMENT_STATUSES,
  'pentest_retests.verification_mode': values.PENTEST_VERIFICATION_MODES,
  'pentest_retests.status': values.PENTEST_RETEST_STATUSES,
  'threat_model_snapshots.scope_kind': values.THREAT_MODEL_SCOPES,
  'threat_model_snapshots.generator': values.THREAT_MODEL_GENERATORS,
  'inbox_topics.kind': values.INBOX_TOPICS,
  'inbox_runtime.channel': values.INBOX_CHANNELS,
  'inbox_notices.kind': values.INBOX_KINDS,
  'inbox_notices.subject': values.INBOX_SUBJECTS,
  'inbox_notices.severity': values.SEVERITIES,
  'inbox_notices.outcome': values.INBOX_OUTCOMES,
  'inbox_notices.delivery': values.INBOX_DELIVERY,
  'inbox_attempts.result': values.INBOX_RESULTS,
  'alert_sinks.kind': values.ALERT_SINK_KINDS,
  'alert_sinks.min_severity': values.SEVERITIES,
  'alert_sink_deliveries.subject_kind': values.ALERT_SINK_SUBJECT_KINDS,
  'alert_sink_deliveries.status': values.ALERT_SINK_DELIVERY_STATUSES,
  'vex_statements.format': values.VEX_FORMATS,
  'vex_statements.status': values.VEX_STATUSES,
  'vex_statements.justification': values.VEX_JUSTIFICATIONS,
  'license_policies.scope_kind': values.LICENSE_POLICY_SCOPES,
  'license_policies.distribution_context': values.DISTRIBUTION_CONTEXTS,
  'license_policies.permissive_action': values.LICENSE_POLICY_ACTIONS,
  'license_policies.weak_copyleft_action': values.LICENSE_POLICY_ACTIONS,
  'license_policies.strong_copyleft_action': values.LICENSE_POLICY_ACTIONS,
  'license_policies.network_copyleft_action': values.LICENSE_POLICY_ACTIONS,
  'license_policies.prohibited_action': values.LICENSE_POLICY_ACTIONS,
  'license_policies.unknown_action': values.LICENSE_POLICY_ACTIONS,
  'license_ignore_rules.target_stage': values.LICENSE_TARGET_STAGES,
  'software_catalog.license_tier': values.LICENSE_TIERS,
  'software_catalog.source_kind': values.SOFTWARE_SOURCE_KINDS,
  'cloud_resource_metadata.managed_by': values.RESOURCE_MANAGERS,
  'cloud_resource_metadata.trust_level': values.TRUST_LEVELS,
  'cloud_resource_metadata.trust_level_source': values.TRUST_LEVEL_SOURCES,
  'cloud_resource_metadata.declared_trust_level': values.TRUST_LEVELS,
  'cloud_resource_metadata.declared_environment': values.LABEL_ENVIRONMENTS,
  'cloud_resource_metadata.os_build_source': values.OS_BUILD_SOURCES,
  'cloud_resource_metadata.environment': values.CLOUD_ENVIRONMENTS,
  'cloud_resource_metadata.patch_status': values.FLEET_PATCH_STATUSES,
  'cloud_resource_software.source_layer': values.RESOURCE_SOFTWARE_LAYERS,
  'software_cves.severity': values.SEVERITIES,
  'workload_bindings.patch_status': values.BINDING_PATCH_STATUSES,
  'inventory_settings.default_trust_level': values.TRUST_LEVELS,
  'resource_classification_rules.trust_level': values.TRUST_LEVELS,
  'resource_classification_rules.environment': values.CLOUD_ENVIRONMENTS,
  'rollout_profiles.trust_level': values.TRUST_LEVELS,
  'rollout_profiles.update_mechanism': values.ROLLOUT_UPDATE_MECHANISMS,
  'rollout_profiles.impact_scope': values.ROLLOUT_IMPACT_SCOPES,
  'rescan_requests.trigger_source': values.RESCAN_TRIGGER_SOURCES,
  'rescan_requests.status': values.RESCAN_REQUEST_STATUSES,
  'rescan_requests.requested_by_kind': values.ACTOR_KINDS,
  'cve_exploitability_ratings.rating': values.EXPLOITABILITY_RATINGS,
  'cve_exploitability_ratings.lower_only_target_severity': values.SEVERITIES,
  'cve_exploitability_ratings.baseline_exposure': values.CLOUD_EXPOSURES,
  'cve_exploitability_ratings.baseline_kev': values.KEV_STATES,
  'cve_exploitability_rating_exposures.exposure': values.CLOUD_EXPOSURES,
  'cve_exploitation_reports.reported_by_kind': values.ACTOR_KINDS,
  'cve_exposed_service_reports.reported_by_kind': values.ACTOR_KINDS,
  'cve_exploitability_analyses.kev_state': values.KEV_STATES,
  'cve_exploitability_analyses.exposure': values.CLOUD_EXPOSURES,
  'cve_exploitability_analyses.risk_band': values.RISK_BANDS,
  'cve_exploitability_analyses.trust_level': values.TRUST_LEVELS,
  'cve_exploitability_analyses.actor_kind': values.ACTOR_KINDS,
  'cve_exploitability_analyses.raw_severity': values.SEVERITIES,
  'cve_exploitability_analyses.effective_severity': values.SEVERITIES,
  'cve_exploitability_analyses.rating': values.EXPLOITABILITY_RATINGS,
  'cve_exploitability_analyses.source': values.EXPLOITABILITY_SOURCES,
  'cve_exploitability_analyses.confidence': values.EXPLOITABILITY_CONFIDENCES,
  'cve_exploitability_analyses.shadow_proposed_rating': values.EXPLOITABILITY_RATINGS,
  'cve_review_state.outcome': values.CVE_REVIEW_OUTCOMES,
  'public_advisory_drafts.status': values.PUBLIC_TRACKER_STATUSES,
  'public_advisory_drafts.approval_state': values.ADVISORY_APPROVAL_STATES,
  'ticketing_sync_policies.mode': values.TICKETING_SYNC_MODES,
  'ticketing_sync_policies.grouping_mode': values.TICKETING_GROUPING_MODES,
  'ticketing_sync_policies.min_severity': values.SEVERITIES,
  'ticketing_sync_policies.last_run_status': values.TICKETING_SYNC_RUN_STATUSES,
  'ticketing_sync_links.state': values.TICKETING_SYNC_LINK_STATES,
  'ticketing_sync_links.original_severity': values.SEVERITIES,
  'ticketing_sync_links.synced_severity': values.SEVERITIES,
  'ticketing_sync_links.pending_action': ['close', 'reopen'],
  'ticketing_sync_items.source_layer': values.RESOURCE_SOFTWARE_LAYERS,
  'ticketing_sync_items.original_severity': values.SEVERITIES,
  'ticketing_sync_items.effective_severity': values.SEVERITIES,
  'ticketing_sync_items.kev_state': values.KEV_STATES,
  'ticketing_sync_items.state': values.TICKETING_ITEM_STATES,
  'ticketing_sync_runs.mode': values.TICKETING_SYNC_MODES,
  'ticketing_sync_runs.status': values.TICKETING_SYNC_RUN_STATUSES,
  'ticketing_sync_runs.field_check': values.TICKETING_FIELD_CHECKS,
  'ticketing_sync_runs.coverage_status': values.COVERAGE_STATUSES,
  'ticketing_sync_run_actions.action': values.TICKET_ACTIONS,
  'ticketing_sync_run_actions.outcome': values.TICKET_ACTION_OUTCOMES,
  'behavioral_profiles.subject_kind': values.BEHAVIORAL_SUBJECT_KINDS,
  'behavioral_profiles.window_name': values.BEHAVIORAL_WINDOWS,
  'behavioral_profiles.ml_pattern_class': values.BEHAVIORAL_PATTERN_CLASSES,
  'behavioral_campaigns.pattern_class': values.BEHAVIORAL_PATTERN_CLASSES,
  'behavioral_campaigns.severity': values.SEVERITIES,
  'behavioral_campaigns.status': values.BEHAVIORAL_CAMPAIGN_STATUSES,
  'behavioral_insights.subject_kind': values.BEHAVIORAL_SUBJECT_KINDS,
  'behavioral_insights.pattern_class': values.BEHAVIORAL_PATTERN_CLASSES,
  'behavioral_insights.severity': values.SEVERITIES,
  'behavioral_insights.reviewed_severity': values.SEVERITIES,
  'behavioral_insights.status': values.BEHAVIORAL_INSIGHT_STATUSES,
  'finding_mitigations.mitigation_kind': values.MITIGATION_KINDS,
  'finding_mitigations.provider': values.WAF_PROVIDERS,
  'finding_mitigations.rule_mode': values.MITIGATION_RULE_MODES,
  'finding_mitigations.false_positive_risk': values.FALSE_POSITIVE_RISKS,
  'finding_mitigations.created_by_kind': values.ACTOR_KINDS,
  'remediation_followups.remediation_kind': values.REMEDIATION_KINDS,
  'remediation_followups.status': values.REMEDIATION_FOLLOWUP_STATUSES,
  'remediation_followups.priority': values.REMEDIATION_FOLLOWUP_PRIORITIES,
  'remediation_followups.created_by_kind': values.ACTOR_KINDS,
  'edr_sensors.producer': values.EDR_PRODUCERS,
  'edr_sensors.arch': values.EDR_SENSOR_ARCHS,
  'edr_sensors.status': values.EDR_SENSOR_STATUSES,
  'edr_events.producer': values.EDR_PRODUCERS,
  'edr_events.event_kind': values.EDR_EVENT_KINDS,
  'edr_events.severity': values.SEVERITIES,
  'edr_detections.severity': values.SEVERITIES,
  'edr_detections.status': values.EDR_DETECTION_STATUSES,
  'edr_detections.triaged_severity': values.SEVERITIES,
  'siem_events.source_type': values.SIEM_SOURCE_TYPES,
  'siem_rollups_hourly.source_type': values.SIEM_SOURCE_TYPES,
  'siem_events.outcome': values.SIEM_OUTCOMES,
  'siem_events.severity': values.SEVERITIES,
  'siem_events.waf_action': values.SIEM_WAF_ACTIONS,
  'siem_iocs.ioc_type': values.SIEM_IOC_TYPES,
  'siem_iocs.severity': values.SEVERITIES,
  'siem_iocs.created_by_kind': values.ACTOR_KINDS,
  'siem_correlation_rules.severity': values.SEVERITIES,
};

it('keeps the PostgreSQL vocabulary in sync with application records', () =>
  withRuntimeTestDb(async (app) => {
    const rows = await app<{ field: string; definition: string }[]>`
      select t.relname||'.'||a.attname as field,pg_get_constraintdef(c.oid) as definition
      from pg_constraint c join pg_class t on t.oid=c.conrelid
      join pg_attribute a on a.attrelid=t.oid and a.attnum=c.conkey[1]
      where c.connamespace='public'::regnamespace and c.contype='c' and cardinality(c.conkey)=1`;
    for (const [field, allowed] of Object.entries(fields)) {
      const installed = rows
        .filter((row) => row.field === field)
        .flatMap((row) =>
          [...row.definition.matchAll(/'([^']+)'::text/g)].map((match) => match[1])
        );
      expect(installed.sort(), field).toEqual([...allowed].sort());
    }
    const viewConstraint = rows.find((row) => row.field === 'activity_views.view')?.definition;
    expect(viewConstraint).toContain('^[a-z][a-z0-9_]{0,62}$');
    for (const view of values.MONITOR_VIEWS) {
      expect(view).toMatch(/^[a-z][a-z0-9_]{0,62}$/);
    }
    const archCommitConstraint = rows.find(
      (row) => row.field === 'architecture_snapshots.commit'
    )?.definition;
    expect(archCommitConstraint).toContain('^[0-9a-f]{40,64}$');
    const archHashConstraint = rows.find(
      (row) => row.field === 'architecture_snapshots.snapshot_hash'
    )?.definition;
    expect(archHashConstraint).toContain('^[0-9a-f]{64}$');
    for (const table of ['behavioral_profiles', 'behavioral_insights'] as const) {
      const epistemic = rows.find(
        (row) => row.field === `${table}.epistemic_uncertainty`
      )?.definition;
      expect(epistemic, `${table}.epistemic_uncertainty`).toContain(
        'epistemic_uncertainty >= (0)::double precision'
      );
      expect(epistemic, `${table}.epistemic_uncertainty`).toContain(
        'epistemic_uncertainty <= (1)::double precision'
      );
      const mahalanobis = rows.find(
        (row) => row.field === `${table}.mahalanobis_distance`
      )?.definition;
      expect(mahalanobis, `${table}.mahalanobis_distance`).toContain(
        'mahalanobis_distance >= (0)::double precision'
      );
      expect(mahalanobis, `${table}.mahalanobis_distance`).toContain(
        "mahalanobis_distance < 'Infinity'::double precision"
      );
      const counterfactuals = rows.find(
        (row) => row.field === `${table}.counterfactuals`
      )?.definition;
      expect(counterfactuals, `${table}.counterfactuals`).toContain(
        "jsonb_typeof(counterfactuals) = 'array'::text"
      );
    }
    for (const [field, options] of [
      [
        'behavioral_profiles.ml_pattern_class',
        values.TABLE_RECORDS.behavioral_profiles.row.shape.ml_pattern_class.options,
      ],
      [
        'behavioral_campaigns.pattern_class',
        values.TABLE_RECORDS.behavioral_campaigns.row.shape.pattern_class.options,
      ],
      [
        'behavioral_insights.pattern_class',
        values.TABLE_RECORDS.behavioral_insights.row.shape.pattern_class.options,
      ],
    ] as const) {
      const installed = rows
        .filter((row) => row.field === field)
        .flatMap((row) =>
          [...row.definition.matchAll(/'([^']+)'::text/g)].map((match) => match[1])
        );
      expect(installed.sort(), `TABLE_RECORDS:${field}`).toEqual([...options].sort());
    }
  }));
