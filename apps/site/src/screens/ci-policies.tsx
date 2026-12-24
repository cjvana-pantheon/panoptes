// CI gate policy & budgeted Cloudflare security-audit-skill PR audit configuration panel.
// Reads ci_gate.policy_list (read scope, zero 403s for non-admins), saves via admin-only
// ci_gate.policy_set, tracks per-repo & desk monthly spend, and renders a live least-privilege
// GitHub Actions workflow snippet requiring zero LLM provider API keys in target repositories.
import {
  ArrowClockwise,
  Check,
  Copy,
  Key,
  ShieldCheck,
  ShieldWarning,
} from '@phosphor-icons/react';
import { isRepoName } from '@panoptes/core';
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { getInstallationIdentity } from '../brand-mark.js';
import { formatTime, shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Field, INPUT, Link, useApp } from '../ui.js';
import {
  CI_GATE_ENGINE_CATALOG,
  CI_GATE_FAIL_ON_LABELS,
  CI_GATE_FAIL_ON_LEVELS,
  CI_LLM_AUDIT_BLOCK_ON,
  CI_LLM_AUDIT_BLOCK_ON_LABELS,
  CI_LLM_AUDIT_MODES,
  CI_LLM_AUDIT_MODE_META,
  DEFAULT_CI_GATE_ENGINES,
  MAX_MONTHLY_BUDGET_USD,
  MAX_PER_PR_BUDGET_USD,
  areCiPolicyDraftsEqual,
  budgetUsagePercent,
  budgetUsageTone,
  buildScopeOptions,
  ciGatePolicyListResponseSchema,
  ciGatePolicySetResponseSchema,
  formatBudgetUsd,
  generatePanoptesWorkflowYaml,
  isLocalZeroCostProvider,
  policyToDraft,
  providerDisplayName,
  summarizeCiPolicies,
  validateCiPolicyDraft,
  type CiGateFailOn,
  type CiGatePolicyDraft,
  type CiGatePolicyItem,
  type CiLlmAuditBlockOn,
  type CiLlmAuditMode,
  type CiPolicyFieldErrorKey,
} from './ci-policies-model.js';
import {
  KpiStrip,
  StatusPill,
  copyTextSafely,
  formatCapMicros,
  formatMicros,
  loadAllRepos,
} from './parity-ui.js';
import { isCapabilityNotWired } from './parity-v2-api.js';
import { refreshSpendMeter } from './spend-meter.js';
import { useAction } from './workflow-ui.js';
import './parity.css';
import './parity-v2.css';

const repoNameOnlySchema = z.object({ name: z.string() });

export interface CiPoliciesPanelProps {
  /** Optional repository pre-selected when deep-linking from /repositories. */
  initialRepo?: string | null;
  /** Monotonic counter incremented by parent screen Refresh controls. */
  refreshTick?: number;
}

function normalizeScopeRepo(raw: string | null | undefined): string {
  if (!raw) return '*';
  const trimmed = raw.trim();
  if (trimmed === '*' || isRepoName(trimmed)) return trimmed;
  return '*';
}

export function CiPoliciesPanel({
  initialRepo = null,
  refreshTick = 0,
}: CiPoliciesPanelProps): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';

  const normalizedInitial = normalizeScopeRepo(initialRepo);
  const [selectedRepo, setSelectedRepo] = useState<string>(normalizedInitial);
  const [localDraft, setLocalDraft] = useState<CiGatePolicyDraft | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<CiPolicyFieldErrorKey, string>>>(
    {}
  );
  const [formError, setFormError] = useState('');
  const [copyMessage, setCopyMessage] = useState('');
  const [copyFailed, setCopyFailed] = useState(false);
  const [copiedRecently, setCopiedRecently] = useState(false);
  const [confirmedSaved, setConfirmedSaved] = useState<Record<string, CiGatePolicyItem>>({});

  const scopeId = useId();
  const failOnId = useId();
  const llmModeId = useId();
  const triggerLabelId = useId();
  const sensitivePathsId = useId();
  const releaseBranchesId = useId();
  const perPrBudgetId = useId();
  const monthlyBudgetId = useId();
  const blockOnId = useId();

  const enginesGroupRef = useRef<HTMLFieldSetElement>(null);
  const triggerLabelRef = useRef<HTMLInputElement>(null);
  const sensitivePathsRef = useRef<HTMLInputElement>(null);
  const releaseBranchesRef = useRef<HTMLInputElement>(null);
  const perPrBudgetRef = useRef<HTMLInputElement>(null);
  const monthlyBudgetRef = useRef<HTMLInputElement>(null);

  const saveAction = useAction();
  const { reset: resetSaveAction } = saveAction;

  // Sync selected scope whenever deep-link navigation supplies a new repository target.
  const prevInitialRef = useRef(normalizedInitial);
  useEffect(() => {
    if (prevInitialRef.current !== normalizedInitial) {
      prevInitialRef.current = normalizedInitial;
      setSelectedRepo(normalizedInitial);
      setLocalDraft(null);
      setFieldErrors({});
      setFormError('');
      resetSaveAction();
    }
  }, [normalizedInitial, resetSaveAction]);

  const policiesLoad = useLoad(
    () => api.call('ci_gate.policy_list', {}, ciGatePolicyListResponseSchema),
    `${account.id}:${refreshTick}`
  );
  const reposLoad = useLoad(
    () => loadAllRepos(api, repoNameOnlySchema),
    `${account.id}:repos:${refreshTick}`
  );

  // Clear temporary confirmed cache once fresh server list data replaces it.
  useEffect(() => {
    if (policiesLoad.data !== null) {
      setConfirmedSaved({});
    }
  }, [policiesLoad.data]);

  // Reset copied visual indicator cleanly after a short interval.
  useEffect(() => {
    if (!copiedRecently) return;
    const timer = window.setTimeout(() => setCopiedRecently(false), 2500);
    return () => window.clearTimeout(timer);
  }, [copiedRecently]);

  const data = policiesLoad.data;
  const notWired = isCapabilityNotWired(policiesLoad.error);

  if (policiesLoad.loading && data === null) {
    return (
      <section className="parity-panel" aria-label="CI and PR policies" aria-busy="true">
        <p role="status" className="text-sm text-muted">
          Loading CI gate policies and monthly budget usage...
        </p>
      </section>
    );
  }

  if (notWired) {
    return (
      <section className="parity-panel" aria-label="CI and PR policies">
        <div className="v2-callout" data-tone="warn" role="status">
          <div>
            <strong>Remote CI gate policies are not enabled on this server revision.</strong>
            <p className="mt-1 text-xs text-muted">
              Upgrade your Panoptes API and database migrations to configure remote CI policies and
              budgeted pull request security audits.
            </p>
          </div>
        </div>
      </section>
    );
  }

  if (policiesLoad.error && data === null) {
    return (
      <section className="parity-panel" aria-label="CI and PR policies">
        <ErrorNotice
          code={policiesLoad.error}
          surface="page"
          capability="ci_gate.policy_list"
          analytics={analytics}
        />
        <div>
          <Button onClick={() => policiesLoad.reload()}>
            <ArrowClockwise size={15} aria-hidden="true" />
            Retry
          </Button>
        </div>
      </section>
    );
  }

  if (data === null) return null;

  const mergedDefaultPolicy = confirmedSaved['*'] ?? data.default_policy;
  const mergedOverrideMap = new Map<string, CiGatePolicyItem>();
  for (const item of data.policies) {
    if (item.repo !== '*') mergedOverrideMap.set(item.repo, item);
  }
  for (const [repoKey, savedItem] of Object.entries(confirmedSaved)) {
    if (repoKey !== '*') mergedOverrideMap.set(repoKey, savedItem);
  }
  const mergedPolicies = Array.from(mergedOverrideMap.values());
  const effectiveData = {
    ...data,
    default_policy: mergedDefaultPolicy,
    policies: mergedPolicies,
  };

  const summary = summarizeCiPolicies(effectiveData);
  const watchedRepoNames = (reposLoad.data ?? []).map((item) => item.name);
  const scopeOptions = buildScopeOptions(watchedRepoNames, mergedPolicies, selectedRepo);

  const selectedOverride =
    selectedRepo === '*' ? null : (mergedOverrideMap.get(selectedRepo) ?? null);
  const activePolicy =
    selectedRepo === '*' ? mergedDefaultPolicy : (selectedOverride ?? mergedDefaultPolicy);
  const isInherited = selectedRepo !== '*' && selectedOverride === null;

  const baselineDraft = policyToDraft(activePolicy, selectedRepo);
  const draft = localDraft && localDraft.repo === selectedRepo ? localDraft : baselineDraft;
  const hasUnsavedChanges = !areCiPolicyDraftsEqual(draft, baselineDraft);

  const localZeroCost = isLocalZeroCostProvider(effectiveData.active_provider);
  const providerName = providerDisplayName(effectiveData.active_provider);
  const deskSpendTone = budgetUsageTone(
    summary.totalCiSpentMicros,
    effectiveData.desk_monthly_cap_micros
  );

  // Live monthly repo usage metrics for the selected scope.
  const scopeMonthlySpent = selectedOverride
    ? selectedOverride.monthly_spent_micros
    : selectedRepo === '*'
      ? mergedDefaultPolicy.monthly_spent_micros
      : 0;
  const scopeMonthlyCap = activePolicy.llm_audit_monthly_budget_micros;
  const scopeMonthlyRemaining = selectedOverride
    ? selectedOverride.monthly_remaining_micros
    : selectedRepo === '*'
      ? mergedDefaultPolicy.monthly_remaining_micros
      : scopeMonthlyCap;
  const scopeCiRuns = selectedOverride
    ? selectedOverride.ci_runs_this_month
    : selectedRepo === '*'
      ? mergedDefaultPolicy.ci_runs_this_month
      : 0;
  const scopeUsagePct = budgetUsagePercent(scopeMonthlySpent, scopeMonthlyCap);
  const scopeUsageTone = budgetUsageTone(scopeMonthlySpent, scopeMonthlyCap);

  const identity = getInstallationIdentity();
  const candidatePublicUrl =
    identity.publicOrigin ?? (typeof window !== 'undefined' ? window.location.origin : null);
  const workflowYaml = generatePanoptesWorkflowYaml({
    repo: selectedRepo,
    publicUrl: candidatePublicUrl,
    policy: {
      post_pr_comment: draft.post_pr_comment,
      llm_audit_mode: draft.llm_audit_mode,
    },
  });

  function updateDraft(updater: (current: CiGatePolicyDraft) => CiGatePolicyDraft): void {
    setLocalDraft((prev) => {
      const base = prev && prev.repo === selectedRepo ? prev : baselineDraft;
      return updater(base);
    });
    setFormError('');
    saveAction.reset();
  }

  function handleScopeChange(nextRepo: string): void {
    setSelectedRepo(nextRepo);
    setLocalDraft(null);
    setFieldErrors({});
    setFormError('');
    setCopyMessage('');
    setCopyFailed(false);
    saveAction.reset();
  }

  function toggleEngine(engineId: string): void {
    updateDraft((current) => {
      const exists = current.engines.includes(engineId);
      const nextEngines = exists
        ? current.engines.filter((item) => item !== engineId)
        : [...current.engines, engineId];
      return { ...current, engines: nextEngines };
    });
    setFieldErrors((prev) => {
      if (!prev.engines) return prev;
      const next = { ...prev };
      delete next.engines;
      return next;
    });
  }

  function focusFirstInvalidField(errors: Partial<Record<CiPolicyFieldErrorKey, string>>): void {
    if (errors.engines) {
      enginesGroupRef.current?.querySelector<HTMLInputElement>('input[type="checkbox"]')?.focus();
      return;
    }
    if (errors.llm_audit_trigger_label) {
      triggerLabelRef.current?.focus();
      return;
    }
    if (errors.llm_audit_sensitive_paths) {
      sensitivePathsRef.current?.focus();
      return;
    }
    if (errors.llm_audit_release_branches) {
      releaseBranchesRef.current?.focus();
      return;
    }
    if (errors.llm_audit_per_pr_budget_usd) {
      perPrBudgetRef.current?.focus();
      return;
    }
    if (errors.llm_audit_monthly_budget_usd) {
      monthlyBudgetRef.current?.focus();
    }
  }

  function handleSave(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!isAdmin) return;
    const validated = validateCiPolicyDraft(draft);
    if (!validated.ok) {
      setFieldErrors(validated.errors);
      setFormError(validated.firstMessage);
      focusFirstInvalidField(validated.errors);
      return;
    }
    setFieldErrors({});
    setFormError('');
    saveAction.run(async () => {
      const saved = await api.call(
        'ci_gate.policy_set',
        validated.payload,
        ciGatePolicySetResponseSchema
      );
      setConfirmedSaved((prev) => ({ ...prev, [saved.repo]: saved }));
      setLocalDraft(null);
      policiesLoad.reload();
      refreshSpendMeter();
      const targetLabel = saved.repo === '*' ? 'desk-wide default (*)' : saved.repo;
      return `Saved CI gate policy for ${targetLabel}.`;
    });
  }

  async function handleCopyWorkflow(): Promise<void> {
    const outcome = await copyTextSafely(workflowYaml);
    if (outcome === 'copied' || outcome === 'fallback') {
      setCopiedRecently(true);
      setCopyFailed(false);
      setCopyMessage('Workflow YAML copied to clipboard.');
    } else {
      setCopyFailed(true);
      setCopyMessage('Clipboard access is unavailable. Select the workflow snippet to copy it.');
    }
  }

  const skillShortCommit = effectiveData.skill_commit
    ? shortCommit(effectiveData.skill_commit)
    : 'unknown';
  const skillLabel = effectiveData.skill_version
    ? `${effectiveData.skill_version} (${skillShortCommit})`
    : skillShortCommit;

  return (
    <div className="flex flex-col gap-4">
      <KpiStrip
        label="CI gate and LLM audit summary"
        items={[
          {
            term: 'Model readiness',
            value: effectiveData.model_ready
              ? localZeroCost
                ? `${providerName} ($0)`
                : `${providerName}`
              : 'Off / not ready',
            tone: effectiveData.model_ready ? 'go' : 'warn',
          },
          {
            term: 'Audit skill',
            value: skillLabel,
            tone: 'neutral',
          },
          {
            term: 'CI LLM spend (UTC mo)',
            value: `${formatMicros(summary.totalCiSpentMicros)} / ${formatCapMicros(
              effectiveData.desk_monthly_cap_micros
            )}`,
            tone: effectiveData.model_ready ? deskSpendTone : 'neutral',
          },
          {
            term: 'Custom repo overrides',
            value: summary.customOverrideCount,
            tone: summary.customOverrideCount > 0 ? 'go' : 'neutral',
          },
        ]}
      />

      <div
        className="v2-callout"
        data-tone={effectiveData.model_ready ? 'go' : 'warn'}
        role="region"
        aria-label="Model readiness and skill version"
      >
        <div className="flex min-w-0 flex-1 flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill tone={effectiveData.model_ready ? 'go' : 'warn'} dot>
              {effectiveData.model_ready
                ? localZeroCost
                  ? `${providerName} active ($0 local)`
                  : `${providerName} ready`
                : 'Model calls disabled'}
            </StatusPill>
            <StatusPill tone="neutral">cloudflare/security-audit-skill {skillLabel}</StatusPill>
          </div>
          {effectiveData.model_ready ? (
            localZeroCost ? (
              <p className="text-xs text-muted">
                Local provider <strong>{providerName}</strong> is active at $0.00 per review with
                zero cloud egress. Per-PR and monthly caps still govern automated CI review limits.{' '}
                <Link to="/models" className="text-ink underline underline-offset-2">
                  Open Models &amp; budget
                </Link>
                .
              </p>
            ) : (
              <p className="text-xs text-muted">
                Active provider <strong>{providerName}</strong> runs server-side using credentials
                sealed on this Panoptes desk under your{' '}
                <span className="data-type">
                  {formatCapMicros(effectiveData.desk_monthly_cap_micros)}
                </span>{' '}
                monthly desk cap.{' '}
                <Link to="/models" className="text-ink underline underline-offset-2">
                  Manage provider &amp; desk caps
                </Link>
                .
              </p>
            )
          ) : (
            <p className="text-xs text-muted">
              Server AI models are currently off or missing credentials. Deterministic PR gates run
              normally, while budgeted LLM security audits are skipped until enabled in{' '}
              <Link to="/models" className="text-ink underline underline-offset-2">
                Models &amp; budget
              </Link>
              .
            </p>
          )}
        </div>
      </div>

      {!isAdmin ? (
        <div className="v2-callout" data-tone="neutral" role="status">
          <p className="text-xs text-muted">
            Read-only view. Only signed-in workspace administrators can modify CI gate policies. You
            can inspect active settings, monthly spend, and copy the workflow snippet below.
          </p>
        </div>
      ) : null}

      <section className="parity-panel" aria-label="Policy scope selector">
        <div className="parity-panel-head">
          <div>
            <h2>Policy scope</h2>
            <p className="text-xs text-muted">
              Configure the desk-wide default policy or create a repository-specific override.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {selectedRepo === '*' ? (
              <StatusPill tone="signal">Desk-wide default (*)</StatusPill>
            ) : selectedOverride ? (
              <StatusPill tone="go" dot>
                Custom repo override
              </StatusPill>
            ) : (
              <StatusPill tone="neutral">Inherits desk default</StatusPill>
            )}
            {hasUnsavedChanges ? <StatusPill tone="warn">Unsaved changes</StatusPill> : null}
          </div>
        </div>

        <div className="parity-filters">
          <div className="parity-field-wide ph-no-capture">
            <Field
              label="Target repository scope"
              htmlFor={scopeId}
              hint={
                isInherited
                  ? 'Currently inheriting the desk-wide default (*). Save below to store an override for this repository.'
                  : activePolicy.updated_at
                    ? `Last updated ${formatTime(activePolicy.updated_at)}.`
                    : 'Applies to every repository without a custom override.'
              }
            >
              <select
                id={scopeId}
                className={INPUT}
                value={selectedRepo}
                onChange={(event) => handleScopeChange(event.target.value)}
              >
                <option value="*">Desk-wide default (*)</option>
                {scopeOptions.map((option) => (
                  <option key={option.repo} value={option.repo}>
                    {option.repo}
                    {option.hasOverride ? ' (custom override)' : ' (inherits default)'}
                    {!option.watched ? ' [unwatched]' : ''}
                  </option>
                ))}
              </select>
            </Field>
          </div>
        </div>
      </section>

      <form onSubmit={handleSave} noValidate className="flex flex-col gap-4">
        <fieldset disabled={!isAdmin || saveAction.busy} className="flex min-w-0 flex-col gap-4">
          <section className="parity-panel" aria-label="Deterministic PR gate configuration">
            <div className="parity-panel-head">
              <div>
                <h2>Deterministic PR gate</h2>
                <p className="text-xs text-muted">
                  Zero-LLM multi-engine scanning and SARIF gating controlled remotely by Panoptes
                  when workflows pass <code className="data-type">policy: remote</code>.
                </p>
              </div>
              <StatusPill tone={draft.enabled ? 'go' : 'neutral'} dot>
                {draft.enabled ? 'Enabled' : 'Disabled'}
              </StatusPill>
            </div>

            <label className="flex min-h-11 cursor-pointer items-center gap-2.5 text-sm font-medium text-ink sm:min-h-9">
              <input
                type="checkbox"
                checked={draft.enabled}
                onChange={(event) =>
                  updateDraft((current) => ({ ...current, enabled: event.target.checked }))
                }
              />
              <span className="ph-no-capture">
                Enable remote CI gate for {selectedRepo === '*' ? 'all repositories' : selectedRepo}
              </span>
            </label>

            <fieldset
              ref={enginesGroupRef}
              className="flex min-w-0 flex-col gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-3"
              aria-describedby={fieldErrors.engines ? 'ci-engines-error' : undefined}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <legend className="text-[13px] font-medium text-ink">
                  Deterministic scanner engines ({draft.engines.length} of{' '}
                  {CI_GATE_ENGINE_CATALOG.length} selected)
                </legend>
                {isAdmin ? (
                  <div className="flex flex-wrap gap-1.5">
                    <Button
                      variant="quiet"
                      onClick={() =>
                        updateDraft((current) => ({
                          ...current,
                          engines: [...DEFAULT_CI_GATE_ENGINES],
                        }))
                      }
                    >
                      Select defaults
                    </Button>
                    <Button
                      variant="quiet"
                      onClick={() =>
                        updateDraft((current) => ({
                          ...current,
                          engines: CI_GATE_ENGINE_CATALOG.map((engine) => engine.id),
                        }))
                      }
                    >
                      Select all
                    </Button>
                  </div>
                ) : null}
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {CI_GATE_ENGINE_CATALOG.map((engine) => {
                  const checked = draft.engines.includes(engine.id);
                  return (
                    <label
                      key={engine.id}
                      className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-surface p-2.5 text-sm transition-colors hover:bg-sunken"
                    >
                      <input
                        type="checkbox"
                        className="mt-0.5 shrink-0"
                        checked={checked}
                        onChange={() => toggleEngine(engine.id)}
                      />
                      <span className="flex min-w-0 flex-col gap-0.5">
                        <span className="flex flex-wrap items-baseline gap-1.5">
                          <span className="font-medium text-ink">{engine.label}</span>
                          <span className="font-mono text-xs text-muted">{engine.id}</span>
                        </span>
                        <span className="text-xs text-muted">{engine.summary}</span>
                      </span>
                    </label>
                  );
                })}
              </div>

              {fieldErrors.engines ? (
                <p id="ci-engines-error" role="alert" className="text-sm text-danger">
                  {fieldErrors.engines}
                </p>
              ) : null}
            </fieldset>

            <div className="parity-filters">
              <div className="parity-field" style={{ maxWidth: 280 }}>
                <Field
                  label="Severity threshold (fail_on)"
                  htmlFor={failOnId}
                  hint="Findings at or above this severity fail the deterministic PR gate."
                >
                  <select
                    id={failOnId}
                    className={INPUT}
                    value={draft.fail_on}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        fail_on: event.target.value as CiGateFailOn,
                      }))
                    }
                  >
                    {CI_GATE_FAIL_ON_LEVELS.map((level) => (
                      <option key={level} value={level}>
                        {CI_GATE_FAIL_ON_LABELS[level]}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
            </div>

            <fieldset className="flex min-w-0 flex-col gap-2">
              <legend className="mb-1 text-[13px] font-medium text-ink">
                Gate evaluation and PR feedback
              </legend>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.fail_on_partial_engine}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        fail_on_partial_engine: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Fail on partial engine coverage</span>
                    <span className="text-xs text-muted">
                      Block merges if any requested engine crashes or does not run.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.fail_on_reachable_only}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        fail_on_reachable_only: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">
                      Fail on reachable dependencies only
                    </span>
                    <span className="text-xs text-muted">
                      Downgrade dev/test-only non-KEV dependency findings to advisory while keeping
                      production-imported packages blocking.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.fail_on_new_attack_paths}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        fail_on_new_attack_paths: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Fail on new attack paths</span>
                    <span className="text-xs text-muted">
                      Block when attack-delta detects a newly introduced path to a crown-jewel
                      asset.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.fail_on_toxic_combinations}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        fail_on_toxic_combinations: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Fail on toxic combinations</span>
                    <span className="text-xs text-muted">
                      Block when attack-delta introduces a new multi-layer toxic combination.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.honor_risk_exceptions}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        honor_risk_exceptions: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Honor active risk exceptions</span>
                    <span className="text-xs text-muted">
                      Exempt deterministic findings covered by approved, unexpired Panoptes risk
                      exceptions.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.honor_vex_not_affected}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        honor_vex_not_affected: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Honor VEX not-affected statements</span>
                    <span className="text-xs text-muted">
                      Downgrade CVE/GHSA findings matched by active vendor VEX not_affected records.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.fail_on_license_violation}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        fail_on_license_violation: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Fail on denied licenses</span>
                    <span className="text-xs text-muted">
                      Block pull requests that ship a dependency under a license the stored license
                      policy denies, and runs where no license data was read. Adds OSV-Scanner to
                      the engines.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.post_pr_comment}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        post_pr_comment: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Post sticky PR comment</span>
                    <span className="text-xs text-muted">
                      Upsert one summary comment on same-repository PRs. Adds{' '}
                      <code className="data-type">pull-requests: write</code> to the workflow
                      snippet.
                    </span>
                  </span>
                </label>

                <label className="flex min-h-11 cursor-pointer items-start gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 shrink-0"
                    checked={draft.include_fix_hints}
                    onChange={(event) =>
                      updateDraft((current) => ({
                        ...current,
                        include_fix_hints: event.target.checked,
                      }))
                    }
                  />
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium text-ink">Include deterministic fix hints</span>
                    <span className="text-xs text-muted">
                      Attach zero-LLM remediation guidance in Job Summary and PR comments.
                    </span>
                  </span>
                </label>
              </div>
            </fieldset>
          </section>

          <section className="parity-panel" aria-label="Budgeted LLM security audit configuration">
            <div className="parity-panel-head">
              <div>
                <h2>Budgeted LLM security audit</h2>
                <p className="text-xs text-muted">
                  Two-pass diff review powered by vendored{' '}
                  <code className="data-type">cloudflare/security-audit-skill</code> running on your
                  Panoptes desk with hard three-tier budget caps and diff-hash caching.
                </p>
              </div>
              <StatusPill tone={draft.llm_audit_mode === 'off' ? 'neutral' : 'signal'}>
                {CI_LLM_AUDIT_MODE_META[draft.llm_audit_mode].label.split(' -- ')[0]}
              </StatusPill>
            </div>

            <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-line bg-page p-3">
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                <span className="ph-no-capture font-medium text-ink">
                  Monthly CI audit budget ({selectedRepo === '*' ? 'desk default' : selectedRepo})
                </span>
                <span className="data-type text-muted">
                  {formatBudgetUsd(scopeMonthlySpent)} / {formatBudgetUsd(scopeMonthlyCap)} &middot;{' '}
                  {scopeCiRuns} CI {scopeCiRuns === 1 ? 'run' : 'runs'} this month
                </span>
              </div>
              <div
                className="budget-track"
                role="progressbar"
                aria-label="Monthly CI audit budget usage"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={scopeUsagePct}
                aria-valuetext={`${formatBudgetUsd(scopeMonthlySpent)} of ${formatBudgetUsd(
                  scopeMonthlyCap
                )} spent across ${scopeCiRuns} CI runs this month`}
              >
                <div
                  className="budget-fill"
                  data-tone={scopeUsageTone}
                  style={{ width: `${scopeUsagePct}%` }}
                />
              </div>
              <p className="text-xs text-muted">
                {scopeMonthlyCap === 0 && localZeroCost
                  ? 'Local $0.00 provider mode active. Set a non-zero cap if switching to a metered cloud provider.'
                  : `${formatBudgetUsd(scopeMonthlyRemaining)} remaining before monthly cap exhaustion (also bounded by the ${formatCapMicros(
                      effectiveData.desk_monthly_cap_micros
                    )} desk monthly cap).`}
              </p>
            </div>

            <div className="flex flex-col gap-3">
              <div className="parity-filters">
                <div className="parity-field-wide">
                  <Field
                    label="Trigger mode"
                    htmlFor={llmModeId}
                    hint={CI_LLM_AUDIT_MODE_META[draft.llm_audit_mode].description}
                  >
                    <select
                      id={llmModeId}
                      className={INPUT}
                      value={draft.llm_audit_mode}
                      onChange={(event) => {
                        const nextMode = event.target.value as CiLlmAuditMode;
                        updateDraft((current) => ({ ...current, llm_audit_mode: nextMode }));
                        setFieldErrors((prev) => {
                          const next = { ...prev };
                          delete next.llm_audit_trigger_label;
                          delete next.llm_audit_sensitive_paths;
                          delete next.llm_audit_release_branches;
                          return next;
                        });
                      }}
                    >
                      {CI_LLM_AUDIT_MODES.map((mode) => (
                        <option key={mode} value={mode}>
                          {CI_LLM_AUDIT_MODE_META[mode].label}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
              </div>

              {draft.llm_audit_mode === 'manual_label' ? (
                <div className="parity-field-wide ph-no-capture">
                  <Field
                    label="Trigger label"
                    htmlFor={triggerLabelId}
                    hint="Pull request label required to invoke a budgeted audit (1 to 80 characters)."
                  >
                    <input
                      ref={triggerLabelRef}
                      id={triggerLabelId}
                      className={INPUT}
                      type="text"
                      maxLength={80}
                      value={draft.llm_audit_trigger_label}
                      aria-invalid={fieldErrors.llm_audit_trigger_label ? true : undefined}
                      aria-describedby={
                        fieldErrors.llm_audit_trigger_label ? `${triggerLabelId}-error` : undefined
                      }
                      onChange={(event) =>
                        updateDraft((current) => ({
                          ...current,
                          llm_audit_trigger_label: event.target.value,
                        }))
                      }
                    />
                  </Field>
                  {fieldErrors.llm_audit_trigger_label ? (
                    <p
                      id={`${triggerLabelId}-error`}
                      role="alert"
                      className="mt-1 text-sm text-danger"
                    >
                      {fieldErrors.llm_audit_trigger_label}
                    </p>
                  ) : null}
                </div>
              ) : null}

              {draft.llm_audit_mode === 'risk_triggered' ? (
                <div className="parity-field-wide ph-no-capture">
                  <Field
                    label="Sensitive path keywords (comma-separated)"
                    htmlFor={sensitivePathsId}
                    hint="Up to 50 path fragments (for example auth, middleware, sql, migrations, billing, rls). Deduplicated automatically."
                  >
                    <input
                      ref={sensitivePathsRef}
                      id={sensitivePathsId}
                      className={INPUT}
                      type="text"
                      value={draft.llm_audit_sensitive_paths_csv}
                      aria-invalid={fieldErrors.llm_audit_sensitive_paths ? true : undefined}
                      aria-describedby={
                        fieldErrors.llm_audit_sensitive_paths
                          ? `${sensitivePathsId}-error`
                          : undefined
                      }
                      onChange={(event) =>
                        updateDraft((current) => ({
                          ...current,
                          llm_audit_sensitive_paths_csv: event.target.value,
                        }))
                      }
                    />
                  </Field>
                  {fieldErrors.llm_audit_sensitive_paths ? (
                    <p
                      id={`${sensitivePathsId}-error`}
                      role="alert"
                      className="mt-1 text-sm text-danger"
                    >
                      {fieldErrors.llm_audit_sensitive_paths}
                    </p>
                  ) : null}
                </div>
              ) : null}

              {draft.llm_audit_mode === 'release_branch_only' ? (
                <div className="parity-field-wide ph-no-capture">
                  <Field
                    label="Release branches (comma-separated)"
                    htmlFor={releaseBranchesId}
                    hint="Up to 50 base branch names (for example main, master, production, release)."
                  >
                    <input
                      ref={releaseBranchesRef}
                      id={releaseBranchesId}
                      className={INPUT}
                      type="text"
                      value={draft.llm_audit_release_branches_csv}
                      aria-invalid={fieldErrors.llm_audit_release_branches ? true : undefined}
                      aria-describedby={
                        fieldErrors.llm_audit_release_branches
                          ? `${releaseBranchesId}-error`
                          : undefined
                      }
                      onChange={(event) =>
                        updateDraft((current) => ({
                          ...current,
                          llm_audit_release_branches_csv: event.target.value,
                        }))
                      }
                    />
                  </Field>
                  {fieldErrors.llm_audit_release_branches ? (
                    <p
                      id={`${releaseBranchesId}-error`}
                      role="alert"
                      className="mt-1 text-sm text-danger"
                    >
                      {fieldErrors.llm_audit_release_branches}
                    </p>
                  ) : null}
                </div>
              ) : null}

              <div className="parity-filters">
                <div className="parity-field">
                  <Field
                    label={`Per-PR spend cap (USD, $0.00 to $${MAX_PER_PR_BUDGET_USD}.00)`}
                    htmlFor={perPrBudgetId}
                    hint="Maximum spend per pull request review. Use 0.00 for local llama.cpp or Ollama."
                  >
                    <input
                      ref={perPrBudgetRef}
                      id={perPrBudgetId}
                      className={INPUT}
                      type="number"
                      min="0"
                      max={MAX_PER_PR_BUDGET_USD}
                      step="0.10"
                      value={draft.llm_audit_per_pr_budget_usd}
                      aria-invalid={fieldErrors.llm_audit_per_pr_budget_usd ? true : undefined}
                      aria-describedby={
                        fieldErrors.llm_audit_per_pr_budget_usd
                          ? `${perPrBudgetId}-error`
                          : undefined
                      }
                      onChange={(event) =>
                        updateDraft((current) => ({
                          ...current,
                          llm_audit_per_pr_budget_usd: event.target.value,
                        }))
                      }
                    />
                  </Field>
                  {fieldErrors.llm_audit_per_pr_budget_usd ? (
                    <p
                      id={`${perPrBudgetId}-error`}
                      role="alert"
                      className="mt-1 text-sm text-danger"
                    >
                      {fieldErrors.llm_audit_per_pr_budget_usd}
                    </p>
                  ) : null}
                </div>

                <div className="parity-field">
                  <Field
                    label={`Monthly repo cap (USD, $0.00 to $${MAX_MONTHLY_BUDGET_USD}.00)`}
                    htmlFor={monthlyBudgetId}
                    hint="UTC monthly spend ceiling for this policy scope."
                  >
                    <input
                      ref={monthlyBudgetRef}
                      id={monthlyBudgetId}
                      className={INPUT}
                      type="number"
                      min="0"
                      max={MAX_MONTHLY_BUDGET_USD}
                      step="1"
                      value={draft.llm_audit_monthly_budget_usd}
                      aria-invalid={fieldErrors.llm_audit_monthly_budget_usd ? true : undefined}
                      aria-describedby={
                        fieldErrors.llm_audit_monthly_budget_usd
                          ? `${monthlyBudgetId}-error`
                          : undefined
                      }
                      onChange={(event) =>
                        updateDraft((current) => ({
                          ...current,
                          llm_audit_monthly_budget_usd: event.target.value,
                        }))
                      }
                    />
                  </Field>
                  {fieldErrors.llm_audit_monthly_budget_usd ? (
                    <p
                      id={`${monthlyBudgetId}-error`}
                      role="alert"
                      className="mt-1 text-sm text-danger"
                    >
                      {fieldErrors.llm_audit_monthly_budget_usd}
                    </p>
                  ) : null}
                </div>
              </div>

              <div className="parity-filters">
                <div className="parity-field-wide">
                  <Field
                    label="Blocking mode"
                    htmlFor={blockOnId}
                    hint="Only two-pass verified confirmed findings can block merges; refuted, primitive, and budget-capped items never block."
                  >
                    <select
                      id={blockOnId}
                      className={INPUT}
                      value={draft.llm_audit_block_on}
                      onChange={(event) =>
                        updateDraft((current) => ({
                          ...current,
                          llm_audit_block_on: event.target.value as CiLlmAuditBlockOn,
                        }))
                      }
                    >
                      {CI_LLM_AUDIT_BLOCK_ON.map((mode) => (
                        <option key={mode} value={mode}>
                          {CI_LLM_AUDIT_BLOCK_ON_LABELS[mode]}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
              </div>

              <div
                className="v2-callout"
                data-tone={draft.llm_audit_allow_forks ? 'warn' : 'neutral'}
              >
                <div className="flex min-w-0 flex-1 flex-col gap-1.5">
                  <label className="flex min-h-11 cursor-pointer items-center gap-2.5 text-sm font-medium text-ink sm:min-h-9">
                    <input
                      type="checkbox"
                      checked={draft.llm_audit_allow_forks}
                      onChange={(event) =>
                        updateDraft((current) => ({
                          ...current,
                          llm_audit_allow_forks: event.target.checked,
                        }))
                      }
                    />
                    <span>Allow fork PRs to invoke budgeted LLM audits</span>
                  </label>
                  <p className="flex items-start gap-1.5 text-xs text-muted">
                    <ShieldWarning size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
                    <span>
                      Keep disabled on public repositories to prevent untrusted forks from consuming
                      your desk&apos;s model budget.
                    </span>
                  </p>
                </div>
              </div>
            </div>
          </section>
        </fieldset>

        {formError ? (
          <p role="alert" className="text-sm text-danger">
            {formError}
          </p>
        ) : null}
        {saveAction.feedback}

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="submit"
            variant="primary"
            busy={saveAction.busy}
            busyLabel="Saving..."
            disabled={!isAdmin || saveAction.busy}
            title={
              isAdmin
                ? 'Save this CI gate policy to your Panoptes desk'
                : 'Only signed-in workspace administrators can save CI gate policies.'
            }
          >
            <ShieldCheck size={16} aria-hidden="true" />
            Save CI policy
          </Button>
          <Button
            type="button"
            disabled={!isAdmin || !hasUnsavedChanges || saveAction.busy}
            onClick={() => {
              setLocalDraft(null);
              setFieldErrors({});
              setFormError('');
              saveAction.reset();
            }}
          >
            Reset changes
          </Button>
          {!isAdmin ? (
            <span className="text-xs text-muted">Administrator role required to save changes.</span>
          ) : null}
        </div>
      </form>

      <section className="parity-panel" aria-label="One-click GitHub Actions workflow snippet">
        <div className="parity-panel-head">
          <div>
            <h2>One-click GitHub Actions workflow</h2>
            <p className="text-xs text-muted">
              Commit to <code className="data-type">.github/workflows/panoptes-gate.yml</code>. No
              LLM provider API keys are needed in the target repository -- only a{' '}
              <code className="data-type">run</code>-scoped{' '}
              <code className="data-type">PANOPTES_RUN_TOKEN</code> secret.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={() => void handleCopyWorkflow()}>
              {copiedRecently ? (
                <>
                  <Check size={15} aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy size={15} aria-hidden="true" />
                  Copy workflow YAML
                </>
              )}
            </Button>
            {isAdmin ? (
              <Link
                to="/tokens"
                className="press inline-flex min-h-8 items-center justify-center gap-1.5 whitespace-nowrap rounded-[var(--radius-control)] border border-line-strong bg-surface px-3 py-1 text-sm font-medium text-ink transition-colors hover:bg-sunken max-sm:min-h-11"
              >
                <Key size={15} aria-hidden="true" />
                Mint run token
              </Link>
            ) : null}
          </div>
        </div>

        {copyMessage ? (
          <p role="status" className={copyFailed ? 'text-xs text-muted' : 'text-xs text-success'}>
            {copyMessage}
          </p>
        ) : null}

        {!isAdmin ? (
          <p className="text-xs text-muted">
            Ask a workspace administrator to mint a <code className="data-type">run</code>-scoped
            API token in Settings -&gt; API tokens for{' '}
            <code className="data-type">PANOPTES_RUN_TOKEN</code>.
          </p>
        ) : null}

        <pre
          className="parity-pre ph-no-capture"
          tabIndex={0}
          aria-label="Generated GitHub Actions workflow YAML"
        >
          <code>{workflowYaml}</code>
        </pre>
      </section>
    </div>
  );
}
