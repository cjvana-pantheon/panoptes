// Authorized internal red-team panel, hosted by the Pentests screen.

import { type FormEvent, type ReactNode, useEffect, useId, useState } from 'react';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, ScreenHeader, TableFrame, TD, TH, useApp } from '../ui.js';
import { ErrorLine, useAction } from './workflow-ui.js';
import { KpiStrip, StatusPill, downloadTextFile, type Tone } from './parity-ui.js';
import { PARITY_V2_CAPABILITIES, pentestEngagementsListSchema } from './parity-v2-api.js';
import {
  redteamActionResultSchema,
  redteamArtifactItemSchema,
  redteamReportResultSchema,
  redteamSurfaceItemSchema,
  redteamWorkflowDetailSchema,
  redteamWorkflowItemSchema,
  redteamWorkflowsListSchema,
  type RedteamWorkflowDetail,
} from './redteam-api.js';

const actionSchema = redteamActionResultSchema;
const profileOptions = ['investigation', 'audit_review', 'triage', 'search', 'unit_rank'] as const;
const providerOptions = [
  '',
  'openrouter',
  'anthropic',
  'openai',
  'gemini',
  'ollama',
  'llamacpp',
  'litellm',
] as const;

function text(value: { text: string } | string | null | undefined): string {
  return typeof value === 'string' ? value : (value?.text ?? '');
}

function parseScopes(raw: string): { pattern: string; exclude: boolean }[] {
  return raw
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const match = /^(include|exclude)\s+(.+)$/i.exec(line);
      if (!match)
        throw new Error('Use "include example.test" or "exclude example.test/admin/*" per line.');
      return { pattern: match[2] ?? '', exclude: match[1]?.toLowerCase() === 'exclude' };
    });
}

function parsePrincipals(
  raw: string
): { name: string; role: string; tenant: string; authorization?: string }[] {
  return raw
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const parts = line.split('|').map((part) => part.trim());
      if (parts.length < 3 || parts.length > 4 || parts.slice(0, 3).some((part) => !part))
        throw new Error('Use "name | role | tenant | authorization (optional)" per principal.');
      return {
        name: parts[0] ?? '',
        role: parts[1] ?? '',
        tenant: parts[2] ?? '',
        ...(parts[3] ? { authorization: parts[3] } : {}),
      };
    });
}

function toneForStatus(status: string): Tone {
  if (status === 'pass' || status === 'accepted' || status === 'done') return 'go';
  if (status === 'finding' || status === 'failed' || status === 'rejected') return 'stop';
  if (status === 'blocked' || status === 'pending' || status === 'running' || status === 'queued')
    return 'warn';
  return 'neutral';
}

function CheckTable({
  detail,
  onReview,
}: {
  detail: RedteamWorkflowDetail;
  onReview: (id: string, status: string) => void;
}) {
  const [statuses, setStatuses] = useState<Record<string, string>>({});
  useEffect(() => {
    setStatuses(Object.fromEntries(detail.checks.map((check) => [check.id, check.status])));
  }, [detail.checks]);
  return (
    <TableFrame label="Red-team coverage checks">
      <thead>
        <tr>
          <th className={TH}>Check</th>
          <th className={TH}>Surface</th>
          <th className={TH}>Risk</th>
          <th className={TH}>Outcome</th>
          <th className={TH}>Principals</th>
          <th className={TH}>Review</th>
        </tr>
      </thead>
      <tbody>
        {detail.checks.map((check) => {
          const surface = detail.surfaces.find((item) => item.id === check.surface_id);
          return (
            <tr key={check.id}>
              <td className={TD}>
                <strong>{check.check_class}</strong>
                <br />
                <span className="text-xs text-muted">{text(check.rationale)}</span>
              </td>
              <td className={TD}>
                {surface ? (
                  <>
                    <span>{surface.kind}</span>
                    <br />
                    <span className="text-xs text-muted">{text(surface.location)}</span>
                  </>
                ) : (
                  check.surface_id
                )}
              </td>
              <td className={TD}>
                {check.risk_score} / {check.priority}
              </td>
              <td className={TD}>
                <StatusPill tone={toneForStatus(check.status)}>{check.status}</StatusPill>
                {check.unblock_reason ? (
                  <p className="text-xs text-muted">{text(check.unblock_reason)}</p>
                ) : null}
              </td>
              <td className={TD}>{check.required_principals}</td>
              <td className={TD}>
                <select
                  className={INPUT}
                  aria-label={`Review ${check.check_class}`}
                  value={statuses[check.id] ?? check.status}
                  onChange={(event) =>
                    setStatuses((current) => ({ ...current, [check.id]: event.target.value }))
                  }
                >
                  {[
                    'todo',
                    'pass',
                    'blocked',
                    'na',
                    ...(check.finding_id || check.status === 'finding' ? ['finding'] : []),
                  ].map((status) => (
                    <option key={status} value={status}>
                      {status}
                    </option>
                  ))}
                </select>
                <Button
                  className="mt-2"
                  disabled={
                    check.status === 'finding' && (statuses[check.id] ?? check.status) === 'finding'
                  }
                  onClick={() => onReview(check.id, statuses[check.id] ?? check.status)}
                >
                  Save review
                </Button>
              </td>
            </tr>
          );
        })}
      </tbody>
    </TableFrame>
  );
}

export function RedteamPanel({ onClose }: { onClose: () => void }): ReactNode {
  const { api, account } = useApp();
  const isAdmin = account.role === 'admin';
  const action = useAction();
  const createId = useId();
  const surfaceId = useId();
  const [createOpen, setCreateOpen] = useState(false);
  const [surfaceOpen, setSurfaceOpen] = useState(false);
  const [artifactOpen, setArtifactOpen] = useState(false);
  const [selectedId, setSelectedId] = useState('');
  const [agentProvider, setAgentProvider] = useState<(typeof providerOptions)[number]>('');
  const [agentProfile, setAgentProfile] =
    useState<(typeof profileOptions)[number]>('investigation');
  const [createForm, setCreateForm] = useState({
    engagement_id: '',
    name: '',
    mode: 'internal',
    environment: 'local',
    source_repo: 'demo/api-service',
    source_branch: 'main',
    base_url: 'https://example.test',
    scopes: 'include example.test',
    principals: 'user-a | user | tenant-a | ',
    execution_mode: 'hybrid',
    rate_limit: '5',
    budget_micros: '1000000',
    acknowledge: false,
  });
  const [surfaceForm, setSurfaceForm] = useState({
    kind: 'route',
    location: '/api/users/{id}',
    method: 'GET',
    reach: 'user',
    note: '',
  });
  const [artifactForm, setArtifactForm] = useState({
    description: 'Synthetic probe artifact',
    cleanup: 'Remove the synthetic artifact.',
  });
  const [formError, setFormError] = useState<string | null>(null);

  const workflowsLoad = useLoad(
    () => api.call('redteam.workflow_list', { limit: 50 }, redteamWorkflowsListSchema),
    account.id
  );
  const engagementsLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.ptaasEngagementsList, {}, pentestEngagementsListSchema),
    account.id
  );
  const workflows = workflowsLoad.data?.items ?? [];
  const engagements = engagementsLoad.data?.items ?? [];
  const active = workflows.find((workflow) => workflow.id === selectedId) ?? workflows[0] ?? null;
  const detailLoad = useLoad(
    () =>
      active
        ? api.call('redteam.workflow_get', { id: active.id }, redteamWorkflowDetailSchema)
        : Promise.resolve(null),
    active?.id ?? '',
    { enabled: active !== null }
  );
  const detail = detailLoad.data;

  function reload(): void {
    workflowsLoad.reload();
    detailLoad.reload();
  }
  function perform(task: () => Promise<string | void>): void {
    action.run(async () => {
      const message = await task();
      reload();
      return message;
    });
  }
  function acknowledge(): void {
    if (!active) return;
    perform(async () => {
      await api.call(
        'redteam.workflow_update',
        { id: active.id, write_acknowledged: true },
        actionSchema
      );
      return 'Recorded active-testing acknowledgement. Start remains a separate action.';
    });
  }
  function start(): void {
    if (!active) return;
    perform(async () => {
      await api.call('redteam.workflow_start', { id: active.id, acknowledge: true }, actionSchema);
      return 'Started authorized mapping and automatic work.';
    });
  }
  function test(): void {
    if (!active) return;
    perform(async () => {
      await api.call('redteam.workflow_test', { id: active.id }, actionSchema);
      return 'Queued safe scoped probes.';
    });
  }
  function queueAgent(
    role: 'recon' | 'hunt' | 'verify',
    checkId?: string,
    surfaceId?: string
  ): void {
    if (!active) return;
    perform(async () => {
      await api.call(
        'redteam.agent_queue',
        {
          workflow_id: active.id,
          role,
          ...(checkId ? { check_id: checkId } : {}),
          ...(surfaceId ? { surface_id: surfaceId } : {}),
          ...(agentProvider ? { provider: agentProvider } : {}),
          profile: agentProfile,
        },
        actionSchema
      );
      return `Queued ${role} agent draft on ${agentProvider || 'the active'} ${agentProfile} profile.`;
    });
  }
  function reviewAgent(id: string, decision: 'accepted' | 'rejected'): void {
    perform(async () => {
      await api.call('redteam.agent_review', { id, decision }, actionSchema);
      return `${decision === 'accepted' ? 'Accepted' : 'Rejected'} agent draft.`;
    });
  }
  function reviewSurface(id: string, decision: 'accepted' | 'rejected'): void {
    perform(async () => {
      await api.call('redteam.surface_review', { id, decision }, actionSchema);
      return `${decision} surface.`;
    });
  }
  function reviewCheck(id: string, status: string): void {
    perform(async () => {
      await api.call(
        'redteam.check_update',
        {
          id,
          status,
          ...(status === 'blocked'
            ? { unblock_reason: 'Human review requested; no automatic pass inferred.' }
            : {}),
        },
        actionSchema
      );
      return `Saved ${status} review.`;
    });
  }
  function report(): void {
    if (!active) return;
    perform(async () => {
      const result = await api.call(
        'redteam.workflow_report',
        { id: active.id },
        redteamReportResultSchema
      );
      downloadTextFile(`redteam-${active.id}.md`, result.report.text, 'text/markdown');
      return 'Generated and downloaded the coverage report.';
    });
  }
  function cleanupArtifact(id: string): void {
    perform(async () => {
      await api.call('redteam.artifact_update', { id, status: 'done' }, actionSchema);
      return 'Marked artifact cleanup complete.';
    });
  }
  function submitCreate(event: FormEvent): void {
    event.preventDefault();
    setFormError(null);
    try {
      const scopes = parseScopes(createForm.scopes);
      const principals = parsePrincipals(createForm.principals);
      if (!createForm.engagement_id || !createForm.name.trim() || scopes.length === 0)
        throw new Error(
          'Choose an engagement, name the workflow, and add at least one scope rule.'
        );
      action.run(async () => {
        const created = await api.call(
          'redteam.workflow_create',
          {
            engagement_id: createForm.engagement_id,
            name: createForm.name.trim(),
            mode: createForm.mode,
            environment: createForm.environment,
            source_repo: createForm.source_repo || undefined,
            source_branch: createForm.source_branch || undefined,
            base_url: createForm.base_url || undefined,
            scopes,
            principals,
            execution_mode: createForm.execution_mode,
            rate_limit: Number(createForm.rate_limit),
            budget_micros: Number(createForm.budget_micros),
            write_acknowledged: createForm.acknowledge,
          },
          redteamWorkflowItemSchema
        );
        setSelectedId(created.id);
        setCreateOpen(false);
        workflowsLoad.reload();
        return `Created red-team workflow ${created.name.text}.`;
      });
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the workflow fields.');
    }
  }
  function submitSurface(event: FormEvent): void {
    event.preventDefault();
    if (!active) return;
    setFormError(null);
    perform(async () => {
      await api.call(
        'redteam.surface_create',
        {
          workflow_id: active.id,
          surface: {
            kind: surfaceForm.kind,
            location: surfaceForm.location,
            method: surfaceForm.method || undefined,
            reach: surfaceForm.reach,
            note: surfaceForm.note || undefined,
            params: [],
            tags: [],
            source: 'manual:panel',
          },
        },
        redteamSurfaceItemSchema
      );
      setSurfaceOpen(false);
      return 'Added surface and derived its checks.';
    });
  }

  function submitArtifact(event: FormEvent): void {
    event.preventDefault();
    if (!active) return;
    setFormError(null);
    perform(async () => {
      await api.call(
        'redteam.artifact_create',
        {
          workflow_id: active.id,
          description: artifactForm.description.trim(),
          cleanup: artifactForm.cleanup.trim(),
        },
        redteamArtifactItemSchema
      );
      setArtifactOpen(false);
      return 'Recorded the artifact and cleanup instructions.';
    });
  }

  const agentRuns = detail?.agent_runs ?? [];
  const pendingSurfaces =
    detail?.surfaces.filter((surface) => surface.review_status === 'pending') ?? [];
  return (
    <div className="parity-page flex flex-col gap-4">
      <ScreenHeader
        title="Internal red team"
        chips={
          <>
            <li>Authorized, scope-checked workflows</li>
            <li>Agent output stays draft until review</li>
          </>
        }
      >
        <Button onClick={onClose}>Engagements &amp; retests</Button>
        <Button onClick={reload} busy={workflowsLoad.loading || detailLoad.loading}>
          Refresh
        </Button>
        {isAdmin ? (
          <Button
            variant="primary"
            onClick={() => {
              setFormError(null);
              setCreateOpen(true);
            }}
          >
            New workflow
          </Button>
        ) : null}
      </ScreenHeader>
      <div className="v2-callout" data-tone="neutral">
        <span>
          Start requires an active administrator and explicit acknowledgement. Automatic probes are
          GET/HEAD only; write methods and unsafe targets are blocked. Manual safe probes remain
          available in agents-only mode.
        </span>
      </div>
      {!isAdmin ? (
        <div className="v2-callout" data-tone="neutral">
          <span>
            You can review drafts and reports. Ask an active administrator to create workflows,
            change execution rules, start work, run probes, or queue agents.
          </span>
        </div>
      ) : null}
      {action.feedback}
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Workflow" htmlFor={`${createId}-workflow`}>
          <select
            id={`${createId}-workflow`}
            className={INPUT}
            value={active?.id ?? ''}
            onChange={(event) => setSelectedId(event.target.value)}
          >
            {workflows.length === 0 ? (
              <option value="">No workflows yet</option>
            ) : (
              workflows.map((workflow) => (
                <option key={workflow.id} value={workflow.id}>
                  {workflow.name.text} ({workflow.stage})
                </option>
              ))
            )}
          </select>
        </Field>
        {active ? (
          <>
            <StatusPill tone={toneForStatus(active.stage)}>{active.stage}</StatusPill>
            {isAdmin ? (
              <>
                {!active.write_acknowledged ? (
                  <Button onClick={acknowledge}>Acknowledge active testing</Button>
                ) : null}
                <Button onClick={start} disabled={!active.write_acknowledged}>
                  Start
                </Button>
                <Button onClick={test}>Safe probes</Button>
                <Button onClick={() => queueAgent('recon')}>Recon agent</Button>
              </>
            ) : null}
            <Button onClick={report}>Report</Button>
          </>
        ) : null}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Agent provider (blank = active)" htmlFor={`${createId}-provider`}>
          <select
            id={`${createId}-provider`}
            className={INPUT}
            value={agentProvider}
            onChange={(event) =>
              setAgentProvider(event.target.value as (typeof providerOptions)[number])
            }
          >
            {providerOptions.map((provider) => (
              <option key={provider} value={provider}>
                {provider || 'Active provider'}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Agent profile" htmlFor={`${createId}-profile`}>
          <select
            id={`${createId}-profile`}
            className={INPUT}
            value={agentProfile}
            onChange={(event) =>
              setAgentProfile(event.target.value as (typeof profileOptions)[number])
            }
          >
            {profileOptions.map((profile) => (
              <option key={profile} value={profile}>
                {profile}
              </option>
            ))}
          </select>
        </Field>
        {active ? (
          <>
            <Button onClick={() => setSurfaceOpen(true)}>Add surface</Button>
            <Button onClick={() => setArtifactOpen(true)}>Record artifact</Button>
          </>
        ) : null}
      </div>
      <ErrorLine
        error={workflowsLoad.error ?? detailLoad.error ?? engagementsLoad.error ?? null}
        retry={reload}
      />
      {detail ? (
        <>
          <KpiStrip
            label="Red-team coverage"
            items={[
              { term: 'Not done', value: detail.metrics.todo },
              { term: 'Pass', value: detail.metrics.pass, tone: 'go' },
              { term: 'Finding', value: detail.metrics.finding, tone: 'stop' },
              { term: 'Blocked', value: detail.metrics.blocked, tone: 'warn' },
              { term: 'Not applicable', value: detail.metrics.na },
              {
                term: 'Pending agent drafts',
                value: detail.metrics.pending_agents,
                tone: detail.metrics.pending_agents > 0 ? 'warn' : 'neutral',
              },
            ]}
          />
          <section className="flex flex-col gap-2">
            <h2 className="text-lg font-semibold">Scope and principals</h2>
            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-[var(--radius-control)] border border-line bg-surface p-3">
                <h3 className="font-medium">Scope rules</h3>
                {detail.scopes.length === 0 ? (
                  <p className="text-sm text-muted">No scope rules. No traffic is authorized.</p>
                ) : (
                  <ul className="text-sm">
                    {detail.scopes.map((scope) => (
                      <li key={scope.id}>
                        {scope.exclude ? 'Exclude' : 'Include'} <code>{text(scope.pattern)}</code>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div className="rounded-[var(--radius-control)] border border-line bg-surface p-3">
                <h3 className="font-medium">Test principals</h3>
                {detail.principals.length === 0 ? (
                  <p className="text-sm text-muted">No principals registered.</p>
                ) : (
                  <ul className="text-sm">
                    {detail.principals.map((principal) => (
                      <li key={principal.id}>
                        {text(principal.name)} - {text(principal.role)} / {text(principal.tenant)}{' '}
                        {principal.authorization_masked
                          ? ` (${text(principal.authorization_masked)})`
                          : ' (anonymous)'}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </section>
          {pendingSurfaces.length > 0 ? (
            <section>
              <h2 className="text-lg font-semibold">Agent-suggested surfaces</h2>
              {pendingSurfaces.map((surface) => (
                <div
                  key={surface.id}
                  className="flex flex-wrap items-center gap-2 border-b border-line py-2"
                >
                  <span>
                    {surface.kind} {text(surface.location)}
                  </span>
                  <Button onClick={() => reviewSurface(surface.id, 'accepted')}>Accept</Button>
                  <Button onClick={() => reviewSurface(surface.id, 'rejected')}>Reject</Button>
                </div>
              ))}
            </section>
          ) : null}
          <section>
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-lg font-semibold">Coverage ledger</h2>
              {active && isAdmin ? (
                <Button
                  onClick={() =>
                    queueAgent('hunt', detail.checks[0]?.id, detail.checks[0]?.surface_id)
                  }
                  disabled={detail.checks.length === 0}
                >
                  Hunt first check
                </Button>
              ) : null}
            </div>
            <CheckTable detail={detail} onReview={reviewCheck} />
          </section>
          <section>
            <h2 className="text-lg font-semibold">Agent drafts</h2>
            {agentRuns.length === 0 ? (
              <p className="text-sm text-muted">No agent runs.</p>
            ) : (
              agentRuns.map((run) => (
                <div key={run.id} className="border-b border-line py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusPill tone={toneForStatus(run.state)}>{run.state}</StatusPill>
                    <strong>{run.role}</strong>
                    <span className="text-xs text-muted">
                      {run.provider ? text(run.provider) : 'provider not recorded'} /{' '}
                      {run.requested_profile}
                    </span>
                    {run.review_status === 'pending' ? (
                      <>
                        <Button onClick={() => reviewAgent(run.id, 'accepted')}>
                          Accept draft
                        </Button>
                        <Button onClick={() => reviewAgent(run.id, 'rejected')}>
                          Reject draft
                        </Button>
                      </>
                    ) : null}
                    {isAdmin && run.check_id ? (
                      <Button
                        onClick={() =>
                          queueAgent(
                            'verify',
                            run.check_id ?? undefined,
                            run.surface_id ?? undefined
                          )
                        }
                      >
                        Queue verify
                      </Button>
                    ) : null}
                  </div>
                  <p className="mt-2 text-sm">
                    {run.output ? text(run.output.summary) : text(run.error)}
                  </p>
                </div>
              ))
            )}
          </section>
          <section>
            <h2 className="text-lg font-semibold">Findings and artifacts</h2>
            {detail.findings.length === 0 ? (
              <p className="text-sm text-muted">No findings recorded.</p>
            ) : (
              <ul className="text-sm">
                {detail.findings.map((finding) => (
                  <li key={finding.id} className="border-b border-line py-2">
                    <strong>{text(finding.title)}</strong> - {finding.severity} /{' '}
                    {finding.confidence}
                    <p className="text-muted">{text(finding.impact)}</p>
                  </li>
                ))}
              </ul>
            )}
            {detail.artifacts.map((artifact) => (
              <div key={artifact.id} className="flex flex-wrap items-center gap-2 py-2">
                <span>{text(artifact.description)}</span>
                <StatusPill tone={toneForStatus(artifact.status)}>{artifact.status}</StatusPill>
                {artifact.status === 'open' ? (
                  <Button onClick={() => cleanupArtifact(artifact.id)}>Mark cleaned</Button>
                ) : null}
              </div>
            ))}
          </section>
          {detail.truncated ? (
            <p className="text-sm text-warn" role="status">
              Some detail lists reached the 500-row display bound. Generate the report for the
              complete durable record.
            </p>
          ) : null}
        </>
      ) : (
        <p className="text-sm text-muted">
          Create a workflow to begin. Mapping is deterministic; no target traffic is sent by this
          panel.
        </p>
      )}

      <Dialog
        open={createOpen}
        title="New authorized red-team workflow"
        onClose={() => {
          if (!action.busy) setCreateOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={submitCreate}>
          <Field label="PTaaS engagement" htmlFor={`${createId}-engagement`}>
            <select
              id={`${createId}-engagement`}
              className={INPUT}
              required
              value={createForm.engagement_id}
              onChange={(event) =>
                setCreateForm({ ...createForm, engagement_id: event.target.value })
              }
            >
              <option value="">Choose engagement</option>
              {engagements.map((engagement) => (
                <option key={engagement.id} value={engagement.id}>
                  {engagement.title.text}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Workflow name" htmlFor={`${createId}-name`}>
            <input
              id={`${createId}-name`}
              className={INPUT}
              required
              value={createForm.name}
              onChange={(event) => setCreateForm({ ...createForm, name: event.target.value })}
            />
          </Field>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Mode" htmlFor={`${createId}-mode`}>
              <select
                id={`${createId}-mode`}
                className={INPUT}
                value={createForm.mode}
                onChange={(event) => setCreateForm({ ...createForm, mode: event.target.value })}
              >
                <option value="internal">internal</option>
                <option value="bounty">bounty</option>
              </select>
            </Field>
            <Field label="Environment" htmlFor={`${createId}-environment`}>
              <select
                id={`${createId}-environment`}
                className={INPUT}
                value={createForm.environment}
                onChange={(event) =>
                  setCreateForm({ ...createForm, environment: event.target.value })
                }
              >
                <option value="local">local</option>
                <option value="staging">staging</option>
                <option value="prod">prod</option>
              </select>
            </Field>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Source repository (optional)" htmlFor={`${createId}-repo`}>
              <input
                id={`${createId}-repo`}
                className={INPUT}
                value={createForm.source_repo}
                onChange={(event) =>
                  setCreateForm({ ...createForm, source_repo: event.target.value })
                }
              />
            </Field>
            <Field label="Branch" htmlFor={`${createId}-branch`}>
              <input
                id={`${createId}-branch`}
                className={INPUT}
                value={createForm.source_branch}
                onChange={(event) =>
                  setCreateForm({ ...createForm, source_branch: event.target.value })
                }
              />
            </Field>
          </div>
          <Field label="Base URL (optional for source-only drafts)" htmlFor={`${createId}-base`}>
            <input
              id={`${createId}-base`}
              className={INPUT}
              value={createForm.base_url}
              onChange={(event) => setCreateForm({ ...createForm, base_url: event.target.value })}
            />
          </Field>
          <Field
            label="Scope rules"
            htmlFor={`${createId}-scopes`}
            hint="One rule per line: include example.test or exclude example.test/admin/*"
          >
            <textarea
              id={`${createId}-scopes`}
              className={INPUT}
              rows={4}
              required
              value={createForm.scopes}
              onChange={(event) => setCreateForm({ ...createForm, scopes: event.target.value })}
            />
          </Field>
          <Field
            label="Principals"
            htmlFor={`${createId}-principals`}
            hint="One per line: name | role | tenant | authorization (optional). Use two tenants or roles for object/role checks."
          >
            <textarea
              id={`${createId}-principals`}
              className={`${INPUT} ph-no-capture`}
              rows={4}
              value={createForm.principals}
              onChange={(event) => setCreateForm({ ...createForm, principals: event.target.value })}
            />
          </Field>
          <div className="grid gap-3 md:grid-cols-3">
            <Field label="Execution" htmlFor={`${createId}-execution`}>
              <select
                id={`${createId}-execution`}
                className={INPUT}
                value={createForm.execution_mode}
                onChange={(event) =>
                  setCreateForm({ ...createForm, execution_mode: event.target.value })
                }
              >
                <option value="scans">scans</option>
                <option value="agents">agents</option>
                <option value="hybrid">hybrid</option>
              </select>
            </Field>
            <Field label="Requests / second / host" htmlFor={`${createId}-rate`}>
              <input
                id={`${createId}-rate`}
                type="number"
                min={1}
                max={100}
                className={INPUT}
                value={createForm.rate_limit}
                onChange={(event) =>
                  setCreateForm({ ...createForm, rate_limit: event.target.value })
                }
              />
            </Field>
            <Field label="Model budget (micro-dollars)" htmlFor={`${createId}-budget`}>
              <input
                id={`${createId}-budget`}
                type="number"
                min={0}
                className={INPUT}
                value={createForm.budget_micros}
                onChange={(event) =>
                  setCreateForm({ ...createForm, budget_micros: event.target.value })
                }
              />
            </Field>
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={createForm.acknowledge}
              onChange={(event) =>
                setCreateForm({ ...createForm, acknowledge: event.target.checked })
              }
            />
            I authorize active testing only within these rules.
          </label>
          {formError ? (
            <p className="text-sm text-danger" role="alert">
              {formError}
            </p>
          ) : null}
          {action.feedback}
          <div className="flex justify-end gap-2">
            <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" busy={action.busy}>
              Create draft
            </Button>
          </div>
        </form>
      </Dialog>
      <Dialog
        open={artifactOpen}
        title="Record a test artifact"
        onClose={() => {
          if (!action.busy) setArtifactOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={submitArtifact}>
          <Field label="Artifact description" htmlFor={`${createId}-artifact-description`}>
            <input
              id={`${createId}-artifact-description`}
              className={INPUT}
              required
              value={artifactForm.description}
              onChange={(event) =>
                setArtifactForm({ ...artifactForm, description: event.target.value })
              }
            />
          </Field>
          <Field label="Cleanup instructions" htmlFor={`${createId}-artifact-cleanup`}>
            <textarea
              id={`${createId}-artifact-cleanup`}
              className={INPUT}
              rows={3}
              required
              value={artifactForm.cleanup}
              onChange={(event) =>
                setArtifactForm({ ...artifactForm, cleanup: event.target.value })
              }
            />
          </Field>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setArtifactOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" busy={action.busy}>
              Record artifact
            </Button>
          </div>
        </form>
      </Dialog>
      <Dialog
        open={surfaceOpen}
        title="Add a surface manually"
        onClose={() => {
          if (!action.busy) setSurfaceOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={submitSurface}>
          <Field label="Kind" htmlFor={`${surfaceId}-kind`}>
            <select
              id={`${surfaceId}-kind`}
              className={INPUT}
              value={surfaceForm.kind}
              onChange={(event) => setSurfaceForm({ ...surfaceForm, kind: event.target.value })}
            >
              {[
                'route',
                'service',
                'ipc',
                'cli',
                'file',
                'datastore',
                'flow',
                'dependency',
                'ai_tool',
                'update',
                'webview',
                'config',
                'scheme',
              ].map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Location" htmlFor={`${surfaceId}-location`}>
            <input
              id={`${surfaceId}-location`}
              className={INPUT}
              required
              value={surfaceForm.location}
              onChange={(event) => setSurfaceForm({ ...surfaceForm, location: event.target.value })}
            />
          </Field>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Method" htmlFor={`${surfaceId}-method`}>
              <select
                id={`${surfaceId}-method`}
                className={INPUT}
                value={surfaceForm.method}
                onChange={(event) => setSurfaceForm({ ...surfaceForm, method: event.target.value })}
              >
                <option value="">Not HTTP</option>
                {['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].map((method) => (
                  <option key={method} value={method}>
                    {method}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Reach" htmlFor={`${surfaceId}-reach`}>
              <select
                id={`${surfaceId}-reach`}
                className={INPUT}
                value={surfaceForm.reach}
                onChange={(event) => setSurfaceForm({ ...surfaceForm, reach: event.target.value })}
              >
                {[
                  'anyone',
                  'user',
                  'admin',
                  'local-process',
                  'local-user',
                  'adjacent',
                  'unknown',
                ].map((reach) => (
                  <option key={reach} value={reach}>
                    {reach}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field label="Note" htmlFor={`${surfaceId}-note`}>
            <textarea
              id={`${surfaceId}-note`}
              className={INPUT}
              value={surfaceForm.note}
              onChange={(event) => setSurfaceForm({ ...surfaceForm, note: event.target.value })}
            />
          </Field>
          {formError ? (
            <p className="text-sm text-danger" role="alert">
              {formError}
            </p>
          ) : null}
          {action.feedback}
          <div className="flex justify-end gap-2">
            <Button onClick={() => setSurfaceOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" busy={action.busy}>
              Add surface
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
