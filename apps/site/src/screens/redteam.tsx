// Authorized internal red-team panel, hosted by the Pentests screen.

import { type FormEvent, type ReactNode, useId, useLayoutEffect, useRef, useState } from 'react';
import { useLoad } from '../load.js';
import {
  Button,
  Dialog,
  Field,
  INPUT,
  Pager,
  ScreenHeader,
  TableFrame,
  TD,
  TH,
  useApp,
} from '../ui.js';
import { ErrorLine, useAction } from './workflow-ui.js';
import { KpiStrip, StatusPill, downloadTextFile, type Tone } from './parity-ui.js';
import {
  PARITY_V2_CAPABILITIES,
  pentestEngagementsListSchema,
  type PentestEngagementItem,
} from './parity-v2-api.js';
import {
  redteamActionResultSchema,
  redteamArtifactItemSchema,
  redteamReportResultSchema,
  redteamOffensiveStepInputSchema,
  redteamSurfaceItemSchema,
  redteamWorkflowDetailSchema,
  redteamWorkflowItemSchema,
  redteamWorkflowsListSchema,
  type RedteamOffensiveDraftItem,
  type RedteamOffensiveStepInput,
  type RedteamWorkflowDetail,
  type RedteamWorkflowItem,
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

export function parseOffensiveSteps(raw: string): RedteamOffensiveStepInput[] {
  return redteamOffensiveStepInputSchema.array().min(1).max(8).parse(JSON.parse(raw));
}

const detailLists = ['surfaces', 'checks', 'evidence', 'findings', 'artifacts'] as const;
type DetailList = (typeof detailLists)[number];
const detailInputs = {
  surfaces: 'surface',
  checks: 'check',
  evidence: 'evidence',
  findings: 'finding',
  artifacts: 'artifact',
} as const;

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

interface PrincipalForm {
  name: string;
  role: string;
  tenant: string;
  authorization: string;
}

function parsePrincipals(
  raw: readonly PrincipalForm[]
): { name: string; role: string; tenant: string; authorization?: string }[] {
  return raw
    .filter((principal) =>
      [principal.name, principal.role, principal.tenant, principal.authorization].some((value) =>
        Boolean(value.trim())
      )
    )
    .map((principal) => {
      const name = principal.name.trim();
      const role = principal.role.trim();
      const tenant = principal.tenant.trim();
      if (!name || !role || !tenant)
        throw new Error('Every principal needs a name, role, and tenant.');
      const authorization = principal.authorization.trim();
      return { name, role, tenant, ...(authorization ? { authorization } : {}) };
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
  busy,
  statuses,
  onSelect,
  onSaved,
}: {
  detail: RedteamWorkflowDetail;
  onReview: (id: string, status: string, onSaved: () => void) => void;
  busy: boolean;
  statuses: Readonly<Record<string, string>>;
  onSelect: (id: string, status: string) => void;
  onSaved: (id: string) => void;
}) {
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
          const evidence = detail.evidence.filter((item) => item.check_id === check.id);
          return (
            <tr key={check.id}>
              <td className={`${TD} min-w-40`}>
                <strong>{check.check_class}</strong>
                <br />
                <span className="text-xs text-muted">{text(check.rationale)}</span>
              </td>
              <td className={`${TD} min-w-40`}>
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
              <td className={`${TD} whitespace-nowrap`}>
                {check.risk_score} / {check.priority}
              </td>
              <td className={`${TD} min-w-48`}>
                <StatusPill tone={toneForStatus(check.status)}>{check.status}</StatusPill>
                {check.unblock_reason ? (
                  <p className="text-xs text-muted">{text(check.unblock_reason)}</p>
                ) : null}
                {check.note ? <p className="text-xs text-muted">{text(check.note)}</p> : null}
                <details className="mt-2">
                  <summary className="text-xs">Evidence ({evidence.length})</summary>
                  {evidence.length === 0 ? (
                    <p className="text-xs text-muted">No evidence recorded.</p>
                  ) : (
                    evidence.map((item) => (
                      <div key={item.id} className="mt-2 text-xs">
                        <p>{text(item.summary)}</p>
                        <pre className="whitespace-pre-wrap [overflow-wrap:anywhere]">
                          Request: {text(item.request_meta)}
                        </pre>
                        <pre className="whitespace-pre-wrap [overflow-wrap:anywhere]">
                          Response: {text(item.response_meta)}
                        </pre>
                        <p>
                          Digest: <code>{item.digest_sha256}</code>
                        </p>
                      </div>
                    ))
                  )}
                </details>
              </td>
              <td className={`${TD} whitespace-nowrap`}>{check.required_principals}</td>
              <td className={`${TD} min-w-48`}>
                <StatusPill tone={toneForStatus(check.review_status)}>
                  Human review: {check.review_status}
                </StatusPill>
                <select
                  className={INPUT}
                  disabled={busy}
                  aria-label={`Review ${check.check_class}`}
                  value={statuses[check.id] ?? check.status}
                  onChange={(event) => onSelect(check.id, event.target.value)}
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
                    busy ||
                    (check.status === 'finding' &&
                      (statuses[check.id] ?? check.status) === 'finding')
                  }
                  onClick={() =>
                    onReview(check.id, statuses[check.id] ?? check.status, () => onSaved(check.id))
                  }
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
  const [acceptCandidate, setAcceptCandidate] = useState<string | null>(null);
  const acceptedDraft = useRef(false);
  const draftHeading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => {
    if (acceptCandidate !== null || !acceptedDraft.current) return;
    acceptedDraft.current = false;
    draftHeading.current?.focus({ preventScroll: true });
  }, [acceptCandidate]);
  const [selectedId, setSelectedId] = useState('');
  const [checkSelections, setCheckSelections] = useState<{
    workflowId: string;
    values: Record<string, string>;
  }>({ workflowId: '', values: {} });
  const [agentPages, setAgentPages] = useState<{ workflowId: string; cursors: string[] }>({
    workflowId: '',
    cursors: [],
  });
  const [detailPages, setDetailPages] = useState<{
    workflowId: string;
    cursors: Partial<Record<DetailList, string[]>>;
  }>({ workflowId: '', cursors: {} });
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
    principals: [{ name: 'user-a', role: 'user', tenant: 'tenant-a', authorization: '' }],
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
  const [offensiveOpen, setOffensiveOpen] = useState(false);
  const [offensiveForm, setOffensiveForm] = useState({
    action: 'exploit_chain' as
      'exploit_chain' | 'brute_force' | 'credential_stuffing' | 'repository_build',
    surface_id: '',
    principal_ids: [] as string[],
    attempts: '10',
    command: 'pnpm build' as 'pnpm build' | 'npm run build' | 'yarn build',
    steps: '[{"method":"POST","path":"/api/login"}]',
    body_template: '{"username":"{{principal}}","password":"{{authorization}}"}',
    content_type: 'application/json' as
      'application/json' | 'application/x-www-form-urlencoded' | 'text/plain',
    acknowledge: false,
  });
  const [formError, setFormError] = useState<string | null>(null);

  const workflowsLoad = useLoad(async () => {
    const items: RedteamWorkflowItem[] = [];
    let cursor: string | null = null;
    do {
      const page: { items: RedteamWorkflowItem[]; next_cursor: string | null } = await api.call(
        'redteam.workflow_list',
        { limit: 50, ...(cursor === null ? {} : { cursor }) },
        redteamWorkflowsListSchema
      );
      items.push(...page.items);
      cursor = page.next_cursor;
    } while (cursor !== null);
    return { items, next_cursor: null };
  }, account.id);
  const engagementsLoad = useLoad(async () => {
    const items: PentestEngagementItem[] = [];
    let cursor: string | null = null;
    do {
      const page: {
        items: PentestEngagementItem[];
        next_cursor?: string | null | undefined;
      } = await api.call(
        PARITY_V2_CAPABILITIES.ptaasEngagementsList,
        { limit: 50, ...(cursor === null ? {} : { cursor }) },
        pentestEngagementsListSchema
      );
      items.push(...page.items);
      cursor = page.next_cursor ?? null;
    } while (cursor !== null);
    return { items, next_cursor: null };
  }, account.id);
  const workflows = workflowsLoad.data?.items ?? [];
  const engagements = engagementsLoad.data?.items ?? [];
  const active = workflows.find((workflow) => workflow.id === selectedId) ?? workflows[0] ?? null;
  const agentCursors =
    active !== null && agentPages.workflowId === active.id ? agentPages.cursors : [];
  const agentCursor = agentCursors.at(-1);
  const listCursors = active && detailPages.workflowId === active.id ? detailPages.cursors : {};
  const detailPageQuery: Record<string, string | number> = {};
  for (const list of detailLists) {
    const input = detailInputs[list];
    const cursor = listCursors[list]?.at(-1);
    detailPageQuery[`${input}_limit`] = 50;
    if (cursor !== undefined) detailPageQuery[`${input}_cursor`] = cursor;
  }
  const detailLoad = useLoad(
    () =>
      active
        ? api.call(
            'redteam.workflow_get',
            {
              id: active.id,
              agent_limit: 50,
              ...detailPageQuery,
              ...(agentCursor === undefined ? {} : { agent_cursor: agentCursor }),
            },
            redteamWorkflowDetailSchema
          )
        : Promise.resolve(null),
    JSON.stringify({
      workflowId: active?.id ?? '',
      agentCursor: agentCursor ?? null,
      ...detailPageQuery,
    }),
    { enabled: active !== null }
  );
  const detail = detailLoad.data;

  function listPager(list: DetailList): ReactNode {
    const cursors = listCursors[list] ?? [];
    const next = detail?.[`${list}_next_cursor`];
    if (cursors.length === 0 && !next) return null;
    function move(nextCursors: string[]): void {
      if (!active) return;
      setDetailPages({
        workflowId: active.id,
        cursors: { ...listCursors, [list]: nextCursors },
      });
    }
    return (
      <div role="group" aria-label={`${list[0]?.toUpperCase()}${list.slice(1)} pages`}>
        <p className="text-sm font-medium">
          {list[0]?.toUpperCase()}
          {list.slice(1)} pages
        </p>
        <Pager
          canPrevious={cursors.length > 0}
          canNext={next !== null && next !== undefined}
          busy={detailLoad.loading || action.busy}
          onPrevious={() => move(cursors.slice(0, -1))}
          onNext={() => {
            if (next) move([...cursors, next]);
          }}
        />
      </div>
    );
  }

  function reload(): void {
    workflowsLoad.reload();
    engagementsLoad.reload();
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
  function revokeConsent(): void {
    if (!active) return;
    perform(async () => {
      await api.call(
        'redteam.workflow_update',
        { id: active.id, write_acknowledged: false },
        actionSchema
      );
      return 'Revoked execution consent. Future dispatches are blocked; an in-flight request or build may finish.';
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
  function queueOffensiveDraft(draft: RedteamOffensiveDraftItem): void {
    if (!active) return;
    setOffensiveForm({
      action: draft.action,
      surface_id: draft.surface_id ?? '',
      principal_ids: draft.principal_ids ?? [],
      attempts: String(draft.attempts ?? 10),
      command:
        draft.command === 'npm run build' || draft.command === 'yarn build'
          ? draft.command
          : 'pnpm build',
      steps: JSON.stringify(
        (draft.steps ?? []).map((step) => ({
          ...step,
          path: text(step.path),
          ...(step.body_template === undefined ? {} : { body_template: text(step.body_template) }),
        })),
        null,
        2
      ),
      body_template: text(draft.body_template),
      content_type:
        draft.content_type === 'application/x-www-form-urlencoded' ||
        draft.content_type === 'text/plain'
          ? draft.content_type
          : 'application/json',
      acknowledge: false,
    });
    action.reset();
    setFormError(null);
    setOffensiveOpen(true);
  }
  function submitOffensive(event: FormEvent): void {
    event.preventDefault();
    if (!active) return;
    setFormError(null);
    try {
      if (!offensiveForm.acknowledge)
        throw new Error('Acknowledge this offensive action before queueing it.');
      if (offensiveForm.action !== 'repository_build' && !offensiveForm.surface_id)
        throw new Error('Choose a reviewed surface.');
      if (
        (offensiveForm.action === 'brute_force' ||
          offensiveForm.action === 'credential_stuffing') &&
        offensiveForm.principal_ids.length === 0
      )
        throw new Error('Choose at least one sealed principal.');
      const payload = {
        workflow_id: active.id,
        action: offensiveForm.action,
        acknowledged: true,
        ...(offensiveForm.action === 'repository_build'
          ? { command: offensiveForm.command }
          : { surface_id: offensiveForm.surface_id }),
        ...(offensiveForm.action === 'exploit_chain'
          ? { steps: parseOffensiveSteps(offensiveForm.steps) }
          : {}),
        ...(offensiveForm.action === 'brute_force'
          ? { attempts: Number(offensiveForm.attempts) }
          : {}),
        ...(offensiveForm.action !== 'repository_build' && offensiveForm.principal_ids.length > 0
          ? { principal_ids: offensiveForm.principal_ids }
          : {}),
        ...(offensiveForm.action === 'brute_force' || offensiveForm.action === 'credential_stuffing'
          ? {
              body_template: offensiveForm.body_template || undefined,
              content_type: offensiveForm.content_type,
            }
          : {}),
      };
      perform(async () => {
        await api.call('redteam.offensive_queue', payload, actionSchema);
        setOffensiveOpen(false);
        return `Queued ${offensiveForm.action}.`;
      });
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the offensive action fields.');
    }
  }
  function reviewAgent(id: string, decision: 'accepted' | 'rejected'): void {
    if (decision === 'accepted') {
      action.reset();
      setAcceptCandidate(id);
      return;
    }
    perform(async () => {
      await api.call('redteam.agent_review', { id, decision }, actionSchema);
      return 'Rejected agent draft.';
    });
  }
  function confirmAccept(): void {
    if (acceptCandidate === null) return;
    const id = acceptCandidate;
    perform(async () => {
      await api.call('redteam.agent_review', { id, decision: 'accepted' }, actionSchema);
      acceptedDraft.current = true;
      setAcceptCandidate(null);
      return 'Accepted agent draft.';
    });
  }
  function reviewSurface(id: string, decision: 'accepted' | 'rejected'): void {
    perform(async () => {
      await api.call('redteam.surface_review', { id, decision }, actionSchema);
      return `${decision} surface.`;
    });
  }
  function reviewCheck(id: string, status: string, onSaved: () => void): void {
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
      onSaved();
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
  function updatePrincipal(index: number, patch: Partial<PrincipalForm>): void {
    setCreateForm((current) => ({
      ...current,
      principals: current.principals.map((principal, currentIndex) =>
        currentIndex === index ? { ...principal, ...patch } : principal
      ),
    }));
  }
  function addPrincipal(): void {
    setCreateForm((current) => ({
      ...current,
      principals: [...current.principals, { name: '', role: '', tenant: '', authorization: '' }],
    }));
  }
  function removePrincipal(index: number): void {
    setCreateForm((current) => ({
      ...current,
      principals: current.principals.filter((_, currentIndex) => currentIndex !== index),
    }));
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
        setCreateForm((current) => ({
          ...current,
          principals: current.principals.map((principal) => ({
            ...principal,
            authorization: '',
          })),
        }));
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
    <div className="parity-page ph-no-capture flex min-w-0 flex-col gap-4 [overflow-wrap:anywhere]">
      <ScreenHeader
        title="Internal red team"
        chips={
          <>
            <li>Authorized, scope-checked workflows</li>
            <li>Agent output stays draft until review</li>
          </>
        }
      >
        <Button disabled={action.busy} onClick={onClose}>
          Engagements &amp; retests
        </Button>
        <Button
          onClick={reload}
          disabled={action.busy}
          busy={workflowsLoad.loading || detailLoad.loading || engagementsLoad.loading}
        >
          Refresh
        </Button>
        {isAdmin ? (
          <Button
            variant="primary"
            disabled={action.busy}
            onClick={() => {
              setFormError(null);
              action.reset();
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
          GET/HEAD only. Offensive actions are separate opt-in jobs with their own acknowledgement,
          scope checks, and one-attempt queues. Manual safe probes remain available in agents-only
          mode.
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
            disabled={action.busy}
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
            <p className="text-sm">
              Engagement:{' '}
              {text(
                engagements.find((engagement) => engagement.id === active.engagement_id)?.title
              ) || active.engagement_id}
            </p>
            <StatusPill tone={toneForStatus(active.stage)}>{active.stage}</StatusPill>
            {isAdmin ? (
              <>
                {!active.write_acknowledged ? (
                  <Button disabled={action.busy} onClick={acknowledge}>
                    Acknowledge active testing
                  </Button>
                ) : (
                  <Button disabled={action.busy} onClick={revokeConsent}>
                    Revoke execution consent
                  </Button>
                )}
                <Button onClick={start} disabled={action.busy || !active.write_acknowledged}>
                  Start
                </Button>
                <Button disabled={action.busy || !active.write_acknowledged} onClick={test}>
                  Safe probes
                </Button>
                <Button
                  onClick={() => {
                    setFormError(null);
                    action.reset();
                    setOffensiveForm((current) => ({ ...current, acknowledge: false }));
                    setOffensiveOpen(true);
                  }}
                  disabled={action.busy || !active.write_acknowledged}
                >
                  Offensive action
                </Button>
                <Button disabled={action.busy} onClick={() => queueAgent('recon')}>
                  Recon agent
                </Button>
              </>
            ) : null}
            <Button disabled={action.busy} onClick={report}>
              Report
            </Button>
          </>
        ) : null}
      </div>
      {active && isAdmin ? (
        <p className="text-xs text-muted">
          Revoking execution consent blocks future dispatches. An in-flight request or build may
          finish. Recon drafts remain available without active-testing consent.
        </p>
      ) : null}
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Agent provider (blank = active)" htmlFor={`${createId}-provider`}>
          <select
            id={`${createId}-provider`}
            className={INPUT}
            disabled={action.busy || !isAdmin}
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
            disabled={action.busy || !isAdmin}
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
            <Button
              disabled={action.busy}
              onClick={() => {
                action.reset();
                setFormError(null);
                setSurfaceOpen(true);
              }}
            >
              Add surface
            </Button>
            <Button
              disabled={action.busy}
              onClick={() => {
                action.reset();
                setFormError(null);
                setArtifactOpen(true);
              }}
            >
              Record artifact
            </Button>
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
          <section aria-label="Workflow surfaces">
            <h2 className="text-lg font-semibold">Surfaces</h2>
            {detail.surfaces.length === 0 ? (
              <p className="text-sm text-muted">No surfaces on this page.</p>
            ) : (
              detail.surfaces.map((surface) => (
                <div key={surface.id} className="border-b border-line py-2 text-sm">
                  {surface.method ?? surface.kind} {text(surface.location)}{' '}
                  <StatusPill tone={toneForStatus(surface.review_status)}>
                    {surface.review_status}
                  </StatusPill>
                  {surface.note ? <p className="text-xs text-muted">{text(surface.note)}</p> : null}
                </div>
              ))
            )}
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
                  <span className="text-xs text-muted">{text(surface.note)}</span>
                  <Button
                    disabled={action.busy}
                    onClick={() => reviewSurface(surface.id, 'accepted')}
                  >
                    Accept
                  </Button>
                  <Button
                    disabled={action.busy}
                    onClick={() => reviewSurface(surface.id, 'rejected')}
                  >
                    Reject
                  </Button>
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
                  disabled={action.busy || !active.write_acknowledged || detail.checks.length === 0}
                >
                  Hunt first check
                </Button>
              ) : null}
            </div>
            <CheckTable
              key={active?.id}
              detail={detail}
              onReview={reviewCheck}
              busy={action.busy || detailLoad.loading}
              statuses={checkSelections.workflowId === active?.id ? checkSelections.values : {}}
              onSelect={(id, status) => {
                if (!active) return;
                setCheckSelections((current) => ({
                  workflowId: active.id,
                  values: {
                    ...(current.workflowId === active.id ? current.values : {}),
                    [id]: status,
                  },
                }));
              }}
              onSaved={(id) => {
                setCheckSelections((current) => {
                  const values = { ...current.values };
                  delete values[id];
                  return { ...current, values };
                });
              }}
            />
          </section>
          <section>
            <h2 ref={draftHeading} tabIndex={-1} className="text-lg font-semibold">
              Agent drafts
            </h2>
            {agentRuns.length === 0 ? (
              <p className="text-sm text-muted">No agent runs.</p>
            ) : (
              agentRuns.map((run) => (
                <div key={run.id} className="border-b border-line py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusPill tone={toneForStatus(run.state)}>{run.state}</StatusPill>
                    <StatusPill tone={toneForStatus(run.review_status)}>
                      {run.review_status}
                    </StatusPill>
                    <strong>{run.role}</strong>
                    <span className="text-xs text-muted">
                      {run.provider ? text(run.provider) : 'provider not recorded'} /{' '}
                      {run.requested_profile}; model:{' '}
                      {run.model_used ? text(run.model_used) : 'not recorded'}; billed:{' '}
                      {run.billed_micros} micro-dollars
                    </span>
                    {isAdmin && run.check_id ? (
                      <Button
                        disabled={action.busy || !active?.write_acknowledged}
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
                  {run.review_note ? (
                    <p className="mt-2 text-xs text-muted">Review note: {text(run.review_note)}</p>
                  ) : null}
                  {run.output ? (
                    <details className="mt-2">
                      <summary className="text-sm font-medium">Review complete draft</summary>
                      <div className="mt-2 flex flex-col gap-2 text-sm">
                        <p>Assessment: {run.output.assessment}</p>
                        <p>{text(run.output.summary)}</p>
                        <p>{text(run.output.note)}</p>
                        {run.output.finding ? (
                          <dl className="flex flex-col gap-1">
                            <dt className="font-medium">
                              Finding: {text(run.output.finding.title)}
                            </dt>
                            <dd>
                              Severity: {run.output.finding.severity}; confidence:{' '}
                              {run.output.finding.confidence}
                            </dd>
                            <dd>Reproduction: {text(run.output.finding.reproduction)}</dd>
                            <dd>Impact: {text(run.output.finding.impact)}</dd>
                            <dd>Remediation: {text(run.output.finding.remediation)}</dd>
                          </dl>
                        ) : null}
                        {run.output.new_surfaces.length > 0 ? (
                          <div>
                            <strong>Proposed surfaces</strong>
                            <ul>
                              {run.output.new_surfaces.map((surface, index) => (
                                <li key={`${surface.kind}:${text(surface.location)}:${index}`}>
                                  {surface.kind} {text(surface.location)}
                                  <pre className="whitespace-pre-wrap [overflow-wrap:anywhere]">
                                    {JSON.stringify(surface, null, 2)}
                                  </pre>
                                </li>
                              ))}
                            </ul>
                          </div>
                        ) : null}
                        {run.output.offensive_actions.length > 0 ? (
                          <div>
                            <strong>Proposed offensive actions</strong>
                            <ul>
                              {run.output.offensive_actions.map((draft, index) => (
                                <li
                                  key={`${draft.action}:${index}`}
                                  className="flex flex-wrap items-center gap-2 py-1"
                                >
                                  <span>
                                    {draft.action} {draft.command ?? draft.surface_id ?? ''}
                                  </span>
                                  <pre className="w-full whitespace-pre-wrap [overflow-wrap:anywhere]">
                                    {JSON.stringify(draft, null, 2)}
                                  </pre>
                                  {isAdmin && run.review_status === 'accepted' ? (
                                    <Button
                                      disabled={action.busy || !active?.write_acknowledged}
                                      onClick={() => queueOffensiveDraft(draft)}
                                    >
                                      Review and queue action
                                    </Button>
                                  ) : null}
                                </li>
                              ))}
                            </ul>
                            {run.review_status !== 'accepted' ? (
                              <p className="text-xs text-muted">
                                Accept this draft before an administrator can queue its actions.
                              </p>
                            ) : null}
                          </div>
                        ) : null}
                      </div>
                    </details>
                  ) : (
                    <p className="mt-2 text-sm">{text(run.error)}</p>
                  )}
                  {run.review_status === 'pending' ? (
                    <div className="mt-2 flex flex-wrap gap-2">
                      <Button
                        disabled={action.busy}
                        onClick={() => reviewAgent(run.id, 'accepted')}
                      >
                        Accept draft
                      </Button>
                      <Button
                        disabled={action.busy}
                        onClick={() => reviewAgent(run.id, 'rejected')}
                      >
                        Reject draft
                      </Button>
                    </div>
                  ) : null}
                </div>
              ))
            )}
          </section>
          <section>
            <h2 className="text-lg font-semibold">Evidence</h2>
            {detail.evidence.length === 0 ? (
              <p className="text-sm text-muted">No evidence on this page.</p>
            ) : (
              detail.evidence.map((item) => (
                <details key={item.id} className="border-b border-line py-2 text-sm">
                  <summary>{text(item.summary)}</summary>
                  <pre className="whitespace-pre-wrap [overflow-wrap:anywhere]">
                    Request: {text(item.request_meta)}
                  </pre>
                  <pre className="whitespace-pre-wrap [overflow-wrap:anywhere]">
                    Response: {text(item.response_meta)}
                  </pre>
                  <p>
                    Check: {item.check_id ?? 'Workflow'}; digest: {item.digest_sha256}
                  </p>
                </details>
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
                    <p className="whitespace-pre-wrap">
                      Reproduction: {text(finding.reproduction)}
                    </p>
                    <p className="whitespace-pre-wrap">Remediation: {text(finding.remediation)}</p>
                  </li>
                ))}
              </ul>
            )}
            {detail.artifacts.map((artifact) => (
              <div key={artifact.id} className="border-b border-line py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span>{text(artifact.description)}</span>
                  <StatusPill tone={toneForStatus(artifact.status)}>{artifact.status}</StatusPill>
                </div>
                <p className="text-xs text-muted">Cleanup: {text(artifact.cleanup)}</p>
                {artifact.status === 'open' ? (
                  <Button
                    disabled={action.busy}
                    className="mt-2"
                    onClick={() => cleanupArtifact(artifact.id)}
                  >
                    Mark cleaned
                  </Button>
                ) : null}
              </div>
            ))}
          </section>
          {detail.truncated ? (
            <p className="text-sm text-warn" role="status">
              Additional records are available. Use the pages for each list to review the remaining
              surfaces, checks, evidence, findings, artifacts, and agent drafts.
            </p>
          ) : null}
        </>
      ) : active ? (
        <p className="text-sm text-muted" role="status">
          {detailLoad.loading
            ? 'Loading workflow details...'
            : 'Workflow details are unavailable. Retry or choose another page.'}
        </p>
      ) : workflowsLoad.loading ? (
        <p className="text-sm text-muted" role="status">
          Loading workflows...
        </p>
      ) : workflowsLoad.error ? null : (
        <p className="text-sm text-muted">
          Create a workflow to begin. Mapping is deterministic; no target traffic is sent by this
          panel.
        </p>
      )}
      {active ? (
        <div role="group" aria-label="Agent draft pages">
          <Pager
            canPrevious={agentCursors.length > 0}
            canNext={
              detail?.agent_runs_next_cursor !== null &&
              detail?.agent_runs_next_cursor !== undefined
            }
            busy={detailLoad.loading || action.busy}
            onPrevious={() => {
              if (!active) return;
              setAgentPages({
                workflowId: active.id,
                cursors: agentCursors.slice(0, -1),
              });
            }}
            onNext={() => {
              if (!active) return;
              const next = detail?.agent_runs_next_cursor;
              if (next)
                setAgentPages({
                  workflowId: active.id,
                  cursors: [...agentCursors, next],
                });
            }}
          />
        </div>
      ) : null}
      {active ? detailLists.map((list) => <div key={list}>{listPager(list)}</div>) : null}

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
              disabled={action.busy}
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
              disabled={action.busy}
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
                disabled={action.busy}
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
                disabled={action.busy}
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
                disabled={action.busy}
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
                disabled={action.busy}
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
              disabled={action.busy}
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
              disabled={action.busy}
              id={`${createId}-scopes`}
              className={INPUT}
              rows={4}
              required
              value={createForm.scopes}
              onChange={(event) => setCreateForm({ ...createForm, scopes: event.target.value })}
            />
          </Field>
          <div className="flex flex-col gap-3">
            <span className="text-sm font-medium">Principals</span>
            {createForm.principals.map((principal, index) => (
              <div
                key={index}
                className="grid gap-2 rounded-[var(--radius-control)] border border-line p-3 md:grid-cols-2"
              >
                <Field
                  label={`Principal ${index + 1} name`}
                  htmlFor={`${createId}-principal-${index}-name`}
                >
                  <input
                    disabled={action.busy}
                    id={`${createId}-principal-${index}-name`}
                    className={INPUT}
                    value={principal.name}
                    onChange={(event) => updatePrincipal(index, { name: event.target.value })}
                  />
                </Field>
                <Field label="Role" htmlFor={`${createId}-principal-${index}-role`}>
                  <input
                    disabled={action.busy}
                    id={`${createId}-principal-${index}-role`}
                    className={INPUT}
                    value={principal.role}
                    onChange={(event) => updatePrincipal(index, { role: event.target.value })}
                  />
                </Field>
                <Field label="Tenant" htmlFor={`${createId}-principal-${index}-tenant`}>
                  <input
                    disabled={action.busy}
                    id={`${createId}-principal-${index}-tenant`}
                    className={INPUT}
                    value={principal.tenant}
                    onChange={(event) => updatePrincipal(index, { tenant: event.target.value })}
                  />
                </Field>
                <Field
                  label="Authorization (optional)"
                  htmlFor={`${createId}-principal-${index}-authorization`}
                >
                  <input
                    disabled={action.busy}
                    id={`${createId}-principal-${index}-authorization`}
                    type="password"
                    autoComplete="new-password"
                    className={`${INPUT} ph-no-capture`}
                    value={principal.authorization}
                    onChange={(event) =>
                      updatePrincipal(index, { authorization: event.target.value })
                    }
                  />
                </Field>
                <div className="flex items-end">
                  <Button disabled={action.busy} onClick={() => removePrincipal(index)}>
                    Remove principal
                  </Button>
                </div>
              </div>
            ))}
            <Button disabled={action.busy} onClick={addPrincipal}>
              Add principal
            </Button>
            <p className="text-xs text-muted">
              Authorization values are masked and cleared after successful creation. Use two tenants
              or roles for object/role checks.
            </p>
          </div>
          <div className="grid gap-3 md:grid-cols-3">
            <Field label="Execution" htmlFor={`${createId}-execution`}>
              <select
                disabled={action.busy}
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
                <option value="offensive">offensive</option>
              </select>
            </Field>
            <Field label="Requests / second / host" htmlFor={`${createId}-rate`}>
              <input
                disabled={action.busy}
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
                disabled={action.busy}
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
              disabled={action.busy}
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
            <Button disabled={action.busy} onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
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
              disabled={action.busy}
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
              disabled={action.busy}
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
          {action.feedback}
          <div className="flex justify-end gap-2">
            <Button disabled={action.busy} onClick={() => setArtifactOpen(false)}>
              Cancel
            </Button>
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
              disabled={action.busy}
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
              disabled={action.busy}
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
                disabled={action.busy}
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
                disabled={action.busy}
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
              disabled={action.busy}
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
            <Button disabled={action.busy} onClick={() => setSurfaceOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={action.busy}>
              Add surface
            </Button>
          </div>
        </form>
      </Dialog>
      <Dialog
        open={offensiveOpen}
        title="Queue an offensive action"
        onClose={() => {
          if (!action.busy) setOffensiveOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={submitOffensive}>
          <Field label="Action" htmlFor={`${createId}-offensive-action`}>
            <select
              disabled={action.busy}
              id={`${createId}-offensive-action`}
              className={INPUT}
              value={offensiveForm.action}
              onChange={(event) =>
                setOffensiveForm({
                  ...offensiveForm,
                  action: event.target.value as typeof offensiveForm.action,
                })
              }
            >
              <option value="exploit_chain">Exploit chain</option>
              <option value="brute_force">Credential variations</option>
              <option value="credential_stuffing">Credential stuffing</option>
              <option value="repository_build">Repository build</option>
            </select>
          </Field>
          {offensiveForm.action === 'repository_build' ? (
            <Field
              label="Allowlisted build command"
              htmlFor={`${createId}-offensive-command`}
              hint="The standard scanner image includes npm and pnpm. Yarn requires a custom toolchain."
            >
              <select
                disabled={action.busy}
                id={`${createId}-offensive-command`}
                className={INPUT}
                value={offensiveForm.command}
                onChange={(event) =>
                  setOffensiveForm({
                    ...offensiveForm,
                    command: event.target.value as typeof offensiveForm.command,
                  })
                }
              >
                <option value="pnpm build">pnpm build</option>
                <option value="npm run build">npm run build</option>
                <option value="yarn build">yarn build</option>
              </select>
            </Field>
          ) : (
            <Field label="Reviewed surface" htmlFor={`${createId}-offensive-surface`}>
              <select
                disabled={action.busy}
                id={`${createId}-offensive-surface`}
                className={INPUT}
                required
                value={offensiveForm.surface_id}
                onChange={(event) =>
                  setOffensiveForm({ ...offensiveForm, surface_id: event.target.value })
                }
              >
                <option value="">Choose a surface</option>
                {(detail?.surfaces ?? [])
                  .filter(
                    (surface) =>
                      surface.review_status !== 'pending' && surface.review_status !== 'rejected'
                  )
                  .map((surface) => (
                    <option key={surface.id} value={surface.id}>
                      {surface.kind} {text(surface.location)} ({surface.method ?? 'any method'})
                    </option>
                  ))}
              </select>
            </Field>
          )}
          {offensiveForm.action === 'exploit_chain' ? (
            <Field
              label="Steps (JSON)"
              htmlFor={`${createId}-offensive-steps`}
              hint="Up to eight steps. Each step needs method, path, and optional body_template/content_type."
            >
              <textarea
                disabled={action.busy}
                id={`${createId}-offensive-steps`}
                className={`${INPUT} ph-no-capture`}
                rows={6}
                required
                value={offensiveForm.steps}
                onChange={(event) =>
                  setOffensiveForm({ ...offensiveForm, steps: event.target.value })
                }
              />
            </Field>
          ) : null}
          {offensiveForm.action === 'brute_force' ? (
            <Field
              label="Total attempts (1-100)"
              htmlFor={`${createId}-offensive-attempts`}
              hint="Maximum total across selected principals in selection order. A blocked or failed dispatch ends the action early."
            >
              <input
                disabled={action.busy}
                id={`${createId}-offensive-attempts`}
                className={INPUT}
                type="number"
                min={1}
                max={100}
                required
                value={offensiveForm.attempts}
                onChange={(event) =>
                  setOffensiveForm({ ...offensiveForm, attempts: event.target.value })
                }
              />
            </Field>
          ) : null}
          {offensiveForm.action !== 'repository_build' ? (
            <fieldset className="flex flex-col gap-2">
              <legend className="text-sm font-medium">Sealed principals</legend>
              {(detail?.principals ?? [])
                .filter((principal) => principal.authorization_masked !== null)
                .map((principal) => (
                  <label key={principal.id} className="flex items-center gap-2 text-sm">
                    <input
                      disabled={action.busy}
                      type="checkbox"
                      checked={offensiveForm.principal_ids.includes(principal.id)}
                      onChange={(event) =>
                        setOffensiveForm({
                          ...offensiveForm,
                          principal_ids: event.target.checked
                            ? [...offensiveForm.principal_ids, principal.id]
                            : offensiveForm.principal_ids.filter((id) => id !== principal.id),
                        })
                      }
                    />
                    {text(principal.name)} - {text(principal.role)} / {text(principal.tenant)}
                  </label>
                ))}
            </fieldset>
          ) : null}
          {offensiveForm.action === 'brute_force' ||
          offensiveForm.action === 'credential_stuffing' ? (
            <>
              <Field
                label="Body template"
                htmlFor={`${createId}-offensive-body`}
                hint="Optional placeholders: {{authorization}}, {{principal}}, {{role}}, {{tenant}}."
              >
                <textarea
                  disabled={action.busy}
                  id={`${createId}-offensive-body`}
                  className={`${INPUT} ph-no-capture`}
                  rows={3}
                  value={offensiveForm.body_template}
                  onChange={(event) =>
                    setOffensiveForm({ ...offensiveForm, body_template: event.target.value })
                  }
                />
              </Field>
              <Field label="Content type" htmlFor={`${createId}-offensive-content-type`}>
                <select
                  disabled={action.busy}
                  id={`${createId}-offensive-content-type`}
                  className={INPUT}
                  value={offensiveForm.content_type}
                  onChange={(event) =>
                    setOffensiveForm({
                      ...offensiveForm,
                      content_type: event.target.value as typeof offensiveForm.content_type,
                    })
                  }
                >
                  <option value="application/json">application/json</option>
                  <option value="application/x-www-form-urlencoded">
                    application/x-www-form-urlencoded
                  </option>
                  <option value="text/plain">text/plain</option>
                </select>
              </Field>
            </>
          ) : null}
          {offensiveForm.action === 'brute_force' ? (
            <p id={`${createId}-credential-variation-help`} className="text-sm text-muted">
              Attempts rotate through the selected principals. Each principal's first request uses
              its original sealed authorization value. Later rounds append :1, :2, and so on to the
              entire value. The varied value is sent in the Authorization header and replaces{' '}
              {'{{authorization}}'} in body templates. No password list or dictionary is searched.
            </p>
          ) : null}
          <label className="flex items-center gap-2 text-sm">
            <input
              disabled={action.busy}
              type="checkbox"
              checked={offensiveForm.acknowledge}
              aria-describedby={
                offensiveForm.action === 'brute_force'
                  ? `${createId}-credential-variation-help`
                  : undefined
              }
              onChange={(event) =>
                setOffensiveForm({ ...offensiveForm, acknowledge: event.target.checked })
              }
            />
            I authorize these write requests or build scripts within the workflow scope.
          </label>
          {formError ? (
            <p className="text-sm text-danger" role="alert">
              {formError}
            </p>
          ) : null}
          {action.feedback}
          <div className="flex justify-end gap-2">
            <Button disabled={action.busy} onClick={() => setOffensiveOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={action.busy}>
              Queue offensive action
            </Button>
          </div>
        </form>
      </Dialog>
      <Dialog
        open={acceptCandidate !== null}
        title="Accept agent draft?"
        onClose={() => {
          if (!action.busy) setAcceptCandidate(null);
        }}
      >
        <p className="text-sm">
          Acceptance files a global pentest finding when the draft contains one and updates the
          linked check. This records a human review decision.
        </p>
        {action.feedback}
        <div className="flex justify-end gap-2">
          <Button disabled={action.busy} onClick={() => setAcceptCandidate(null)}>
            Cancel
          </Button>
          <Button variant="primary" onClick={confirmAccept} busy={action.busy}>
            Accept draft
          </Button>
        </div>
      </Dialog>
    </div>
  );
}
