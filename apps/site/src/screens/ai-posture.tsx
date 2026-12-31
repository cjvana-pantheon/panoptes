// AI Posture screen (posture.ai): detected AI endpoints, model keys, read/write tools,
// feature switches, scanned branches and linked AI posture findings.
import { ArrowClockwise, ArrowSquareOut, Play, ShieldCheck } from '@phosphor-icons/react';
import { type ReactNode, useState } from 'react';
import { z } from 'zod';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, shortCommit } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Link,
  Mark,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside, useAction } from './workflow-ui.js';
import { KpiStrip, StatusPill, type Tone, kpi } from './parity-ui.js';
import {
  PARITY_V2_CAPABILITIES,
  type LlmGuardrailCheck,
  llmGuardrailAuditSchema,
} from './parity-v2-api.js';
import './parity.css';
import './parity-v2.css';

const OWASP_LLM_MCP_BASELINE: readonly Pick<
  LlmGuardrailCheck,
  'id' | 'framework' | 'title' | 'recommendation'
>[] = [
  {
    id: 'LLM01',
    framework: 'owasp_llm',
    title: 'Prompt injection boundaries (untrusted data framing)',
    recommendation: 'Wrap repository, alert, and provider text with untrusted() delimiters.',
  },
  {
    id: 'LLM02',
    framework: 'owasp_llm',
    title: 'Sensitive information disclosure (redaction & ZDR)',
    recommendation: 'Enforce redactBriefProse and ZDR headers across all active LLM providers.',
  },
  {
    id: 'LLM06',
    framework: 'owasp_llm',
    title: 'Excessive agency (human-in-the-loop approvals)',
    recommendation: 'Require confirmation guards on every write-capable AI or MCP tool.',
  },
  {
    id: 'LLM10',
    framework: 'owasp_llm',
    title: 'Unbounded consumption (hard spend caps)',
    recommendation: 'Enforce transactional daily and monthly micro-dollar spend caps.',
  },
  {
    id: 'MCP01',
    framework: 'owasp_mcp',
    title: 'MCP least-privilege & secret capability exclusion',
    recommendation:
      'Keep mcp: false on secret-bearing capabilities and require scoped bearer tokens.',
  },
  {
    id: 'MCP02',
    framework: 'owasp_mcp',
    title: 'Strict input schemas (additionalProperties: false)',
    recommendation: 'Validate every MCP tool input against strict Zod / JSON schemas.',
  },
];

function guardrailTone(status: LlmGuardrailCheck['status']): Tone {
  if (status === 'pass') return 'go';
  if (status === 'warn') return 'warn';
  if (status === 'fail') return 'stop';
  return 'neutral';
}

export const mcpToolSchema = z.object({
  name: outside,
  server: outside.optional(),
  access: z.enum(['read', 'write', 'unknown']),
  path: outside,
  line: z.int().min(1).optional(),
  has_additional_properties_false: z.boolean().optional(),
  has_confirmation_guard: z.boolean().optional(),
});

export const aiPostureSchema = z.object({
  branches: z.array(
    z.object({
      repo: z.string(),
      branch: z.string(),
      commit: z.string().nullable(),
      scanned_at: z.string().nullable(),
      complete: z.boolean().nullable(),
      projects: z.array(outside),
      mcp_tools: z.array(mcpToolSchema).optional().default([]),
    })
  ),
  counts: z.object({
    functions: z.int(),
    keys: z.int(),
    tools_read: z.int(),
    tools_write: z.int(),
    switches: z.int(),
    mcp_tools: z.int().optional().default(0),
  }),
  findings: z.array(
    z.object({
      id: z.guid(),
      rule_id: z.string(),
      severity: z.enum(SEVERITIES),
      status: z.string(),
      title: outside,
      asset_key: z.string(),
    })
  ),
});

export function AiPostureScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const state = useLoad(() => api.call('posture.ai', {}, aiPostureSchema), account.id);
  const [auditResult, setAuditResult] = useState<{
    as_of: string;
    checks: LlmGuardrailCheck[];
  } | null>(null);
  const auditAction = useAction();
  const data = state.data;
  // The notice above the summary gives the reason, so each table only says that it has no data.
  const unread = state.error ? 'AI posture could not be loaded.' : null;
  const mcpRows = (data?.branches ?? []).flatMap((branch) =>
    branch.mcp_tools.map((tool, index) => ({
      key: `${branch.repo}:${branch.branch}:${tool.path.text}:${tool.name.text}:${String(tool.line ?? index)}`,
      repo: branch.repo,
      branch: branch.branch,
      tool,
    }))
  );

  const displayedGuardrails: LlmGuardrailCheck[] =
    auditResult?.checks ??
    OWASP_LLM_MCP_BASELINE.map((item) => ({
      ...item,
      status: 'not_run' as const,
      evidence: null,
    }));

  function runGuardrailAudit(): void {
    auditAction.run(async () => {
      const res = await api.call(
        PARITY_V2_CAPABILITIES.guardrailsLlmMcpAudit,
        {},
        llmGuardrailAuditSchema
      );
      setAuditResult(res);
      return `Evaluated ${res.checks.length} OWASP LLM and MCP guardrail checks.`;
    });
  }

  return (
    <div className="parity-page">
      <ScreenHeader title="AI posture">
        <Link
          to="/threat-model"
          className="press inline-flex items-center gap-1.5"
          data-variant="secondary"
        >
          MITRE &amp; STRIDE hub
          <ArrowSquareOut size={15} aria-hidden="true" />
        </Link>
        <Button onClick={state.reload} busy={state.loading}>
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        <Button
          variant="primary"
          busy={auditAction.busy}
          busyLabel="Auditing..."
          onClick={runGuardrailAudit}
        >
          <Play size={16} aria-hidden="true" />
          Run guardrail audit
        </Button>
      </ScreenHeader>

      {auditAction.feedback}

      {state.error ? (
        <ErrorNotice
          code={state.error}
          surface="page"
          capability="posture.ai"
          analytics={analytics}
        />
      ) : null}

      <KpiStrip
        label="AI surface inventory"
        items={[
          { term: 'Model callers', ...kpi(data !== null, data?.counts.functions) },
          { term: 'Model keys', ...kpi(data !== null, data?.counts.keys) },
          { term: 'Read tools', ...kpi(data !== null, data?.counts.tools_read) },
          {
            term: 'Write tools',
            ...kpi(
              data !== null,
              data?.counts.tools_write,
              (data?.counts.tools_write ?? 0) > 0 ? 'warn' : 'neutral'
            ),
          },
          { term: 'MCP tools', ...kpi(data !== null, data?.counts.mcp_tools ?? mcpRows.length) },
          { term: 'Kill switches', ...kpi(data !== null, data?.counts.switches) },
        ]}
      />

      <section className="parity-panel" aria-label="AI posture findings">
        <h2>AI posture findings ({kpi(data !== null, data?.findings.length).value})</h2>
        <TableFrame label="AI posture findings">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Finding
              </th>
              <th scope="col" className={TH}>
                Severity
              </th>
              <th scope="col" className={TH}>
                Status
              </th>
              <th scope="col" className={TH}>
                Asset
              </th>
            </tr>
          </thead>
          <tbody className="ph-no-capture">
            <TableState
              columns={4}
              loading={state.loading && data === null}
              error={unread}
              empty={data?.findings.length === 0}
              emptyText="No AI posture findings recorded. Run repository posture and code scans to map AI model callers and tool boundaries."
            />
            {(data?.findings ?? []).map((f) => (
              <tr key={f.id}>
                <DataCell label="Finding" className={TD}>
                  <Link
                    to={'/findings/' + f.id}
                    className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                  >
                    <Text value={f.title} />
                    <ArrowSquareOut size={13} aria-hidden="true" />
                  </Link>
                  <div className="font-mono text-xs text-muted">{f.rule_id}</div>
                </DataCell>
                <DataCell label="Severity" className={TD}>
                  <Mark value={f.severity} />
                </DataCell>
                <DataCell label="Status" className={TD}>
                  {label(f.status)}
                </DataCell>
                <DataCell label="Asset" className={TD + ' font-mono text-xs text-muted'}>
                  {f.asset_key}
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      </section>

      <section className="parity-panel" aria-label="MCP tools and agent CLI posture">
        <h2>MCP tools &amp; agent CLI posture ({kpi(data !== null, mcpRows.length).value})</h2>
        <TableFrame label="MCP tools and agent CLI posture">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Tool
              </th>
              <th scope="col" className={TH}>
                Access
              </th>
              <th scope="col" className={TH}>
                Schema guard
              </th>
              <th scope="col" className={TH}>
                Confirmation guard
              </th>
              <th scope="col" className={TH}>
                Location
              </th>
            </tr>
          </thead>
          <tbody className="ph-no-capture">
            <TableState
              columns={5}
              loading={state.loading && data === null}
              error={unread}
              empty={data !== null && mcpRows.length === 0}
              emptyText="No MCP tools recorded yet. Run code scans to inventory MCP tool schemas and agent CLI posture."
            />
            {mcpRows.map(({ key, repo, branch, tool }) => (
              <tr key={key}>
                <DataCell label="Tool" className={TD}>
                  <div className="font-mono text-xs font-medium">
                    <Text value={tool.name} />
                  </div>
                  {tool.server ? (
                    <div className="text-xs text-muted">
                      <Text value={tool.server} />
                    </div>
                  ) : null}
                </DataCell>
                <DataCell label="Access" className={TD}>
                  <StatusPill tone={tool.access === 'write' ? 'warn' : 'neutral'}>
                    {label(tool.access)}
                  </StatusPill>
                </DataCell>
                <DataCell label="Schema guard" className={TD}>
                  {tool.has_additional_properties_false === true ? (
                    <StatusPill tone="go" dot>
                      Bounded
                    </StatusPill>
                  ) : tool.has_additional_properties_false === false ? (
                    <StatusPill tone="warn">Unbounded</StatusPill>
                  ) : (
                    <StatusPill>Unknown</StatusPill>
                  )}
                </DataCell>
                <DataCell label="Confirmation guard" className={TD}>
                  {tool.access !== 'write' ? (
                    <StatusPill>Not required</StatusPill>
                  ) : tool.has_confirmation_guard === true ? (
                    <StatusPill tone="go" dot>
                      Guarded
                    </StatusPill>
                  ) : (
                    <StatusPill tone="warn">Unconfirmed</StatusPill>
                  )}
                </DataCell>
                <DataCell label="Location" className={TD + ' font-mono text-xs text-muted'}>
                  <div>
                    {repo}@{branch}
                  </div>
                  <div>
                    <Text value={tool.path} />
                    {tool.line !== undefined ? `:${String(tool.line)}` : ''}
                  </div>
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      </section>

      <section className="parity-panel" aria-label="OWASP LLM and MCP guardrail scorecard">
        <div className="parity-panel-head">
          <div>
            <h2 className="inline-flex items-center gap-2">
              <ShieldCheck size={16} aria-hidden="true" />
              OWASP LLM Top 10 &amp; MCP guardrail scorecard
            </h2>
            <p className="text-xs text-muted">
              {auditResult
                ? `Last evaluated ${formatTime(auditResult.as_of)}.`
                : 'Guardrail audit has not run in this session yet. Checks display Not run until evaluated.'}
            </p>
          </div>
          <StatusPill tone={auditResult ? 'go' : 'neutral'} dot>
            {auditResult
              ? `${auditResult.checks.filter((c) => c.status === 'pass').length} / ${auditResult.checks.length} pass`
              : 'Not run'}
          </StatusPill>
        </div>
        <TableFrame label="OWASP LLM and MCP guardrail checks">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Control
              </th>
              <th scope="col" className={TH}>
                Framework
              </th>
              <th scope="col" className={TH}>
                Status
              </th>
              <th scope="col" className={TH}>
                Evidence &amp; guidance
              </th>
            </tr>
          </thead>
          <tbody className="ph-no-capture">
            {displayedGuardrails.map((check) => (
              <tr key={check.id}>
                <DataCell label="Control" className={TD}>
                  <div className="font-mono text-xs font-medium text-ink">{check.id}</div>
                  <div className="text-xs text-muted">{check.title}</div>
                </DataCell>
                <DataCell label="Framework" className={TD + ' font-mono text-xs'}>
                  {check.framework === 'owasp_mcp' ? 'OWASP MCP' : 'OWASP LLM'}
                </DataCell>
                <DataCell label="Status" className={TD}>
                  <StatusPill tone={guardrailTone(check.status)} dot>
                    {check.status === 'not_run' ? 'Not run' : label(check.status)}
                  </StatusPill>
                </DataCell>
                <DataCell label="Guidance" className={TD + ' text-xs text-muted'}>
                  {check.evidence ? (
                    <div>
                      <Text value={check.evidence} />
                    </div>
                  ) : null}
                  {check.recommendation ? <div>{check.recommendation}</div> : null}
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      </section>

      <section className="parity-panel" aria-label="Scanned branches">
        <h2>Scanned branches ({kpi(data !== null, data?.branches.length).value})</h2>
        <TableFrame label="AI surface branches">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Repository &amp; branch
              </th>
              <th scope="col" className={TH}>
                Commit
              </th>
              <th scope="col" className={TH}>
                Coverage
              </th>
              <th scope="col" className={TH}>
                Projects
              </th>
              <th scope="col" className={TH}>
                Scanned
              </th>
            </tr>
          </thead>
          <tbody className="ph-no-capture">
            <TableState
              columns={5}
              loading={state.loading && data === null}
              error={unread}
              empty={data?.branches.length === 0}
              emptyText="No branches have recorded an AI surface scan yet."
            />
            {(data?.branches ?? []).map((b) => (
              <tr key={`${b.repo}:${b.branch}`}>
                <DataCell label="Branch" className={TD + ' font-mono text-xs'}>
                  {b.repo}@{b.branch}
                </DataCell>
                <DataCell label="Commit" className={TD + ' font-mono text-xs text-muted'}>
                  {b.commit ? shortCommit(b.commit) : '-'}
                </DataCell>
                <DataCell label="Coverage" className={TD}>
                  {b.complete === true ? (
                    <StatusPill tone="go" dot>
                      Complete
                    </StatusPill>
                  ) : b.complete === false ? (
                    <StatusPill tone="warn">Partial</StatusPill>
                  ) : (
                    <StatusPill>Not scanned</StatusPill>
                  )}
                </DataCell>
                <DataCell label="Projects" className={TD + ' font-mono text-xs'}>
                  {b.projects.length}
                </DataCell>
                <DataCell label="Scanned" className={TD + ' whitespace-nowrap text-xs'}>
                  {formatTime(b.scanned_at)}
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>
      </section>
    </div>
  );
}
