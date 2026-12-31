// MITRE & Threat Model screen (/threat-model):
// CTEM Blast-Radius & Crown-Jewel prioritization, interactive MITRE ATT&CK Detection Coverage
// Matrix (covered vs partial vs blind-spot techniques), Defensive STRIDE & Purple-Team Tabletop
// Brief viewer, and OWASP LLM / MCP Guardrail Scorecard. Strictly defensive, zero exploit payloads.
import {
  ArrowClockwise,
  ArrowSquareOut,
  DownloadSimple,
  Play,
  ShieldCheck,
  Sparkle,
} from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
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
import { useAction } from './workflow-ui.js';
import {
  KpiStrip,
  StatusPill,
  type Tone,
  downloadTextFile,
  kpi,
  loadAllRepos,
  safeJsonParse,
} from './parity-ui.js';
import { isValidIdentifier } from './form-validation.js';
import { ArchChangelogPanel } from './arch-changelog-panel.js';
import {
  PARITY_V2_CAPABILITIES,
  THREAT_MODEL_SCOPES,
  type LlmGuardrailCheck,
  type MitreCoverageView,
  type MitreTechniqueItem,
  type ThreatModelSnapshotItem,
  ctemPrioritiesListSchema,
  isCapabilityNotWired,
  llmGuardrailAuditSchema,
  mitreCoverageSchema,
  threatModelGenerateResultSchema,
  threatModelListSchema,
} from './parity-v2-api.js';
import './parity.css';
import './parity-v2.css';

export const STRIDE_CATEGORIES = [
  'Spoofing',
  'Tampering',
  'Repudiation',
  'Information Disclosure',
  'Denial of Service',
  'Elevation of Privilege',
] as const;

export interface StrideEntry {
  category: string;
  threats: string[];
  mitigations: string[];
  gaps: string[];
}

export interface TabletopScenario {
  title: string;
  hypothesis: string;
  detection_check: string;
  expected_alert: string;
  hardening_action: string;
}

const strideEntrySchema = z.object({
  threats: z.array(z.string()).default([]),
  mitigations: z.array(z.string()).default([]),
  existing_controls: z.array(z.string()).default([]),
  defensive_mitigations: z.array(z.string()).default([]),
  gaps: z.array(z.string()).default([]),
  control_gaps: z.array(z.string()).default([]),
});

const tabletopSchema = z
  .object({
    title: z.string(),
    hypothesis: z.string().default(''),
    detection_check: z.string().optional(),
    telemetry_to_verify: z.string().optional(),
    expected_alert: z.string().optional(),
    expected_signal: z.string().optional(),
    hardening_action: z.string().default(''),
  })
  .transform((raw): TabletopScenario => ({
    title: raw.title,
    hypothesis: raw.hypothesis,
    detection_check: raw.detection_check ?? raw.telemetry_to_verify ?? '',
    expected_alert: raw.expected_alert ?? raw.expected_signal ?? '',
    hardening_action: raw.hardening_action,
  }));

/** Extracts MITRE techniques either from explicit `techniques` array or parsed `matrix` JSON. */
export function extractMitreTechniques(view: MitreCoverageView | null): MitreTechniqueItem[] {
  if (!view) return [];
  if (view.techniques.length > 0) return view.techniques;
  if (!view.matrix) return [];
  const parsed = safeJsonParse(view.matrix.text);
  if (!parsed || typeof parsed !== 'object') return [];
  const list = Array.isArray(parsed)
    ? parsed
    : Array.isArray((parsed as { techniques?: unknown }).techniques)
      ? (parsed as { techniques: unknown[] }).techniques
      : [];
  const out: MitreTechniqueItem[] = [];
  for (const raw of list) {
    const item = z
      .object({
        id: z.string(),
        name: z.string(),
        tactic: z.string(),
        tactic_id: z.string().optional(),
        status: z.enum(['covered', 'partial', 'blind_spot']),
        rules: z.array(z.string()).default([]),
        active_rules: z.array(z.string()).default([]),
        telemetry_sources: z.array(z.string()).default([]),
        recommendation: z.string().nullable().optional().default(null),
      })
      .safeParse(raw);
    if (item.success) out.push(item.data);
  }
  return out;
}

/** Parses the 6-category defensive STRIDE matrix from an untrusted snapshot JSON string. */
export function parseStrideMatrix(snapshot: ThreatModelSnapshotItem | null): StrideEntry[] {
  if (!snapshot) return [];
  const parsed = safeJsonParse(snapshot.stride_matrix.text);
  const record = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  const categoryItems = Array.isArray(record.categories) ? record.categories : [];
  const byCategoryKey = new Map<string, unknown>();
  for (const item of categoryItems) {
    if (
      item &&
      typeof item === 'object' &&
      typeof (item as { category?: unknown }).category === 'string'
    ) {
      byCategoryKey.set((item as { category: string }).category.toLowerCase(), item);
    }
  }
  return STRIDE_CATEGORIES.map((category) => {
    const keyLower = category.toLowerCase().replaceAll(' ', '_');
    const raw = byCategoryKey.get(keyLower) ?? record[category] ?? record[keyLower] ?? {};
    const parsedEntry = strideEntrySchema.safeParse(raw);
    const mitigations = parsedEntry.success
      ? parsedEntry.data.mitigations.length > 0
        ? parsedEntry.data.mitigations
        : [...parsedEntry.data.existing_controls, ...parsedEntry.data.defensive_mitigations]
      : [];
    const gaps = parsedEntry.success
      ? parsedEntry.data.gaps.length > 0
        ? parsedEntry.data.gaps
        : parsedEntry.data.control_gaps
      : [];
    return {
      category,
      threats: parsedEntry.success ? parsedEntry.data.threats : [],
      mitigations,
      gaps,
    };
  });
}

/** Parses defensive purple-team tabletop scenarios from a snapshot JSON string. */
export function parseTabletopScenarios(
  snapshot: ThreatModelSnapshotItem | null
): TabletopScenario[] {
  if (!snapshot) return [];
  const parsed = safeJsonParse(snapshot.tabletop_scenarios.text);
  if (!Array.isArray(parsed)) return [];
  return parsed
    .map((item) => tabletopSchema.safeParse(item))
    .filter((r) => r.success)
    .map((r) => r.data);
}

/** Parses OWASP LLM / MCP guardrail checks from a snapshot JSON or dedicated audit response. */
export function parseGuardrailChecks(
  auditChecks: readonly LlmGuardrailCheck[] | null,
  snapshot: ThreatModelSnapshotItem | null
): LlmGuardrailCheck[] {
  if (auditChecks && auditChecks.length > 0) return [...auditChecks];
  if (!snapshot) return [];
  const parsed = safeJsonParse(snapshot.llm_mcp_audit.text);
  if (!parsed || typeof parsed !== 'object') return [];
  const rawList = Array.isArray((parsed as { checks?: unknown }).checks)
    ? (parsed as { checks: unknown[] }).checks
    : [];
  const out: LlmGuardrailCheck[] = [];
  for (const item of rawList) {
    const res = z
      .object({
        id: z.string().optional(),
        control_id: z.string().optional(),
        check_id: z.string().optional(),
        framework: z.enum(['owasp_llm', 'owasp_mcp']).optional(),
        title: z.string(),
        status: z.enum(['pass', 'warn', 'fail', 'not_run']),
        detail: z.string().optional(),
        evidence: z
          .union([
            z.object({ untrusted: z.literal(true), text: z.string() }),
            z.string().transform((text) => ({ untrusted: true as const, text })),
          ])
          .nullable()
          .optional(),
        recommendation: z.string().nullable().optional().default(null),
      })
      .safeParse(item);
    if (!res.success) continue;
    const id = res.data.id ?? res.data.control_id ?? res.data.check_id;
    if (!id) continue;
    const framework: 'owasp_llm' | 'owasp_mcp' =
      res.data.framework ??
      (res.data.check_id?.startsWith('mcp_guard:') || id.startsWith('MCP')
        ? 'owasp_mcp'
        : 'owasp_llm');
    const evidence =
      res.data.evidence !== undefined
        ? res.data.evidence
        : res.data.detail !== undefined
          ? { untrusted: true as const, text: res.data.detail }
          : null;
    out.push({
      id,
      framework,
      title: res.data.title,
      status: res.data.status,
      evidence,
      recommendation: res.data.recommendation ?? null,
    });
  }
  return out;
}

export function mitreTone(status: MitreTechniqueItem['status']): Tone {
  if (status === 'covered') return 'go';
  if (status === 'partial') return 'warn';
  return 'stop';
}

export function guardrailTone(status: LlmGuardrailCheck['status']): Tone {
  if (status === 'pass') return 'go';
  if (status === 'warn') return 'warn';
  if (status === 'fail') return 'stop';
  return 'neutral';
}

/** Builds a clean, ASCII-only defensive Markdown tabletop & STRIDE brief for offline review. */
export function buildThreatModelMarkdown(snapshot: ThreatModelSnapshotItem): string {
  const stride = parseStrideMatrix(snapshot);
  const tabletops = parseTabletopScenarios(snapshot);
  const lines: string[] = [
    `# Panoptes Defensive Threat Model Brief: ${snapshot.scope_kind}/${snapshot.scope_key}`,
    '',
    `- Generated: ${snapshot.created_at}`,
    `- Generator: ${snapshot.generator === 'deterministic_plus_llm' ? 'Deterministic + AI Draft (requires human review)' : 'Deterministic'}`,
    `- Evidence SHA-256: ${snapshot.evidence_hash}`,
    `- Posture boundary: Strictly defensive control gap analysis and tabletop validation. Zero offensive exploit payloads.`,
    '',
    '## STRIDE Defensive Analysis',
    '',
  ];
  for (const entry of stride) {
    lines.push(`### ${entry.category}`);
    lines.push(
      entry.threats.length > 0
        ? `- Threats: ${entry.threats.join('; ')}`
        : '- Threats: None recorded in this snapshot.'
    );
    lines.push(
      entry.mitigations.length > 0
        ? `- Mitigations: ${entry.mitigations.join('; ')}`
        : '- Mitigations: Pending verification.'
    );
    lines.push(
      entry.gaps.length > 0
        ? `- Control gaps: ${entry.gaps.join('; ')}`
        : '- Control gaps: None identified.'
    );
    lines.push('');
  }
  lines.push('## Defensive Purple-Team Tabletop Exercises', '');
  if (tabletops.length === 0) {
    lines.push('No tabletop scenarios recorded in this snapshot.');
  } else {
    for (const scenario of tabletops) {
      lines.push(`### ${scenario.title}`);
      lines.push(`- Hypothesis: ${scenario.hypothesis}`);
      lines.push(`- Detection check: ${scenario.detection_check}`);
      lines.push(`- Expected alert: ${scenario.expected_alert}`);
      lines.push(`- Hardening action: ${scenario.hardening_action}`);
      lines.push('');
    }
  }
  return lines.join('\n');
}

type View = 'mitre' | 'ctem' | 'stride' | 'guardrails' | 'architecture';

export function ThreatModelScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [view, setView] = useState<View>('mitre');

  // MITRE filter & selection
  const [coverageFilter, setCoverageFilter] = useState('');
  const [mitreSearch, setMitreSearch] = useState('');
  const [selectedTechniqueId, setSelectedTechniqueId] = useState<string | null>(null);

  // STRIDE snapshot selection & generate dialog
  const [selectedSnapshotId, setSelectedSnapshotId] = useState<string | null>(null);
  const [genOpen, setGenOpen] = useState(false);
  const [scopeKind, setScopeKind] = useState<(typeof THREAT_MODEL_SCOPES)[number]>('workspace');
  const [scopeKey, setScopeKey] = useState('default');
  const [scopeError, setScopeError] = useState('');

  // Optional live guardrail audit result
  const [liveGuardrails, setLiveGuardrails] = useState<LlmGuardrailCheck[] | null>(null);

  const reposLoad = useLoad(
    () =>
      loadAllRepos(api, z.object({ name: z.string(), branches: z.array(z.string()).default([]) })),
    account.id
  );
  const scopeSuggestions = (reposLoad.data ?? []).map((r) => r.name);

  const mitreFilterRef = useRef<HTMLSelectElement>(null);
  const covFilterId = useId();
  const mitreSearchId = useId();
  const scopeKindId = useId();
  const scopeKeyId = useId();

  const action = useAction();
  const genAction = useAction();

  const mitreLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.mitreCoverageGet, {}, mitreCoverageSchema),
    account.id
  );
  const ctemLoad = useLoad(
    () =>
      api.call(PARITY_V2_CAPABILITIES.ctemPrioritiesList, { limit: 100 }, ctemPrioritiesListSchema),
    account.id
  );
  const modelsLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.threatModelList, { limit: 25 }, threatModelListSchema),
    account.id
  );

  const notWired =
    isCapabilityNotWired(mitreLoad.error) &&
    isCapabilityNotWired(ctemLoad.error) &&
    isCapabilityNotWired(modelsLoad.error);

  const mitre = mitreLoad.data;
  const techniques = extractMitreTechniques(mitre);
  const ctemItems = ctemLoad.data?.items ?? [];
  const snapshots = modelsLoad.data?.items ?? [];
  const activeSnapshot = snapshots.find((s) => s.id === selectedSnapshotId) ?? snapshots[0] ?? null;

  const mitreQ = mitreSearch.trim().toLowerCase();
  const filteredTechniques = techniques.filter((t) => {
    if (coverageFilter && t.status !== coverageFilter) return false;
    if (
      mitreQ &&
      !t.id.toLowerCase().includes(mitreQ) &&
      !t.name.toLowerCase().includes(mitreQ) &&
      !t.tactic.toLowerCase().includes(mitreQ)
    ) {
      return false;
    }
    return true;
  });

  const tactics = Array.from(new Set(filteredTechniques.map((t) => t.tactic)));
  const activeTechnique =
    filteredTechniques.find((t) => t.id === selectedTechniqueId) ?? filteredTechniques[0] ?? null;

  const strideEntries = parseStrideMatrix(activeSnapshot);
  const tabletops = parseTabletopScenarios(activeSnapshot);
  const guardrailChecks = parseGuardrailChecks(liveGuardrails, activeSnapshot);
  const guardrailPassed = guardrailChecks.filter((c) => c.status === 'pass').length;
  const guardrailFailed = guardrailChecks.filter((c) => c.status === 'fail').length;
  const guardrailEvaluated = guardrailChecks.filter((c) => c.status !== 'not_run').length;

  const slaBreachedCount = ctemItems.filter((item) => item.sla_breached).length;
  const ctemCount = kpi(
    ctemLoad.data !== null,
    ctemItems.length,
    slaBreachedCount > 0 ? 'stop' : 'neutral'
  );
  const briefCount = kpi(modelsLoad.data !== null, snapshots.length);

  function reloadAll(): void {
    mitreLoad.reload();
    ctemLoad.reload();
    modelsLoad.reload();
  }

  function refreshMitre(): void {
    action.run(async () => {
      await api.call(PARITY_V2_CAPABILITIES.mitreCoverageRefresh, {}, mitreCoverageSchema);
      mitreLoad.reload();
      return 'Refreshed MITRE ATT&CK detection coverage snapshot.';
    });
  }

  function recomputeCtem(): void {
    action.run(async () => {
      const res = await api.call(
        PARITY_V2_CAPABILITIES.ctemRecompute,
        {},
        z.object({ scored: z.int() })
      );
      ctemLoad.reload();
      return `Recomputed CTEM blast-radius and crown-jewel risk priorities (${res.scored} findings scored).`;
    });
  }

  function runGuardrailAudit(): void {
    action.run(async () => {
      const res = await api.call(
        PARITY_V2_CAPABILITIES.guardrailsLlmMcpAudit,
        {},
        llmGuardrailAuditSchema
      );
      setLiveGuardrails(res.checks);
      return `Evaluated ${res.checks.length} OWASP LLM and MCP guardrail controls.`;
    });
  }

  function generateBrief(event: FormEvent): void {
    event.preventDefault();
    const key = scopeKey.trim();
    if (!key) {
      setScopeError('Enter a scope key identifier (for example demo/api-service or checkout).');
      return;
    }
    if (!isValidIdentifier(key)) {
      setScopeError(
        'Scope key may contain only letters, numbers, and . _ : / @ + # ~ = - without spaces.'
      );
      return;
    }
    setScopeError('');
    genAction.run(async () => {
      await api.call(
        PARITY_V2_CAPABILITIES.threatModelGenerate,
        { scope_kind: scopeKind, scope_key: key },
        threatModelGenerateResultSchema
      );
      setGenOpen(false);
      setScopeError('');
      modelsLoad.reload();
      action.announce(`Generated defensive STRIDE threat model for ${scopeKind}/${key}.`);
    });
  }

  return (
    <div className="parity-page">
      <ScreenHeader
        title="MITRE & threat model"
        chips={
          <>
            <li>Defensive purple-team &amp; CTEM</li>
            <li>ATT&amp;CK {mitre?.framework_version ?? 'enterprise-v16'}</li>
          </>
        }
      >
        <Button
          onClick={reloadAll}
          busy={mitreLoad.loading || ctemLoad.loading || modelsLoad.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
        <Button onClick={refreshMitre} busy={action.busy}>
          <Play size={16} aria-hidden="true" />
          Refresh ATT&amp;CK
        </Button>
        <Button
          variant="primary"
          onClick={() => {
            genAction.reset();
            setGenOpen(true);
          }}
        >
          <Sparkle size={16} aria-hidden="true" />
          Generate STRIDE brief
        </Button>
      </ScreenHeader>

      <div className="v2-callout" data-tone="neutral">
        <span>
          Strictly defensive purple-team hub: maps active Panoptes detection rules onto MITRE
          ATT&amp;CK tactics, computes deterministic CTEM blast-radius scores, and generates
          defensive STRIDE tabletop exercises with zero offensive exploit payloads.
        </span>
      </div>

      {notWired ? (
        <div className="v2-callout" data-tone="warn" role="status">
          <span>
            CTEM, MITRE ATT&amp;CK, and STRIDE capabilities are not enabled on this API instance
            yet. Coverage metrics remain <strong>Not run</strong> until the threat-model backend is
            enabled.
          </span>
          <StatusPill tone="neutral">Not run</StatusPill>
        </div>
      ) : null}

      {action.feedback}

      <KpiStrip
        label="CTEM and purple-team summary"
        items={[
          {
            term: 'ATT&CK covered',
            value: mitre ? mitre.covered_techniques : 'Not run',
            tone: mitre && mitre.covered_techniques > 0 ? 'go' : 'neutral',
          },
          {
            term: 'Partial coverage',
            value: mitre ? mitre.partial_techniques : 'Not run',
            tone: mitre && mitre.partial_techniques > 0 ? 'warn' : 'neutral',
          },
          {
            term: 'Blind spots',
            value: mitre ? mitre.blind_spot_techniques : 'Not run',
            tone: mitre && mitre.blind_spot_techniques > 0 ? 'stop' : 'neutral',
          },
          { term: 'CTEM priorities', ...ctemCount },
          { term: 'STRIDE briefs', ...briefCount },
          {
            term: 'LLM/MCP guardrails',
            value:
              guardrailEvaluated > 0
                ? `${guardrailPassed} / ${guardrailEvaluated} pass`
                : 'Not run',
            tone: guardrailEvaluated === 0 ? 'neutral' : guardrailFailed > 0 ? 'stop' : 'go',
          },
        ]}
      />

      <div className="parity-segments" role="group" aria-label="Threat model views">
        <button type="button" aria-pressed={view === 'mitre'} onClick={() => setView('mitre')}>
          MITRE ATT&amp;CK matrix
        </button>
        <button type="button" aria-pressed={view === 'ctem'} onClick={() => setView('ctem')}>
          CTEM blast-radius ({ctemCount.value})
        </button>
        <button type="button" aria-pressed={view === 'stride'} onClick={() => setView('stride')}>
          STRIDE &amp; tabletop ({briefCount.value})
        </button>
        <button
          type="button"
          aria-pressed={view === 'guardrails'}
          onClick={() => setView('guardrails')}
        >
          OWASP LLM &amp; MCP guardrails
        </button>
        <button
          type="button"
          aria-pressed={view === 'architecture'}
          onClick={() => setView('architecture')}
        >
          Architecture changelog
        </button>
      </div>

      {view === 'mitre' ? (
        <div className="parity-split">
          <section className="parity-panel" aria-label="MITRE ATT&CK detection coverage matrix">
            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Coverage state" htmlFor={covFilterId}>
                  <select
                    ref={mitreFilterRef}
                    id={covFilterId}
                    className={INPUT}
                    value={coverageFilter}
                    onChange={(e) => setCoverageFilter(e.target.value)}
                  >
                    <option value="">All techniques</option>
                    <option value="covered">Covered</option>
                    <option value="partial">Partial</option>
                    <option value="blind_spot">Blind spot</option>
                  </select>
                </Field>
              </div>
              <div className="parity-field-wide">
                <Field label="Search technique or tactic" htmlFor={mitreSearchId}>
                  <input
                    id={mitreSearchId}
                    type="search"
                    className={INPUT + ' ph-no-capture'}
                    placeholder="e.g. T1528, Exfiltration, Account Manipulation"
                    value={mitreSearch}
                    onChange={(e) => setMitreSearch(e.target.value)}
                  />
                </Field>
              </div>
              {coverageFilter || mitreSearch ? (
                <Button
                  onClick={() => {
                    setCoverageFilter('');
                    setMitreSearch('');
                    mitreFilterRef.current?.focus();
                  }}
                >
                  Clear filters
                </Button>
              ) : null}
            </div>

            {mitreLoad.loading && !mitre ? (
              <p role="status" className="text-sm text-muted">
                Loading MITRE ATT&amp;CK coverage matrix...
              </p>
            ) : mitreLoad.error && !notWired ? (
              <div className="flex flex-wrap items-center gap-2">
                <ErrorNotice
                  code={mitreLoad.error}
                  surface="page"
                  capability={PARITY_V2_CAPABILITIES.mitreCoverageGet}
                  analytics={analytics}
                />
                <Button onClick={mitreLoad.reload}>Retry</Button>
              </div>
            ) : filteredTechniques.length === 0 ? (
              <p role="status" className="text-sm text-muted">
                {techniques.length === 0
                  ? 'No MITRE ATT&CK detection coverage snapshot recorded yet. Select Refresh ATT&CK to evaluate active detection rules.'
                  : 'No ATT&CK techniques match these filters. Clear the filters to view all mapped tactics.'}
              </p>
            ) : (
              <div className="mitre-scroll" role="region" aria-label="MITRE ATT&CK matrix grid">
                <div className="mitre-grid">
                  {tactics.map((tactic) => {
                    const cells = filteredTechniques.filter((t) => t.tactic === tactic);
                    return (
                      <section key={tactic} className="mitre-tactic" aria-label={tactic}>
                        <div className="mitre-tactic-head">
                          <h3 className="mitre-tactic-name">{tactic}</h3>
                          <span className="font-mono text-xs text-muted">{cells.length}</span>
                        </div>
                        <div className="mitre-technique-list">
                          {cells.map((cell) => (
                            <button
                              key={cell.id}
                              type="button"
                              className="mitre-cell"
                              data-coverage={cell.status}
                              aria-pressed={activeTechnique?.id === cell.id}
                              onClick={() => setSelectedTechniqueId(cell.id)}
                            >
                              <span className="mitre-cell-top">
                                <span className="mitre-cell-id">{cell.id}</span>
                                <StatusPill tone={mitreTone(cell.status)}>
                                  {cell.status === 'blind_spot' ? 'Blind spot' : label(cell.status)}
                                </StatusPill>
                              </span>
                              <span className="mitre-cell-title">{cell.name}</span>
                            </button>
                          ))}
                        </div>
                      </section>
                    );
                  })}
                </div>
              </div>
            )}
          </section>

          <aside className="parity-panel" aria-label="MITRE technique coverage details">
            <h2>Technique details</h2>
            {!activeTechnique ? (
              <p className="text-sm text-muted">
                Select a technique cell from the ATT&amp;CK matrix to review mapped Panoptes
                detection rules, telemetry sources, and blind-spot hardening guidance.
              </p>
            ) : (
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-muted">{activeTechnique.id}</span>
                  <StatusPill tone={mitreTone(activeTechnique.status)} dot>
                    {activeTechnique.status === 'blind_spot'
                      ? 'Blind spot'
                      : label(activeTechnique.status)}
                  </StatusPill>
                </div>
                <h3 className="text-base font-medium text-ink">{activeTechnique.name}</h3>
                <p className="text-xs text-muted">Tactic: {activeTechnique.tactic}</p>
                <div>
                  <p className="tag-type text-muted">
                    Mapped detection rules ({activeTechnique.rules.length})
                  </p>
                  {activeTechnique.rules.length === 0 ? (
                    <p className="mt-1 text-xs text-muted">
                      No detection rules currently map to this technique.
                    </p>
                  ) : (
                    <ul className="mt-1 flex flex-wrap gap-1.5">
                      {activeTechnique.rules.map((rule) => (
                        <li key={rule}>
                          <StatusPill
                            tone={activeTechnique.active_rules.includes(rule) ? 'go' : 'neutral'}
                          >
                            {rule}
                          </StatusPill>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                {activeTechnique.telemetry_sources.length > 0 ? (
                  <div>
                    <p className="tag-type text-muted">Telemetry sources</p>
                    <p className="mt-1 font-mono text-xs text-muted">
                      {activeTechnique.telemetry_sources.join(', ')}
                    </p>
                  </div>
                ) : null}
                {activeTechnique.recommendation ? (
                  <div>
                    <p className="tag-type text-muted">Defensive recommendation</p>
                    <p className="mt-1 text-sm text-ink">{activeTechnique.recommendation}</p>
                  </div>
                ) : null}
                <div>
                  <Link
                    to="/detections"
                    className="inline-flex items-center gap-1 text-sm text-accent hover:underline"
                  >
                    Manage detection rules
                    <ArrowSquareOut size={14} aria-hidden="true" />
                  </Link>
                </div>
              </div>
            )}
          </aside>
        </div>
      ) : null}

      {view === 'ctem' ? (
        <section className="parity-panel" aria-label="CTEM blast-radius and crown-jewel priorities">
          <div className="parity-panel-head">
            <div>
              <h2>CTEM Blast-Radius &amp; Crown-Jewel Risk Scores</h2>
              <p className="text-xs text-muted">
                Deterministic 0-100 risk ranking combining severity, reachable crown jewels,
                exposure multiplier, KEV/EPSS, and SLA breach state.
              </p>
            </div>
            {isAdmin ? (
              <Button busy={action.busy} onClick={recomputeCtem}>
                <ArrowClockwise size={15} aria-hidden="true" />
                Recompute scores
              </Button>
            ) : null}
          </div>

          <TableFrame label="CTEM priority scores">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Finding
                </th>
                <th scope="col" className={TH}>
                  CTEM score
                </th>
                <th scope="col" className={TH}>
                  Blast radius
                </th>
                <th scope="col" className={TH}>
                  Crown jewels
                </th>
                <th scope="col" className={TH}>
                  SLA state
                </th>
                <th scope="col" className={TH}>
                  Computed
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={6}
                loading={ctemLoad.loading && ctemLoad.data === null}
                error={
                  ctemLoad.error && !notWired ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <ErrorNotice
                        code={ctemLoad.error}
                        surface="page"
                        capability={PARITY_V2_CAPABILITIES.ctemPrioritiesList}
                        analytics={analytics}
                      />
                      <Button onClick={ctemLoad.reload}>Retry</Button>
                    </div>
                  ) : null
                }
                empty={!ctemLoad.loading && ctemItems.length === 0}
                emptyText="No CTEM blast-radius scores computed yet. Run attack-path scans and recompute CTEM priorities."
              />
              {ctemItems.map((row) => (
                <tr key={row.finding_id}>
                  <DataCell label="Finding" className={TD}>
                    <Link
                      to={'/findings/' + row.finding_id}
                      className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                    >
                      {row.title ? (
                        <Text value={row.title} />
                      ) : (
                        `Finding ${shortId(row.finding_id)}`
                      )}
                      <ArrowSquareOut size={13} aria-hidden="true" />
                    </Link>
                    <div className="mt-0.5 flex flex-wrap items-center gap-2">
                      {row.severity ? <Mark value={row.severity} /> : null}
                      {row.asset_key ? (
                        <span className="font-mono text-xs text-muted">{row.asset_key}</span>
                      ) : null}
                    </div>
                  </DataCell>
                  <DataCell label="CTEM score" className={TD}>
                    <StatusPill
                      tone={
                        row.composite_score >= 80
                          ? 'stop'
                          : row.composite_score >= 55
                            ? 'warn'
                            : 'neutral'
                      }
                      dot
                    >
                      {row.composite_score.toFixed(1)} / 100
                    </StatusPill>
                  </DataCell>
                  <DataCell label="Blast radius" className={TD + ' font-mono text-xs'}>
                    {row.blast_radius_nodes} {row.blast_radius_nodes === 1 ? 'node' : 'nodes'} (
                    {row.exposure_multiplier.toFixed(2)}x exp)
                  </DataCell>
                  <DataCell label="Crown jewels" className={TD}>
                    {row.reachable_crown_jewels > 0 ? (
                      <StatusPill tone="stop">
                        {row.reachable_crown_jewels} reachable ({row.crown_jewel_weight.toFixed(1)}
                        x)
                      </StatusPill>
                    ) : (
                      <span className="font-mono text-xs text-muted">0 reachable</span>
                    )}
                  </DataCell>
                  <DataCell label="SLA state" className={TD}>
                    {row.sla_breached ? (
                      <StatusPill tone="stop" dot>
                        SLA breached
                      </StatusPill>
                    ) : row.sla_due_at ? (
                      <span className="font-mono text-xs text-muted">
                        Due {formatTime(row.sla_due_at)}
                      </span>
                    ) : (
                      <StatusPill>No SLA</StatusPill>
                    )}
                  </DataCell>
                  <DataCell label="Computed" className={TD + ' whitespace-nowrap text-xs'}>
                    {formatTime(row.computed_at)}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {view === 'stride' ? (
        <section
          className="parity-panel"
          aria-label="Defensive STRIDE threat model and tabletop viewer"
        >
          <div className="parity-panel-head">
            <div>
              <h2>Defensive STRIDE &amp; Purple-Team Tabletop Brief</h2>
              {activeSnapshot ? (
                <p className="font-mono text-xs text-muted">
                  Scope: {activeSnapshot.scope_kind}/{activeSnapshot.scope_key} &middot; SHA-256:{' '}
                  {activeSnapshot.evidence_hash.slice(0, 16)}... &middot;{' '}
                  {formatTime(activeSnapshot.created_at)}
                </p>
              ) : null}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {activeSnapshot ? (
                <>
                  <StatusPill
                    tone={activeSnapshot.generator === 'deterministic_plus_llm' ? 'warn' : 'go'}
                    dot
                  >
                    {activeSnapshot.generator === 'deterministic_plus_llm'
                      ? 'Draft (AI enriched)'
                      : 'Deterministic'}
                  </StatusPill>
                  <Button
                    onClick={() => {
                      const md = buildThreatModelMarkdown(activeSnapshot);
                      downloadTextFile(
                        `panoptes-stride-${activeSnapshot.scope_key}.md`,
                        md,
                        'text/markdown'
                      );
                      action.announce('Downloaded STRIDE threat model Markdown brief.');
                    }}
                  >
                    <DownloadSimple size={15} aria-hidden="true" />
                    Download Markdown
                  </Button>
                </>
              ) : null}
            </div>
          </div>

          {snapshots.length > 1 ? (
            <div className="parity-segments" role="group" aria-label="Saved threat model snapshots">
              {snapshots.slice(0, 6).map((snap) => (
                <button
                  key={snap.id}
                  type="button"
                  aria-pressed={activeSnapshot?.id === snap.id}
                  onClick={() => setSelectedSnapshotId(snap.id)}
                >
                  {snap.scope_kind}:{snap.scope_key}
                </button>
              ))}
            </div>
          ) : null}

          {modelsLoad.loading && !modelsLoad.data ? (
            <p role="status" className="text-sm text-muted">
              Loading STRIDE threat model snapshots...
            </p>
          ) : modelsLoad.error && !notWired ? (
            <ErrorNotice
              code={modelsLoad.error}
              surface="page"
              capability={PARITY_V2_CAPABILITIES.threatModelList}
              analytics={analytics}
            />
          ) : !activeSnapshot ? (
            <p className="text-sm text-muted">
              No STRIDE threat model snapshots generated yet. Choose Generate STRIDE brief to
              compile a deterministic threat model and defensive tabletop exercise from live
              inventory and attack paths.
            </p>
          ) : (
            <div className="flex flex-col gap-5 ph-no-capture">
              <div className="stride-grid">
                {strideEntries.map((entry) => (
                  <article key={entry.category} className="stride-card">
                    <div className="v2-card-head">
                      <h3 className="v2-card-title">{entry.category}</h3>
                      <StatusPill
                        tone={
                          entry.gaps.length > 0
                            ? 'warn'
                            : entry.mitigations.length > 0
                              ? 'go'
                              : 'neutral'
                        }
                      >
                        {entry.gaps.length} {entry.gaps.length === 1 ? 'gap' : 'gaps'}
                      </StatusPill>
                    </div>
                    <div className="text-xs">
                      <p className="tag-type text-muted">Threats ({entry.threats.length})</p>
                      <ul className="mt-1 list-disc space-y-1 pl-4 text-ink">
                        {entry.threats.length > 0 ? (
                          entry.threats.map((item, idx) => <li key={idx}>{item}</li>)
                        ) : (
                          <li className="text-muted">None identified in current scope.</li>
                        )}
                      </ul>
                    </div>
                    <div className="text-xs">
                      <p className="tag-type text-muted">
                        Mitigations ({entry.mitigations.length})
                      </p>
                      <ul className="mt-1 list-disc space-y-1 pl-4 text-muted">
                        {entry.mitigations.length > 0 ? (
                          entry.mitigations.map((item, idx) => <li key={idx}>{item}</li>)
                        ) : (
                          <li>No automated mitigation verified yet.</li>
                        )}
                      </ul>
                    </div>
                  </article>
                ))}
              </div>

              <div>
                <h3 className="mb-2 text-sm font-semibold text-ink">
                  Defensive Purple-Team Tabletop Exercises ({tabletops.length})
                </h3>
                {tabletops.length === 0 ? (
                  <p className="text-sm text-muted">
                    No tabletop validation exercises included in this snapshot.
                  </p>
                ) : (
                  <div className="v2-card-grid">
                    {tabletops.map((scenario, idx) => (
                      <article key={idx} className="v2-card">
                        <h4 className="v2-card-title">{scenario.title}</h4>
                        <p className="v2-card-body">
                          <strong>Hypothesis:</strong> {scenario.hypothesis}
                        </p>
                        <p className="v2-card-meta">Check: {scenario.detection_check}</p>
                        <p className="v2-card-body">
                          <strong>Expected alert:</strong> {scenario.expected_alert}
                        </p>
                        <p className="v2-card-body">
                          <strong>Hardening:</strong> {scenario.hardening_action}
                        </p>
                      </article>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </section>
      ) : null}

      {view === 'guardrails' ? (
        <section className="parity-panel" aria-label="OWASP LLM and MCP guardrail scorecard">
          <div className="parity-panel-head">
            <div>
              <h2 className="inline-flex items-center gap-2">
                <ShieldCheck size={16} aria-hidden="true" />
                OWASP LLM Top 10 &amp; MCP Guardrail Scorecard
              </h2>
              <p className="text-xs text-muted">
                Evaluates untrusted input boundaries, ZDR routing, spend caps, secret capability
                exclusion from MCP, strict schemas, and loopback transport binding.
              </p>
            </div>
            <Button variant="primary" busy={action.busy} onClick={runGuardrailAudit}>
              <Play size={15} aria-hidden="true" />
              Run guardrail audit
            </Button>
          </div>

          <TableFrame label="OWASP LLM and MCP guardrails">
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
              <TableState
                columns={4}
                loading={modelsLoad.loading && guardrailChecks.length === 0}
                error={
                  modelsLoad.error && !notWired && guardrailChecks.length === 0 ? (
                    <ErrorNotice
                      code={modelsLoad.error}
                      surface="page"
                      capability={PARITY_V2_CAPABILITIES.threatModelList}
                      analytics={analytics}
                    />
                  ) : null
                }
                empty={!modelsLoad.loading && guardrailChecks.length === 0}
                emptyText="No OWASP LLM / MCP guardrail audit results recorded yet. Choose Run guardrail audit to evaluate Panoptes and repository AI surfaces."
              />
              {guardrailChecks.map((check) => (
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
                  <DataCell label="Evidence" className={TD + ' text-xs text-muted'}>
                    {check.evidence ? (
                      <div>
                        <Text value={check.evidence} />
                      </div>
                    ) : null}
                    {check.recommendation ? (
                      <div className="mt-0.5 text-ink">{check.recommendation}</div>
                    ) : null}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {view === 'architecture' ? <ArchChangelogPanel repos={reposLoad.data ?? []} /> : null}

      <Dialog
        open={genOpen}
        title="Generate defensive STRIDE brief"
        onClose={() => {
          if (!genAction.busy) setGenOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={generateBrief}>
          <p className="text-xs text-muted">
            Synthesizes a deterministic 6-category STRIDE matrix and defensive tabletop validation
            plan from live assets, attack paths, and MITRE blind spots.
          </p>
          <Field label="Scope kind" htmlFor={scopeKindId}>
            <select
              id={scopeKindId}
              className={INPUT}
              value={scopeKind}
              onChange={(e) => setScopeKind(e.target.value as (typeof THREAT_MODEL_SCOPES)[number])}
            >
              {THREAT_MODEL_SCOPES.map((s) => (
                <option key={s} value={s}>
                  {label(s)}
                </option>
              ))}
            </select>
          </Field>
          <Field
            label="Scope key"
            htmlFor={scopeKeyId}
            hint="Identifier without spaces, e.g. demo/api-service or checkout"
          >
            <input
              id={scopeKeyId}
              className={INPUT + ' ph-no-capture font-mono'}
              list="threat-model-scope-suggestions"
              required
              maxLength={300}
              pattern="[A-Za-z0-9._:\/@+#~=\-]{1,300}"
              value={scopeKey}
              aria-invalid={scopeError !== ''}
              onChange={(e) => {
                setScopeKey(e.target.value);
                if (scopeError) setScopeError('');
              }}
            />
            <datalist id="threat-model-scope-suggestions">
              {scopeSuggestions.map((name) => (
                <option key={name} value={name} />
              ))}
            </datalist>
          </Field>
          {scopeError ? (
            <p role="alert" className="text-xs text-danger">
              {scopeError}
            </p>
          ) : null}
          {genAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={genAction.busy} onClick={() => setGenOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={genAction.busy} busyLabel="Generating...">
              Generate brief
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
