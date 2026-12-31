// Shared backstage primitives for Rundown v2 and platform parity screens:
// dollar/micros formatters, status pills, stepped attack path diagrams, and safe download helpers.
import type { UntrustedText } from '@panoptes/core';
import type { KeyboardEvent, ReactNode } from 'react';
import type { z } from 'zod';
import { type ApiClient, pageOf } from '../api.js';
import { Text } from '../ui.js';
import './parity.css';

export type Tone = 'neutral' | 'go' | 'warn' | 'stop' | 'signal';

export interface PathStep {
  kind: string;
  label: UntrustedText;
  via: string | null;
  note?: UntrustedText | null;
  role?: 'entry' | 'hop' | 'target';
}

const EDGE_VERBS: Record<string, string> = {
  acts_as: 'acts as',
  may_call: 'calls',
  may_execute: 'executes',
  may_read: 'reads',
  may_write: 'writes',
  calls: 'calls',
  can_trigger: 'triggers',
  holds: 'holds',
  held_by: 'held by',
  deploys: 'deploys',
  used_by: 'ships in',
  can_visit: 'reaches',
  may_replace: 'replaces',
  can_read_value: 'exposes',
  finding_on: 'finding on',
  path: 'reaches',
  combination: 'combines with',
};

const NODE_KINDS: Record<string, string> = {
  entry: 'Entry',
  role: 'Role',
  table: 'Table',
  view: 'View',
  db_function: 'DB function',
  edge_function: 'Edge function',
  bucket: 'Bucket',
  workflow: 'Workflow',
  secret: 'Secret',
  deploy: 'Deploy',
  package: 'Package',
  app: 'App',
  domain: 'Domain',
  finding: 'Finding',
};

export function edgeVerb(via: string | null | undefined): string {
  if (!via) return '';
  return EDGE_VERBS[via] ?? via.replaceAll('_', ' ');
}

export function nodeKindLabel(kind: string): string {
  return NODE_KINDS[kind] ?? kind.replaceAll('_', ' ');
}

/** Formats micro-dollars (1_000_000 = $1.00) with crisp mono precision. */
export function formatMicros(micros: number): string {
  const dollars = micros / 1_000_000;
  if (dollars > 0 && dollars < 0.01) return '$' + dollars.toFixed(4);
  return '$' + dollars.toFixed(2);
}

/** Formats whole-dollar caps cleanly ($100, $10, or $12.50 when fractional). */
export function formatCapMicros(micros: number): string {
  const dollars = micros / 1_000_000;
  return Number.isInteger(dollars) ? '$' + dollars.toFixed(0) : '$' + dollars.toFixed(2);
}

export function StatusPill({
  tone = 'neutral',
  dot = false,
  children,
}: {
  tone?: Tone;
  dot?: boolean;
  children: ReactNode;
}): ReactNode {
  return (
    <span className="parity-pill" data-tone={tone}>
      {dot ? <span className="parity-dot" aria-hidden="true" /> : null}
      {children}
    </span>
  );
}

export function KpiStrip({
  label,
  items,
}: {
  label: string;
  items: { term: string; value: ReactNode; tone?: Tone }[];
}): ReactNode {
  return (
    <dl className="parity-kpis" aria-label={label}>
      {items.map((item) => (
        <div className="parity-kpi" key={item.term}>
          <dt>{item.term}</dt>
          <dd data-tone={item.tone}>{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * The value and tone of one summary item. Until the read behind that item has data, because it is
 * still loading or it failed, the item is a neutral '-', never a zero or a pass.
 */
export function kpi<T extends ReactNode>(
  loaded: boolean,
  value: T,
  tone: Tone = 'neutral'
): { value: T | '-'; tone: Tone } {
  return loaded ? { value, tone } : { value: '-', tone: 'neutral' };
}

/** Compact inline attack-path chip chain for Rundown and Attack Paths rows. */
export function PathChips({ steps }: { steps: readonly PathStep[] }): ReactNode {
  if (steps.length === 0) return null;
  const shown = steps.length <= 4 ? steps : [steps[0], steps[1], steps.at(-1)].filter(Boolean);
  return (
    <span className="path-chips ph-no-capture" aria-label="Attack path preview">
      {shown.map((step, index) => {
        if (!step) return null;
        return (
          <span key={index} className="inline-flex items-center gap-1 min-w-0">
            {index > 0 ? (
              <span className="path-arrow" aria-hidden="true">
                {steps.length > 4 && index === shown.length - 1 ? '... ->' : '->'}
              </span>
            ) : null}
            <span className="path-chip" data-kind={step.kind}>
              <span className="path-chip-text">
                <Text value={step.label} />
              </span>
            </span>
          </span>
        );
      })}
    </span>
  );
}

/** Vertical stepped attack path diagram rendered inside inspectors and chain details. */
export function SteppedAttackPath({ steps }: { steps: readonly PathStep[] }): ReactNode {
  if (steps.length === 0) return null;
  return (
    <ol className="attack-diagram ph-no-capture" aria-label="Stepped attack path">
      {steps.map((step, index) => {
        const role =
          step.role ?? (index === 0 ? 'entry' : index === steps.length - 1 ? 'target' : 'hop');
        return (
          <li key={index} className="attack-step">
            {index > 0 ? (
              <div className="attack-via">
                <span>{edgeVerb(step.via) || 'leads to'}</span>
              </div>
            ) : null}
            <div className="attack-node" data-role={role}>
              <span className="attack-node-kind">
                {index + 1}. {nodeKindLabel(step.kind)}
              </span>
              <span className="attack-node-label">
                <Text value={step.label} />
              </span>
              {step.note ? (
                <span className="attack-node-note">
                  <Text value={step.note} />
                </span>
              ) : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

export function safeJsonParse(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

export function downloadTextFile(filename: string, content: string, mime = 'application/json') {
  const url = URL.createObjectURL(new Blob([content], { type: mime + ';charset=utf-8' }));
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
}

export type CopyOutcome = 'copied' | 'fallback' | 'unavailable';

/**
 * Copies text to the clipboard with a safe DOM fallback so headless browsers, insecure origins,
 * or denied permissions never reject or emit console errors.
 */
export async function copyTextSafely(text: string): Promise<CopyOutcome> {
  try {
    if (
      typeof navigator !== 'undefined' &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === 'function'
    ) {
      await navigator.clipboard.writeText(text);
      return 'copied';
    }
  } catch {
    // Fall through silently to the selection fallback below.
  }

  try {
    if (typeof document !== 'undefined' && document.body) {
      const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.setAttribute('aria-hidden', 'true');
      area.style.position = 'fixed';
      area.style.top = '-9999px';
      area.style.left = '-9999px';
      area.style.opacity = '0';
      document.body.appendChild(area);
      try {
        area.select();
        area.setSelectionRange(0, text.length);
        const copied = typeof document.execCommand === 'function' && document.execCommand('copy');
        return copied ? 'fallback' : 'unavailable';
      } finally {
        area.remove();
        if (active && active.isConnected) active.focus({ preventScroll: true });
      }
    }
  } catch {
    // Never log or throw when clipboard APIs are blocked.
  }

  return 'unavailable';
}

/** Keyboard handler for selectable master-detail rows: Enter/Space selects; Up/Down moves focus. */
export function onSelectableRowKeyDown(
  event: KeyboardEvent<HTMLTableRowElement>,
  onSelect: () => void
): void {
  if (event.target !== event.currentTarget) return;
  if (event.key === 'Enter' || event.key === ' ') {
    event.preventDefault();
    onSelect();
    return;
  }
  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    const sibling =
      event.key === 'ArrowDown'
        ? event.currentTarget.nextElementSibling
        : event.currentTarget.previousElementSibling;
    if (sibling instanceof HTMLElement && sibling.matches('tr.parity-row-clickable')) {
      event.preventDefault();
      sibling.focus();
    }
  }
}

const MAX_REPO_PAGES = 20;

/** Pages through `repos.list` following `next_cursor` so orgs with >100 repos are not truncated. */
export async function loadAllRepos<S extends z.ZodType>(
  api: ApiClient,
  itemSchema: S
): Promise<z.output<S>[]> {
  const schema = pageOf(itemSchema);
  const all: z.output<S>[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < MAX_REPO_PAGES; page += 1) {
    const result: { items: z.output<S>[]; next_cursor: string | null } = await api.call(
      'repos.list',
      { limit: 100, ...(cursor === null ? {} : { cursor }) },
      schema
    );
    all.push(...result.items);
    if (!result.next_cursor || result.items.length === 0) break;
    cursor = result.next_cursor;
  }
  return all;
}
