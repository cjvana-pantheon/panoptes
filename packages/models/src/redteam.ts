// Sanitize structured red-team agent output before it is stored or reviewed. Prose uses the
// fail-closed brief redactor; source-like fields use the audit redactor so ordinary URLs, paths,
// and remediation language remain useful while key-shaped secrets are removed. Finding prose also
// removes natural-language credential clauses without discarding safe reproduction context.

import {
  redactBriefProse,
  redteamAgentOutputSchema,
  type RedteamAgentOutput,
  type RedteamFindingInput,
  type RedteamOffensiveDraft,
  type RedteamOffensiveStep,
  type RedteamSurfaceInput,
} from '@panoptes/core';
import { redactCredentialClauses, redactSourceForAudit } from './redact.js';

const HIDDEN = '[redacted]';

function valueAtPath(value: unknown, path: readonly PropertyKey[]): unknown {
  let current = value;
  for (const key of path) {
    if (current === null || typeof current !== 'object') return undefined;
    current = Reflect.get(current, key) as unknown;
  }
  return current;
}

function replaceAtPath(value: unknown, path: readonly PropertyKey[], replacement: string): unknown {
  const [key, ...rest] = path;
  if (key === undefined) return replacement;
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value) && typeof key === 'number') {
    const copy: unknown[] = value.map((item: unknown) => item);
    copy[key] = replaceAtPath(copy[key], rest, replacement);
    return copy;
  }
  const copy = { ...(value as Record<string, unknown>) };
  Reflect.set(copy, key, replaceAtPath(Reflect.get(value, key), rest, replacement));
  return copy;
}

function fitRedactedText(value: string, maximum: number): string {
  if (value.length <= maximum) return value;
  const parts = value.split(HIDDEN);
  let excess = value.length - maximum;
  for (let index = parts.length - 1; index >= 0 && excess > 0; index -= 1) {
    const part = parts[index] ?? '';
    const remove = Math.min(excess, part.length);
    parts[index] = part.slice(0, part.length - remove);
    excess -= remove;
  }
  const fitted = parts.join(HIDDEN);
  return fitted.length <= maximum ? fitted : fitted.slice(0, maximum);
}

// Redaction can expand a short secret into [redacted]. Shorten safe text instead of cutting a marker.
function parseWithinBounds(value: unknown): RedteamAgentOutput {
  let candidate = value;
  for (;;) {
    const parsed = redteamAgentOutputSchema.safeParse(candidate);
    if (parsed.success) return parsed.data;
    const issue = parsed.error.issues.find((item) => item.code === 'too_big');
    if (issue?.code !== 'too_big' || typeof issue.maximum !== 'number') {
      return redteamAgentOutputSchema.parse(candidate);
    }
    const current = valueAtPath(candidate, issue.path);
    if (typeof current !== 'string') return redteamAgentOutputSchema.parse(candidate);
    const fitted = fitRedactedText(current, issue.maximum);
    if (fitted === current) return redteamAgentOutputSchema.parse(candidate);
    candidate = replaceAtPath(candidate, issue.path, fitted);
  }
}

function structured(value: string): string {
  return redactCredentialClauses(redactSourceForAudit(value).text);
}

/** Detects credential literals before request templates enter the durable scanner queue.
 * Supported placeholders contain no credential until the scanner opens a sealed principal.
 */
export function redteamRequestContainsCredentials(value: string): boolean {
  const placeholders = value.replace(
    /\{\{(?:authorization|principal|role|tenant)\}\}/g,
    '${PANOPTES_REDTEAM_PRINCIPAL}'
  );
  return structured(placeholders) !== placeholders;
}

function requiredStructured(value: string): string {
  const cleaned = structured(value);
  if (cleaned.trim() === '' || cleaned === HIDDEN)
    throw new TypeError('Red-team output required a redacted structured value');
  return cleaned;
}

function optionalStructured(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const cleaned = structured(value);
  return cleaned.trim() === '' || cleaned === HIDDEN ? undefined : cleaned;
}

function prose(value: string): string {
  const cleaned = redactBriefProse(structured(value));
  if (!/[a-z]/i.test(cleaned.replaceAll(HIDDEN, '')))
    throw new TypeError('Red-team output prose was fully redacted');
  return cleaned;
}

function requiredFindingProse(value: string): string {
  const cleaned = redactCredentialClauses(structured(value));
  if (cleaned.trim() === '' || cleaned === HIDDEN)
    throw new TypeError('Red-team output required a redacted structured value');
  return cleaned;
}

function finding(input: RedteamFindingInput): RedteamFindingInput {
  return {
    ...input,
    title: requiredFindingProse(input.title),
    reproduction: requiredFindingProse(input.reproduction),
    impact: requiredFindingProse(input.impact),
    remediation: requiredFindingProse(input.remediation),
  };
}

function offensiveStep(input: RedteamOffensiveStep): RedteamOffensiveStep {
  const bodyTemplate = optionalStructured(input.body_template);
  const base = { ...input };
  delete base.body_template;
  return {
    ...base,
    path: requiredStructured(input.path),
    ...(bodyTemplate === undefined ? {} : { body_template: bodyTemplate }),
  };
}

function offensiveAction(input: RedteamOffensiveDraft): RedteamOffensiveDraft {
  const bodyTemplate = optionalStructured(input.body_template);
  const base = { ...input };
  delete base.body_template;
  return {
    ...base,
    ...(input.steps === undefined ? {} : { steps: input.steps.map(offensiveStep) }),
    ...(bodyTemplate === undefined ? {} : { body_template: bodyTemplate }),
  };
}

function surface(input: RedteamSurfaceInput): RedteamSurfaceInput {
  const base = { ...input };
  delete base.note;
  delete base.source_path;
  const note = optionalStructured(input.note);
  const sourcePath = optionalStructured(input.source_path);
  return {
    ...base,
    location: requiredStructured(input.location),
    source: requiredStructured(input.source),
    params: input.params.map((param) => ({
      ...param,
      name: requiredStructured(param.name),
      tags: param.tags.map(structured).filter((tag) => tag.trim() !== '' && tag !== HIDDEN),
    })),
    tags: input.tags.map(structured).filter((tag) => tag.trim() !== '' && tag !== HIDDEN),
    ...(note === undefined ? {} : { note }),
    ...(sourcePath === undefined ? {} : { source_path: sourcePath }),
  };
}

/** Returns a schema-valid, redacted draft or throws without exposing the rejected text. */
export function sanitizeRedteamAgentOutput(input: unknown): RedteamAgentOutput {
  const output = redteamAgentOutputSchema.parse(input);
  return parseWithinBounds({
    ...output,
    summary: prose(output.summary),
    note: prose(output.note),
    ...(output.finding === undefined ? {} : { finding: finding(output.finding) }),
    new_surfaces: output.new_surfaces.map(surface),
    offensive_actions: output.offensive_actions.map(offensiveAction),
  });
}
