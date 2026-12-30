// Sanitize structured red-team agent output before it is stored or reviewed. Prose uses the
// fail-closed brief redactor; source-like fields use the audit redactor so ordinary URLs, paths,
// and remediation language remain useful while key-shaped secrets are removed.

import {
  redactBriefProse,
  redteamAgentOutputSchema,
  type RedteamAgentOutput,
  type RedteamFindingInput,
  type RedteamOffensiveDraft,
  type RedteamOffensiveStep,
  type RedteamSurfaceInput,
} from '@panoptes/core';
import { redactSourceForAudit } from './redact.js';

const HIDDEN = '[redacted]';

function structured(value: string): string {
  return redactSourceForAudit(value).text;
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

function finding(input: RedteamFindingInput): RedteamFindingInput {
  return {
    ...input,
    title: requiredStructured(input.title),
    reproduction: requiredStructured(input.reproduction),
    impact: requiredStructured(input.impact),
    remediation: requiredStructured(input.remediation),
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
  return redteamAgentOutputSchema.parse({
    ...output,
    summary: prose(output.summary),
    note: prose(output.note),
    ...(output.finding === undefined ? {} : { finding: finding(output.finding) }),
    new_surfaces: output.new_surfaces.map(surface),
    offensive_actions: output.offensive_actions.map(offensiveAction),
  });
}
