// What the alert sink dialog reads from a saved sink, and what it sends back.
import { INBOX_LABELS } from '@panoptes/core/inbox';
import type { AlertSinkKind } from '@panoptes/core/parity-v2';
import { label } from '../enums.js';
import { safeJsonParse } from './parity-ui.js';

export const SINK_TOPICS = [
  'finding',
  'alert',
  'case_opened',
  'overdue',
  'unanswered',
  'proposal',
  'response',
  'provider_stale',
  'log_source_stopped',
  'job_failed',
  'digest',
] as const;

/** Each reminder would open another ticket. */
export const sinkTakesTopic = (kind: AlertSinkKind, topic: string) =>
  topic !== 'unanswered' || (kind !== 'jira' && kind !== 'linear');

/** The topics to offer. A saved topic that isn't on the list stays visible, so it can be removed. */
export function topicsFor(kind: AlertSinkKind, saved: readonly string[]): string[] {
  const offered: readonly string[] = SINK_TOPICS;
  return [...offered, ...saved.filter((topic) => !offered.includes(topic))].filter((topic) =>
    sinkTakesTopic(kind, topic)
  );
}

export function topicLabel(topic: string): string {
  if (topic === 'case_opened') return 'New cases and escalations';
  const labels: Readonly<Record<string, string | undefined>> = INBOX_LABELS;
  return labels[topic] ?? label(topic);
}

export type SinkConfig = Readonly<Record<string, unknown>>;

/** The saved settings of a sink, or null when they can't be read. */
export function storedSinkConfig(saved: { readonly text: string } | undefined): SinkConfig | null {
  const parsed = saved === undefined ? null : safeJsonParse(saved.text);
  return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
    ? (parsed as SinkConfig)
    : null;
}

/** Changes only the settings the form shows. The rest were set through the API and stay. */
export function sinkTargetConfig(
  kind: AlertSinkKind,
  stored: SinkConfig,
  fields: { readonly target: string; readonly projectKey: string; readonly email: string }
): Record<string, unknown> {
  const target = fields.target.trim();
  if (kind === 'linear') return { ...stored, team_id: target };
  if (kind === 'webhook') return { ...stored, url: target };
  if (kind !== 'jira') return { ...stored };
  const config: Record<string, unknown> = {
    ...stored,
    site_url: target,
    project_key: fields.projectKey.trim().toUpperCase(),
    email: fields.email.trim(),
  };
  if (config.email === '') delete config.email;
  return config;
}

const EMAIL = /^[^\s@:]+@[^\s@:]+\.[^\s@:]+$/;
const EMAIL_AND_TOKEN = /^([^\s@:]+@[^\s@:]+):/;

/**
 * The secret to save for a Jira sink. With an account email, Panoptes joins the two at sign-in, so
 * an email inside the secret as well would break the login.
 */
export function jiraCredential(input: {
  readonly email: string;
  readonly storedEmail: string;
  readonly secret: string;
  readonly credentialStored: boolean;
}):
  { readonly ok: true; readonly secret: string } | { readonly ok: false; readonly error: string } {
  const email = input.email.trim();
  const secret = input.secret.trim();
  if (email && (email.length > 254 || !EMAIL.test(email))) {
    return { ok: false, error: 'Enter a valid Jira account email, or leave it empty.' };
  }
  if (!secret && input.credentialStored && email !== input.storedEmail) {
    return {
      ok: false,
      error: 'Enter the Jira API token again when you change or clear the account email.',
    };
  }
  const inSecret = EMAIL_AND_TOKEN.exec(secret)?.[1];
  if (!email || inSecret === undefined) return { ok: true, secret };
  if (inSecret.toLowerCase() !== email.toLowerCase()) {
    return {
      ok: false,
      error: 'The token starts with a different email than the Jira account email. Correct one.',
    };
  }
  return { ok: true, secret: secret.slice(inSecret.length + 1).trim() };
}
