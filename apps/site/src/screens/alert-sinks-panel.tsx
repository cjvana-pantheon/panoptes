// Multi-channel Alert & Ticketing Sinks panel (sinks.list, sinks.upsert, sinks.delete,
// sinks.test, sinks.deliveries_list). Embedded inside Settings -> Integrations (/providers).
// Supports Discord, Slack, PagerDuty, Linear, Jira, and HMAC-SHA256 Generic Webhook.
import { ArrowClockwise, BellRinging, PaperPlaneTilt, Plus, Trash } from '@phosphor-icons/react';
import type { AlertSinkKind } from '@panoptes/core/parity-v2';
import { type FormEvent, type ReactNode, useId, useState } from 'react';
import { SEVERITIES, label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Mark,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { useAction } from './workflow-ui.js';
import {
  type SinkConfig,
  jiraCredential,
  sinkTakesTopic,
  sinkTargetConfig,
  storedSinkConfig,
  topicLabel,
  topicsFor,
} from './alert-sinks-form.js';
import { validateAlertSinkForm } from './form-validation.js';
import { StatusPill, type Tone } from './parity-ui.js';
import {
  ALERT_SINK_KINDS,
  PARITY_V2_CAPABILITIES,
  type AlertSinkItem,
  alertSinkDeleteResultSchema,
  alertSinkDeliveriesListSchema,
  alertSinkTestResultSchema,
  alertSinkUpsertResultSchema,
  alertSinksListSchema,
  isCapabilityNotWired,
} from './parity-v2-api.js';
import './parity.css';
import './parity-v2.css';

export const SINK_META: Record<
  AlertSinkKind,
  {
    name: string;
    secretLabel: string;
    secretPlaceholder: string;
    targetLabel?: string;
    targetPlaceholder?: string;
    detail: string;
  }
> = {
  discord: {
    name: 'Discord',
    secretLabel: 'Discord webhook URL',
    secretPlaceholder: 'https://discord.com/api/webhooks/...',
    detail: 'Pinned discord.com webhook with closed-vocabulary alert cards.',
  },
  slack: {
    name: 'Slack',
    secretLabel: 'Slack Incoming Webhook URL',
    secretPlaceholder: 'https://hooks.slack.com/services/...',
    detail: 'Block Kit cards with severity pills and deep links (zero raw secret leakage).',
  },
  pagerduty: {
    name: 'PagerDuty',
    secretLabel: 'PagerDuty Events v2 routing key',
    secretPlaceholder: '32-character integration routing key',
    detail: 'Deterministic dedup_key trigger and resolve lifecycle via Events API v2.',
  },
  linear: {
    name: 'Linear',
    secretLabel: 'Linear API key',
    secretPlaceholder: 'lin_api_...',
    targetLabel: 'Linear Team ID',
    targetPlaceholder: 'e.g. SEC or team UUID',
    detail: 'Creates deduplicated Linear issues with priority mapping and external URL tracking.',
  },
  jira: {
    name: 'Jira',
    secretLabel: 'Jira API token (email:token)',
    secretPlaceholder: 'security-bot@example.com:ATATT3x...',
    targetLabel: 'Jira site origin URL',
    targetPlaceholder: 'https://acme.atlassian.net',
    detail: 'Jira Cloud REST v3 ADF issue creation with project key and priority mapping.',
  },
  webhook: {
    name: 'HMAC Generic Webhook',
    secretLabel: 'HMAC-SHA256 signing secret',
    secretPlaceholder: 'Minimum 16-character signing secret',
    targetLabel: 'Allowlisted HTTPS endpoint URL',
    targetPlaceholder: 'https://hooks.example.com/panoptes',
    detail: 'Signed X-Panoptes-Signature-256 + X-Panoptes-Timestamp over allowlisted HTTPS.',
  },
};

const DEFAULT_TOPICS = ['finding', 'alert', 'case_opened', 'overdue', 'unanswered'];

export function deliveryTone(status: string): Tone {
  if (status === 'sent') return 'go';
  if (status === 'failed') return 'stop';
  if (status === 'rate_limited' || status === 'queued') return 'warn';
  return 'neutral';
}

export function AlertSinksPanel(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AlertSinkItem | null>(null);

  const [kind, setKind] = useState<AlertSinkKind>('slack');
  const [name, setName] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [minSeverity, setMinSeverity] = useState<(typeof SEVERITIES)[number]>('high');
  const [topics, setTopics] = useState<string[]>(DEFAULT_TOPICS);
  const [targetValue, setTargetValue] = useState('');
  const [jiraProjectKey, setJiraProjectKey] = useState('');
  const [jiraEmail, setJiraEmail] = useState('');
  // Null when the settings of the sink being edited can't be read.
  const [storedConfig, setStoredConfig] = useState<SinkConfig | null>({});
  const [secretValue, setSecretValue] = useState('');
  const [formError, setFormError] = useState('');

  const kindId = useId();
  const nameId = useId();
  const sevId = useId();
  const targetId = useId();
  const jiraProjectKeyId = useId();
  const jiraEmailId = useId();
  const secretId = useId();
  const noCredentialId = useId();

  const action = useAction();
  const saveAction = useAction();
  const deleteAction = useAction();

  const sinksLoad = useLoad(
    () => api.call(PARITY_V2_CAPABILITIES.sinksList, {}, alertSinksListSchema),
    account.id
  );
  const deliveriesLoad = useLoad(
    () =>
      api.call(
        PARITY_V2_CAPABILITIES.sinksDeliveriesList,
        { limit: 25 },
        alertSinkDeliveriesListSchema
      ),
    account.id
  );

  const notWired = isCapabilityNotWired(sinksLoad.error);
  const sinks = sinksLoad.data?.items ?? [];
  const deliveries = deliveriesLoad.data?.items ?? [];
  const meta = SINK_META[kind];
  const editing = sinks.find((sink) => sink.id === editingId);
  const credentialStored = editing?.secret_configured === true;
  const secretLabel = kind === 'jira' && jiraEmail.trim() ? 'Jira API token' : meta.secretLabel;

  function openCreateDialog(): void {
    setEditingId(null);
    setKind('slack');
    setName('');
    setEnabled(true);
    setMinSeverity('high');
    setTopics(DEFAULT_TOPICS);
    setTargetValue('');
    setJiraProjectKey('');
    setJiraEmail('');
    setStoredConfig({});
    setSecretValue('');
    setFormError('');
    saveAction.reset();
    setDialogOpen(true);
  }

  function openEditDialog(sink: AlertSinkItem): void {
    setEditingId(sink.id);
    setKind(sink.kind);
    setName(sink.name.text);
    setEnabled(sink.enabled);
    setMinSeverity(sink.min_severity);
    setTopics(sink.topics.length > 0 ? [...sink.topics] : ['finding', 'alert']);
    const config = storedSinkConfig(sink.target_config);
    const saved = (key: string) => {
      const value = config?.[key];
      return typeof value === 'string' ? value : '';
    };
    setStoredConfig(config);
    setTargetValue(
      sink.kind === 'linear'
        ? saved('team_id')
        : sink.kind === 'jira'
          ? saved('site_url')
          : sink.kind === 'webhook'
            ? saved('url')
            : ''
    );
    setJiraProjectKey(sink.kind === 'jira' ? saved('project_key') : '');
    setJiraEmail(sink.kind === 'jira' ? saved('email') : '');
    setSecretValue('');
    setFormError('');
    saveAction.reset();
    setDialogOpen(true);
  }

  function toggleTopic(topic: string): void {
    setTopics((prev) =>
      prev.includes(topic) ? prev.filter((item) => item !== topic) : [...prev, topic]
    );
  }

  function submitSink(event: FormEvent): void {
    event.preventDefault();
    setFormError('');
    if (storedConfig === null) {
      setFormError(
        'Panoptes could not read the saved settings of this sink, so nothing was changed. Reload the page and try again.'
      );
      return;
    }
    const trimmedName = name.trim();
    const credential =
      kind === 'jira'
        ? jiraCredential({
            email: jiraEmail,
            storedEmail: typeof storedConfig.email === 'string' ? storedConfig.email : '',
            secret: secretValue,
            credentialStored,
          })
        : { ok: true as const, secret: secretValue.trim() };
    if (!credential.ok) {
      setFormError(credential.error);
      return;
    }
    const sentTopics = topics.filter((topic) => sinkTakesTopic(kind, topic));
    const validationErr = validateAlertSinkForm({
      kind,
      name: trimmedName,
      editing: editingId !== null,
      enabled,
      credentialStored,
      secret: credential.secret,
      targetValue,
      jiraProjectKey,
      topics: sentTopics,
    });
    if (validationErr) {
      setFormError(validationErr);
      return;
    }
    const targetConfig = sinkTargetConfig(kind, storedConfig, {
      target: targetValue,
      projectKey: jiraProjectKey,
      email: jiraEmail,
    });
    saveAction.run(async () => {
      await api.call(
        PARITY_V2_CAPABILITIES.sinksUpsert,
        {
          ...(editingId ? { id: editingId } : {}),
          kind,
          name: trimmedName,
          enabled,
          min_severity: minSeverity,
          topics: sentTopics,
          target_config: targetConfig,
          ...(credential.secret ? { secret: credential.secret } : {}),
        },
        alertSinkUpsertResultSchema
      );
      setDialogOpen(false);
      setSecretValue('');
      sinksLoad.reload();
      action.announce(`Saved ${meta.name} alert sink ${trimmedName}.`);
    });
  }

  function sendTestAlert(sink: AlertSinkItem): void {
    action.run(async () => {
      await api.call(PARITY_V2_CAPABILITIES.sinksTest, { id: sink.id }, alertSinkTestResultSchema);
      deliveriesLoad.reload();
      sinksLoad.reload();
      return `Queued synthetic test alert to ${SINK_META[sink.kind].name} (${sink.name.text}).`;
    });
  }

  function confirmDelete(): void {
    if (!deleteTarget) return;
    const target = deleteTarget;
    deleteAction.run(async () => {
      await api.call(
        PARITY_V2_CAPABILITIES.sinksDelete,
        { id: target.id },
        alertSinkDeleteResultSchema
      );
      setDeleteTarget(null);
      sinksLoad.reload();
      action.announce(`Removed alert sink ${target.name.text}.`);
    });
  }

  return (
    <section aria-labelledby="alert-sinks-heading" className="parity-panel">
      <div className="parity-panel-head">
        <div>
          <h2 id="alert-sinks-heading" className="inline-flex items-center gap-2">
            <BellRinging size={18} aria-hidden="true" />
            Alert &amp; ticketing sinks
          </h2>
          <p className="text-xs text-muted">
            Route security findings, runtime alerts, and overdue SLAs to Discord, Slack, PagerDuty,
            Linear, Jira, or HMAC-SHA256 webhooks. All sink credentials are sealed with AES-256-GCM
            and excluded from backups.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={() => {
              sinksLoad.reload();
              deliveriesLoad.reload();
            }}
            busy={sinksLoad.loading || deliveriesLoad.loading}
          >
            <ArrowClockwise size={15} aria-hidden="true" />
            Refresh sinks
          </Button>
          {isAdmin ? (
            <Button variant="primary" onClick={openCreateDialog}>
              <Plus size={15} aria-hidden="true" />
              Add sink
            </Button>
          ) : null}
        </div>
      </div>

      {notWired ? (
        <div className="v2-callout" data-tone="warn" role="status">
          <span>
            Multi-channel alert sink capabilities are not wired on this API instance yet. All six
            supported channels are shown below with honest <strong>Not run</strong> status.
          </span>
          <StatusPill tone="neutral">Not run</StatusPill>
        </div>
      ) : null}

      {action.feedback}

      <div className="v2-card-grid" aria-label="Supported alert sink channels">
        {ALERT_SINK_KINDS.map((channel) => {
          const info = SINK_META[channel];
          const configuredCount = sinks.filter((s) => s.kind === channel).length;
          const activeCount = sinks.filter((s) => s.kind === channel && s.enabled).length;
          return (
            <article key={channel} className="v2-card">
              <div className="v2-card-head">
                <h3 className="v2-card-title">{info.name}</h3>
                <StatusPill tone={activeCount > 0 ? 'go' : 'neutral'} dot>
                  {activeCount > 0
                    ? `${activeCount} active`
                    : configuredCount > 0
                      ? 'Paused'
                      : 'Not configured'}
                </StatusPill>
              </div>
              <p className="v2-card-body">{info.detail}</p>
            </article>
          );
        })}
      </div>

      <TableFrame label="Configured alert sinks">
        <thead>
          <tr>
            <th scope="col" className={TH}>
              Sink
            </th>
            <th scope="col" className={TH}>
              Threshold &amp; topics
            </th>
            <th scope="col" className={TH}>
              State
            </th>
            <th scope="col" className={TH}>
              Last delivery
            </th>
            {isAdmin ? (
              <th scope="col" className={TH}>
                Actions
              </th>
            ) : null}
          </tr>
        </thead>
        <tbody className="ph-no-capture">
          <TableState
            columns={isAdmin ? 5 : 4}
            loading={sinksLoad.loading && sinksLoad.data === null}
            error={
              sinksLoad.error && !notWired ? (
                <ErrorNotice
                  code={sinksLoad.error}
                  surface="page"
                  capability={PARITY_V2_CAPABILITIES.sinksList}
                  analytics={analytics}
                />
              ) : null
            }
            empty={!sinksLoad.loading && sinks.length === 0}
            emptyText="No alert or ticketing sinks configured yet. Administrators can add Discord, Slack, PagerDuty, Linear, Jira, or HMAC webhook destinations."
          />
          {sinks.map((sink) => (
            <tr key={sink.id}>
              <DataCell label="Sink" className={TD}>
                <div className="font-medium text-ink">
                  <Text value={sink.name} />
                </div>
                <div className="font-mono text-xs text-muted">
                  {SINK_META[sink.kind].name}
                  {sink.secret_masked ? <> &middot; {sink.secret_masked}</> : null}
                </div>
              </DataCell>
              <DataCell label="Threshold" className={TD}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Mark value={sink.min_severity} />
                  <span className="font-mono text-xs text-muted">{sink.topics.join(', ')}</span>
                </div>
              </DataCell>
              <DataCell label="State" className={TD}>
                <StatusPill tone={sink.last_error ? 'stop' : sink.enabled ? 'go' : 'neutral'} dot>
                  {sink.last_error ? 'Error' : sink.enabled ? 'Enabled' : 'Paused'}
                </StatusPill>
                {sink.last_error ? (
                  <div className="mt-1 text-xs text-danger">
                    <Text value={sink.last_error} />
                  </div>
                ) : null}
              </DataCell>
              <DataCell label="Last delivery" className={TD + ' whitespace-nowrap text-xs'}>
                {sink.last_delivery_at ? formatTime(sink.last_delivery_at) : 'Never'}
              </DataCell>
              {isAdmin ? (
                <DataCell label="Actions" className={TD}>
                  <div className="flex flex-wrap gap-1.5">
                    <Button
                      busy={action.busy}
                      disabled={!sink.secret_configured}
                      aria-describedby={
                        sink.secret_configured ? undefined : `${noCredentialId}-${sink.id}`
                      }
                      onClick={() => sendTestAlert(sink)}
                      aria-label={`Send test alert to ${sink.name.text}`}
                    >
                      <PaperPlaneTilt size={14} aria-hidden="true" />
                      Send test alert
                    </Button>
                    <Button
                      onClick={() => openEditDialog(sink)}
                      aria-label={`Edit sink ${sink.name.text}`}
                    >
                      Edit
                    </Button>
                    <Button
                      variant="danger"
                      onClick={() => {
                        deleteAction.reset();
                        setDeleteTarget(sink);
                      }}
                      aria-label={`Remove sink ${sink.name.text}`}
                    >
                      <Trash size={14} aria-hidden="true" />
                      Remove
                    </Button>
                  </div>
                  {sink.secret_configured ? null : (
                    <p
                      id={`${noCredentialId}-${sink.id}`}
                      className="mt-1 min-w-56 text-xs text-muted"
                    >
                      No credential is stored. Add it with Edit to send a test alert.
                    </p>
                  )}
                </DataCell>
              ) : null}
            </tr>
          ))}
        </tbody>
      </TableFrame>

      {deliveries.length > 0 ? (
        <div className="flex flex-col gap-2">
          <h3 className="text-sm font-semibold text-ink">Recent sink deliveries</h3>
          <TableFrame label="Alert sink delivery log">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Subject &amp; dedup key
                </th>
                <th scope="col" className={TH}>
                  Status
                </th>
                <th scope="col" className={TH}>
                  External ref
                </th>
                <th scope="col" className={TH}>
                  Delivered
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              {deliveries.map((d) => (
                <tr key={d.id}>
                  <DataCell label="Subject" className={TD + ' font-mono text-xs'}>
                    <div>{label(d.subject_kind)}</div>
                    <div className="text-muted">
                      <Text value={d.dedup_key} />
                    </div>
                  </DataCell>
                  <DataCell label="Status" className={TD}>
                    <StatusPill tone={deliveryTone(d.status)} dot>
                      {label(d.status)}
                      {d.http_status !== null ? ` (${d.http_status})` : ''}
                    </StatusPill>
                  </DataCell>
                  <DataCell label="External ref" className={TD + ' font-mono text-xs text-muted'}>
                    {d.external_ref ? <Text value={d.external_ref} /> : '-'}
                  </DataCell>
                  <DataCell label="Delivered" className={TD + ' whitespace-nowrap text-xs'}>
                    {formatTime(d.delivered_at)}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </div>
      ) : null}

      <Dialog
        open={dialogOpen}
        title={editingId ? `Edit ${meta.name} sink` : 'Add alert or ticketing sink'}
        onClose={() => {
          if (!saveAction.busy) setDialogOpen(false);
        }}
      >
        <form className="flex flex-col gap-3" onSubmit={submitSink}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Channel" htmlFor={kindId}>
              <select
                id={kindId}
                className={INPUT}
                disabled={editingId !== null}
                value={kind}
                onChange={(e) => setKind(e.target.value as AlertSinkKind)}
              >
                {ALERT_SINK_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {SINK_META[k].name}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Minimum severity" htmlFor={sevId}>
              <select
                id={sevId}
                className={INPUT}
                value={minSeverity}
                onChange={(e) => setMinSeverity(e.target.value as (typeof SEVERITIES)[number])}
              >
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {label(s)}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field label="Sink name" htmlFor={nameId} hint="e.g. secops-slack-critical">
            <input
              id={nameId}
              className={INPUT + ' ph-no-capture'}
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          {meta.targetLabel ? (
            <Field label={meta.targetLabel} htmlFor={targetId}>
              <input
                id={targetId}
                className={INPUT + ' ph-no-capture font-mono'}
                placeholder={meta.targetPlaceholder}
                value={targetValue}
                onChange={(e) => setTargetValue(e.target.value)}
              />
            </Field>
          ) : null}
          {kind === 'jira' ? (
            <Field label="Jira project key" htmlFor={jiraProjectKeyId} hint="e.g. SEC">
              <input
                id={jiraProjectKeyId}
                className={INPUT + ' ph-no-capture font-mono'}
                placeholder="SEC"
                value={jiraProjectKey}
                onChange={(e) => setJiraProjectKey(e.target.value)}
              />
            </Field>
          ) : null}
          {kind === 'jira' ? (
            <Field
              label="Jira account email (optional)"
              htmlFor={jiraEmailId}
              hint={
                editingId
                  ? 'Signs in with the API token. Changing or clearing it puts a live ticketing policy on this sink back in preview.'
                  : 'Signs in with the API token. Leave it empty to enter email:token below.'
              }
            >
              <input
                id={jiraEmailId}
                className={INPUT + ' ph-no-capture font-mono'}
                type="email"
                autoComplete="off"
                placeholder="security-bot@example.com"
                value={jiraEmail}
                onChange={(e) => setJiraEmail(e.target.value)}
              />
            </Field>
          ) : null}
          <Field
            label={credentialStored ? `Rotate ${secretLabel} (optional)` : secretLabel}
            htmlFor={secretId}
            hint="Encrypted at rest with AES-256-GCM; never returned in plaintext."
          >
            <input
              id={secretId}
              className={INPUT + ' ph-no-capture font-mono'}
              type="password"
              autoComplete="off"
              spellCheck={false}
              placeholder={
                kind === 'jira' && jiraEmail.trim() ? 'ATATT3x...' : meta.secretPlaceholder
              }
              value={secretValue}
              onChange={(e) => setSecretValue(e.target.value)}
            />
          </Field>
          <fieldset className="flex flex-col gap-1.5">
            <legend className="text-[13px] font-medium text-ink">Subscribed topics</legend>
            <div className="flex flex-wrap gap-3">
              {topicsFor(kind, editing?.topics ?? []).map((topic) => (
                <label
                  key={topic}
                  className="inline-flex min-h-9 cursor-pointer items-center gap-1.5 text-xs"
                >
                  <input
                    type="checkbox"
                    checked={topics.includes(topic)}
                    onChange={() => toggleTopic(topic)}
                  />
                  <span>{topicLabel(topic)}</span>
                </label>
              ))}
            </div>
            <p className="text-xs text-muted">
              Minimum severity does not apply to approval requests, failed responses, stale provider
              feeds, or repeated job failures. Completed responses and the daily summary need a
              minimum severity of Info.
              {kind === 'jira' || kind === 'linear'
                ? ' The topic for new cases and escalations opens one ticket for a case, when it first reaches the minimum severity. A missed deadline opens its own ticket.'
                : null}
            </p>
          </fieldset>
          <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            <span>Enable delivery for this sink</span>
          </label>
          {formError ? (
            <p role="alert" className="text-sm text-danger">
              {formError}
            </p>
          ) : null}
          {saveAction.feedback}
          <div className="flex justify-end gap-2 pt-2">
            <Button disabled={saveAction.busy} onClick={() => setDialogOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" busy={saveAction.busy} busyLabel="Saving...">
              Save sink
            </Button>
          </div>
        </form>
      </Dialog>

      <Dialog
        open={deleteTarget !== null}
        title="Remove alert sink"
        onClose={() => {
          if (!deleteAction.busy) setDeleteTarget(null);
        }}
      >
        <p className="text-sm text-muted">
          Remove <code className="ph-no-capture text-ink">{deleteTarget?.name.text}</code>? Its
          encrypted credential will be deleted immediately and alerts will stop routing to this
          destination. You cannot undo this action.
        </p>
        {deleteAction.feedback}
        <div className="flex justify-end gap-2">
          <Button disabled={deleteAction.busy} onClick={() => setDeleteTarget(null)}>
            Cancel
          </Button>
          <Button
            variant="danger"
            busy={deleteAction.busy}
            busyLabel="Removing..."
            onClick={confirmDelete}
          >
            Remove sink
          </Button>
        </div>
      </Dialog>
    </section>
  );
}
