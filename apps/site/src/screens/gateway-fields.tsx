// Address, protocol, model and attestation controls for the LiteLLM gateway on the models screen.
import { LITELLM_REASONING_EFFORTS, LITELLM_WIRE_PROTOCOLS } from '@panoptes/core';
import { ArrowClockwise, Check } from '@phosphor-icons/react';
import { type ReactNode, useId } from 'react';
import { formatTime } from '../format.js';
import { Button, Field, INPUT } from '../ui.js';
import {
  type GatewayDraft,
  type GatewayModels,
  type GatewayOutcome,
  discoverySummary,
  gatewayNotices,
  withEndpoint,
} from './gateway-form.js';
import { LLM_PROVIDER_META, type ModelsProviderSummary } from './parity-v2-api.js';
import { StatusPill } from './parity-ui.js';

const WIRE_LABEL = {
  openai: 'OpenAI (/v1/chat/completions)',
  anthropic: 'Anthropic (/v1/messages)',
} as const;

export function GatewayFields({
  row,
  draft,
  onChange,
  discovered,
  disabled,
}: {
  row: ModelsProviderSummary | undefined;
  draft: GatewayDraft;
  onChange: (next: GatewayDraft) => void;
  discovered: GatewayModels | null;
  disabled: boolean;
}): ReactNode {
  const ids = {
    endpoint: useId(),
    wire: useId(),
    effort: useId(),
    model: useId(),
    found: useId(),
  };
  const environment = row?.environment ?? null;
  const meta = LLM_PROVIDER_META.litellm;
  const wire = environment?.wire_protocol;
  const effort = environment?.reasoning_effort;
  const notices = row ? gatewayNotices(row) : [];
  return (
    <>
      {notices.length > 0 ? (
        <ul className="flex flex-col gap-1.5 text-sm" aria-label="Gateway status">
          {notices.map((notice) => (
            <li key={notice.text} className="flex items-start gap-2">
              <StatusPill tone={notice.tone} dot>
                {notice.tone === 'neutral' ? 'Note' : 'Action needed'}
              </StatusPill>
              <span className="ph-no-capture min-w-0 break-words">{notice.text}</span>
            </li>
          ))}
        </ul>
      ) : null}
      <div>
        <Field
          label={meta.endpointLabel ?? 'LiteLLM gateway URL'}
          htmlFor={ids.endpoint}
          {...(meta.endpointHint ? { hint: meta.endpointHint } : {})}
        >
          <input
            id={ids.endpoint}
            className={INPUT + ' ph-no-capture font-mono'}
            type="url"
            autoComplete="off"
            spellCheck={false}
            placeholder={environment?.endpoint_url?.text ?? 'https://gateway.example.com'}
            disabled={disabled}
            value={draft.endpoint}
            onChange={(event) => onChange(withEndpoint(draft, event.target.value, row))}
          />
        </Field>
        <p className="ph-no-capture pt-1 text-xs text-muted">
          Server environment: {environment?.endpoint_url?.text ?? 'no address'}
        </p>
      </div>
      <div className="parity-filters">
        <Field label="Wire protocol" htmlFor={ids.wire}>
          <select
            id={ids.wire}
            className={INPUT}
            disabled={disabled}
            value={draft.wire}
            onChange={(event) =>
              onChange({ ...draft, wire: event.target.value as GatewayDraft['wire'] })
            }
          >
            <option value="">
              {wire ? `Server environment: ${WIRE_LABEL[wire]}` : `Default: ${WIRE_LABEL.openai}`}
            </option>
            {LITELLM_WIRE_PROTOCOLS.map((protocol) => (
              <option key={protocol} value={protocol}>
                {WIRE_LABEL[protocol]}
              </option>
            ))}
          </select>
        </Field>
        <Field
          label="Reasoning effort (OpenAI wire)"
          htmlFor={ids.effort}
          hint="none keeps extended thinking from cutting JSON off. default sends no value, for a model that refuses the parameter."
        >
          <select
            id={ids.effort}
            className={INPUT}
            disabled={disabled}
            value={draft.effort}
            onChange={(event) =>
              onChange({ ...draft, effort: event.target.value as GatewayDraft['effort'] })
            }
          >
            <option value="">{effort ? `Server environment: ${effort}` : 'Default: none'}</option>
            {LITELLM_REASONING_EFFORTS.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <div className="parity-filters">
        <Field
          label="Default model"
          htmlFor={ids.model}
          hint="The name the gateway gives the model. Every profile uses it. Upper and lower case matter."
        >
          <input
            id={ids.model}
            className={INPUT + ' font-mono'}
            type="text"
            autoComplete="off"
            spellCheck={false}
            maxLength={190}
            placeholder={environment?.default_model ?? 'review-standard'}
            disabled={disabled}
            value={draft.model}
            onChange={(event) => onChange({ ...draft, model: event.target.value })}
          />
        </Field>
        {discovered !== null && discovered.models.length > 0 ? (
          <Field
            label="Models on the gateway"
            htmlFor={ids.found}
            hint={discoverySummary(discovered, formatTime(discovered.checked_at))}
          >
            <select
              id={ids.found}
              className={INPUT + ' font-mono'}
              disabled={disabled}
              value={
                discovered.models.some((model) => model.canonical_id === draft.model)
                  ? draft.model
                  : ''
              }
              onChange={(event) => {
                if (event.target.value) onChange({ ...draft, model: event.target.value });
              }}
            >
              <option value="">Choose a model</option>
              {discovered.models.map((model) => (
                <option key={model.canonical_id} value={model.canonical_id}>
                  {model.id.text}
                  {model.max_input_tokens
                    ? ` (${model.max_input_tokens.toLocaleString('en-US')} tokens)`
                    : ''}
                </option>
              ))}
            </select>
          </Field>
        ) : null}
      </div>
      {discovered !== null && discovered.models.length === 0 ? (
        <p role="status" className="text-sm text-muted">
          {discoverySummary(discovered, formatTime(discovered.checked_at))}
        </p>
      ) : null}
      <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
        <input
          type="checkbox"
          disabled={disabled}
          checked={draft.attested}
          onChange={(event) => onChange({ ...draft, attested: event.target.checked })}
        />
        <span>
          Attest that this LiteLLM gateway disables prompt storage and routes only to
          zero-data-retention upstreams (ZDR)
        </span>
      </label>
    </>
  );
}

/** Saving needs no key: one may be mounted or brokered for the worker, or already saved. */
export function GatewayActions({
  saving,
  discovering,
  canDiscover,
  onDiscover,
}: {
  saving: boolean;
  discovering: boolean;
  canDiscover: boolean;
  onDiscover: () => void;
}): ReactNode {
  return (
    <>
      <Button type="submit" variant="secondary" busy={saving} busyLabel="Saving...">
        <Check size={16} aria-hidden="true" />
        Save gateway
      </Button>
      {canDiscover ? (
        <Button
          type="button"
          variant="secondary"
          busy={discovering}
          busyLabel="Discovering..."
          disabled={saving || discovering}
          onClick={onDiscover}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Discover models
        </Button>
      ) : null}
    </>
  );
}

export function OutcomeLine({ outcome }: { outcome: GatewayOutcome }): ReactNode {
  const { result, message } = outcome;
  const color =
    result === 'failed' ? 'text-danger' : result === 'passed' ? 'text-success' : 'text-muted';
  return (
    <p role={result === 'failed' ? 'alert' : 'status'} className={'text-sm ' + color}>
      {message}
    </p>
  );
}
