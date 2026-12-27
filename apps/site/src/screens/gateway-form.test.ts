import { GATEWAY_ADDRESS_PROBLEMS, MODEL_KEY_DETAILS } from '@panoptes/core';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { GatewayActions, GatewayFields, OutcomeLine } from './gateway-fields.js';
import {
  type GatewayDraft,
  type GatewayModels,
  discoveryOutcome,
  discoverySummary,
  gatewayDraftOf,
  gatewayNotices,
  gatewayRevision,
  gatewaySaveInput,
  gatewayTestOutcome,
  withEndpoint,
} from './gateway-form.js';
import { type ModelsProviderSummary, modelsProviderSummarySchema } from './parity-v2-api.js';

const HOME = 'https://gateway.example.com';
const OTHER = 'https://other.example.net';
const outside = (text: string) => ({ untrusted: true as const, text });

/** What the API lists on a server whose environment names a gateway with the Anthropic wire. */
function row(over: Partial<ModelsProviderSummary> = {}): ModelsProviderSummary {
  return modelsProviderSummarySchema.parse({
    provider: 'litellm',
    display_name: 'LiteLLM (AI Gateway)',
    active: true,
    requires_api_key: true,
    key_present: false,
    key_source: 'none',
    key_masked: null,
    key_updated_at: null,
    endpoint_url: null,
    zdr_enforced: false,
    bound_endpoint_url: null,
    default_model: null,
    metadata: {},
    environment: {
      endpoint_url: outside(HOME),
      endpoint_problem: null,
      default_model: null,
      default_model_invalid: false,
      wire_protocol: 'anthropic',
      reasoning_effort: null,
      allowed_hosts: ['gateway.example.com', 'other.example.net'],
      allow_private_network: false,
      allow_insecure_private_http: false,
      allow_remote_https: false,
      broker: 'off',
    },
    external_key: true,
    last_check: null,
    last_checked_at: null,
    last_check_detail: null,
    check_requested_at: null,
    ...over,
  });
}

const attested = row({ zdr_enforced: true, bound_endpoint_url: outside(HOME) });
const draft = (over: Partial<GatewayDraft> = {}, from = attested): GatewayDraft => ({
  ...gatewayDraftOf(from),
  ...over,
});
const found = (over: Partial<GatewayModels> = {}): GatewayModels => ({
  provider: 'litellm',
  ok: true,
  source: 'model_info',
  error: null,
  detail: null,
  ask_worker: false,
  models: Array.from({ length: 31 }, (_, i) => ({
    id: outside(`Model-${i}`),
    canonical_id: `litellm/Model-${i}`,
    mode: null,
    provider: null,
    max_input_tokens: i === 0 ? 200_000 : null,
    max_output_tokens: null,
    input_cost_micros_per_million: null,
    output_cost_micros_per_million: null,
    supports_reasoning: null,
  })),
  truncated: false,
  skipped: 0,
  checked_by: 'api',
  checked_at: '2026-12-24T10:00:00.000Z',
  ...over,
});

describe('saving the gateway form', () => {
  it('saves an attestation without a key and stores nothing else', () => {
    expect(gatewaySaveInput(draft({ attested: true }, row()), '', row())).toEqual({
      ok: true,
      input: { provider: 'litellm', expected_endpoint_url: HOME, zdr_enforced: true },
    });
  });

  it('attests only when the tick or the address changed, and names the address it showed', () => {
    const wire = (from: ModelsProviderSummary) =>
      gatewaySaveInput(draft({ wire: 'openai' }, from), '', from);
    expect(wire(attested)).toEqual({
      ok: true,
      input: {
        provider: 'litellm',
        expected_endpoint_url: HOME,
        metadata: { wire_protocol: 'openai' },
      },
    });
    const elsewhere = row({ bound_endpoint_url: outside(OTHER) });
    expect(wire(elsewhere)).toMatchObject({
      input: { expected_endpoint_url: HOME, zdr_enforced: false },
    });
    expect(gatewaySaveInput(draft({ attested: false }), '', attested)).toEqual({
      ok: true,
      input: { provider: 'litellm', expected_endpoint_url: HOME, zdr_enforced: false },
    });
  });

  it('starts over when calls go to another address, so a tick does not move with them', () => {
    const before = row();
    const moved = row({ environment: { ...before.environment!, endpoint_url: outside(OTHER) } });
    expect(gatewayDraftOf(moved)).toEqual(gatewayDraftOf(before));
    expect(gatewayRevision(moved)).not.toBe(gatewayRevision(before));
    expect(gatewayRevision(row({ last_check: 'ok' }))).toBe(gatewayRevision(before));
  });

  it('sends only the settings that changed, and null to return to the environment', () => {
    const saved = row({
      zdr_enforced: true,
      bound_endpoint_url: outside(HOME),
      metadata: { wire_protocol: 'openai' },
      default_model: 'litellm/review',
    });
    expect(gatewaySaveInput(draft({}, saved), '', saved)).toEqual({
      ok: true,
      input: { provider: 'litellm', expected_endpoint_url: HOME },
    });
    expect(
      gatewaySaveInput(draft({ wire: '', effort: 'low', model: '' }, saved), 'sk-new-key', saved)
    ).toEqual({
      ok: true,
      input: {
        provider: 'litellm',
        expected_endpoint_url: HOME,
        api_key: 'sk-new-key',
        default_model: null,
        metadata: { wire_protocol: null, reasoning_effort: 'low' },
      },
    });
    expect(gatewaySaveInput(draft({ model: 'Claude-Opus@default' }), '', attested)).toMatchObject({
      input: { default_model: 'litellm/Claude-Opus@default' },
    });
  });

  it('can remove a stored default even when it matches the environment', () => {
    const model = 'litellm/review';
    const shared = {
      ...attested,
      default_model: model,
      environment: { ...attested.environment!, default_model: model },
    };
    const saved = row({ ...shared, default_model_stored: true });
    const inherited = row({ ...shared, default_model_stored: false });
    expect(gatewayDraftOf(saved).model).toBe(model);
    expect(gatewayDraftOf(inherited).model).toBe('');
    expect(gatewayRevision(saved)).not.toBe(gatewayRevision(inherited));
    expect(gatewaySaveInput(draft({ model: '' }, saved), '', saved)).toMatchObject({
      input: { default_model: null },
    });
    expect(gatewaySaveInput(draft({}, inherited), '', inherited)).toEqual({
      ok: true,
      input: { provider: 'litellm', expected_endpoint_url: HOME },
    });
  });

  it('takes the attestation away when the address changes and asks for the key again', () => {
    const keyed = row({
      zdr_enforced: true,
      bound_endpoint_url: outside(HOME),
      key_masked: 'sk-...1234',
    });
    const moved = withEndpoint(draft({}, keyed), OTHER + '/v1', keyed);
    expect(moved.attested).toBe(false);
    expect(withEndpoint(moved, HOME + '/v1', keyed).attested).toBe(true);
    expect(withEndpoint(moved, '', keyed).attested).toBe(true);
    const again = { ...moved, attested: true };
    expect(gatewaySaveInput(again, '', keyed)).toMatchObject({ ok: false });
    expect(gatewaySaveInput(again, 'sk-other-key', keyed)).toEqual({
      ok: true,
      input: {
        provider: 'litellm',
        expected_endpoint_url: OTHER,
        zdr_enforced: true,
        api_key: 'sk-other-key',
        endpoint_url: OTHER,
      },
    });
  });

  it('names the setting that keeps an address from being saved', () => {
    const refusal = (endpoint: string, from = attested) => {
      const result = gatewaySaveInput(draft({ endpoint }, from), '', from);
      return result.ok ? null : result.error;
    };
    expect(refusal('https://unlisted.example.org')).toContain('PANOPTES_LITELLM_ALLOWED_HOSTS');
    expect(refusal('not a url')).toContain('valid gateway URL');
    const on = (over: Partial<NonNullable<ModelsProviderSummary['environment']>>) =>
      row({ environment: { ...attested.environment!, endpoint_url: null, ...over } });
    const lan = on({ allowed_hosts: ['litellm.lan'] });
    expect(refusal('https://litellm.lan', lan)).toContain('ALLOW_PRIVATE_NETWORK');
    const optedIn = on({ allowed_hosts: ['litellm.lan'], allow_private_network: true });
    expect(refusal('http://litellm.lan:4000', optedIn)).toContain('ALLOW_INSECURE_PRIVATE_HTTP');
    expect(refusal('https://litellm.lan', optedIn)).toBeNull();
    expect(refusal('', lan)).toContain('Enter a LiteLLM gateway URL');
    // A host list covers loopback too, as on the server.
    expect(refusal('http://127.0.0.1:4000')).toContain('PANOPTES_LITELLM_ALLOWED_HOSTS');
    expect(refusal('http://127.0.0.1:4000', on({ allowed_hosts: [] }))).toBeNull();
    expect(gatewaySaveInput(draft({ model: 'anthropic/*' }), '', attested)).toMatchObject({
      ok: false,
    });
  });
});

describe('a private gateway without a host list', () => {
  const environment = {
    ...attested.environment!,
    endpoint_url: outside('https://litellm.internal'),
    allowed_hosts: [],
    allow_private_network: true,
  };

  it('can be attested, because the server allows it', () => {
    const from = row({ environment });
    expect(gatewaySaveInput(draft({ attested: true }, from), '', from)).toMatchObject({
      ok: true,
      input: { expected_endpoint_url: 'https://litellm.internal', zdr_enforced: true },
    });
  });

  it('asks for the key of another address before the server refuses the save', () => {
    const from = row({ environment });
    const other = draft({ endpoint: 'https://proxy.internal', attested: true }, from);
    expect(gatewaySaveInput(other, '', from)).toMatchObject({
      ok: false,
      error: expect.stringContaining('Enter the key for https://proxy.internal') as string,
    });
    expect(gatewaySaveInput(other, 'sk-its-own-key', from).ok).toBe(true);
  });
});

describe('what the gateway form says', () => {
  const texts = (from: ModelsProviderSummary) => gatewayNotices(from).map(({ text }) => text);

  it('names a missing attestation and the address it is for', () => {
    expect(texts(row()).join()).toContain(`attests zero data retention for ${HOME}`);
    const moved = row({ bound_endpoint_url: outside(OTHER) });
    expect(texts(moved).join()).toContain(`saved for ${OTHER}, and calls now go to ${HOME}`);
    expect(texts(attested).join()).not.toContain('Calls are blocked');
  });

  it('says which server setting keeps the address or the model from being used', () => {
    const environment: NonNullable<ModelsProviderSummary['environment']> = {
      ...attested.environment!,
      endpoint_url: null,
    };
    const about = (over: Partial<typeof environment>, rest: Partial<ModelsProviderSummary> = {}) =>
      texts(row({ environment: { ...environment, ...over }, ...rest })).join(' ');
    const unlisted = about({ endpoint_problem: 'host_not_listed', allowed_hosts: [] });
    expect(unlisted).toContain('PANOPTES_LITELLM_BASE_URL is set on the server but not used');
    expect(unlisted).toContain('PANOPTES_LITELLM_ALLOWED_HOSTS');
    expect(unlisted).not.toContain('No gateway address is set');
    expect(about({})).toContain('No gateway address is set');
    for (const problem of GATEWAY_ADDRESS_PROBLEMS) {
      const refusal = gatewaySaveInput(
        draft({}, row()),
        '',
        row({ environment: { ...environment, endpoint_problem: problem } })
      );
      expect(refusal).toMatchObject({
        ok: false,
        error: expect.stringContaining('PANOPTES_LITELLM_BASE_URL') as string,
      });
    }
    // A saved address can stop being allowed when the server's host list changes.
    expect(about({}, { endpoint_url: outside('https://gone.example.org') })).toContain(
      'does not allow gone.example.org'
    );

    const invalid = about({ endpoint_url: outside(HOME), default_model_invalid: true });
    expect(invalid).toContain('PANOPTES_LITELLM_MODEL on the server is not one exact model name');
    expect(invalid).not.toContain('No default model is set');
    expect(
      about({ default_model_invalid: true }, { default_model: 'litellm/review' })
    ).not.toContain('PANOPTES_LITELLM_MODEL');
  });

  it('asks for the key too when the address moved away from a saved one', () => {
    const moved = row({ bound_endpoint_url: outside(OTHER), key_masked: 'sk-...1234' });
    expect(texts(moved).join()).toContain('for the new address and enter its key');
  });

  it('reports a failed discovery as a failure and asks the worker when it may know', () => {
    const failed = (over: Partial<GatewayModels>) =>
      discoveryOutcome(found({ ok: false, source: null, models: [], ...over }));
    expect(discoveryOutcome(found())).toBeNull();
    expect(failed({ error: 'unauthorized' })).toMatchObject({ result: 'failed' });
    expect(failed({ error: 'key_missing', detail: 'saved_key_elsewhere' })).toMatchObject({
      result: 'failed',
      message: expect.stringContaining('belongs to another gateway address') as string,
    });
    expect(failed({ error: 'key_missing', ask_worker: true })).toMatchObject({
      result: 'waiting',
      message: expect.stringContaining('Only the worker has the gateway key') as string,
    });
    expect(failed({ error: 'unreachable', ask_worker: true })).toMatchObject({
      result: 'waiting',
      message: expect.stringContaining('The worker was asked for it') as string,
    });
    const line = (outcome: Parameters<typeof OutcomeLine>[0]['outcome']) =>
      renderToStaticMarkup(createElement(OutcomeLine, { outcome }));
    const alert = line(failed({ error: 'unauthorized' })!);
    expect(alert).toContain('role="alert"');
    expect(alert).toContain('text-danger');
    expect(line({ result: 'waiting', message: 'later' })).toContain('role="status"');
  });

  it('says why a gateway is not ready and leaves the real check to the worker', () => {
    expect(
      gatewayTestOutcome({ ready: false, check: 'invalid_setting', detail: 'address_not_allowed' })
    ).toMatchObject({
      result: 'failed',
      message: expect.stringContaining('the mounted key is not sent there') as string,
    });
    for (const tested of [
      { ready: true, check: 'ok', detail: null },
      { ready: false, check: 'not_tested', detail: null },
    ] as const) {
      expect(gatewayTestOutcome(tested)).toMatchObject({ result: 'waiting' });
    }
  });

  it('can be saved without a key', () => {
    const html = renderToStaticMarkup(
      createElement(GatewayActions, {
        saving: false,
        discovering: false,
        canDiscover: true,
        onDiscover: vi.fn(),
      })
    );
    expect(html).toContain('Save gateway');
    expect(html).toContain('Discover models');
    expect(html).not.toContain('disabled=""');
  });

  it('explains every reason the worker can report', () => {
    for (const detail of MODEL_KEY_DETAILS) {
      const said = gatewayNotices({
        ...attested,
        last_check: 'key_missing',
        last_check_detail: detail,
      });
      expect(said.filter(({ tone }) => tone === 'stop').length, detail).toBe(2);
    }
  });

  it('counts models with matching nouns and says what is left out', () => {
    expect(discoverySummary(found(), 'now')).toBe('31 models found.');
    expect(
      discoverySummary(
        found({ models: found().models.slice(0, 1), skipped: 1, checked_by: 'worker' }),
        '10:00'
      )
    ).toBe(
      '1 model found. 1 name left out (wildcard or unsupported characters). Read by the worker at 10:00.'
    );
    expect(discoverySummary(found({ truncated: true, skipped: 2 }), 'now')).toBe(
      '31 models found (the gateway lists more). 2 names left out (wildcard or unsupported characters).'
    );
  });

  it('shows environment values and offers every discovered model', () => {
    const html = renderToStaticMarkup(
      createElement(GatewayFields, {
        row: attested,
        draft: draft({ model: 'litellm/Model-30' }),
        discovered: found(),
        disabled: false,
        onChange: vi.fn(),
      })
    );
    expect(html).toContain(`Server environment: ${HOME}`);
    expect(html).toContain('Server environment: Anthropic (/v1/messages)');
    expect(html).not.toContain('disabled=""');
    expect(html.match(/<option value="litellm\/Model-/g)).toHaveLength(31);
    expect(html).toContain('<option value="litellm/Model-30" selected="">Model-30</option>');
    expect(html).toContain('Model-0 (200,000 tokens)');
  });
});
