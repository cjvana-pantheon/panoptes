// The LiteLLM gateway form on the models screen. A gateway setting comes from this page or from
// the server's environment, and an empty control means the environment. A save sends only what
// changed, so looking at the page never turns an environment setting into a stored one.
import {
  type GatewayAddressProblem,
  type LiteLlmReasoningEffort,
  type LiteLlmWireProtocol,
  type ModelKeyDetail,
  gatewayAddressProblem,
  normalizeGatewayModelId,
} from '@panoptes/core';
import type { z } from 'zod';
import { label } from '../enums.js';
import {
  type ModelsProviderSummary,
  gatewayHostKind,
  type modelsProviderModelsListSchema,
  type modelsProviderTestResultSchema,
  validateLiteLlmEndpoint,
} from './parity-v2-api.js';

export interface GatewayDraft {
  readonly endpoint: string;
  readonly wire: LiteLlmWireProtocol | '';
  readonly effort: LiteLlmReasoningEffort | '';
  readonly model: string;
  readonly attested: boolean;
}

export const EMPTY_GATEWAY_DRAFT: GatewayDraft = {
  endpoint: '',
  wire: '',
  effort: '',
  model: '',
  attested: false,
};

type GatewayRow = Pick<
  ModelsProviderSummary,
  | 'endpoint_url'
  | 'bound_endpoint_url'
  | 'zdr_enforced'
  | 'default_model'
  | 'metadata'
  | 'environment'
  | 'key_masked'
  | 'key_present'
  | 'key_source'
  | 'last_check'
  | 'last_check_detail'
  | 'check_requested_at'
>;

const environmentEndpoint = (row: GatewayRow) => row.environment?.endpoint_url?.text ?? null;

/** The default model an administrator saved. The list reports the environment's one the same way. */
function savedModel(row: GatewayRow): string {
  const fromEnvironment = row.environment?.default_model ?? null;
  return row.default_model !== null && row.default_model !== fromEnvironment
    ? row.default_model
    : '';
}

export function gatewayDraftOf(row: GatewayRow | undefined): GatewayDraft {
  if (row === undefined) return EMPTY_GATEWAY_DRAFT;
  return {
    endpoint: row.endpoint_url?.text ?? '',
    wire: row.metadata?.wire_protocol ?? '',
    effort: row.metadata?.reasoning_effort ?? '',
    model: savedModel(row),
    attested: row.zdr_enforced,
  };
}

/**
 * What the draft was filled from. A change means the page shows other settings or another address,
 * and a tick made for the earlier address must not stay.
 */
export function gatewayRevision(row: GatewayRow | undefined): string {
  const address = row?.endpoint_url?.text ?? (row ? environmentEndpoint(row) : null);
  return JSON.stringify([gatewayDraftOf(row), address]);
}

/** The address calls would go to with this draft, or null while it names none that is valid. */
export function draftAddress(endpoint: string, row: GatewayRow | undefined): string | null {
  if (endpoint.trim() === '') return row ? environmentEndpoint(row) : null;
  const checked = validateLiteLlmEndpoint(endpoint);
  return checked.ok ? checked.url : null;
}

/** An attestation is about one gateway, so editing the address takes the tick away. */
export function withEndpoint(
  draft: GatewayDraft,
  endpoint: string,
  row: GatewayRow | undefined
): GatewayDraft {
  const address = draftAddress(endpoint, row);
  const unchanged = address !== null && address === row?.bound_endpoint_url?.text;
  return { ...draft, endpoint, attested: unchanged ? row.zdr_enforced : false };
}

const SERVICES = 'for the API, worker and scanner, then restart them';
const ADDRESS_PROBLEMS: Record<GatewayAddressProblem, (host: string) => string> = {
  not_an_address: () =>
    'It has to be a plain http:// or https:// address without a user name, query or fragment.',
  blocked_address: () => 'Link-local, unspecified and cloud metadata addresses are blocked.',
  host_not_listed: (host) =>
    `The server does not allow ${host}. Add it to PANOPTES_LITELLM_ALLOWED_HOSTS ${SERVICES}.`,
  private_network: (host) =>
    `Calls to ${host} go to a private network, which needs PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK=true ${SERVICES}.`,
  plain_http: (host) =>
    `Use https:// for ${host}. Plain HTTP is only for loopback and private hosts.`,
  plain_http_private: (host) =>
    `Plain HTTP to ${host} needs PANOPTES_LITELLM_ALLOW_INSECURE_PRIVATE_HTTP=true ${SERVICES}.`,
};

const hostOf = (address: string) =>
  new URL(address).hostname.replace(/\.$/, '').replace(/^\[|\]$/g, '');

/** Why the server would refuse this address, or null when its settings allow it. */
function refusedHost(address: string, { environment }: GatewayRow): string | null {
  if (environment === null) return null;
  const host = hostOf(address);
  const problem = gatewayAddressProblem(
    { host, kind: gatewayHostKind(host), https: address.startsWith('https:') },
    {
      allowedHosts: environment.allowed_hosts,
      allowPrivateHost: environment.allow_private_network,
      allowInsecurePrivateHttp: environment.allow_insecure_private_http,
      allowRemoteHttps: environment.allow_remote_https,
    }
  );
  return problem === null ? null : ADDRESS_PROBLEMS[problem](host);
}

/** Why the address in the server's environment is not used, or null when it is unset or usable. */
function environmentRefusal({ environment }: GatewayRow): string | null {
  const problem = environment?.endpoint_problem ?? null;
  return problem === null
    ? null
    : `PANOPTES_LITELLM_BASE_URL is set on the server but not used. ${ADDRESS_PROBLEMS[problem]('its host')}`;
}

/** Whether a key from a file or a broker may go to an address, which is the server's rule too. */
function externalKeyMayReach(address: string, row: GatewayRow): boolean {
  const host = hostOf(address);
  return (
    address === environmentEndpoint(row) ||
    gatewayHostKind(host) === 'loopback' ||
    (row.environment?.allowed_hosts.includes(host) ?? true)
  );
}

export type GatewaySave =
  { readonly ok: true; readonly input: object } | { readonly ok: false; readonly error: string };

/**
 * The save request for a draft: a typed key, the settings that changed and the address the page
 * shows. The server refuses a key or an attestation when calls go to another address by now.
 */
export function gatewaySaveInput(
  draft: GatewayDraft,
  apiKey: string,
  row: GatewayRow | undefined
): GatewaySave {
  if (row === undefined) return { ok: false, error: 'Refresh the page before saving.' };
  const typed = draft.endpoint.trim();
  const checked = typed === '' ? null : validateLiteLlmEndpoint(typed);
  if (checked && !checked.ok) return { ok: false, error: checked.error };
  const address = checked?.url ?? environmentEndpoint(row);
  if (address === null) {
    return {
      ok: false,
      error:
        environmentRefusal(row) ??
        'Enter a LiteLLM gateway URL such as https://gateway.example.com.',
    };
  }
  const refused = refusedHost(address, row);
  if (refused !== null) return { ok: false, error: refused };
  const bound = row.bound_endpoint_url?.text ?? null;
  if (row.key_masked !== null && apiKey === '' && bound !== null && bound !== address) {
    return {
      ok: false,
      error: `The saved key belongs to ${bound}. Enter the key for ${address}, or remove the saved key first.`,
    };
  }
  if (row.key_masked === null && apiKey === '' && !externalKeyMayReach(address, row)) {
    return {
      ok: false,
      error: `Enter the key for ${address}, or add ${hostOf(address)} to PANOPTES_LITELLM_ALLOWED_HOSTS so that a mounted or brokered key may go there.`,
    };
  }
  const model = draft.model.trim() === '' ? null : normalizeGatewayModelId(draft.model);
  if (draft.model.trim() !== '' && model === null) {
    return {
      ok: false,
      error:
        'Enter one exact model name from the gateway. Wildcards such as anthropic/* are not models.',
    };
  }

  const saved = gatewayDraftOf(row);
  const endpoint = checked?.url ?? null;
  const metadata = {
    ...(draft.wire !== saved.wire ? { wire_protocol: draft.wire || null } : {}),
    ...(draft.effort !== saved.effort ? { reasoning_effort: draft.effort || null } : {}),
  };
  return {
    ok: true,
    input: {
      provider: 'litellm',
      expected_endpoint_url: address,
      ...(draft.attested !== row.zdr_enforced || bound !== address
        ? { zdr_enforced: draft.attested }
        : {}),
      ...(apiKey !== '' ? { api_key: apiKey } : {}),
      ...(endpoint !== (row.endpoint_url?.text ?? null) ? { endpoint_url: endpoint } : {}),
      ...((model ?? '') !== saved.model ? { default_model: model } : {}),
      ...(Object.keys(metadata).length > 0 ? { metadata } : {}),
    },
  };
}

const DETAILS: Record<ModelKeyDetail, string> = {
  key_file_unreadable: 'The key file is missing, unreadable or not one key.',
  address_not_allowed:
    'The gateway host is not in PANOPTES_LITELLM_ALLOWED_HOSTS, so the mounted key is not sent there.',
  address_private: `The gateway name resolves to a private address, which needs PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK=true ${SERVICES}.`,
  address_unresolved: 'The gateway host name could not be looked up.',
  saved_key_elsewhere:
    'The saved key belongs to another gateway address and is not sent to this one. Enter the key for this address, or remove the saved key.',
  broker_settings_invalid: 'The PANOPTES_LITELLM_OIDC_ settings are incomplete or not allowed.',
  broker_identity_unavailable: 'The worker has no identity token for the broker.',
  broker_refused: 'The broker refused the exchange. The worker tries again.',
  broker_unreachable: 'The broker could not be reached.',
  broker_bad_answer: 'The broker answered without a usable key.',
  broker_expiry_unusable:
    'The broker named an expiry that has passed or is not a time, so each call asks for a new key.',
  broker_waiting:
    'The gateway refused the key again. The worker waits before it asks for another one. Check that no other process uses the same identity.',
};

export interface GatewayNotice {
  readonly tone: 'go' | 'warn' | 'stop' | 'neutral';
  readonly text: string;
}

/** Everything that keeps calls from this gateway, and what the worker last said about its key. */
export function gatewayNotices(row: GatewayRow): readonly GatewayNotice[] {
  const notices: GatewayNotice[] = [];
  const bound = row.bound_endpoint_url?.text ?? null;
  const address = row.endpoint_url?.text ?? environmentEndpoint(row);
  const refused = address === null ? environmentRefusal(row) : refusedHost(address, row);
  if (refused !== null) {
    notices.push({ tone: 'stop', text: `Calls are blocked. ${refused}` });
  } else if (address === null) {
    notices.push({ tone: 'warn', text: 'No gateway address is set here or on the server.' });
  } else if (!row.zdr_enforced) {
    notices.push({
      tone: 'warn',
      text:
        bound !== null && bound !== address
          ? `Calls are blocked. These settings were saved for ${bound}, and calls now go to ${address}. Attest zero data retention for the new address${row.key_masked === null ? '' : ' and enter its key'}.`
          : `Calls are blocked until an administrator attests zero data retention for ${address}.`,
    });
  }
  if (row.default_model === null && row.environment?.default_model_invalid === true) {
    notices.push({
      tone: 'stop',
      text: 'PANOPTES_LITELLM_MODEL on the server is not one exact model name, so every call is refused. Correct it, or enter a default model here.',
    });
  } else if (address !== null && row.default_model === null) {
    notices.push({
      tone: 'neutral',
      text: 'No default model is set, so each profile asks the gateway for the first model on its own list. Set one if the gateway uses its own names.',
    });
  }
  if (row.check_requested_at !== null) {
    notices.push({ tone: 'neutral', text: 'The worker was asked to check the gateway.' });
  }
  if (row.last_check !== null && row.last_check !== 'ok') {
    notices.push({ tone: 'stop', text: `Last worker check: ${label(row.last_check)}.` });
  }
  if (row.last_check_detail !== null) {
    notices.push({
      tone: row.last_check === 'ok' ? 'warn' : 'stop',
      text: DETAILS[row.last_check_detail],
    });
  }
  return notices;
}

export type GatewayModels = z.output<typeof modelsProviderModelsListSchema>;

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export function discoverySummary(found: GatewayModels, readAt: string): string {
  return [
    `${count(found.models.length, 'model', 'models')} found${found.truncated ? ' (the gateway lists more)' : ''}.`,
    ...(found.skipped > 0
      ? [`${count(found.skipped, 'name', 'names')} left out (wildcard or unsupported characters).`]
      : []),
    ...(found.checked_by === 'worker' ? [`Read by the worker at ${readAt}.`] : []),
  ].join(' ');
}

export interface GatewayOutcome {
  readonly result: 'passed' | 'waiting' | 'failed';
  readonly message: string;
}

const LATER = 'Choose Discover models again in about a minute.';

/** What came of a request for the model list, or null when the list itself says it. */
export function discoveryOutcome(found: GatewayModels): GatewayOutcome | null {
  if (found.ok) return null;
  const why = label(found.error ?? 'unavailable');
  if (found.ask_worker) {
    return {
      result: 'waiting',
      message:
        found.error === 'key_missing'
          ? `Only the worker has the gateway key. It was asked for the model list. ${LATER}`
          : `The API service can not read the list (${why}). The worker was asked for it. ${LATER}`,
    };
  }
  const detail =
    found.detail === null ? 'The saved address and key were used.' : DETAILS[found.detail];
  return { result: 'failed', message: `Model discovery failed: ${why}. ${detail}` };
}

/** What a gateway test found out here. The real check is the worker's, on its next pass. */
export function gatewayTestOutcome(
  tested: Pick<z.output<typeof modelsProviderTestResultSchema>, 'ready' | 'check' | 'detail'>
): GatewayOutcome {
  if (!tested.ready && tested.check !== 'not_tested') {
    const detail = tested.detail === null ? '' : ` ${DETAILS[tested.detail]}`;
    return {
      result: 'failed',
      message: `The gateway is not ready: ${label(tested.check)}.${detail}`,
    };
  }
  return {
    result: 'waiting',
    message: `${tested.ready ? 'The key can be read here.' : 'Only the worker has the gateway key.'} The worker checks the gateway within about a minute. Refresh the page to see the result.`,
  };
}
