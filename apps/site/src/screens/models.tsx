// Models & budget settings (models.settings_get/settings_set, models.status_get,
// models.provider_select, models.key_set/key_clear, models.usage_summary/usage_list,
// investigator.status).
// Supports all 7 LLM providers (OpenRouter, Anthropic, OpenAI, Google Gemini, Ollama local,
// llama.cpp local, LiteLLM AI gateway), AES-256-GCM encrypted key vault (.ph-no-capture), custom
// local/gateway endpoints, ZDR attestation, $100/month hard cap, per-profile routing, hold
// releases, and spend ledger.
import {
  ArrowClockwise,
  Check,
  Key,
  PlugsConnected,
  ShieldWarning,
  Trash,
} from '@phosphor-icons/react';
import {
  MODEL_KEY_SOURCES,
  MODEL_PROVIDERS,
  type ModelProviderName,
  defaultProviderZdrEnforced,
} from '@panoptes/core';
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf, pageOf } from '../api.js';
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
  Pager,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  useApp,
} from '../ui.js';
import { useAction } from './workflow-ui.js';
import {
  KpiStrip,
  StatusPill,
  type Tone,
  formatCapMicros,
  formatMicros,
  kpi,
} from './parity-ui.js';
import {
  blockerDisplay,
  blockerSchema,
  failureBreakdownItemSchema,
  failureCategoryLabel,
  failureStageLabel,
  failureStageTone,
  modelCallOutcomeLabel,
} from './investigation-diagnostics.js';
import {
  LLM_PROVIDER_META,
  PARITY_V2_CAPABILITIES,
  isCapabilityNotWired,
  modelsProviderKeyClearResultSchema,
  modelsProviderKeySetResultSchema,
  modelsProviderModelsListSchema,
  modelsProviderSelectResultSchema,
  modelsProviderTestResultSchema,
  modelsProvidersListSchema,
  validateLlamaCppEndpoint,
  validateOllamaEndpoint,
} from './parity-v2-api.js';
import { GatewayActions, GatewayFields, OutcomeLine } from './gateway-fields.js';
import {
  EMPTY_GATEWAY_DRAFT,
  type GatewayDraft,
  type GatewayModels,
  discoveryOutcome,
  gatewayDraftOf,
  gatewayRevision,
  gatewaySaveInput,
  gatewayTestOutcome,
} from './gateway-form.js';
import { ModelScorecardCard } from './model-scorecard-card.js';
import { refreshSpendMeter } from './spend-meter.js';
import './parity.css';
import './parity-v2.css';

const PROFILES = ['triage', 'search', 'unit_rank', 'investigation', 'audit_review'] as const;
type ProfileName = (typeof PROFILES)[number];

const profileSchema = z.object({
  router: z.enum(['auto', 'pinned']),
  models: z.array(z.string()),
  cost_tier: z.enum(['low', 'medium', 'high']),
  input_price_micros: z.int(),
  output_price_micros: z.int(),
  call_cap_micros: z.int(),
});
type ProfileConfig = z.infer<typeof profileSchema>;

const providerStatusEntrySchema = z.object({
  key_present: z.boolean().optional(),
  key_source: z.enum(MODEL_KEY_SOURCES).optional(),
  key_masked: z.string().nullable().optional(),
  key_updated_at: z.string().nullable().optional(),
  endpoint_url: z.string().nullable().optional(),
  zdr_enforced: z.boolean().optional(),
  default_model: z.string().nullable().optional(),
});

const settingsSchema = z.object({
  revision: z.int(),
  enabled: z.boolean(),
  monthly_cap_micros: z.int(),
  daily_cap_micros: z.int(),
  active_provider: z.enum(MODEL_PROVIDERS).optional().default('openrouter'),
  profiles: z.object({
    triage: profileSchema,
    search: profileSchema,
    unit_rank: profileSchema,
    investigation: profileSchema,
    audit_review: profileSchema,
  }),
  overridden: z.array(z.enum(PROFILES)),
  changed_by: z.string().nullable(),
  changed_at: z.string().nullable(),
});

const statusSchema = z.object({
  as_of: z.string(),
  enabled: z.boolean(),
  active_provider: z.enum(MODEL_PROVIDERS).optional().default('openrouter'),
  key_present: z.boolean(),
  key_source: z.enum(MODEL_KEY_SOURCES),
  key_masked: z.string().nullable(),
  key_updated_at: z.string().nullable(),
  ui_key_available: z.boolean(),
  key_seen_at: z.string().nullable(),
  key_check: z.string().nullable(),
  key_checked_at: z.string().nullable(),
  key_limit_micros: z.int().nullable(),
  key_limit_reset: z.string().nullable().optional(),
  key_usage_month_micros: z.int().nullable(),
  key_usage_day_micros: z.int().nullable().optional(),
  provider_over_cap: z.boolean(),
  held: z.array(z.enum(PROFILES)),
  providers: z.record(z.string(), providerStatusEntrySchema).optional(),
});

const keySetSchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  key_source: z.enum(MODEL_KEY_SOURCES),
  key_present: z.boolean(),
  key_masked: z.string().nullable().optional().default('configured'),
  key_fingerprint: z.string().optional(),
  key_updated_at: z.string().optional(),
});

const keyClearSchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  cleared: z.boolean(),
  key_source: z.enum(MODEL_KEY_SOURCES),
  key_present: z.boolean(),
});

const usageSummarySchema = z.object({
  as_of: z.string(),
  enabled: z.boolean(),
  day: z.object({
    since: z.string(),
    spent_micros: z.int(),
    open_micros: z.int(),
    cap_micros: z.int(),
    remaining_micros: z.int(),
  }),
  month: z.object({
    since: z.string(),
    spent_micros: z.int(),
    open_micros: z.int(),
    cap_micros: z.int(),
    remaining_micros: z.int(),
  }),
  by_profile: z.array(
    z.object({
      profile: z.enum(PROFILES),
      calls: z.int(),
      settled: z.int(),
      open: z.int(),
      failed: z.int(),
      refused: z.int(),
      spent_micros: z.int(),
      tokens_in: z.int(),
      tokens_out: z.int(),
    })
  ),
  held: z.array(z.enum(PROFILES)),
});

const usageCallSchema = z.object({
  id: z.guid(),
  provider: z.enum(MODEL_PROVIDERS).optional().default('openrouter'),
  profile: z.enum(PROFILES),
  purpose: z.string(),
  router: z.enum(['auto', 'pinned']),
  model_used: z.string().nullable(),
  state: z.string(),
  reserved_micros: z.int(),
  cost_micros: z.int().nullable(),
  tokens_in: z.int().nullable(),
  tokens_out: z.int().nullable(),
  error_class: z.string().nullable(),
  reserved_at: z.string(),
  finished_at: z.string().nullable(),
});

const investigatorStatusSchema = z.object({
  as_of: z.string(),
  enabled: z.boolean(),
  key_present: z.boolean(),
  profile_held: z.boolean(),
  provider_over_cap: z.boolean(),
  ready: z.boolean(),
  unavailable_reason: blockerSchema.default(null),
  blocker: blockerSchema.default(null),
  failure_breakdown: z.array(failureBreakdownItemSchema).default([]),
  router: z.enum(['auto', 'pinned']),
  models: z.array(z.string()),
  queued: z.int(),
  ready_queued: z.int().nonnegative().optional(),
  delayed_retries: z.int().nonnegative().default(0),
  manual_retry_required: z.int(),
  running_server_runs: z.int(),
  active_server_runs: z.int().nonnegative().optional(),
  drafts_awaiting_review: z.int(),
});

const HARD_KEY_CHECK_ERRORS = new Set([
  'unauthorized',
  'forbidden',
  'malformed',
  'invalid_setting',
  'key_missing',
]);

/** Maps provider key presence and check result to an honest status tone. */
export function keyCheckTone(
  status: { key_present: boolean; key_check: string | null } | null | undefined
): Tone {
  if (!status || !status.key_present) return 'warn';
  if (status.key_check === 'ok') return 'go';
  if (status.key_check === null) return 'neutral';
  if (HARD_KEY_CHECK_ERRORS.has(status.key_check)) return 'stop';
  return 'warn';
}

/** Validates a provider API key or optional Ollama bearer token before submission. */
export function validateProviderKey(
  provider: ModelProviderName,
  rawKey: string
): { ok: true; key: string } | { ok: false; error: string } {
  const meta = LLM_PROVIDER_META[provider];
  const candidate = rawKey.trim();
  if (!meta.requiresKey && candidate.length === 0) {
    return { ok: true, key: 'local-no-auth' };
  }
  if (!meta.keyPattern.test(candidate)) {
    return { ok: false, error: meta.keyHint };
  }
  return { ok: true, key: candidate };
}

/** Validates monthly and daily caps in USD; $0 is permitted when server AI is turned off. */
export function validateModelCaps(
  enabled: boolean,
  monthlyText: string,
  dailyText: string
): { ok: true; monthlyMicros: number; dailyMicros: number } | { ok: false; error: string } {
  const mNum = Number(monthlyText);
  const dNum = Number(dailyText);
  if (enabled) {
    if (!Number.isFinite(mNum) || mNum <= 0 || mNum > 100) {
      return { ok: false, error: 'Monthly cap must be between $0.01 and $100.00.' };
    }
    if (!Number.isFinite(dNum) || dNum <= 0 || dNum > mNum) {
      return {
        ok: false,
        error: 'Daily cap must be greater than $0 and no higher than the monthly cap.',
      };
    }
  } else {
    if (!Number.isFinite(mNum) || mNum < 0 || mNum > 100) {
      return { ok: false, error: 'Monthly cap must be between $0.00 and $100.00.' };
    }
    if (!Number.isFinite(dNum) || dNum < 0 || dNum > mNum) {
      return {
        ok: false,
        error: 'Daily cap must be at least $0.00 and no higher than the monthly cap.',
      };
    }
  }
  return {
    ok: true,
    monthlyMicros: Math.round(mNum * 1_000_000),
    dailyMicros: Math.round(dNum * 1_000_000),
  };
}

function profileEquals(a: ProfileConfig, b: ProfileConfig): boolean {
  return (
    a.router === b.router &&
    a.cost_tier === b.cost_tier &&
    a.input_price_micros === b.input_price_micros &&
    a.output_price_micros === b.output_price_micros &&
    a.call_cap_micros === b.call_cap_micros &&
    a.models.length === b.models.length &&
    a.models.every((m, idx) => m === b.models[idx])
  );
}

/**
 * Returns a minimal `profiles` override map for `models.settings_set`, or `undefined` when no
 * profile changed so unmodified default profiles are never frozen as permanent overrides.
 */
export function buildProfileOverrides(
  saved: Record<ProfileName, ProfileConfig>,
  draft: Record<ProfileName, ProfileConfig>,
  existingOverrides: readonly ProfileName[]
): Partial<Record<ProfileName, ProfileConfig>> | undefined {
  const changed = PROFILES.filter((name) => !profileEquals(saved[name], draft[name]));
  if (changed.length === 0) return undefined;
  const keep = new Set<ProfileName>([...existingOverrides, ...changed]);
  const out: Partial<Record<ProfileName, ProfileConfig>> = {};
  for (const name of PROFILES) {
    if (keep.has(name)) out[name] = draft[name];
  }
  return out;
}

const PROFILE_DESC: Record<ProfileName, string> = {
  triage: 'Redacted metadata triage (defaults to Auto)',
  search: 'Plain-language query planning (defaults to Auto)',
  unit_rank: 'Audit unit prioritization over metadata',
  investigation: 'Server-side case draft generation (defaults to Pinned ZDR)',
  audit_review: 'Deep code audit review & verify (defaults to Pinned ZDR)',
};

export function ModelsScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const [selectedProvider, setSelectedProvider] = useState<ModelProviderName>('openrouter');
  const [ledgerProfile, setLedgerProfile] = useState('');
  const [ledgerState, setLedgerState] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const [scorecardRefresh, setScorecardRefresh] = useState(0);

  // Draft form state synced from loaded settings
  const [draftEnabled, setDraftEnabled] = useState(false);
  const [draftMonthly, setDraftMonthly] = useState('100');
  const [draftDaily, setDraftDaily] = useState('10');
  const [draftProfiles, setDraftProfiles] = useState<Record<ProfileName, ProfileConfig> | null>(
    null
  );
  const [validationError, setValidationError] = useState('');
  const [draftKey, setDraftKey] = useState('');
  const [draftEndpoint, setDraftEndpoint] = useState('http://127.0.0.1:11434');
  const [draftZdr, setDraftZdr] = useState(true);
  const [gatewayDraft, setGatewayDraft] = useState<GatewayDraft>(EMPTY_GATEWAY_DRAFT);
  const [discovered, setDiscovered] = useState<GatewayModels | null>(null);
  const [keyValidationError, setKeyValidationError] = useState('');
  const [removeKeyOpen, setRemoveKeyOpen] = useState(false);
  const [testOutcome, setTestOutcome] = useState<{
    provider: ModelProviderName;
    result: 'passed' | 'failed' | 'waiting';
    message: string;
  } | null>(null);
  const hydratedProviderRef = useRef(false);
  const savedGatewayRef = useRef('');
  const discoveryRequest = useRef<AbortController | null>(null);

  const keyInputId = useId();
  const endpointInputId = useId();
  const monthlyId = useId();
  const dailyId = useId();
  const filterProfId = useId();
  const filterStateId = useId();
  const keyAction = useAction();
  const testKeyAction = useAction();
  const discoverModelsAction = useAction();
  const removeKeyAction = useAction();
  const providerSwitchAction = useAction();
  const saveAction = useAction();

  const bundle = useLoad(async () => {
    const [settings, status, usage, invStatus, providersProbe] = await Promise.all([
      api.call('models.settings_get', {}, settingsSchema),
      api.call('models.status_get', {}, statusSchema),
      api.call('models.usage_summary', {}, usageSummarySchema),
      api.call('investigator.status', {}, investigatorStatusSchema),
      api
        .call(PARITY_V2_CAPABILITIES.modelsProvidersList, {}, modelsProvidersListSchema)
        .then((data) => ({ data, error: null as string | null }))
        .catch((err) => ({ data: null, error: errorCodeOf(err) })),
    ]);
    return {
      settings,
      status,
      usage,
      invStatus,
      providersList: providersProbe.data,
      providersListError: providersProbe.error,
    };
  }, account.id);

  useEffect(() => {
    const s = bundle.data?.settings;
    if (!s) return;
    setDraftEnabled(s.enabled);
    setDraftMonthly((s.monthly_cap_micros / 1_000_000).toFixed(2).replace(/\.00$/, ''));
    setDraftDaily((s.daily_cap_micros / 1_000_000).toFixed(2).replace(/\.00$/, ''));
    setDraftProfiles({ ...s.profiles });
    setValidationError('');
  }, [bundle.data?.settings]);

  useEffect(() => {
    const loaded = bundle.data;
    if (!loaded) return;
    const loadedActive: ModelProviderName =
      loaded.providersList?.active_provider ??
      loaded.settings.active_provider ??
      loaded.status.active_provider ??
      'openrouter';
    const targetProvider = hydratedProviderRef.current ? selectedProvider : loadedActive;
    if (!hydratedProviderRef.current) {
      hydratedProviderRef.current = true;
      setSelectedProvider(loadedActive);
    }
    const row = loaded.providersList?.providers.find((entry) => entry.provider === targetProvider);
    const entry = loaded.status.providers?.[targetProvider];
    const endpoint = row?.endpoint_url?.text ?? entry?.endpoint_url ?? null;
    if (endpoint) setDraftEndpoint(endpoint);
    else if (LLM_PROVIDER_META[targetProvider].defaultEndpoint) {
      setDraftEndpoint(LLM_PROVIDER_META[targetProvider].defaultEndpoint);
    } else {
      setDraftEndpoint('');
    }
    setDraftZdr(
      row?.zdr_enforced ?? entry?.zdr_enforced ?? defaultProviderZdrEnforced(targetProvider)
    );
    // A refresh after a check must not throw away what the administrator is typing.
    const saved = gatewayRevision(row);
    if (targetProvider === 'litellm' && saved !== savedGatewayRef.current) {
      savedGatewayRef.current = saved;
      setGatewayDraft(gatewayDraftOf(row));
    }
  }, [bundle.data, selectedProvider]);

  const cursor = cursors.at(-1);
  const ledgerQuery = {
    ...(ledgerProfile ? { profile: ledgerProfile } : {}),
    ...(ledgerState ? { state: ledgerState } : {}),
    ...(cursor ? { cursor } : {}),
    limit: 20,
  };
  const ledger = useLoad(
    () => api.call('models.usage_list', ledgerQuery, pageOf(usageCallSchema)),
    JSON.stringify(ledgerQuery)
  );

  const settings = bundle.data?.settings ?? null;
  const status = bundle.data?.status ?? null;
  const usage = bundle.data?.usage ?? null;
  const invStatus = bundle.data?.invStatus ?? null;
  const providersList = bundle.data?.providersList ?? null;
  const providersListError = bundle.data?.providersListError ?? null;
  const providersListLoadFailed =
    providersListError !== null && !isCapabilityNotWired(providersListError);
  const providerRows = new Map(
    (providersList?.providers ?? []).map((entry) => [entry.provider, entry] as const)
  );

  const activeProvider: ModelProviderName =
    providersList?.active_provider ??
    settings?.active_provider ??
    status?.active_provider ??
    'openrouter';
  const providerMeta = LLM_PROVIDER_META[selectedProvider];
  const liveProviderRow = providerRows.get(selectedProvider);
  const providerEntry = status?.providers?.[selectedProvider];
  const isLegacyOpenRouter =
    selectedProvider === 'openrouter' &&
    liveProviderRow === undefined &&
    providerEntry === undefined;
  const selectedKeySource =
    liveProviderRow?.key_source ??
    (isLegacyOpenRouter ? (status?.key_source ?? 'none') : (providerEntry?.key_source ?? 'none'));
  const selectedKeyMasked =
    liveProviderRow !== undefined
      ? liveProviderRow.key_masked
      : isLegacyOpenRouter
        ? (status?.key_masked ?? null)
        : (providerEntry?.key_masked ?? null);
  const selectedKeyPresent =
    liveProviderRow?.key_present ??
    (isLegacyOpenRouter ? (status?.key_present ?? false) : (providerEntry?.key_present ?? false));
  const selectedKeyUpdatedAt =
    liveProviderRow !== undefined
      ? liveProviderRow.key_updated_at
      : isLegacyOpenRouter
        ? (status?.key_updated_at ?? null)
        : (providerEntry?.key_updated_at ?? null);
  const usingSecretFile = selectedKeySource === 'secret_file';
  const isGateway = selectedProvider === 'litellm';
  const gatewayEdited =
    isGateway &&
    (gatewayDraft.endpoint !== (liveProviderRow?.endpoint_url?.text ?? '') ||
      draftKey.trim() !== '');
  const savedAddress =
    liveProviderRow?.endpoint_url?.text ?? liveProviderRow?.environment?.endpoint_url?.text;
  useEffect(() => {
    setDiscovered(null);
    return () => discoveryRequest.current?.abort();
  }, [savedAddress, selectedKeyUpdatedAt, selectedKeySource, selectedProvider]);
  // The worker checks a gateway on request, also while another provider is active.
  const shownCheck = isGateway
    ? (liveProviderRow?.last_check ?? null)
    : selectedProvider === activeProvider
      ? (status?.key_check ?? null)
      : null;
  const shownCheckedAt = isGateway
    ? (liveProviderRow?.last_checked_at ?? null)
    : selectedProvider === activeProvider
      ? (status?.key_checked_at ?? null)
      : null;
  const keepsWorkingWithoutStoredKey = usingSecretFile || selectedKeySource === 'oidc_broker';

  // spent_micros already includes in-flight open_micros reservations.
  const monthUsed = usage ? usage.month.spent_micros : 0;
  const monthCap = usage ? usage.month.cap_micros : 100_000_000;
  const monthPct = monthCap > 0 ? Math.min(100, Math.round((monthUsed / monthCap) * 100)) : 0;
  const dayUsed = usage ? usage.day.spent_micros : 0;
  const bundleRead = bundle.data !== null;
  const investigator = blockerDisplay(invStatus?.blocker ?? invStatus?.unavailable_reason ?? null);
  const providerKeyTone = keyCheckTone(status);
  const selectedProviderTone: Tone =
    selectedProvider === activeProvider
      ? providerKeyTone === 'stop'
        ? 'stop'
        : selectedKeyPresent || !providerMeta.requiresKey
          ? 'go'
          : 'warn'
      : selectedKeyPresent || !providerMeta.requiresKey
        ? 'go'
        : 'warn';

  function forgetGatewayResults(): void {
    discoveryRequest.current?.abort();
    setTestOutcome(null);
    setDiscovered(null);
    testKeyAction.reset();
    discoverModelsAction.reset();
  }

  function selectProviderTab(next: ModelProviderName): void {
    setSelectedProvider(next);
    setDraftKey('');
    setKeyValidationError('');
    keyAction.reset();
    forgetGatewayResults();
    const row = providerRows.get(next);
    const entry = status?.providers?.[next];
    const endpoint = row?.endpoint_url?.text ?? entry?.endpoint_url ?? null;
    if (endpoint) setDraftEndpoint(endpoint);
    else if (LLM_PROVIDER_META[next].defaultEndpoint) {
      setDraftEndpoint(LLM_PROVIDER_META[next].defaultEndpoint);
    } else {
      setDraftEndpoint('');
    }
    setDraftZdr(row?.zdr_enforced ?? entry?.zdr_enforced ?? defaultProviderZdrEnforced(next));
    if (next === 'litellm') setGatewayDraft(gatewayDraftOf(row));
  }

  function discoverGatewayModels(): void {
    keyAction.reset();
    setKeyValidationError('');
    setTestOutcome(null);
    setDiscovered(null);
    discoverModelsAction.run(async () => {
      const request = new AbortController();
      discoveryRequest.current = request;
      const { signal } = request;
      try {
        const found = await api.call(
          'models.provider_models_list',
          { provider: 'litellm' },
          modelsProviderModelsListSchema,
          signal
        );
        if (signal.aborted) return;
        const outcome = discoveryOutcome(found);
        if (outcome === null) {
          setDiscovered(found);
          return;
        }
        if (found.ask_worker) {
          await api.call(
            PARITY_V2_CAPABILITIES.modelsProviderTest,
            { provider: 'litellm' },
            modelsProviderTestResultSchema,
            signal
          );
          if (signal.aborted) return;
          bundle.reload();
        }
        setTestOutcome({ provider: 'litellm', ...outcome });
      } catch (error) {
        if (!signal.aborted) throw error;
      } finally {
        if (discoveryRequest.current === request) discoveryRequest.current = null;
      }
    });
  }

  function testProviderConnection(): void {
    setKeyValidationError('');
    setTestOutcome(null);
    if (providersList === null) {
      setKeyValidationError(
        `Multi-provider verification is unavailable for ${providerMeta.name}. Refresh the page and try again.`
      );
      return;
    }
    testKeyAction.run(async () => {
      const res = await api.call(
        PARITY_V2_CAPABILITIES.modelsProviderTest,
        { provider: selectedProvider },
        modelsProviderTestResultSchema
      );
      const outcome = isGateway
        ? gatewayTestOutcome(res)
        : {
            result: res.ready ? ('passed' as const) : ('failed' as const),
            message: res.ready
              ? `${providerMeta.name} check passed (${label(res.key_source)}, ZDR ${res.zdr_enforced ? 'enforced' : 'off'}).`
              : `${providerMeta.name} check returned ${label(res.check)}.`,
          };
      setTestOutcome({ provider: selectedProvider, ...outcome });
      bundle.reload();
      return outcome.message;
    });
  }

  function switchActiveProvider(provider: ModelProviderName): void {
    const revision = providersList?.revision ?? settings?.revision;
    if (revision === undefined) return;
    providerSwitchAction.run(async () => {
      await api.call(
        PARITY_V2_CAPABILITIES.modelsProviderSelect,
        { revision, provider },
        modelsProviderSelectResultSchema
      );
      bundle.reload();
      refreshSpendMeter();
      return `Active LLM provider switched to ${LLM_PROVIDER_META[provider].name}.`;
    });
  }

  function saveGateway(): void {
    keyAction.reset();
    if (draftKey.trim() !== '') {
      const typed = validateProviderKey('litellm', draftKey);
      if (!typed.ok) {
        setKeyValidationError(typed.error);
        return;
      }
    }
    const save = gatewaySaveInput(gatewayDraft, draftKey.trim(), liveProviderRow);
    if (!save.ok) {
      setKeyValidationError(save.error);
      return;
    }
    keyAction.run(async () => {
      const saved = await api.call(
        PARITY_V2_CAPABILITIES.modelsProviderKeySet,
        save.input,
        modelsProviderKeySetResultSchema
      );
      setDraftKey('');
      setTestOutcome(null);
      bundle.reload();
      refreshSpendMeter();
      return saved.key_present
        ? 'Gateway settings saved.'
        : 'Gateway settings saved. No key is known yet: the worker reports a mounted or brokered key when it finds one.';
    });
  }

  function saveKey(event: FormEvent): void {
    event.preventDefault();
    setKeyValidationError('');
    if (isGateway) {
      saveGateway();
      return;
    }
    const keyResult = validateProviderKey(selectedProvider, draftKey);
    if (!keyResult.ok) {
      setKeyValidationError(keyResult.error);
      return;
    }
    let endpointUrl: string | undefined;
    if (providerMeta.supportsCustomEndpoint) {
      const endpointResult =
        selectedProvider === 'llamacpp'
          ? validateLlamaCppEndpoint(draftEndpoint)
          : validateOllamaEndpoint(draftEndpoint);
      if (!endpointResult.ok) {
        setKeyValidationError(endpointResult.error);
        return;
      }
      endpointUrl = endpointResult.url;
    }
    const rotating = selectedKeyMasked !== null && selectedKeyMasked !== undefined;
    if (providersList === null && selectedProvider !== 'openrouter') {
      setKeyValidationError(
        `Could not load multi-provider configuration for ${providerMeta.name}. Refresh the page before saving credentials.`
      );
      return;
    }
    keyAction.run(async () => {
      const saved =
        providersList !== null
          ? await api.call(
              PARITY_V2_CAPABILITIES.modelsProviderKeySet,
              {
                provider: selectedProvider,
                ...(!providerMeta.requiresKey && draftKey.trim().length === 0
                  ? {}
                  : { api_key: keyResult.key }),
                zdr_enforced: draftZdr,
                ...(endpointUrl !== undefined ? { endpoint_url: endpointUrl } : {}),
              },
              modelsProviderKeySetResultSchema
            )
          : await api.call('models.key_set', { api_key: keyResult.key }, keySetSchema);
      setDraftKey('');
      setTestOutcome(null);
      bundle.reload();
      refreshSpendMeter();
      const masked = saved.key_masked ?? 'configured';
      if (saved.key_source === 'secret_file') {
        return `Fallback ${providerMeta.name} API key saved (${masked}). Mounted secret file takes precedence.`;
      }
      return rotating
        ? `${providerMeta.name} API key rotated (${masked}).`
        : `${providerMeta.name} API key saved (${masked}).`;
    });
  }

  function closeRemoveDialog(): void {
    if (removeKeyAction.busy) return;
    removeKeyAction.reset();
    setRemoveKeyOpen(false);
  }

  function confirmRemoveKey(): void {
    setKeyValidationError('');
    if (providersList === null && selectedProvider !== 'openrouter') {
      setKeyValidationError(
        `Could not load multi-provider configuration for ${providerMeta.name}. Refresh the page before removing credentials.`
      );
      setRemoveKeyOpen(false);
      return;
    }
    removeKeyAction.run(async () => {
      const cleared =
        providersList !== null
          ? await api.call(
              PARITY_V2_CAPABILITIES.modelsProviderKeyClear,
              { provider: selectedProvider },
              modelsProviderKeyClearResultSchema
            )
          : await api.call('models.key_clear', {}, keyClearSchema);
      if (isGateway) forgetGatewayResults();
      setDraftKey('');
      setRemoveKeyOpen(false);
      bundle.reload();
      refreshSpendMeter();
      keyAction.announce(
        cleared.key_present
          ? `UI ${providerMeta.name} API key removed. ${cleared.key_source === 'oidc_broker' ? 'The brokered key' : 'Mounted secret file'} remains active.`
          : `${providerMeta.name} API key removed.${isGateway ? ' The gateway settings were kept.' : ''}`
      );
    });
  }

  function saveSettings(event: FormEvent): void {
    event.preventDefault();
    if (!settings || !draftProfiles) return;
    setValidationError('');
    const caps = validateModelCaps(draftEnabled, draftMonthly, draftDaily);
    if (!caps.ok) {
      setValidationError(caps.error);
      return;
    }
    const profileOverrides = buildProfileOverrides(
      settings.profiles,
      draftProfiles,
      settings.overridden
    );
    saveAction.run(async () => {
      await api.call(
        'models.settings_set',
        {
          revision: settings.revision,
          enabled: draftEnabled,
          monthly_cap_micros: caps.monthlyMicros,
          daily_cap_micros: caps.dailyMicros,
          ...(profileOverrides !== undefined ? { profiles: profileOverrides } : {}),
        },
        settingsSchema
      );
      bundle.reload();
      refreshSpendMeter();
      return 'Model settings and budget caps saved.';
    });
  }

  function releaseHolds(profiles: ProfileName[]): void {
    if (!settings || profiles.length === 0) return;
    saveAction.run(async () => {
      await api.call(
        'models.settings_set',
        { revision: settings.revision, release_holds: profiles },
        settingsSchema
      );
      bundle.reload();
      refreshSpendMeter();
      return `Released hold on ${profiles.join(', ')}.`;
    });
  }

  function setProfileRouter(profile: ProfileName, router: 'auto' | 'pinned'): void {
    setDraftProfiles((prev) =>
      prev ? { ...prev, [profile]: { ...prev[profile], router } } : prev
    );
  }

  function setProfileCostTier(profile: ProfileName, cost_tier: 'low' | 'medium' | 'high'): void {
    setDraftProfiles((prev) =>
      prev ? { ...prev, [profile]: { ...prev[profile], cost_tier } } : prev
    );
  }

  return (
    <div className="parity-page">
      <ScreenHeader
        title="Models & budget"
        chips={
          <>
            <li>
              Active provider: {kpi(bundleRead, LLM_PROVIDER_META[activeProvider].name).value}
            </li>
            <li>Deterministic-first AI governance</li>
          </>
        }
      >
        <Button
          onClick={() => {
            bundle.reload();
            ledger.reload();
            setScorecardRefresh((n) => n + 1);
            refreshSpendMeter();
          }}
          busy={bundle.loading || ledger.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>

      {bundle.error ? (
        <ErrorNotice
          code={bundle.error}
          surface="page"
          capability="models.settings_get"
          analytics={analytics}
        />
      ) : null}

      <KpiStrip
        label="Model budget and provider status"
        items={[
          {
            term: 'Server AI',
            ...kpi(
              bundleRead,
              status?.enabled ? 'Enabled' : 'Off',
              status?.enabled ? 'go' : 'neutral'
            ),
          },
          {
            term: 'Active LLM',
            ...kpi(
              bundleRead,
              LLM_PROVIDER_META[activeProvider].name,
              status?.enabled ? 'go' : 'neutral'
            ),
          },
          {
            term: 'Month spend',
            ...kpi(
              bundleRead,
              `${formatMicros(monthUsed)} / ${formatCapMicros(monthCap)}`,
              status?.provider_over_cap || monthPct >= 90 ? 'stop' : monthPct >= 70 ? 'warn' : 'go'
            ),
          },
          {
            term: 'Day spend',
            ...kpi(
              bundleRead,
              `${formatMicros(dayUsed)} / ${formatCapMicros(usage?.day.cap_micros ?? 0)}`
            ),
          },
          {
            term: 'Provider key',
            ...kpi(
              bundleRead,
              status?.key_present
                ? status.key_check === 'ok'
                  ? 'OK'
                  : status.key_check
                    ? label(status.key_check)
                    : 'Pending check'
                : 'Missing',
              providerKeyTone
            ),
          },
          {
            term: 'Investigator',
            ...kpi(bundleRead, investigator.shortLabel, investigator.tone),
          },
        ]}
      />

      {status ? (
        <section
          className="parity-panel"
          aria-label="Multi-LLM provider selector and encrypted key vault"
        >
          <div className="parity-panel-head">
            <h2 className="inline-flex items-center gap-2">
              <Key size={16} aria-hidden="true" />
              Multi-LLM provider &amp; encrypted key vault
            </h2>
            {selectedKeySource === 'ui_encrypted' ? (
              <StatusPill tone={selectedProviderTone === 'stop' ? 'stop' : 'go'} dot>
                Configured via UI: {selectedKeyMasked ?? providerMeta.keyPlaceholder}
              </StatusPill>
            ) : selectedKeySource === 'secret_file' ? (
              <StatusPill tone={selectedProviderTone === 'stop' ? 'stop' : 'go'} dot>
                Mounted secret file
              </StatusPill>
            ) : selectedKeySource === 'oidc_broker' ? (
              <StatusPill tone={selectedProviderTone === 'stop' ? 'stop' : 'go'} dot>
                Key from the OIDC broker
              </StatusPill>
            ) : isGateway && liveProviderRow?.bound_endpoint_url ? (
              <StatusPill tone="warn" dot>
                No key reported yet
              </StatusPill>
            ) : selectedProvider === 'ollama' || selectedProvider === 'llamacpp' ? (
              <StatusPill tone={selectedProviderTone} dot>
                Local endpoint ready
              </StatusPill>
            ) : (
              <StatusPill tone="warn" dot>
                Not configured
              </StatusPill>
            )}
          </div>

          {providersListLoadFailed ? (
            <ErrorNotice
              code={providersListError}
              surface="page"
              capability={PARITY_V2_CAPABILITIES.modelsProvidersList}
              analytics={analytics}
            />
          ) : null}

          <div className="llm-provider-grid" role="group" aria-label="Select LLM provider">
            {MODEL_PROVIDERS.map((id) => {
              const meta = LLM_PROVIDER_META[id];
              const liveRow = providerRows.get(id);
              const entry = status.providers?.[id];
              const configured =
                liveRow !== undefined
                  ? liveRow.key_present
                  : id === 'openrouter' && entry === undefined
                    ? status.key_present
                    : (entry?.key_present ?? false);
              const isActive = activeProvider === id;
              return (
                <button
                  key={id}
                  type="button"
                  className="v2-card v2-card-interactive"
                  aria-pressed={selectedProvider === id}
                  onClick={() => selectProviderTab(id)}
                >
                  <div className="v2-card-head">
                    <span className="v2-card-title">{meta.name}</span>
                    {isActive ? (
                      <StatusPill tone="signal" dot>
                        Active
                      </StatusPill>
                    ) : (
                      <StatusPill tone={configured ? 'go' : 'neutral'}>
                        {configured ? 'Ready' : 'Not set'}
                      </StatusPill>
                    )}
                  </div>
                  <span className="v2-card-meta">
                    {id === 'ollama' || id === 'llamacpp'
                      ? '$0.00 local'
                      : configured
                        ? 'Key present'
                        : 'Awaiting key'}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
            <div>
              <h3 className="text-sm font-semibold text-ink">{providerMeta.name} credentials</h3>
              <p className="text-xs text-muted">{providerMeta.zdrNote}</p>
            </div>
            {isAdmin && activeProvider !== selectedProvider ? (
              <Button
                busy={providerSwitchAction.busy}
                busyLabel="Switching..."
                onClick={() => switchActiveProvider(selectedProvider)}
              >
                Use {providerMeta.name} as active provider
              </Button>
            ) : null}
          </div>
          {providerSwitchAction.feedback}

          {status.provider_over_cap ? (
            <div
              role="alert"
              className="flex flex-wrap items-center gap-2 rounded-[var(--radius-control)] border border-danger px-3 py-2 text-sm text-danger"
            >
              <ShieldWarning size={16} aria-hidden="true" />
              <span>
                The active provider reports this key has reached its spending cap. Server AI calls
                and the server investigator are paused until the provider cap resets or increases.
              </span>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-muted">
            {selectedKeyUpdatedAt ? (
              <span>Updated: {formatTime(selectedKeyUpdatedAt)}</span>
            ) : status.key_seen_at && selectedProvider === 'openrouter' ? (
              <span>Last seen: {formatTime(status.key_seen_at)}</span>
            ) : null}
            <span className="inline-flex items-center gap-1.5">
              <span>Provider check:</span>
              {shownCheck && shownCheck !== 'ok' ? (
                <StatusPill tone={isGateway ? 'stop' : providerKeyTone} dot>
                  {label(shownCheck)}
                </StatusPill>
              ) : (
                <span>
                  {shownCheck === 'ok'
                    ? 'OK'
                    : selectedKeyPresent
                      ? 'Pending next worker check'
                      : 'Awaiting key'}
                </span>
              )}
            </span>
            {shownCheckedAt ? <span>Checked: {formatTime(shownCheckedAt)}</span> : null}
            {status.key_limit_micros !== null &&
            selectedProvider === activeProvider &&
            (selectedProvider === 'openrouter' || selectedProvider === 'litellm') ? (
              <span>
                {providerMeta.name} key limit: {formatCapMicros(status.key_limit_micros)}
                {status.key_limit_reset ? ` (${label(status.key_limit_reset)})` : ''}
              </span>
            ) : null}
            {status.key_usage_month_micros !== null &&
            selectedProvider === activeProvider &&
            (selectedProvider === 'openrouter' || selectedProvider === 'litellm') ? (
              <span>
                {providerMeta.name} month usage: {formatMicros(status.key_usage_month_micros)}
              </span>
            ) : null}
            {status.key_usage_day_micros !== null &&
            status.key_usage_day_micros !== undefined &&
            selectedProvider === activeProvider &&
            (selectedProvider === 'openrouter' || selectedProvider === 'litellm') ? (
              <span>
                {providerMeta.name} day usage: {formatMicros(status.key_usage_day_micros)}
              </span>
            ) : null}
            {selectedKeySource === 'secret_file' && selectedKeyMasked ? (
              <span>Stored UI fallback: {selectedKeyMasked}</span>
            ) : null}
            <span>Host fallback env: {providerMeta.envFile}</span>
          </div>

          <p className="text-sm text-muted">
            Keys saved here are encrypted at rest with AES-256-GCM using a server-side host key and
            excluded from backups and audit logs. Plaintext credentials are never returned by any
            API or MCP capability.
          </p>
          {usingSecretFile ? (
            <p role="note" className="text-xs text-muted">
              A mounted host secret file currently takes precedence over keys saved here. Saving a
              key stores an encrypted UI fallback used only if the mounted file is removed.
            </p>
          ) : null}

          {isAdmin ? (
            <form className="flex flex-col gap-3" onSubmit={saveKey}>
              {!status.ui_key_available ? (
                <p role="note" className="text-xs text-muted">
                  UI key management requires a readable 32-byte server-side encryption key file
                  configured via PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE on the host.
                </p>
              ) : null}
              {isGateway ? (
                <GatewayFields
                  row={liveProviderRow}
                  draft={gatewayDraft}
                  discovered={discovered}
                  disabled={keyAction.busy}
                  onChange={(next) => {
                    if (next.endpoint !== gatewayDraft.endpoint) forgetGatewayResults();
                    setGatewayDraft(next);
                    if (keyValidationError) setKeyValidationError('');
                  }}
                />
              ) : providerMeta.supportsCustomEndpoint ? (
                <div className="parity-field-wide">
                  <Field
                    label={providerMeta.endpointLabel ?? 'Local endpoint URL'}
                    htmlFor={endpointInputId}
                    hint={
                      providerMeta.endpointHint ??
                      'Loopback or private LAN only; HTTPS required elsewhere.'
                    }
                  >
                    <input
                      id={endpointInputId}
                      className={INPUT + ' ph-no-capture font-mono'}
                      type="url"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder={providerMeta.defaultEndpoint ?? ''}
                      disabled={!status.ui_key_available || keyAction.busy}
                      value={draftEndpoint}
                      onChange={(e) => {
                        setDraftEndpoint(e.target.value);
                        if (keyValidationError) setKeyValidationError('');
                      }}
                    />
                  </Field>
                </div>
              ) : null}
              <div className="parity-filters">
                <div className="parity-field-wide">
                  <Field
                    label={
                      usingSecretFile
                        ? selectedKeyMasked
                          ? `Update fallback ${providerMeta.keyLabel}`
                          : `Fallback ${providerMeta.keyLabel}`
                        : selectedKeyMasked
                          ? `Rotate ${providerMeta.keyLabel}`
                          : providerMeta.keyLabel
                    }
                    htmlFor={keyInputId}
                    {...(isGateway
                      ? { hint: 'Leave it empty when the worker has a key file or an OIDC broker.' }
                      : {})}
                  >
                    <input
                      id={keyInputId}
                      className={INPUT + ' ph-no-capture font-mono'}
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder={providerMeta.keyPlaceholder}
                      disabled={!status.ui_key_available || keyAction.busy}
                      value={draftKey}
                      onChange={(e) => {
                        if (isGateway) forgetGatewayResults();
                        setDraftKey(e.target.value);
                        if (keyValidationError) setKeyValidationError('');
                      }}
                    />
                  </Field>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {isGateway ? (
                    <GatewayActions
                      saving={keyAction.busy}
                      discovering={discoverModelsAction.busy}
                      canDiscover={providersList !== null && !gatewayEdited && !bundle.loading}
                      onDiscover={discoverGatewayModels}
                    />
                  ) : (
                    <Button
                      type="submit"
                      variant="secondary"
                      busy={keyAction.busy}
                      busyLabel="Saving..."
                      disabled={
                        !status.ui_key_available ||
                        (providerMeta.requiresKey && draftKey.trim().length === 0)
                      }
                    >
                      <Check size={16} aria-hidden="true" />
                      Save key
                    </Button>
                  )}
                  {providersList !== null ? (
                    <Button
                      type="button"
                      variant="secondary"
                      busy={testKeyAction.busy}
                      busyLabel="Testing..."
                      disabled={
                        keyAction.busy ||
                        testKeyAction.busy ||
                        gatewayEdited ||
                        (isGateway && bundle.loading)
                      }
                      onClick={testProviderConnection}
                    >
                      <PlugsConnected size={16} aria-hidden="true" />
                      Test connection
                    </Button>
                  ) : null}
                  {selectedKeyMasked !== null ? (
                    <Button
                      type="button"
                      variant="danger"
                      disabled={keyAction.busy}
                      onClick={() => {
                        removeKeyAction.reset();
                        setRemoveKeyOpen(true);
                      }}
                    >
                      <Trash size={16} aria-hidden="true" />
                      Remove key
                    </Button>
                  ) : null}
                </div>
              </div>
              {isGateway ? null : (
                <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    disabled={!status.ui_key_available || keyAction.busy}
                    checked={draftZdr}
                    onChange={(e) => setDraftZdr(e.target.checked)}
                  />
                  <span>Enforce zero data retention (ZDR) for {providerMeta.name} requests</span>
                </label>
              )}
              {gatewayEdited ? (
                <p role="note" className="text-sm text-muted">
                  Save the gateway address and key before testing the connection or discovering
                  models.
                </p>
              ) : null}
              {discoverModelsAction.feedback}
              {keyValidationError ? (
                <p role="alert" className="text-sm text-danger">
                  {keyValidationError}
                </p>
              ) : null}
              {testOutcome && testOutcome.provider === selectedProvider ? (
                <OutcomeLine outcome={testOutcome} />
              ) : null}
              {keyAction.feedback}
              {testOutcome === null ? testKeyAction.feedback : null}
            </form>
          ) : (
            <p className="text-xs text-muted">
              Only workspace administrators can add, rotate, remove, or switch LLM provider keys.
            </p>
          )}
        </section>
      ) : null}

      {usage ? (
        <section className="parity-panel" aria-label="Monthly budget progress">
          <div className="parity-panel-head">
            <h2>Monthly spend cap (maximum $100)</h2>
            <span className="font-mono text-xs text-muted">
              {monthPct}% used &middot; {formatMicros(usage.month.remaining_micros)} remaining
              {usage.month.open_micros > 0 ? (
                <> &middot; {formatMicros(usage.month.open_micros)} reserved</>
              ) : null}
            </span>
          </div>
          <div
            className="budget-track"
            role="meter"
            aria-label="Monthly AI spend"
            aria-valuemin={0}
            aria-valuemax={monthCap}
            aria-valuenow={monthUsed}
          >
            <div
              className="budget-fill"
              data-tone={
                status?.provider_over_cap || monthPct >= 90
                  ? 'stop'
                  : monthPct >= 70
                    ? 'warn'
                    : 'go'
              }
              style={{ width: `${monthPct}%` }}
            />
          </div>
          {status && status.held.length > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-control)] border border-danger px-3 py-2 text-sm">
              <span className="inline-flex items-center gap-2 text-danger">
                <ShieldWarning size={16} aria-hidden="true" />
                Held profiles: {status.held.join(', ')}
              </span>
              {isAdmin ? (
                <Button busy={saveAction.busy} onClick={() => releaseHolds([...status.held])}>
                  Release all holds
                </Button>
              ) : null}
            </div>
          ) : null}
        </section>
      ) : null}

      {invStatus ? (
        <section className="parity-panel" aria-label="Server investigator status">
          <div className="parity-panel-head">
            <h2>Server investigator status</h2>
            <StatusPill
              tone={blockerDisplay(invStatus.blocker ?? invStatus.unavailable_reason).tone}
              dot
            >
              {blockerDisplay(invStatus.blocker ?? invStatus.unavailable_reason).label}
            </StatusPill>
          </div>
          <div className="flex flex-wrap gap-3 font-mono text-xs text-muted">
            <span>router: {invStatus.router}</span>
            <span>
              ready queued:{' '}
              {invStatus.ready_queued ?? Math.max(0, invStatus.queued - invStatus.delayed_retries)}
            </span>
            <span>delayed retries: {invStatus.delayed_retries}</span>
            <span>
              active runs: {invStatus.active_server_runs ?? invStatus.running_server_runs}
            </span>
            <span>drafts awaiting review: {invStatus.drafts_awaiting_review}</span>
            {invStatus.manual_retry_required > 0 ? (
              <span className="text-danger">manual retry: {invStatus.manual_retry_required}</span>
            ) : null}
          </div>
          {invStatus.failure_breakdown.length > 0 ? (
            <div className="flex flex-wrap gap-2 pt-2 text-xs">
              {invStatus.failure_breakdown.map((entry) => (
                <span
                  key={`${entry.category}:${entry.model_call_outcome ?? 'none'}`}
                  className="inline-flex items-center gap-2 rounded-[var(--radius-control)] border border-line bg-surface-sunken px-2.5 py-1"
                >
                  <StatusPill tone={failureStageTone(entry.stage)}>
                    {failureStageLabel(entry.stage)}
                  </StatusPill>
                  <span>{failureCategoryLabel(entry.category)}</span>
                  {entry.model_call_outcome ? (
                    <span className="font-mono text-muted">
                      {modelCallOutcomeLabel(entry.model_call_outcome)}
                    </span>
                  ) : null}
                  <strong className="font-mono">{entry.count}</strong>
                </span>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      <ModelScorecardCard reloadKey={scorecardRefresh} />

      {settings && draftProfiles ? (
        <section className="parity-panel" aria-label="Model provider configuration">
          <div className="parity-panel-head">
            <h2>Routing &amp; spend controls</h2>
            <span className="font-mono text-xs text-muted">revision {settings.revision}</span>
          </div>
          <p className="text-sm text-muted">
            All providers share this transactional spend ledger and ZDR policy. Source and case
            profiles default to Pinned models while metadata profiles (triage and search) default to
            Auto. Administrators can switch any profile below.
          </p>

          <form className="flex flex-col gap-4" onSubmit={saveSettings}>
            <div className="parity-filters">
              <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm font-medium">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={draftEnabled}
                  onChange={(e) => setDraftEnabled(e.target.checked)}
                />
                <span>Enable server AI models</span>
              </label>
              <div className="parity-field" style={{ maxWidth: 180 }}>
                <Field label="Monthly cap (USD, <= $100)" htmlFor={monthlyId}>
                  <input
                    id={monthlyId}
                    className={INPUT}
                    type="number"
                    min={draftEnabled ? '0.01' : '0'}
                    max="100"
                    step="0.01"
                    disabled={!isAdmin}
                    value={draftMonthly}
                    onChange={(e) => setDraftMonthly(e.target.value)}
                  />
                </Field>
              </div>
              <div className="parity-field" style={{ maxWidth: 180 }}>
                <Field label="Daily cap (USD)" htmlFor={dailyId}>
                  <input
                    id={dailyId}
                    className={INPUT}
                    type="number"
                    min={draftEnabled ? '0.01' : '0'}
                    max="100"
                    step="0.01"
                    disabled={!isAdmin}
                    value={draftDaily}
                    onChange={(e) => setDraftDaily(e.target.value)}
                  />
                </Field>
              </div>
            </div>

            <TableFrame label="Model profiles">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Profile
                  </th>
                  <th scope="col" className={TH}>
                    Router mode
                  </th>
                  <th scope="col" className={TH}>
                    Cost tier
                  </th>
                  <th scope="col" className={TH}>
                    Call cap
                  </th>
                  <th scope="col" className={TH}>
                    Status
                  </th>
                </tr>
              </thead>
              <tbody>
                {PROFILES.map((name) => {
                  const cfg = draftProfiles[name];
                  const isHeld = status?.held.includes(name) ?? false;
                  return (
                    <tr key={name}>
                      <DataCell label="Profile" className={TD}>
                        <div className="font-mono text-xs font-medium text-ink">{name}</div>
                        <div className="text-xs text-muted">{PROFILE_DESC[name]}</div>
                      </DataCell>
                      <DataCell label="Router" className={TD}>
                        <select
                          aria-label={`Router mode for ${name}`}
                          className={INPUT}
                          disabled={!isAdmin}
                          value={cfg.router}
                          onChange={(e) =>
                            setProfileRouter(name, e.target.value as 'auto' | 'pinned')
                          }
                        >
                          <option value="auto">Auto</option>
                          <option value="pinned">Pinned</option>
                        </select>
                      </DataCell>
                      <DataCell label="Cost tier" className={TD}>
                        <select
                          aria-label={`Cost tier for ${name}`}
                          className={INPUT}
                          disabled={!isAdmin}
                          value={cfg.cost_tier}
                          onChange={(e) =>
                            setProfileCostTier(name, e.target.value as 'low' | 'medium' | 'high')
                          }
                        >
                          <option value="low">Low</option>
                          <option value="medium">Medium</option>
                          <option value="high">High</option>
                        </select>
                      </DataCell>
                      <DataCell label="Call cap" className={TD + ' font-mono text-xs'}>
                        {formatMicros(cfg.call_cap_micros)}
                      </DataCell>
                      <DataCell label="Status" className={TD}>
                        {isHeld ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusPill tone="stop" dot>
                              Held
                            </StatusPill>
                            {isAdmin ? (
                              <Button busy={saveAction.busy} onClick={() => releaseHolds([name])}>
                                Release
                              </Button>
                            ) : null}
                          </div>
                        ) : (
                          <StatusPill tone="go">Clear</StatusPill>
                        )}
                      </DataCell>
                    </tr>
                  );
                })}
              </tbody>
            </TableFrame>

            {validationError ? (
              <p role="alert" className="text-sm text-danger">
                {validationError}
              </p>
            ) : null}
            {saveAction.feedback}

            {isAdmin ? (
              <div className="flex justify-end">
                <Button
                  type="submit"
                  variant="primary"
                  busy={saveAction.busy}
                  busyLabel="Saving..."
                >
                  <Check size={16} aria-hidden="true" />
                  Save model settings
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted">
                Only workspace administrators can enable model use, adjust caps or release holds.
              </p>
            )}
          </form>
        </section>
      ) : null}

      <section className="parity-panel" aria-label="Spend ledger">
        <div className="parity-panel-head">
          <h2>Model call ledger</h2>
          <div className="parity-filters">
            <div className="parity-field" style={{ maxWidth: 160 }}>
              <Field label="Profile" htmlFor={filterProfId}>
                <select
                  id={filterProfId}
                  className={INPUT}
                  value={ledgerProfile}
                  onChange={(e) => {
                    setLedgerProfile(e.target.value);
                    setCursors([]);
                  }}
                >
                  <option value="">All profiles</option>
                  {PROFILES.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field" style={{ maxWidth: 150 }}>
              <Field label="State" htmlFor={filterStateId}>
                <select
                  id={filterStateId}
                  className={INPUT}
                  value={ledgerState}
                  onChange={(e) => {
                    setLedgerState(e.target.value);
                    setCursors([]);
                  }}
                >
                  <option value="">All states</option>
                  {['reserved', 'settled', 'failed', 'refused', 'released'].map((s) => (
                    <option key={s} value={s}>
                      {label(s)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
          </div>
        </div>

        <TableFrame label="Model calls">
          <thead>
            <tr>
              <th scope="col" className={TH}>
                Call &amp; profile
              </th>
              <th scope="col" className={TH}>
                Provider &amp; model
              </th>
              <th scope="col" className={TH}>
                State
              </th>
              <th scope="col" className={TH}>
                Cost / bound
              </th>
              <th scope="col" className={TH}>
                Reserved
              </th>
            </tr>
          </thead>
          <tbody className="ph-no-capture">
            <TableState
              columns={5}
              loading={ledger.loading && ledger.data === null}
              error={
                ledger.error ? (
                  <ErrorNotice
                    code={ledger.error}
                    surface="page"
                    capability="models.usage_list"
                    analytics={analytics}
                  />
                ) : null
              }
              empty={!ledger.loading && (ledger.data?.items.length ?? 0) === 0}
              emptyText="No model calls have been recorded yet."
            />
            {(ledger.data?.items ?? []).map((call) => (
              <tr key={call.id}>
                <DataCell label="Call" className={TD}>
                  <div className="font-mono text-xs font-medium text-ink">
                    {call.profile} &middot; {shortId(call.id)}
                  </div>
                  <div className="font-mono text-xs text-muted">{call.purpose}</div>
                </DataCell>
                <DataCell label="Model" className={TD + ' font-mono text-xs'}>
                  <div>{call.model_used ?? '-'}</div>
                  <div className="text-muted">
                    {LLM_PROVIDER_META[call.provider].name} &middot; {label(call.router)}
                  </div>
                </DataCell>
                <DataCell label="State" className={TD}>
                  <StatusPill
                    tone={
                      call.state === 'settled'
                        ? 'go'
                        : call.state === 'failed' || call.state === 'refused'
                          ? 'stop'
                          : 'neutral'
                    }
                  >
                    {label(call.state)}
                  </StatusPill>
                  {call.error_class ? (
                    <div className="mt-0.5 font-mono text-xs text-danger">{call.error_class}</div>
                  ) : null}
                </DataCell>
                <DataCell label="Cost" className={TD + ' font-mono text-xs'}>
                  {call.cost_micros !== null ? formatMicros(call.cost_micros) : '-'} /{' '}
                  {formatMicros(call.reserved_micros)}
                </DataCell>
                <DataCell label="Reserved" className={TD + ' whitespace-nowrap text-xs'}>
                  {formatTime(call.reserved_at)}
                </DataCell>
              </tr>
            ))}
          </tbody>
        </TableFrame>

        <Pager
          canPrevious={cursors.length > 0}
          canNext={ledger.data?.next_cursor !== null && ledger.data?.next_cursor !== undefined}
          busy={ledger.loading}
          onPrevious={() => setCursors((prev) => prev.slice(0, -1))}
          onNext={() => {
            const next = ledger.data?.next_cursor;
            if (next) setCursors((prev) => [...prev, next]);
          }}
        />
      </section>

      <Dialog
        open={removeKeyOpen}
        title={`Remove ${providerMeta.keyLabel}`}
        onClose={closeRemoveDialog}
      >
        <p className="text-sm text-muted">
          {keepsWorkingWithoutStoredKey ? (
            <>
              Remove the stored UI fallback key{' '}
              {selectedKeyMasked ? (
                <code className="ph-no-capture text-ink">{selectedKeyMasked}</code>
              ) : null}
              ? {usingSecretFile ? 'The mounted host secret file' : 'The brokered key'} remains
              active and server AI calls will continue using it.
              {isGateway ? ' The gateway address, attestation and settings stay.' : null}
            </>
          ) : (
            <>
              Remove the stored {providerMeta.keyLabel}{' '}
              {selectedKeyMasked ? (
                <code className="ph-no-capture text-ink">{selectedKeyMasked}</code>
              ) : null}
              ? Server AI calls using {providerMeta.name} will stop immediately until a new key is
              saved. This cannot be undone.
              {isGateway ? ' The gateway address, attestation and settings stay.' : null}
            </>
          )}
        </p>
        {removeKeyAction.feedback}
        <div className="flex justify-end gap-2">
          <Button disabled={removeKeyAction.busy} onClick={closeRemoveDialog}>
            Cancel
          </Button>
          <Button
            variant="danger"
            busy={removeKeyAction.busy}
            busyLabel="Removing..."
            onClick={confirmRemoveKey}
          >
            Remove key
          </Button>
        </div>
      </Dialog>
    </div>
  );
}
