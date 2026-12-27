import './usage.css';
import { ArrowRight, Gauge, ShieldCheck } from '@phosphor-icons/react';
import { PlanPanel, PlanMessage, Manage, planAccessDenied, useLocalPlan } from './plan.js';
import { type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { limitsSchema } from '@panoptes/core/investigator';
import type { PlanStatus } from '@panoptes/core/chatgpt';
import { z } from 'zod';
import { Button, Dialog, ErrorNotice, Field, INPUT, Link, useApp } from '../ui.js';
import { useHistoryState, navigate } from '../navigation.js';
import { useLoad } from '../load.js';
import { ApiError, errorCodeOf } from '../api.js';
import { pendingComputer, forgetComputer } from '../connection.js';
import { clientOrigin, privateConnectionUnavailable } from '../client-origin.js';

export type PersonalDraftProviderId =
  'openrouter' | 'anthropic' | 'openai' | 'gemini' | 'ollama' | 'llamacpp' | 'litellm' | 'codex';

export interface PersonalDraftProviderOption {
  readonly id: PersonalDraftProviderId;
  readonly label: string;
  readonly modelPlaceholder: string;
  readonly setupHint: string;
}

export const PERSONAL_DRAFT_PROVIDERS: readonly PersonalDraftProviderOption[] = [
  {
    id: 'openrouter',
    label: 'OpenRouter',
    modelPlaceholder: 'anthropic/claude-sonnet-5.5',
    setupHint: 'Set OPENROUTER_API_KEY or PANOPTES_OPENROUTER_KEY_FILE on your workstation.',
  },
  {
    id: 'anthropic',
    label: 'Anthropic Claude',
    modelPlaceholder: 'anthropic/claude-sonnet-5.5',
    setupHint: 'Set ANTHROPIC_API_KEY or PANOPTES_ANTHROPIC_KEY_FILE on your workstation.',
  },
  {
    id: 'openai',
    label: 'OpenAI',
    modelPlaceholder: 'openai/gpt-6.1-sol',
    setupHint: 'Set OPENAI_API_KEY or PANOPTES_OPENAI_KEY_FILE on your workstation.',
  },
  {
    id: 'gemini',
    label: 'Google Gemini',
    modelPlaceholder: 'google/gemini-4-hydrogen',
    setupHint: 'Set GEMINI_API_KEY or PANOPTES_GEMINI_KEY_FILE on your workstation.',
  },
  {
    id: 'ollama',
    label: 'Ollama (local)',
    modelPlaceholder: 'ollama/llama3.2',
    setupHint:
      'Connects to local Ollama at http://127.0.0.1:11434 (or --ollama-url) with no API key required.',
  },
  {
    id: 'llamacpp',
    label: 'llama.cpp (local)',
    modelPlaceholder: 'llamacpp/default',
    setupHint:
      'Connects to local llama-server at http://127.0.0.1:8080 (or --llamacpp-url) with optional LLAMACPP_API_KEY.',
  },
  {
    id: 'litellm',
    label: 'LiteLLM (AI Gateway)',
    modelPlaceholder: 'litellm/review-standard',
    setupHint:
      'Replace gateway.example.com in the command with your gateway. Set LITELLM_API_KEY or PANOPTES_LITELLM_KEY_FILE on your workstation, or pass --api-key-helper with an absolute path.',
  },
  {
    id: 'codex',
    label: 'ChatGPT Codex CLI',
    modelPlaceholder: '',
    setupHint: 'Optional. Uses your local Codex CLI ChatGPT sign-in.',
  },
] as const;

const SAFE_MODEL_FLAG_RE = /^[a-z0-9][a-z0-9._/-]{0,127}$/i;
const SAFE_GATEWAY_MODEL_FLAG_RE = /^[a-z0-9][a-z0-9._/:@+-]{0,189}$/i;

function modelFlagPattern(provider: PersonalDraftProviderId): RegExp {
  return provider === 'litellm' ? SAFE_GATEWAY_MODEL_FLAG_RE : SAFE_MODEL_FLAG_RE;
}

export function isValidDraftModelInput(
  value: string,
  provider: PersonalDraftProviderId = 'openrouter'
): boolean {
  const trimmed = value.trim();
  return trimmed === '' || modelFlagPattern(provider).test(trimmed);
}

export function buildInvestigatorCommand(
  connectionSettings: string,
  mode: '--connect' | '--watch',
  provider: PersonalDraftProviderId,
  model = ''
): string {
  const trimmedModel = model.trim();
  const modelFlag =
    provider !== 'codex' && trimmedModel !== '' && modelFlagPattern(provider).test(trimmedModel)
      ? ` --model ${trimmedModel}`
      : '';
  const gateway = provider === 'litellm';
  const settings = gateway
    ? `${connectionSettings} PANOPTES_LITELLM_ALLOWED_HOSTS=gateway.example.com`
    : connectionSettings;
  const urlFlag = gateway ? ' --litellm-url https://gateway.example.com' : '';
  return `${settings} pnpm investigator ${mode} --provider ${provider}${urlFlag}${modelFlag}`;
}

type Usage = z.infer<typeof limitsSchema>;
type Change = 'save' | 'toggle' | 'disconnect' | 'pair';
type Recovery = { revision: number; kind: Change; phase: 'automatic' | 'profile' | 'limits' };
type Confirmation = { message: string; revision: number };
const states = {
  online: 'Connected',
  connecting: 'Signing in',
  limited: 'Holding your reserve',
  unavailable: 'Check your runner credentials or plan limits',
};

function draftMode(usage: Usage, onHold: boolean) {
  if (!usage.enabled) return 'paused';
  if (onHold || usage.attempts >= usage.attempt_limit || usage.runner_state !== 'online')
    return 'waiting';
  return 'enabled';
}

function draftLabel(usage: Usage, mode: ReturnType<typeof draftMode>, compact = false) {
  if (mode === 'paused') return 'Drafts paused';
  if (mode === 'enabled') return 'Drafts enabled';
  if (usage.attempts >= usage.attempt_limit) return 'Daily limit reached';
  if (compact && usage.runner_state !== 'online') {
    return usage.runner_state ? states[usage.runner_state] : 'Offline';
  }
  return 'Drafts on hold';
}

function UsagePrivacy() {
  return (
    <div className="usage-privacy">
      <ShieldCheck size={19} aria-hidden="true" />
      <p>
        <strong>What your AI provider receives</strong>
        When enabled, your chosen AI provider receives the relevant case evidence, including notes,
        timeline, related services, actors and signals. The desk removes recognized secrets and
        sign-in links and excludes unrelated records. Drafts never change the case. Your team
        reviews each draft.
      </p>
    </div>
  );
}

// Follow a running managed draft or reconcile a conflicting local read.
// A passive read must never lock the form or replace a newer user action.
function useDraftProgress(base: Usage | null, profile: PlanStatus | null, paused: boolean) {
  const { api } = useApp();
  const watching = useRef<string | null>(null);
  const [snapshot, setSnapshot] = useState<{
    base: Usage;
    profile: PlanStatus;
    usage: Usage;
    status: PlanStatus;
    failure: 'refresh' | 'limits-denied' | 'status-denied' | 'grant-unknown' | null;
  }>();
  // A manual check replaces the profile object before its limits arrive.
  // Preserve the last confirmed revision on the same profile so an edited
  // form is never remounted against an older revision during that gap.
  const retained =
    snapshot &&
    snapshot.base === base &&
    profile?.direct &&
    !profile.login &&
    profile.profile &&
    snapshot.profile.profile === profile.profile
      ? snapshot
      : null;
  const current = retained?.profile === profile ? retained : null;
  // A status reply and a limits reply arrive separately. Avoid offering
  // controls for the old grant while the replacement read is in flight.
  const failure =
    snapshot &&
    (snapshot.base === base ||
      (snapshot.profile === profile &&
        (snapshot.failure === 'status-denied' || snapshot.failure === 'grant-unknown')))
      ? snapshot.failure
      : null;
  // A failed Check connection can still load fresh limits. That reply
  // supersedes usage only. Keep the last status until a successful local
  // profile read replaces it, including a sign-out in another tab.
  const confirmed = snapshot?.profile === profile ? snapshot.status : profile;
  useEffect(() => {
    if (!profile?.direct || profile.login || !profile.profile || !confirmed?.direct) {
      watching.current = null;
      return;
    }
    if (watching.current !== profile.profile) watching.current = null;
    if (!base) return;
    const visible = current?.usage ?? base;
    const running = visible.linked && visible.pending;
    if (running) watching.current = profile.profile;
    else if (current) watching.current = null;
    if (paused || failure || (current && !running)) return;
    // The local profile response may predate a sign-out or a refusal.
    // Reconcile once if the newer limits contradict that status.
    const stale =
      !visible.linked ||
      (!confirmed.problem &&
        !confirmed.notice &&
        (visible.runner_state === 'limited' || visible.runner_state === 'unavailable'));
    if (!watching.current && !stale) return;
    let stopped = false;
    const read = () => api.call('investigator.limits', {}, limitsSchema);
    const follow = async () => {
      let usage = visible;
      let status = confirmed;
      let readingStatus = false;
      try {
        if (running) usage = await read();
        if (stopped) return;
        if (usage.linked && usage.pending && usage.revision === visible.revision) {
          timer = window.setTimeout(() => void follow(), 3000);
          return;
        }
        readingStatus = true;
        const next = await api.chatgpt({ action: 'status' });
        readingStatus = false;
        if (stopped) return;
        if (next.login || (next.direct && next.profile !== profile.profile)) {
          setSnapshot({ base, profile, usage, status, failure: 'grant-unknown' });
          return;
        }
        status = next;
        // Carry an active attempt across a pause in a second tab. After
        // settlement, read back any hold restored by the local status call.
        if (status.direct ? !usage.pending : usage.linked) usage = await read();
        if (!stopped)
          setSnapshot({
            base,
            profile,
            usage,
            status,
            failure: status.direct && !usage.linked ? 'refresh' : null,
          });
      } catch (error) {
        if (stopped) return;
        const reason =
          errorCodeOf(error) === 'forbidden'
            ? readingStatus
              ? 'status-denied'
              : 'limits-denied'
            : !status.direct && usage.linked
              ? 'grant-unknown'
              : 'refresh';
        setSnapshot({ base, profile, usage, status, failure: reason });
      }
    };
    let timer = window.setTimeout(() => void follow(), running ? 3000 : 0);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [api, base, profile, confirmed, paused, current, failure]);
  return {
    usage: retained?.usage ?? base,
    status: confirmed,
    failure,
  };
}

function SettingsRecovery({
  recovery,
  saved,
  error,
  failure,
  busy,
}: {
  recovery: Recovery;
  saved: Usage | null;
  error: string | null;
  failure: string;
  busy: boolean;
}) {
  const { analytics } = useApp();
  // A read can reach the server before the interrupted write. The old
  // revision cannot establish which settings the server accepted.
  const current =
    !busy && !error && !failure && saved && saved.revision > recovery.revision ? saved : null;
  return (
    <>
      <div className="usage-recovery w-full text-sm">
        {busy ? (
          <p role="status">Checking saved settings...</p>
        ) : (
          <ErrorNotice
            code={error || 'internal'}
            surface="form"
            capability={error ? 'investigator.limits' : 'investigator.configure'}
            analytics={analytics}
            internalMessage={
              <>
                {current ? (
                  <>
                    <strong>
                      Saved settings &middot; {current.enabled ? 'Drafts enabled' : 'Drafts paused'}
                    </strong>
                    {current.attempt_limit} {current.attempt_limit === 1 ? 'attempt' : 'attempts'}{' '}
                    per 24 hours. Reserve {current.reserve_percent}%. The save reply did not arrive.{' '}
                    {current.pending ? 'An active draft may still finish. ' : null}
                  </>
                ) : (
                  <strong>{failure || 'The desk could not confirm your change.'}</strong>
                )}
                {recovery.kind === 'pair'
                  ? 'Restart pairing on your computer if it did not connect. '
                  : null}
                Choose <b>Check connection</b> before making another change.
              </>
            }
          />
        )}
      </div>
      <UsagePrivacy />
    </>
  );
}

export function PersonalUsage(): ReactNode {
  const { api, analytics } = useApp();
  const limits = useLoad(() => api.call('investigator.limits', {}, limitsSchema), 'personal');
  const [editSource, setEditSource] = useState<Usage | null>(null);
  const pendingEdit = !!editSource;
  const [pairSubmitting, setPairSubmitting] = useState(false);
  const [pairing, setPairing] = useState(() => !!pendingComputer());
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const reportEdit = useCallback((source: Usage | null) => {
    setEditSource(source);
    if (source) setConfirmation(null);
  }, []);
  const [preference, setPreference] = useState<boolean | null>(null);
  const panel = useRef<HTMLElement>(null);
  const pageState = useHistoryState();
  useEffect(() => {
    if (pageState !== JSON.stringify({ panel: 'usage' })) return;
    setPreference(true);
    panel.current?.focus({ preventScroll: true });
    panel.current?.scrollIntoView({ block: 'nearest' });
    navigate('/investigations', { replace: true, state: {} });
  }, [pageState]);
  const refresh = limits.reload;
  // A fresh connection, a change of account or an intentional retry must leave
  // its result visible even when older attempts would normally collapse this panel.
  const showResult = useCallback(() => {
    setPreference(true);
    setConfirmation(null);
    refresh();
  }, [refresh]);
  const [recovery, setRecovery] = useState<Recovery | null>(null);
  const manual = useLocalPlan(showResult, refresh);
  // Only a user-initiated check of both the profile and limits can restore
  // editing after a lost reply. Keep the earlier form out of the DOM.
  useLayoutEffect(() => {
    if (
      recovery?.phase === 'limits' &&
      !manual.busy &&
      !manual.failure &&
      !limits.loading &&
      !limits.error &&
      limits.data &&
      limits.data.revision >= recovery.revision
    ) {
      setRecovery(null);
    }
  }, [recovery, manual.busy, manual.failure, limits.loading, limits.error, limits.data]);
  const recheck = async () => {
    if (!recovery || manual.busy || limits.loading) return;
    setRecovery({ ...recovery, phase: 'profile' });
    const status = await manual.send({ action: 'status' });
    // A notice reports a failed check even when the transport succeeded.
    // A saved hold in status.problem is a valid result and must allow pausing.
    if (!status || status.notice) return;
    setRecovery({ ...recovery, phase: 'limits' });
    refresh();
  };
  const observed = useDraftProgress(
    limits.data,
    manual.value,
    !!(
      recovery ||
      pendingEdit ||
      pairing ||
      limits.loading ||
      limits.error ||
      manual.busy ||
      manual.failure
    )
  );
  // A failed network refresh must not unmount an edited form. Keep it
  // disabled until a new read succeeds. Drop it on denied access.
  const limitsError = limits.error ?? (observed.failure === 'limits-denied' ? 'forbidden' : null);
  const statusDenied = observed.failure === 'status-denied';
  const grantUnknown = observed.failure === 'grant-unknown';
  const offline = limitsError === 'internal' || limits.loading;
  const unavailable = statusDenied || grantUnknown || limitsError === 'forbidden';
  const usage = unavailable ? null : (observed.usage ?? (offline ? editSource : null));
  const missingLimits = limitsError === 'internal' && !usage;
  const status =
    !unavailable && confirmation && (!usage || usage.revision <= confirmation.revision)
      ? confirmation.message
      : '';
  // Never offer actions on a profile whose grant is already gone.
  const detached = observed.status?.direct && usage && !usage.linked;
  const plan = {
    ...manual,
    check: () => {
      setConfirmation(null);
      manual.check();
    },
    value: detached || statusDenied || grantUnknown ? null : observed.status,
    failure:
      manual.failure ||
      (statusDenied
        ? planAccessDenied
        : grantUnknown || (detached && observed.failure === 'refresh')
          ? 'Usage could not refresh.'
          : ''),
  };
  const heading = (
    <h2 className="mr-auto font-semibold">
      <Gauge size={20} aria-hidden="true" />
      My draft usage
    </h2>
  );
  const frame = {
    ref: panel,
    tabIndex: -1,
    'aria-label': 'My draft usage',
    className: 'usage-panel min-w-0 rounded-lg border border-line bg-surface p-4',
  };
  const check = useRef<HTMLButtonElement>(null);
  const recovering = !!recovery;
  useLayoutEffect(() => {
    if (
      recovering &&
      (document.activeElement === document.body || panel.current?.contains(document.activeElement))
    )
      check.current?.focus();
  }, [recovering]);
  const checkConnection = (
    <Button
      key="check"
      ref={check}
      onClick={recovery ? () => void recheck() : plan.check}
      busy={limits.loading || plan.working === 'status'}
      disabled={plan.busy || pairSubmitting}
      busyLabel="Checking..."
    >
      Check connection
    </Button>
  );
  if (recovery) {
    const checkingProfile = recovery.phase === 'profile';
    return (
      <section {...frame}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          {heading}
          {checkConnection}
          <SettingsRecovery
            recovery={recovery}
            saved={limits.data}
            error={checkingProfile ? null : limits.error}
            failure={
              checkingProfile
                ? manual.failure || 'The desk could not check your draft connection. Try again.'
                : ''
            }
            busy={manual.busy || limits.loading}
          />
        </div>
      </section>
    );
  }
  // Keep the form mounted when collapsed so an interrupted edit can be resumed.
  const needsAction = !!(
    missingLimits ||
    pairing ||
    plan.value?.login ||
    plan.failure ||
    plan.value?.welcome ||
    plan.value?.notice ||
    plan.value?.problem
  );
  const expanded = needsAction || (preference ?? !(usage?.linked && usage.attempts > 0));
  const direct = !!plan.value?.direct;
  const browserFirst = !!(plan.value?.available && !usage?.linked && !pairing);
  // A CLI request must not silently replace an active or pending desk sign-in.
  const showPlan = !pairing || direct || !plan.value || !!plan.value.login;
  const separate = !!(plan.value?.available && showPlan);
  const blocked =
    direct &&
    (!usage ||
      !plan.value?.model ||
      plan.value.remaining === null ||
      plan.value.remaining <= usage.reserve_percent ||
      !!plan.value.problem);
  const mode = usage ? draftMode(usage, blocked) : 'paused';
  const options = showPlan ? (
    <PlanPanel
      plan={plan}
      revision={limits.loading ? null : (usage?.revision ?? null)}
      enabled={!!usage?.enabled}
      reserve={usage?.reserve_percent ?? null}
      paired={!!usage?.linked && !direct}
      pendingEdit={pendingEdit}
    />
  ) : (
    <PlanMessage status={plan.value} />
  );
  return (
    <section {...frame}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {heading}
        {!pairing && plan.value?.available && plan.value?.direct && (!expanded || !separate) ? (
          <Manage />
        ) : null}
        {usage && !needsAction ? (
          <Button
            aria-expanded={expanded}
            aria-controls="personal-usage-options"
            onClick={() => setPreference(!expanded)}
          >
            {expanded ? 'Hide settings' : 'Usage settings'}
          </Button>
        ) : null}
        {checkConnection}
      </div>
      <div className="usage-server-banner">
        <p>
          <strong>Server-side team drafting</strong> Configure OpenRouter, Anthropic, OpenAI, Google
          Gemini, local Ollama, or local llama.cpp on the server with hard spend caps. No ChatGPT
          Codex account is required.
        </p>
        <Link to="/models" className="usage-server-link">
          Model providers <ArrowRight size={15} aria-hidden="true" />
        </Link>
      </div>
      {limitsError ? (
        <div className={missingLimits ? 'usage-recovery' : undefined}>
          <ErrorNotice
            code={limitsError}
            surface="page"
            capability="investigator.limits"
            analytics={analytics}
            internalMessage={
              missingLimits ? (
                <>
                  <strong>{status || 'The desk could not load your usage limits.'}</strong>{' '}
                  {status ? 'The latest values are not visible yet. ' : null}
                  Choose <b>Check connection</b> to reload your limits.
                </>
              ) : undefined
            }
          />
        </div>
      ) : null}
      {usage && !expanded ? (
        <div className="mt-3 grid gap-3 text-sm sm:grid-cols-2 sm:items-center">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-semibold">
              {!plan.value
                ? 'Checking connection...'
                : usage.linked
                  ? plan.value.direct
                    ? 'ChatGPT plan'
                    : 'Local runner'
                  : browserFirst
                    ? 'No ChatGPT plan connected'
                    : 'No computer paired'}
            </span>
            <span className="usage-mode" data-mode={mode}>
              {draftLabel(usage, mode, true)}
            </span>
            {usage.pending ? <span>Draft in progress</span> : null}
          </div>
          <div>
            <div className="mb-1.5 flex flex-wrap justify-between gap-1 text-muted tabular-nums">
              <span>
                {usage.attempts} / {usage.attempt_limit} attempts in 24 hours
              </span>
              <span>{usage.tokens.toLocaleString()} reported tokens</span>
            </div>
            <progress
              aria-label="Draft attempts in 24 hours"
              className="block h-1.5 w-full accent-accent"
              max={usage.attempt_limit}
              value={Math.min(usage.attempts, usage.attempt_limit)}
            />
          </div>
        </div>
      ) : null}
      <div
        id="personal-usage-options"
        className="usage-options"
        data-split={separate}
        hidden={!expanded}
      >
        {separate ? (
          <div className="usage-provider">
            {options}
            {!missingLimits && <UsagePrivacy />}
          </div>
        ) : (
          options
        )}
        {usage ? (
          <UsageForm
            key={usage.revision}
            value={usage}
            mode={mode}
            direct={direct}
            syncing={limits.loading || !!limits.error || plan.busy || !!plan.value?.login}
            cancelPair={() => setPairing(false)}
            browserFirst={browserFirst}
            showPrivacy={!separate}
            reportEdit={reportEdit}
            reportPairing={setPairSubmitting}
            checking={!!plan.failure || !plan.value || !!plan.value.login || blocked}
            unconfirmed={(kind) => {
              setConfirmation(null);
              setPreference(true);
              if (kind === 'pair') {
                // A limits read cannot prove which workstation received a grant.
                forgetComputer();
                setPairing(false);
              }
              setRecovery({ revision: usage.revision, kind, phase: 'automatic' });
              refresh();
            }}
            saved={(result) => {
              setPreference(true);
              setConfirmation(result);
              manual.check();
            }}
          />
        ) : separate && missingLimits ? (
          <div className="usage-limits">
            <UsagePrivacy />
          </div>
        ) : null}
      </div>
      <p className="text-sm empty:hidden mt-3" role="status">
        {observed.failure === 'refresh' && !detached
          ? 'Usage could not refresh. Choose Check connection to try again.'
          : missingLimits
            ? null
            : status}
      </p>
    </section>
  );
}

function UsageForm({
  value,
  mode,
  saved,
  unconfirmed,
  direct,
  browserFirst,
  showPrivacy,
  reportEdit,
  reportPairing,
  checking,
  syncing,
  cancelPair,
}: {
  syncing: boolean;
  cancelPair: () => void;
  direct: boolean;
  browserFirst: boolean;
  showPrivacy: boolean;
  reportEdit: (source: Usage | null) => void;
  reportPairing: (pairing: boolean) => void;
  checking: boolean;
  value: Usage;
  mode: ReturnType<typeof draftMode>;
  saved: (result: Confirmation) => void;
  unconfirmed: (kind: Change) => void;
}) {
  const { api, analytics, cloudflareAccess } = useApp();
  // Check connection can load a newer revision before the write returns.
  // A retired form must not publish a confirmation over a later edit.
  const active = useRef(false);
  const submittedPair = useRef<ReturnType<typeof pendingComputer>>(null);
  useLayoutEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      // Leaving the screen abandons this submission. A late reply must
      // neither reopen the request nor redirect the next page.
      if (submittedPair.current && submittedPair.current === pendingComputer()) forgetComputer();
    };
  }, []);
  const [attempts, setAttempts] = useState(String(value.attempt_limit));
  const [reserve, setReserve] = useState(String(value.reserve_percent));
  const [busy, setBusy] = useState<Change | 'readback' | null>(null);
  // A manual refresh must not retire a pairing form before we know
  // whether to complete the local callback or forget the request.
  useLayoutEffect(() => {
    if (busy !== 'pair') return;
    reportPairing(true);
    return () => reportPairing(false);
  }, [busy, reportPairing]);
  const [forget, setForget] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pair, setPair] = useState(pendingComputer);
  const [code, setCode] = useState('');
  const [draftProvider, setDraftProvider] = useState<PersonalDraftProviderId>('openrouter');
  const [draftModel, setDraftModel] = useState('');
  const selectedProviderMeta =
    PERSONAL_DRAFT_PROVIDERS.find((option) => option.id === draftProvider) ??
    PERSONAL_DRAFT_PROVIDERS[0]!;
  const modelValid = isValidDraftModelInput(draftModel, draftProvider);
  const numberOk = (s: string, min: number, max: number) =>
    /^\d{1,3}$/.test(s) && Number(s) >= min && Number(s) <= max;
  const valid = numberOk(attempts, 1, 100) && numberOk(reserve, 0, 95);
  const edited =
    Number(attempts) !== value.attempt_limit || Number(reserve) !== value.reserve_percent;
  // Only an unsaved edit should survive a failed read. A successful write
  // advances the revision, so the next read will mount a fresh form.
  const keepEdit = busy !== 'readback' && (edited || !valid || busy !== null);
  useEffect(() => {
    reportEdit(keepEdit ? value : null);
    return () => reportEdit(null);
  }, [reportEdit, keepEdit, value]);
  const client = clientOrigin(cloudflareAccess);
  const change = async (kind: Change) => {
    if (busy || syncing || (kind === 'pair' && (!client || direct || checking || !pair))) return;
    const editing = kind === 'save' || kind === 'pair';
    if (editing && !valid) return;
    if (kind === 'pair') submittedPair.current = pair;
    setBusy(kind);
    setError(null);
    try {
      const { revision } = await api.call(
        'investigator.configure',
        {
          revision: value.revision,
          enabled:
            kind === 'toggle'
              ? !value.enabled
              : kind === 'disconnect' || kind === 'pair'
                ? false
                : value.enabled,
          attempt_limit: editing ? Number(attempts) : value.attempt_limit,
          reserve_percent: editing ? Number(reserve) : value.reserve_percent,
          ...(kind === 'disconnect' ? { disconnect: true } : {}),
          ...(kind === 'pair' && pair
            ? { pair: { fingerprint: pair.fingerprint, prefix: pair.prefix, pairing_code: code } }
            : {}),
        },
        z.object({ revision: z.literal(value.revision + 1) })
      );
      if (!active.current) return;
      setForget(false);
      if (kind === 'pair' && pair) {
        forgetComputer();
        setBusy(null);
        window.location.assign('http://127.0.0.1:' + pair.port + '/connected/' + pair.fingerprint);
        return;
      }
      setBusy('readback');
      saved({
        revision,
        message:
          kind === 'disconnect'
            ? 'Disconnected. Local provider credentials stay on your computer.'
            : kind === 'toggle'
              ? value.enabled
                ? 'New drafts paused. An active draft may still finish.'
                : 'Drafts enabled for this account.'
              : 'Your usage limits were saved.',
      });
    } catch (e) {
      if (!active.current) return;
      if (e instanceof ApiError && e.responseMissing) {
        unconfirmed(kind);
        return;
      }
      setError(errorCodeOf(e));
      setForget(false);
      setBusy(null);
    } finally {
      submittedPair.current = null;
    }
  };
  const connection =
    !direct && checking
      ? 'Connection pending'
      : value.linked
        ? value.runner_state
          ? states[value.runner_state]
          : 'Offline'
        : browserFirst
          ? 'No ChatGPT plan connected'
          : 'No computer paired';
  const connectionSettings = client
    ? 'PANOPTES_INVESTIGATOR_ORIGIN=' +
      client.origin +
      (cloudflareAccess ? ' PANOPTES_INVESTIGATOR_BROWSER_ORIGIN=' + window.location.origin : '')
    : null;
  return (
    <div className="usage-limits text-sm">
      <div className="usage-readout" data-mode={mode}>
        <div className="usage-connection flex flex-wrap items-center gap-x-3 gap-y-1">
          {value.linked && !direct && !checking ? (
            <span className="font-semibold">Local runner</span>
          ) : null}
          <span className="font-medium">{connection}</span>
          <span className="usage-mode" data-mode={mode}>
            {draftLabel(value, mode)}
          </span>
          {value.pending ? <span>Draft in progress</span> : null}
        </div>
        <div className="usage-count">
          <span>
            <strong>{value.attempts}</strong> / {value.attempt_limit} attempts in 24 hours
          </span>
          <span>{value.tokens.toLocaleString()} reported tokens</span>
        </div>
        <progress
          aria-label="Draft attempts in 24 hours"
          max={value.attempt_limit}
          value={Math.min(value.attempts, value.attempt_limit)}
        />
      </div>
      <div className="usage-inputs">
        <Field
          label="Draft attempts per 24 hours"
          htmlFor="attempts"
          hint="From 1 to 100. Retries and interruptions count."
        >
          <input
            className={INPUT}
            type="number"
            id="attempts"
            disabled={syncing || busy !== null}
            min="1"
            max="100"
            value={attempts}
            aria-invalid={
              !Number.isInteger(Number(attempts)) || Number(attempts) < 1 || Number(attempts) > 100
            }
            onChange={(e) => setAttempts(e.target.value)}
          />
        </Field>
        <Field
          label="Keep available (%)"
          htmlFor="reserve"
          hint="From 0 to 95. Applies to each ChatGPT Codex allowance window."
        >
          <input
            className={INPUT}
            type="number"
            id="reserve"
            min="0"
            max="95"
            disabled={syncing || busy !== null}
            value={reserve}
            aria-invalid={
              !Number.isInteger(Number(reserve)) || Number(reserve) < 0 || Number(reserve) > 95
            }
            onChange={(e) => setReserve(e.target.value)}
          />
        </Field>
      </div>
      {!valid ? <p role="alert">Use a whole number within each range.</p> : null}
      <p className="max-w-3xl text-muted">
        For ChatGPT Codex connections, Panoptes checks your allowance before each draft and waits if
        the remaining percentage is unknown or at your reserve or below. API, local Ollama, and
        local llama.cpp runners enforce your 24-hour attempt cap.
      </p>
      {value.linked ? (
        <p id="draft-queue-scope" className="max-w-3xl">
          With drafts enabled, your connected runner can use your allowance for any eligible case in
          the team queue, including requests from teammates.
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button
          disabled={busy !== null || syncing || !valid || !edited}
          busy={busy === 'save'}
          onClick={() => void change('save')}
        >
          Save limits
        </Button>
        {edited || !valid ? (
          <Button
            disabled={busy !== null}
            onClick={() => {
              setAttempts(String(value.attempt_limit));
              setReserve(String(value.reserve_percent));
              setError(null);
            }}
          >
            Discard edits
          </Button>
        ) : null}
        {value.linked ? (
          <>
            <Button
              variant="primary"
              aria-describedby="draft-queue-scope"
              disabled={
                busy !== null ||
                syncing ||
                (!value.enabled &&
                  (checking || !valid || edited || value.runner_state !== 'online'))
              }
              busy={busy === 'toggle'}
              onClick={() => void change('toggle')}
            >
              {value.enabled ? 'Pause drafts' : 'Enable drafts'}
            </Button>
            {!direct ? (
              <Button
                disabled={busy !== null || syncing || checking}
                onClick={() => setForget(true)}
              >
                Disconnect
              </Button>
            ) : null}
          </>
        ) : null}
      </div>
      {showPrivacy ? <UsagePrivacy /> : null}
      {pair ? (
        <div className="flex flex-col gap-3 rounded-lg border border-line p-4">
          <h3 className="font-semibold">Connect this computer</h3>
          {!client ? (
            <p>{privateConnectionUnavailable}</p>
          ) : direct ? (
            <p>
              Sign out of ChatGPT on this desk before pairing this computer. Your pairing request
              will stay open.
            </p>
          ) : checking ? (
            <p>Check the connection before pairing this computer.</p>
          ) : (
            <>
              <p>
                Only continue if you started the local command yourself. Pairing grants 30 days of
                draft access, replaces your previous computer and pauses drafts until you enable
                them. Your chosen local AI provider credentials stay on your workstation.
              </p>
              <Field label="Confirmation label from this computer" htmlFor="confirmation">
                <input
                  className={INPUT + ' ph-no-capture max-w-44 font-mono'}
                  id="confirmation"
                  autoComplete="off"
                  maxLength={6}
                  value={code}
                  onChange={(e) => setCode(e.target.value.toUpperCase())}
                />
              </Field>
            </>
          )}
          <div className="flex flex-wrap gap-2">
            {client && !direct && !checking ? (
              <Button
                variant="primary"
                busy={busy === 'pair'}
                disabled={busy !== null || syncing || !valid || !/^[A-F0-9]{6}$/.test(code)}
                onClick={() => void change('pair')}
              >
                Confirm pairing
              </Button>
            ) : null}
            <Button
              disabled={busy !== null}
              onClick={() => {
                forgetComputer();
                setPair(null);
                cancelPair();
                setError(null);
              }}
            >
              Cancel pairing
            </Button>
          </div>
        </div>
      ) : (
        <details>
          <summary className="cursor-pointer py-1 font-medium text-accent">
            {direct || browserFirst
              ? 'Pair a local AI runner instead'
              : value.linked
                ? 'Reconnect or move to another computer'
                : 'Connect this computer'}
          </summary>
          {!client ? (
            <p className="text-muted">{privateConnectionUnavailable}</p>
          ) : (
            <>
              {direct ? (
                <p>Sign out of ChatGPT on this desk before pairing your computer.</p>
              ) : null}
              <div className="usage-runner-picker">
                <Field
                  label="Personal draft provider"
                  htmlFor="personal-draft-provider"
                  hint={selectedProviderMeta.setupHint}
                >
                  <select
                    id="personal-draft-provider"
                    className={INPUT}
                    value={draftProvider}
                    onChange={(e) => {
                      const next = e.target.value as PersonalDraftProviderId;
                      setDraftProvider(next);
                      setDraftModel('');
                    }}
                  >
                    {PERSONAL_DRAFT_PROVIDERS.map((option) => (
                      <option key={option.id} value={option.id}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </Field>
                {draftProvider !== 'codex' ? (
                  <Field
                    label={draftProvider === 'litellm' ? 'Model' : 'Model (optional)'}
                    htmlFor="personal-draft-model"
                    hint={
                      !modelValid
                        ? draftProvider === 'litellm'
                          ? 'Use letters, digits and / . _ - : @ + only.'
                          : 'Use letters, digits, /, ., _, or - only.'
                        : draftProvider === 'litellm'
                          ? 'Enter a model name of your gateway. It has no default.'
                          : 'Leave blank for the provider default.'
                    }
                  >
                    <input
                      id="personal-draft-model"
                      type="text"
                      className={`${INPUT} ph-no-capture font-mono`}
                      autoComplete="off"
                      spellCheck={false}
                      maxLength={128}
                      placeholder={selectedProviderMeta.modelPlaceholder}
                      value={draftModel}
                      aria-invalid={!modelValid}
                      onChange={(e) => setDraftModel(e.target.value)}
                    />
                    {!modelValid ? (
                      <p role="alert" className="text-xs text-danger">
                        Invalid model identifier. The --model flag is omitted from the command below
                        until corrected.
                      </p>
                    ) : null}
                  </Field>
                ) : null}
              </div>
              <ol className="mt-2 list-decimal space-y-2 pl-5 leading-6">
                <li>
                  Open a trusted copy of this project on your workstation. Sign in to this site in
                  your default browser.
                </li>
                {cloudflareAccess ? (
                  <li>
                    Open the private connection to the desk on port {client.port}. Use the same port
                    on both ends. Keep the connection open while the runner is active.
                  </li>
                ) : null}
                <li>
                  Run this command from the project root. The browser will open automatically.
                </li>
              </ol>
              <code className="my-2 block select-all rounded bg-sunken p-3 text-xs leading-5 [overflow-wrap:anywhere]">
                {buildInvestigatorCommand(
                  connectionSettings ?? '',
                  '--connect',
                  draftProvider,
                  draftModel
                )}
              </code>
              <p>
                Match the confirmation label, then choose Confirm pairing. Leave the terminal open.
                Check the connection here and enable drafts when ready.
              </p>
              {value.linked && !direct ? (
                <p className="mt-2">
                  To resume a paired computer, run{' '}
                  <code className="select-all [overflow-wrap:anywhere]">
                    {buildInvestigatorCommand(
                      connectionSettings ?? '',
                      '--watch',
                      draftProvider,
                      draftModel
                    )}
                  </code>
                  .
                </p>
              ) : null}
            </>
          )}
        </details>
      )}
      {error === 'invalid_input' && pair ? (
        <p role="alert">Check the confirmation label on this computer and try again.</p>
      ) : error ? (
        <ErrorNotice
          code={error}
          surface="form"
          capability="investigator.configure"
          analytics={analytics}
        />
      ) : null}
      <Dialog
        title="Disconnect this computer?"
        open={forget}
        onClose={() => {
          if (!busy) setForget(false);
        }}
      >
        <p className="text-sm">
          This revokes its access to drafts. A request already sent to your AI provider can still
          complete. To resume, pair the computer again.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button disabled={busy !== null} onClick={() => setForget(false)}>
            Cancel
          </Button>
          <Button
            busy={busy === 'disconnect'}
            variant="danger"
            onClick={() => void change('disconnect')}
          >
            Confirm disconnect
          </Button>
        </div>
      </Dialog>
    </div>
  );
}
