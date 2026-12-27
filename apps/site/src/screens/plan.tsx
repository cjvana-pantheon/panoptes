import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowSquareOut, Copy } from '@phosphor-icons/react';
import {
  emptyPlan,
  type PlanAction,
  type PlanLogin,
  type PlanProblem,
  type PlanStatus,
} from '@panoptes/core/chatgpt';
import { errorCodeOf } from '../api.js';
import { Button, Dialog, Field, INPUT, useApp } from '../ui.js';

const messages: Record<PlanProblem, string> = {
  denied: 'ChatGPT did not approve this sign-in. You can start again.',
  invalid: 'Codex could not verify the sign-in. Start again.',
  expired: 'The sign-in expired. Start again for a new request.',
  cancelled: 'Sign-in cancelled. Your previous connection is unchanged.',
  session: 'Your workspace session changed. Reload this page before signing in again.',
  permission: 'This account cannot use ChatGPT for Codex. Check plan access before trying again.',
  limit: 'Your usage limit or reserve is holding new drafts. Check your allowance before retrying.',
  region:
    'This account, workspace or region does not allow this request. Check with your administrator.',
  network: 'Codex could not reach ChatGPT. Check your connection and try again.',
  remote: 'Codex could not complete this request. Check your connection and try again.',
  model: 'No eligible model is available. Check your plan and retry the connection.',
  unavailable: 'Codex is unavailable. Check the connection and try again.',
  busy: 'Another change is in progress. Check the connection again.',
  changed: 'Your connection or usage settings changed. Check the connection before trying again.',
  validation: 'The response could not be validated. No draft was accepted.',
  renew: 'Your ChatGPT sign-in needs to be renewed. Sign out here, then reconnect.',
  storage: 'The desk could not read its Codex profile. Ask the operator to check local storage.',
  expired_grant: 'Draft access expired or was revoked. Sign in again to restore access.',
};

export function PlanMessage({
  status,
  enabled = false,
}: {
  status: PlanStatus | null;
  enabled?: boolean;
}) {
  const problem = status?.notice ?? status?.problem;
  // Only a failed logout clears the profile and saves a remote error.
  // A failed draft or profile read can use the same code while still connected.
  const savedRemote = !status?.notice && status?.problem === 'remote';
  return problem ? (
    <p
      role={problem === 'cancelled' ? 'status' : 'alert'}
      className={problem === 'cancelled' ? 'text-muted' : 'text-danger'}
    >
      {savedRemote
        ? status.direct
          ? enabled
            ? 'Codex did not say why the request failed. Pause drafts, then choose Retry connection to check your plan.'
            : 'Codex did not say why the request failed. Choose Retry connection to check your plan.'
          : 'Disconnected here. Codex could not confirm remote sign-out.'
        : messages[problem]}
    </p>
  ) : null;
}

export function Manage() {
  return (
    <a
      href="https://chatgpt.com/settings/usage"
      target="_blank"
      rel="noopener noreferrer"
      referrerPolicy="no-referrer"
      className="plan-manage inline-flex items-center gap-1.5 rounded-lg font-semibold text-ink hover:underline"
    >
      Manage usage <ArrowSquareOut aria-hidden="true" size={15} />
    </a>
  );
}

export const planAccessDenied =
  'Codex sign-in is unavailable here. Check access with your workspace administrator.';

type Model = {
  value: PlanStatus | null;
  busy: boolean;
  working: PlanAction['action'] | null;
  failure: string;
  check: () => void;
  send: (action: PlanAction) => Promise<PlanStatus | undefined>;
};

export function useLocalPlan(reload: () => void, readLimits: () => void): Model {
  const { api } = useApp();
  const [value, setValue] = useState<PlanStatus | null>(null);
  const [working, setWorking] = useState<PlanAction['action'] | null>(null);
  const busy = working !== null;
  const [failure, setFailure] = useState('');
  const current = useRef<PlanAction | null>(null);
  const pending = useRef(false);
  const send = useCallback(
    async (action: PlanAction) => {
      // Cancel can supersede a slow poll. A late answer must not reopen its prompt.
      if (current.current && !(current.current.action === 'complete' && action.action === 'cancel'))
        return;
      current.current = action;
      const poll = action.action === 'complete';
      if (!poll) setWorking(action.action);
      setFailure('');
      try {
        const next = await api.chatgpt(action);
        if (current.current !== action) return;
        const settled = pending.current && !next.login;
        pending.current = !!next.login;
        setValue(next);
        if (settled || (!next.login && action.action !== 'status' && action.action !== 'dismiss'))
          reload();
        return next;
      } catch (error) {
        if (current.current !== action) return;
        const code = errorCodeOf(error);
        if (action.action === 'status' && code === 'not_found') {
          setValue(emptyPlan);
          return emptyPlan;
        }
        setFailure(
          code === 'conflict'
            ? action.action === 'status'
              ? 'The desk is busy updating this connection. Check the connection again.'
              : messages.changed
            : code === 'forbidden'
              ? planAccessDenied
              : 'The desk could not check personal draft sign-in. Check the connection and try again.'
        );
      } finally {
        if (current.current === action) {
          current.current = null;
          if (!poll) setWorking(null);
        }
      }
    },
    [api, reload]
  );

  useEffect(() => {
    // The initial limits can predate a restored hold or a sign-out from
    // another tab. Reconcile either outcome once the local profile is known.
    void send({ action: 'status' }).then((initial) => {
      if (initial?.available) readLimits();
    });
    return () => {
      current.current = null;
    };
  }, [send, readLimits]);

  const login = value?.login;
  useEffect(() => {
    if (!login || busy || failure) return;
    // Each validated response carries a fresh login object until the request
    // settles. Schedule only the next check, never overlapping a slow one.
    const timer = window.setTimeout(
      () => void send({ action: 'complete', attempt: login.attempt }),
      2000
    );
    return () => window.clearTimeout(timer);
  }, [login, busy, failure, send]);
  // A manual check or a retry after a failed first read can restore the
  // profile as well. Refresh the runner only after status has settled.
  const check = () => void send({ action: 'status' }).then(readLimits);
  return { value, busy, failure, send, working, check };
}

function DeviceCode({ code }: { code: string }) {
  const field = useRef<HTMLInputElement>(null);
  const [copy, setCopy] = useState<'copied' | 'manual' | null>(null);
  const copyCode = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopy('copied');
    } catch {
      field.current?.focus();
      field.current?.select();
      setCopy('manual');
    }
  };
  return (
    <div className="space-y-2">
      <label htmlFor="codex-device" className="block font-medium">
        One-time code
      </label>
      <div className="plan-code">
        <input
          id="codex-device"
          className={INPUT + ' ph-no-capture font-mono'}
          ref={field}
          value={code}
          readOnly
          autoComplete="off"
          spellCheck={false}
          onFocus={(e) => e.currentTarget.select()}
        />
        <Button onClick={() => void copyCode()}>
          <Copy size={16} aria-hidden="true" />
          Copy code
        </Button>
      </div>
      <p className="empty:hidden text-muted" role="status">
        {copy === 'copied'
          ? 'Code copied.'
          : copy === 'manual'
            ? 'Copy the selected code manually.'
            : null}
      </p>
    </div>
  );
}

function LoginPrompt({
  login,
  plan,
  cancel,
}: {
  login: PlanLogin;
  plan: Model;
  cancel: () => void;
}) {
  const { send, busy, failure } = plan;
  const expiry = Date.parse(login.expires);
  const [expired, setExpired] = useState(() => Date.now() >= expiry);
  useEffect(() => {
    const timer = window.setTimeout(() => setExpired(true), Math.max(0, expiry - Date.now()));
    return () => window.clearTimeout(timer);
  }, [expiry]);
  const device = login.mode === 'device';
  return (
    <div className="plan-prompt ph-no-capture">
      {expired ? (
        <p role="alert">This sign-in has expired. Cancel it to start again.</p>
      ) : (
        <>
          <p>
            {device
              ? 'Open the device sign-in page and enter this code. Only use it for a sign-in you started. Never share it with anyone.'
              : 'Open ChatGPT in a new tab and sign in to Codex. Return here when you finish.'}
          </p>
          {device ? <DeviceCode code={login.code} /> : null}
          <a
            href={login.authorize}
            target="_blank"
            rel="noopener noreferrer"
            referrerPolicy="no-referrer"
            className="plan-authorize"
          >
            {device ? 'Open device sign-in' : 'Open ChatGPT'}{' '}
            <ArrowSquareOut aria-hidden="true" size={17} />
          </a>
          <p className="text-muted">
            {failure ? 'Checking paused.' : 'Waiting for sign-in.'} Expires at{' '}
            <time dateTime={login.expires}>
              {new Date(expiry).toLocaleTimeString(undefined, {
                hour: 'numeric',
                minute: '2-digit',
              })}
            </time>
            .
          </p>
        </>
      )}
      {failure ? (
        <p role="alert" className="text-danger">
          {failure}
        </p>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={cancel} disabled={busy}>
          Cancel sign-in
        </Button>
        {failure ? (
          <Button variant="primary" busy={busy} onClick={() => void send({ action: 'status' })}>
            Retry
          </Button>
        ) : null}
      </div>
    </div>
  );
}

export function PlanPanel({
  plan,
  revision,
  enabled,
  reserve,
  paired,
  pendingEdit,
}: {
  plan: Model;
  revision: number | null;
  enabled: boolean;
  reserve: number | null;
  paired: boolean;
  pendingEdit: boolean;
}) {
  const { value: s, busy, failure, send } = plan;
  const [forget, setForget] = useState<string | null>(null);
  // The original button may disappear after success, or be unavailable while
  // the limits reload. Restore focus only after the relevant control is ready.
  const focusAfter = useRef<'codex-start' | 'attempts' | null>(null);
  useEffect(() => {
    if (s?.login || forget) {
      focusAfter.current = 'codex-start';
      return;
    }
    if (s?.welcome) {
      focusAfter.current = 'attempts';
      return;
    }
    const target = focusAfter.current;
    if (!target || busy || pendingEdit || revision === null) return;
    const id = window.requestAnimationFrame(() => {
      document.getElementById(target)?.focus();
      focusAfter.current = null;
    });
    return () => window.cancelAnimationFrame(id);
  }, [s?.login, s?.welcome, forget, busy, pendingEdit, revision]);
  const refresh = plan.check;
  if (!s)
    return failure ? (
      <div className="space-y-2 text-sm">
        <p role="alert" className="text-danger">
          {failure}
        </p>
        <Button onClick={refresh} busy={busy}>
          Retry
        </Button>
      </div>
    ) : (
      <p role="status" className="text-sm text-muted">
        Checking personal draft connection...
      </p>
    );
  if (!s.available) return null;

  const profile = s.profile;
  const problem = s.notice ?? s.problem;
  const needsChoice = s.problem === 'model' && s.models.length > 0;
  const selected = needsChoice ? '' : (s.model ?? '');
  const locked = busy || pendingEdit || revision === null;
  const cancel = () => {
    if (!busy && s.login) void send({ action: 'cancel', attempt: s.login.attempt });
  };
  const dismiss = () => {
    if (busy) return;
    void send({ action: 'dismiss' });
  };
  const remaining = s.remaining;
  const unavailable = remaining === null;
  const held = reserve === null ? undefined : unavailable || remaining <= reserve;
  return (
    <div className="plan-options min-w-0 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3>
          {profile
            ? enabled && !s.problem
              ? 'Using ChatGPT plan'
              : 'ChatGPT plan connected'
            : 'ChatGPT Codex (optional)'}
        </h3>
        <Manage />
      </div>
      {profile ? (
        <>
          <div className="plan-allowance" data-held={held}>
            <strong>
              {unavailable
                ? 'Allowance unavailable'
                : remaining.toLocaleString(undefined, { maximumFractionDigits: 2 }) + '% remaining'}
            </strong>
            <span>{reserve === null ? 'Reserve unavailable' : 'Reserve ' + reserve + '%'}</span>
            {remaining !== null && reserve !== null && (
              <div
                className="plan-meter"
                role="meter"
                aria-label="Reported Codex allowance"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={remaining}
                aria-valuetext={
                  remaining.toLocaleString(undefined, { maximumFractionDigits: 2 }) +
                  '% remaining. Reserve ' +
                  reserve +
                  '%.'
                }
              >
                <span className="plan-available" style={{ width: remaining + '%' }} />
                <span className="plan-reserve" style={{ width: reserve + '%' }} />
              </div>
            )}
          </div>
          {held && !problem ? (
            <p role="status" className="text-muted">
              {unavailable
                ? 'Drafts wait until Codex can check your allowance.'
                : 'New drafts wait until your remaining allowance is above your reserve.'}
            </p>
          ) : null}
          {s.models.length ? (
            <Field
              label="Draft model"
              htmlFor="draft-model"
              hint={
                enabled
                  ? 'Pause drafts before changing the model.'
                  : 'Models can use your plan at different rates.'
              }
            >
              <select
                id="draft-model"
                className={INPUT}
                value={selected}
                disabled={locked || enabled}
                onChange={(e) => void send({ action: 'model', profile, slug: e.target.value })}
              >
                {!selected ? (
                  <option value="" disabled>
                    Choose a model
                  </option>
                ) : null}
                {s.models.map((m) => (
                  <option key={m.slug} value={m.slug}>
                    {m.name}
                  </option>
                ))}
              </select>
            </Field>
          ) : null}
        </>
      ) : (
        <p className="text-muted">
          Optional direct sign-in for ChatGPT Codex plans. You can also configure OpenRouter,
          Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp, or a LiteLLM AI gateway
          in Model providers or pair a local runner. Sign in only on a trusted installation.
          {paired
            ? ' Your computer stays paired until sign-in succeeds.'
            : ' This desk keeps its own Codex profile.'}{' '}
          Drafts start paused.
        </p>
      )}
      {problem === 'model' && s.model && !needsChoice ? (
        <p role="alert" className="text-danger">
          Your draft model is unavailable.{' '}
          {enabled
            ? 'Pause drafts, then choose Retry connection to see available models.'
            : 'Choose Retry connection to see available models.'}
        </p>
      ) : problem === 'model' && needsChoice ? (
        <p role="alert" className="text-danger">
          Drafts are on hold because the previous model became unavailable.{' '}
          {enabled
            ? 'Pause drafts, then choose a model.'
            : 'Choose a model before you enable drafts.'}
        </p>
      ) : (
        <PlanMessage status={s} enabled={enabled} />
      )}
      {failure && !s.login && !s.welcome && !forget ? (
        <p role="alert" className="text-danger">
          {failure}
        </p>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        {profile ? (
          <>
            <Button
              busy={plan.working === 'retry'}
              disabled={locked || (s.problem === 'remote' && enabled)}
              onClick={() => void send({ action: 'retry', profile })}
            >
              {problem ? 'Retry connection' : 'Refresh allowance'}
            </Button>
            <Button disabled={busy} onClick={() => setForget(profile)}>
              Sign out of ChatGPT
            </Button>
          </>
        ) : (
          <Button
            variant="secondary"
            id="codex-start"
            busy={plan.working === 'start' || revision === null || !!s.login}
            busyLabel={plan.working === 'start' ? 'Starting sign-in...' : 'Sign in with ChatGPT'}
            disabled={locked || !!s.login}
            onClick={() => {
              if (revision !== null) void send({ action: 'start', revision });
            }}
          >
            Sign in with ChatGPT
          </Button>
        )}
        {failure && !s.login && !s.welcome && !forget ? (
          <Button disabled={busy} onClick={refresh}>
            Check again
          </Button>
        ) : null}
      </div>
      {pendingEdit ? (
        <p className="text-muted">Save or discard your edits before changing the connection.</p>
      ) : null}
      <Dialog title="Sign in with ChatGPT" open={!!s.login} onClose={cancel}>
        {s.login ? (
          <LoginPrompt key={s.login.attempt} login={s.login} plan={plan} cancel={cancel} />
        ) : null}
      </Dialog>
      <Dialog
        open={!!profile && s.welcome && !s.login}
        title="Your ChatGPT plan is connected"
        onClose={dismiss}
      >
        <p>
          Drafts start paused. Review the daily attempt limit and the percentage of your Codex
          allowance to keep available. Enable drafts when you are ready.
        </p>
        {problem ? (
          <p className="text-danger" role="alert">
            {messages[problem]}
          </p>
        ) : null}
        {failure ? (
          <p className="text-danger" role="alert">
            {failure}
          </p>
        ) : null}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Manage />
          <Button variant="primary" busy={busy} onClick={dismiss}>
            Review limits
          </Button>
        </div>
      </Dialog>
      <Dialog
        open={!!forget && forget === profile}
        title="Sign out of ChatGPT here?"
        onClose={() => {
          if (!busy) setForget(null);
        }}
      >
        <p>
          This disconnects only this desk's Codex profile. Other sign-ins stay connected. A draft
          already sent may still use your allowance.
        </p>
        {failure ? (
          <p role="alert" className="text-danger">
            {failure}
          </p>
        ) : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button disabled={busy} onClick={() => setForget(null)}>
            Cancel
          </Button>
          <Button
            variant="danger"
            busy={busy}
            onClick={() => {
              if (forget)
                void send({ action: 'signout', profile: forget }).then((next) => {
                  if (next) setForget(null);
                });
            }}
          >
            Confirm sign out
          </Button>
        </div>
      </Dialog>
    </div>
  );
}
