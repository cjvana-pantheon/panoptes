// API tokens: the list, creating one (its value shown once, in the dialog only), and revoking one
// after a confirmation that names it.

import type { Scope } from '@panoptes/core';
import {
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import {
  type McpOnboardingInfo,
  type Token,
  createdTokenSchema,
  errorCodeOf,
  pageOf,
  tokenSchema,
} from '../api.js';
import { collectorName } from '@panoptes/core/providers';
import { navigate } from '../navigation.js';
import { ciAccess, serviceScopes, type CiAccess } from '@panoptes/core/intake';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import {
  SECRET_STORE_RECIPES,
  TOKEN_EXPIRY_WARNING_DAYS,
  buildMcpSmokeTestCommand,
  buildMcpTopologyExamples,
  classifyTokenExpiry,
  summarizeTokenExpiry,
} from './mcp-onboarding.js';
import {
  Button,
  Dialog,
  ErrorNotice,
  Field,
  INPUT,
  Pager,
  ScreenHeader,
  TD,
  TH,
  DataCell,
  TableFrame,
  TableState,
  useApp,
} from '../ui.js';

const PAGE_SIZE = 25;

/**
 * Masks a freshly minted one-time API token for default visual and assistive-technology display.
 * Never exposes secret tail characters until the operator explicitly activates Show token.
 */
export function maskOneTimeToken(raw: string): string {
  return raw.startsWith('panoptes_') ? 'panoptes_...****' : '****';
}

export function OneTimeTokenReveal({
  name,
  value,
  expiresAt,
  revealed,
  copy,
  onToggleReveal,
  onCopy,
  onDone,
}: {
  name: string;
  value: string;
  expiresAt: string;
  revealed: boolean;
  copy: 'idle' | 'copied' | 'failed';
  onToggleReveal: () => void;
  onCopy: () => void;
  onDone: () => void;
}): ReactNode {
  const copyRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    copyRef.current?.focus({ preventScroll: true });
  }, []);
  const displayed = revealed ? value : maskOneTimeToken(value);
  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm">
        The token <span className="ph-no-capture font-medium [overflow-wrap:anywhere]">{name}</span>{' '}
        is ready. Copy it to your credential store now. You cannot view it again.
      </p>
      <p className="text-xs text-muted">
        Expires {formatTime(expiresAt)}. Schedule rotation in your secret store before expiry and
        revoke the old grant afterward.
      </p>
      <div aria-live="off" className="ph-no-capture">
        <code
          data-testid="token-value"
          data-masked={revealed ? 'false' : 'true'}
          aria-live="off"
          aria-label={
            revealed ? 'One-time API token value revealed' : 'One-time API token value masked'
          }
          className="ph-no-capture block rounded-[var(--radius-control)] bg-sunken p-3 font-mono text-sm [overflow-wrap:anywhere]"
        >
          {displayed}
        </code>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button ref={copyRef} variant="primary" onClick={onCopy}>
          Copy token
        </Button>
        <Button aria-pressed={revealed} onClick={onToggleReveal}>
          {revealed ? 'Hide token' : 'Show token'}
        </Button>
        <Button onClick={onDone}>Done</Button>
        <p role="status" className="text-sm">
          {copy === 'copied'
            ? 'Token copied to clipboard'
            : copy === 'failed'
              ? 'Copying failed. Show the token to select and copy it by hand.'
              : ''}
        </p>
      </div>
    </div>
  );
}

export function TokensScreen(): ReactNode {
  const { api, analytics } = useApp();
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<Token | null>(null);
  const [revokeNotice, setRevokeNotice] = useState<string | null>(null);
  const createButtonRef = useRef<HTMLButtonElement>(null);
  const revokedRef = useRef(false);
  // The dialog gives focus back to the Revoke button, which the reload then removes. Move on once
  // the dialog is closed: until then the page behind it is inert and cannot take focus.
  useLayoutEffect(() => {
    if (revoking !== null || !revokedRef.current) return;
    revokedRef.current = false;
    createButtonRef.current?.focus({ preventScroll: true });
  }, [revoking]);
  const cursor = cursors[cursors.length - 1] ?? null;
  const input = { limit: PAGE_SIZE, ...(cursor === null ? {} : { cursor }) };
  const page = useLoad(
    () => api.call('tokens.list', input, pageOf(tokenSchema)),
    JSON.stringify(input)
  );
  const onboarding = useLoad(() => api.mcpOnboarding(), 'mcp-onboarding');
  const items = page.data?.items ?? [];
  const nextCursor = page.data?.next_cursor ?? null;
  const now = Date.now();
  const expirySummary = summarizeTokenExpiry(items, now);

  const closeCreate = useCallback(() => {
    setCreating(false);
    page.reload();
  }, [page]);

  return (
    <div className="flex flex-col gap-5">
      <ScreenHeader title="API tokens">
        <div className="flex flex-wrap gap-2">
          <Button busy={page.loading} busyLabel="Refreshing..." onClick={page.reload}>
            Refresh
          </Button>
          <Button
            ref={createButtonRef}
            variant="primary"
            onClick={() => {
              analytics.track('token_dialog_opened', {});
              setCreating(true);
            }}
          >
            Create token
          </Button>
        </div>
      </ScreenHeader>
      <p className="max-w-3xl text-sm leading-6 text-muted">
        Use a separate expiring token for each MCP client, CI job, or OpenTelemetry service. Pair a
        personal AI draft runner in Investigations.
      </p>
      {page.error === null &&
      (expirySummary.expiringSoonCount > 0 || expirySummary.expiredCount > 0) ? (
        <div
          role="status"
          className="rounded-[var(--radius-control)] border border-line-strong bg-surface px-4 py-3 text-sm"
        >
          <p className="font-semibold text-ink">Token rotation reminder</p>
          <p className="mt-1 text-muted">
            {expirySummary.expiringSoonCount > 0 ? (
              <span className="font-medium text-warn">
                {expirySummary.expiringSoonCount}{' '}
                {expirySummary.expiringSoonCount === 1 ? 'token expires' : 'tokens expire'} within{' '}
                {TOKEN_EXPIRY_WARNING_DAYS} days
                {expirySummary.earliestDays !== null
                  ? ` (earliest in ${expirySummary.earliestDays} ${expirySummary.earliestDays === 1 ? 'day' : 'days'})`
                  : ''}
                .{' '}
              </span>
            ) : null}
            {expirySummary.expiredCount > 0 ? (
              <span className="font-medium text-danger">
                {expirySummary.expiredCount}{' '}
                {expirySummary.expiredCount === 1 ? 'token has expired' : 'tokens have expired'}
                .{' '}
              </span>
            ) : null}
            Create a replacement token, update your client secret store, verify read-only
            connectivity, then revoke the old token.
          </p>
        </div>
      ) : null}
      <TableFrame layout="tokens" label="API tokens">
        <thead role="rowgroup">
          <tr role="row">
            <th scope="col" className={TH}>
              Name
            </th>
            <th scope="col" className={TH}>
              Prefix
            </th>
            <th scope="col" className={TH}>
              Access
            </th>
            <th scope="col" className={TH}>
              State
            </th>
            <th scope="col" className={TH}>
              Created
            </th>
            <th scope="col" className={TH}>
              Expires
            </th>
            <th scope="col" className={TH}>
              Last used
            </th>
            <th scope="col" className={TH}>
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <TableState
            columns={8}
            loading={page.loading && page.data === null}
            error={
              page.error === null ? null : (
                <ErrorNotice
                  code={page.error}
                  surface="page"
                  capability="tokens.list"
                  analytics={analytics}
                />
              )
            }
            empty={items.length === 0}
            emptyText="No API tokens yet. Create one for a CI job or a reporting tool."
          />
          {page.error === null
            ? items.map((token) => {
                const expiry = classifyTokenExpiry(token, now);
                const state = expiry.state;
                return (
                  <tr role="row" key={token.id}>
                    <DataCell
                      label="Name"
                      className={`${TD} ph-no-capture min-w-40 max-w-56 font-medium [overflow-wrap:anywhere]`}
                    >
                      <bdi>{token.name}</bdi>
                      <span
                        id={`owner-${token.id}`}
                        className="mt-1 block text-xs font-normal leading-5 text-muted"
                      >
                        Owned by <bdi>{token.owner_name}</bdi>
                      </span>
                    </DataCell>
                    <DataCell label="Prefix" className={`${TD} ph-no-capture font-mono text-xs`}>
                      {token.prefix}
                    </DataCell>
                    <DataCell
                      label="Access"
                      className={`${TD} ph-no-capture min-w-44 max-w-80 [overflow-wrap:anywhere]`}
                    >
                      {token.collector ? (
                        <>
                          <span className="font-semibold">OpenTelemetry logs</span>
                          <button
                            type="button"
                            className="block mt-1 min-h-8 cursor-pointer text-left text-xs font-medium text-accent hover:underline"
                            aria-label={'View events for ' + token.collector}
                            onClick={() => {
                              if (token.collector)
                                navigate('/events', { state: { collector: token.collector } });
                            }}
                          >
                            {token.collector}
                          </button>
                        </>
                      ) : token.ci ? (
                        <>
                          <span className="font-semibold">
                            {token.ci.purpose === 'report' ? 'Import reports' : 'Check releases'}
                          </span>
                          <span className="mt-1 block text-xs text-muted">
                            {token.ci.repository} / {token.ci.workspace} &middot; {token.ci.branch}
                          </span>
                        </>
                      ) : (
                        token.scopes.map(label).join(', ')
                      )}
                    </DataCell>
                    <DataCell label="State" className={TD}>
                      {state}
                    </DataCell>
                    <DataCell label="Created" className={`${TD} whitespace-nowrap text-muted`}>
                      {formatTime(token.created_at)}
                    </DataCell>
                    <DataCell label="Expires" className={`${TD} whitespace-nowrap text-muted`}>
                      <span>{formatTime(token.expires_at)}</span>
                      {expiry.status === 'expiring_soon' && expiry.daysRemaining !== null ? (
                        <span className="mt-1 block text-xs font-semibold text-warn">
                          Expires in {expiry.daysRemaining}{' '}
                          {expiry.daysRemaining === 1 ? 'day' : 'days'} - rotate soon
                        </span>
                      ) : expiry.status === 'expired' ? (
                        <span className="mt-1 block text-xs font-semibold text-danger">
                          Expired - rotate or revoke
                        </span>
                      ) : null}
                    </DataCell>
                    <DataCell label="Last used" className={`${TD} whitespace-nowrap text-muted`}>
                      {token.last_used_at === null ? 'Never' : formatTime(token.last_used_at)}
                    </DataCell>
                    <DataCell className={`${TD} text-right`}>
                      {state === 'Revoked' ? null : (
                        <Button
                          variant="quiet"
                          aria-label={`Revoke ${token.name}`}
                          aria-describedby={`owner-${token.id}`}
                          onClick={() => setRevoking(token)}
                        >
                          Revoke
                        </Button>
                      )}
                    </DataCell>
                  </tr>
                );
              })
            : null}
        </tbody>
      </TableFrame>
      <Pager
        canPrevious={cursors.length > 1}
        canNext={nextCursor !== null}
        busy={page.loading}
        onPrevious={() => setCursors((stack) => stack.slice(0, -1))}
        onNext={() => {
          if (nextCursor !== null) setCursors((stack) => [...stack, nextCursor]);
        }}
      />
      <McpOnboardingPanel
        info={onboarding.data}
        loading={onboarding.loading}
        error={onboarding.error}
        onRetry={onboarding.reload}
      />
      <CreateTokenDialog open={creating} onClose={closeCreate} />
      <RevokeDialog
        token={revoking}
        onClose={(revoked) => {
          const revokedName = revoking?.name ?? null;
          setRevoking(null);
          if (revoked) {
            if (revokedName !== null) {
              setRevokeNotice(
                `Revoked token ${revokedName}. Create a replacement token and update your secret store if an MCP client still needs access.`
              );
            }
            revokedRef.current = true;
            page.reload();
          }
        }}
      />
      <p role="status" className="sr-only">
        {revokeNotice ?? ''}
      </p>
    </div>
  );
}

function CreateTokenDialog({ open, onClose }: { open: boolean; onClose: () => void }): ReactNode {
  const [submitting, setSubmitting] = useState(false);
  return (
    <Dialog
      open={open}
      title="Create an API token"
      onClose={() => {
        if (!submitting) onClose();
      }}
    >
      {/* Mounted only while open, so the token value lives in this form's state and nowhere else,
          and is gone when the dialog closes. */}
      {open ? (
        <CreateTokenForm onClose={onClose} busy={submitting} setBusy={setSubmitting} />
      ) : null}
    </Dialog>
  );
}

function CreateTokenForm({
  onClose,
  busy,
  setBusy,
}: {
  onClose: () => void;
  busy: boolean;
  setBusy: (busy: boolean) => void;
}): ReactNode {
  const { api, analytics } = useApp();
  const [name, setName] = useState('');
  const [scopes, setScopes] = useState<Scope[]>(['read']);
  const [purpose, setPurpose] = useState<CiAccess['purpose'] | 'collector' | 'custom'>('report');
  const [service, setService] = useState('');
  const collector = collectorName.safeParse(service);
  const [repo, setRepo] = useState('');
  const [workspace, setWorkspace] = useState('.');
  const [branch, setBranch] = useState('');
  const source = ciAccess.safeParse({
    purpose,
    repository: repo.trim(),
    workspace: workspace.trim(),
    branch: branch.trim(),
  });
  const issue =
    !source.success && purpose !== 'custom'
      ? source.error.issues.find(
          (i) =>
            i.path[0] === 'workspace' || (i.path[0] === 'repository' ? repo : branch).length > 0
        )?.message
      : null;

  const [days, setDays] = useState('30');
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<{
    name: string;
    value: string;
    scopes: Scope[];
    expiresAt: string;
  } | null>(null);
  const [copy, setCopy] = useState<'idle' | 'copied' | 'failed'>('idle');
  const [revealed, setRevealed] = useState(false);
  const dayCount = Number(days);
  const valid =
    name.trim() !== '' &&
    name.length <= 100 &&
    (purpose === 'custom'
      ? scopes.length > 0
      : purpose === 'collector'
        ? collector.success
        : source.success) &&
    Number.isInteger(dayCount) &&
    dayCount >= 1 &&
    dayCount <= 365;

  const submit = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    setError(null);
    try {
      const token = await api.call(
        'tokens.create',
        {
          name: name.trim(),
          ...(purpose === 'collector'
            ? { collector: service, scopes: ['run'] }
            : source.success
              ? { ci: source.data, scopes: ['run'] }
              : { scopes }),
          expires_in_days: dayCount,
        },
        createdTokenSchema
      );
      setCreated({
        name: token.name,
        value: token.token,
        scopes: token.scopes,
        expiresAt: token.expires_at,
      });
    } catch (failure) {
      setError(errorCodeOf(failure));
    } finally {
      setBusy(false);
    }
  };

  const copyValue = async (value: string, tokenScopes: Scope[]): Promise<void> => {
    try {
      await navigator.clipboard.writeText(value);
      setCopy('copied');
      analytics.track('token_value_copied', { scopes: tokenScopes });
    } catch {
      setCopy('failed');
    }
  };

  if (created !== null) {
    return (
      <OneTimeTokenReveal
        name={created.name}
        value={created.value}
        expiresAt={created.expiresAt}
        revealed={revealed}
        copy={copy}
        onToggleReveal={() => setRevealed((prev) => !prev)}
        onCopy={() => void copyValue(created.value, created.scopes)}
        onDone={onClose}
      />
    );
  }

  return (
    <form onSubmit={(event) => void submit(event)} className="flex flex-col gap-4">
      <Field
        label="Name"
        htmlFor="token-name"
        hint="What uses it, such as a CI job or a reporting tool."
      >
        <input
          id="token-name"
          className={`${INPUT} ph-no-capture`}
          value={name}
          maxLength={100}
          onChange={(event) => setName(event.target.value)}
        />
      </Field>
      <Field label="Purpose" htmlFor="purpose">
        <select
          id="purpose"
          className={INPUT}
          value={purpose}
          onChange={(e) =>
            setPurpose(
              e.target.value === 'report'
                ? 'report'
                : e.target.value === 'release'
                  ? 'release'
                  : e.target.value === 'collector'
                    ? 'collector'
                    : 'custom'
            )
          }
        >
          <option value="report">Import reports</option>
          <option value="release">Check releases</option>
          <option value="collector">OpenTelemetry logs</option>
          <option value="custom">Custom permissions</option>
        </select>
      </Field>
      {purpose === 'collector' ? (
        <>
          <p className="text-sm text-muted">
            Send structured activity from one service to <code>/v1/logs</code>. This token cannot
            read records, use MCP or manage jobs.
          </p>
          <Field
            htmlFor="log-service"
            label="Service name"
            hint="Match the service.name resource attribute exactly. Use a different name for each environment."
          >
            <input
              id="log-service"
              className={`${INPUT} ph-no-capture`}
              value={service}
              maxLength={95}
              placeholder="shop.checkout"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => setService(e.target.value)}
            />
          </Field>
          {service && !collector.success ? (
            <p role="alert" className="text-sm text-danger">
              {collector.error.issues[0]?.message}
            </p>
          ) : null}
        </>
      ) : purpose === 'custom' ? (
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1.5 text-xs font-semibold text-muted">Scopes</legend>
          <div className="flex flex-wrap gap-x-4 gap-y-2">
            {serviceScopes.map((scope) => (
              <label key={scope} className="inline-flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  className="size-4 accent-[var(--accent)]"
                  checked={scopes.includes(scope)}
                  onChange={(event) =>
                    setScopes((current) =>
                      event.target.checked
                        ? [...current, scope]
                        : current.filter((held) => held !== scope)
                    )
                  }
                />
                {label(scope)}
              </label>
            ))}
          </div>
          <p className="text-sm leading-5 text-muted">
            These permissions apply across every workspace. Read returns records, Triage changes
            work items and Run starts jobs or imports data.
          </p>
        </fieldset>
      ) : (
        <div className="flex flex-col gap-3">
          <p className="text-sm text-muted">
            {purpose === 'report'
              ? 'Preview and import reports only.'
              : 'Evaluate release policies only.'}{' '}
            The repository, workspace and branch must match exactly.
          </p>
          <Field label="Repository" htmlFor="token-repository">
            <input
              id="token-repository"
              className={`${INPUT} ph-no-capture`}
              autoComplete="off"
              spellCheck={false}
              value={repo}
              onChange={(e) => setRepo(e.target.value)}
              placeholder="demo/shop"
              maxLength={100}
            />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field
              label="Workspace"
              htmlFor="token-workspace"
              hint="Use . for the repository root."
            >
              <input
                id="token-workspace"
                className={`${INPUT} ph-no-capture`}
                autoComplete="off"
                spellCheck={false}
                value={workspace}
                onChange={(e) => setWorkspace(e.target.value)}
                placeholder="apps/web"
                maxLength={300}
              />
            </Field>
            <Field label="Branch" htmlFor="token-branch">
              <input
                id="token-branch"
                className={`${INPUT} ph-no-capture`}
                autoComplete="off"
                spellCheck={false}
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="main"
                maxLength={100}
              />
            </Field>
          </div>
          {issue ? (
            <p role="alert" className="text-sm text-danger">
              {issue}
            </p>
          ) : null}
        </div>
      )}
      <Field label="Expires after (days)" htmlFor="token-days" hint="From 1 to 365.">
        <input
          id="token-days"
          type="number"
          min={1}
          max={365}
          inputMode="numeric"
          className={`${INPUT} max-w-32`}
          value={days}
          onChange={(event) => setDays(event.target.value)}
        />
      </Field>
      {error === null ? null : (
        <ErrorNotice
          code={error}
          surface="dialog"
          capability="tokens.create"
          analytics={analytics}
        />
      )}
      {!valid ? (
        <p className="text-xs text-muted">
          {purpose === 'custom'
            ? 'Enter a token label, select at least one scope, and set an expiry between 1 and 365 days to enable creation.'
            : purpose === 'collector'
              ? 'Enter a token label, a valid lowercase service name, and an expiry between 1 and 365 days to enable creation.'
              : 'Enter a token label, repository, workspace, branch, and an expiry between 1 and 365 days to enable creation.'}
        </p>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button disabled={busy} onClick={onClose}>
          Cancel
        </Button>
        <Button
          type="submit"
          variant="primary"
          disabled={!valid}
          busy={busy}
          busyLabel="Creating..."
        >
          Create token
        </Button>
      </div>
    </form>
  );
}

function RevokeDialog({
  token,
  onClose,
}: {
  token: Token | null;
  onClose: (revoked: boolean) => void;
}): ReactNode {
  const { api, analytics } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const cancel = useCallback(() => {
    if (busy) return;
    if (token !== null) analytics.track('token_revoke_cancelled', { scopes: token.scopes });
    setError(null);
    onClose(false);
  }, [analytics, token, onClose, busy]);
  const confirm = async (): Promise<void> => {
    if (token === null || busy) return;
    analytics.track('token_revoke_confirmed', { scopes: token.scopes });
    setBusy(true);
    setError(null);
    try {
      await api.call('tokens.revoke', { id: token.id }, tokenSchema.pick({ id: true }));
      onClose(true);
    } catch (failure) {
      setError(errorCodeOf(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open={token !== null} title="Revoke this token?" onClose={cancel}>
      {token === null ? null : (
        <>
          <p className="ph-no-capture text-sm [overflow-wrap:anywhere]">
            <bdi className="font-medium">{token.name}</bdi> belongs to{' '}
            <bdi className="font-medium">{token.owner_name}</bdi>. Anything using this token (prefix{' '}
            <span className="font-mono">{token.prefix}</span>) stops working at once. This cannot be
            undone.
          </p>
          {error === null ? null : (
            <ErrorNotice
              code={error}
              surface="dialog"
              capability="tokens.revoke"
              analytics={analytics}
            />
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <Button disabled={busy} onClick={cancel}>
              Cancel
            </Button>
            <Button
              variant="danger"
              busy={busy}
              busyLabel="Revoking..."
              onClick={() => void confirm()}
            >
              Revoke token
            </Button>
          </div>
        </>
      )}
    </Dialog>
  );
}

function McpOnboardingPanel({
  info,
  loading,
  error,
  onRetry,
}: {
  info: McpOnboardingInfo | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}): ReactNode {
  const { analytics } = useApp();
  const [copiedKey, setCopiedKey] = useState<'url' | 'smoke' | null>(null);
  const [copyFailed, setCopyFailed] = useState(false);

  const copyText = async (key: 'url' | 'smoke', text: string): Promise<void> => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setCopyFailed(false);
    } catch {
      setCopiedKey(null);
      setCopyFailed(true);
    }
  };

  const topologies = info ? buildMcpTopologyExamples(info) : [];
  const smokeTest = info ? buildMcpSmokeTestCommand(info) : '';
  const primaryUrl =
    info && info.mcp_available
      ? info.private_client_port !== null
        ? `http://127.0.0.1:${info.private_client_port}${info.mcp_path}`
        : info.public_mcp_enabled
          ? `${info.public_url}${info.mcp_path}`
          : null
      : null;

  return (
    <section
      aria-labelledby="mcp-onboarding-heading"
      className="flex min-w-0 flex-col gap-4 rounded-[var(--radius-control)] border border-line bg-surface p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id="mcp-onboarding-heading" className="text-base font-semibold text-ink">
            Connect an MCP client
          </h2>
          <p className="mt-1 max-w-3xl text-sm leading-6 text-muted">
            Use a custom-permission token (start with <strong>Read</strong>) over stateless
            Streamable HTTP at <code className="font-mono text-xs text-ink">/mcp</code>. Purpose-
            limited CI and OpenTelemetry tokens expose zero MCP tools.
          </p>
        </div>
        {info ? (
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-muted">
            <span className="rounded border border-line bg-sunken px-2 py-1 text-ink">
              {info.server_name} {info.server_version}
            </span>
            <span className="rounded border border-line bg-sunken px-2 py-1 text-ink">
              {info.mcp_available && info.private_client_port !== null
                ? `${info.separate_client_listener ? 'Private port' : 'Listener port'} ${info.private_client_port}${info.public_mcp_enabled ? ' + public /mcp' : ''}`
                : info.public_mcp_enabled
                  ? 'Public /mcp enabled'
                  : 'Private listener unset'}
            </span>
            <span className="rounded border border-line bg-sunken px-2 py-1">
              MCP {info.protocol_version}
            </span>
          </div>
        ) : null}
      </div>

      {loading && info === null ? (
        <p className="text-sm text-muted" role="status">
          Loading MCP connection details...
        </p>
      ) : null}

      {error !== null && info === null ? (
        <div className="flex flex-wrap items-center gap-3">
          <ErrorNotice
            code={error}
            surface="page"
            capability={null}
            analytics={analytics}
            internalMessage="MCP connection metadata is temporarily unavailable."
          />
          <Button variant="quiet" onClick={onRetry}>
            Reload MCP settings
          </Button>
        </div>
      ) : null}

      {info !== null && !info.mcp_available ? (
        <div className="rounded-[var(--radius-control)] border border-line-strong bg-sunken p-4 text-sm text-muted">
          <p className="font-semibold text-warn">Private MCP listener is not configured</p>
          <p className="mt-1 leading-6">{info.origin_check_required}</p>
        </div>
      ) : null}

      {info !== null &&
      info.mcp_available &&
      (info.private_client_port !== null || info.public_mcp_enabled) ? (
        <div className="flex min-w-0 flex-col gap-5">
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-ink">
                {info.private_client_port !== null
                  ? `1. Choose a connection path (port ${info.private_client_port})`
                  : `1. Choose a connection path (${info.public_url}${info.mcp_path})`}
              </h3>
              {primaryUrl ? (
                <Button variant="quiet" onClick={() => void copyText('url', primaryUrl)}>
                  {info.private_client_port !== null
                    ? 'Copy loopback MCP URL'
                    : 'Copy public MCP URL'}
                </Button>
              ) : null}
            </div>
            <div className="grid min-w-0 gap-3 md:grid-cols-2">
              {topologies.map((topology) => (
                <div
                  key={topology.id}
                  className="flex min-w-0 flex-col gap-2 rounded-[var(--radius-control)] border border-line bg-page p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-medium text-ink">{topology.title}</span>
                    <span className="rounded border border-line bg-sunken px-1.5 py-0.5 text-xs text-muted">
                      {topology.badge}
                    </span>
                  </div>
                  <code className="block max-w-full rounded bg-sunken px-2.5 py-1.5 font-mono text-xs text-ink [overflow-wrap:anywhere]">
                    {topology.endpoint}
                  </code>
                  {topology.command ? (
                    <pre className="max-w-full rounded bg-sunken px-2.5 py-2 font-mono text-xs text-ink whitespace-pre-wrap [overflow-wrap:anywhere]">
                      <code>{topology.command}</code>
                    </pre>
                  ) : null}
                  <p className="text-xs leading-5 text-muted">{topology.note}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="flex min-w-0 flex-col gap-2 rounded-[var(--radius-control)] border border-line bg-page p-4">
            <h3 className="text-sm font-semibold text-ink">
              2. Origin header check (avoiding 403 Unexpected request origin)
            </h3>
            <p className="text-xs leading-5 text-muted">{info.origin_check_required}</p>
            <p className="text-xs leading-5 text-muted">
              Browser origin: <code className="font-mono text-ink">{info.public_url}</code> &middot;{' '}
              Additional <code className="font-mono text-ink">PANOPTES_ALLOWED_ORIGINS</code>:{' '}
              <span className="text-ink">
                {info.has_allowed_origins ? 'Configured' : 'Not configured'}
              </span>
              . Non-browser clients should omit <code className="font-mono text-ink">Origin</code>{' '}
              unless explicitly required.
            </p>
          </div>

          <div className="flex min-w-0 flex-col gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-4">
            <h3 className="text-sm font-semibold text-ink">
              3. Store bearer tokens in a secret store
            </h3>
            <p className="text-xs leading-5 text-muted">
              Never paste plaintext bearer tokens into{' '}
              <code className="font-mono text-ink">.mcp.json</code>, editor config files, shell
              history, or git repositories. Load{' '}
              <code className="font-mono text-ink">PANOPTES_MCP_TOKEN</code> from your OS secret
              store or a <code className="font-mono text-ink">chmod 600</code> env file at runtime.
            </p>
            <div className="grid min-w-0 gap-2.5 md:grid-cols-2">
              {SECRET_STORE_RECIPES.map((recipe) => (
                <div key={recipe.id} className="flex min-w-0 flex-col gap-1">
                  <span className="text-xs font-medium text-ink">{recipe.label}</span>
                  <pre className="max-w-full rounded bg-sunken px-2.5 py-2 font-mono text-xs text-ink whitespace-pre-wrap [overflow-wrap:anywhere]">
                    <code>{recipe.command}</code>
                  </pre>
                </div>
              ))}
            </div>
          </div>

          <div className="flex min-w-0 flex-col gap-2.5 rounded-[var(--radius-control)] border border-line bg-page p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-ink">
                4. Verify with a read-only smoke test (initialize + tools/list)
              </h3>
              <Button variant="quiet" onClick={() => void copyText('smoke', smokeTest)}>
                Copy read-only smoke test
              </Button>
            </div>
            <p className="text-xs leading-5 text-muted">
              Strictly read-only with zero writes. Confirms{' '}
              <code className="font-mono text-ink">
                serverInfo.name = &quot;{info.server_name}&quot;
              </code>{' '}
              (<code className="font-mono text-ink">{info.server_version}</code>) and lists only the
              tools authorized for your token scope.
            </p>
            <pre className="max-w-full rounded bg-sunken p-3 font-mono text-xs text-ink whitespace-pre-wrap [overflow-wrap:anywhere]">
              <code>{smokeTest}</code>
            </pre>
          </div>

          <div className="rounded-[var(--radius-control)] border border-line bg-page px-4 py-3 text-xs leading-5 text-muted">
            <strong className="text-ink">Token expiry and rotation:</strong> All API tokens expire
            after 1 to 365 days. Tokens expiring within {TOKEN_EXPIRY_WARNING_DAYS} days and expired
            tokens are highlighted in the table above. Before expiry, mint a replacement token,
            update your secret store, re-run the read-only smoke test, and revoke the superseded
            token.
          </div>

          <p role="status" className="sr-only">
            {copiedKey === 'url'
              ? 'Copied loopback MCP URL to the clipboard.'
              : copiedKey === 'smoke'
                ? 'Copied read-only MCP smoke test command to the clipboard.'
                : copyFailed
                  ? 'Copying failed. Select the text and copy it by hand.'
                  : ''}
          </p>
        </div>
      ) : null}
    </section>
  );
}
