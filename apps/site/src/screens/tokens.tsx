// API tokens: the list, creating one (its value shown once, in the dialog only), and revoking one
// after a confirmation that names it.

import type { Scope } from '@panoptes/core';
import { type FormEvent, type ReactNode, useCallback, useState } from 'react';
import { type Token, createdTokenSchema, errorCodeOf, pageOf, tokenSchema } from '../api.js';
import { collectorName } from '@panoptes/core/providers';
import { navigate } from '../navigation.js';
import { ciAccess, serviceScopes, type CiAccess } from '@panoptes/core/intake';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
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

function tokenState(token: Token, now: number): string {
  if (token.revoked_at !== null) return 'Revoked';
  return new Date(token.expires_at).getTime() <= now ? 'Expired' : 'Active';
}

export function TokensScreen(): ReactNode {
  const { api, analytics } = useApp();
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<Token | null>(null);
  const cursor = cursors[cursors.length - 1] ?? null;
  const input = { limit: PAGE_SIZE, ...(cursor === null ? {} : { cursor }) };
  const page = useLoad(
    () => api.call('tokens.list', input, pageOf(tokenSchema)),
    JSON.stringify(input)
  );
  const items = page.data?.items ?? [];
  const nextCursor = page.data?.next_cursor ?? null;
  const now = Date.now();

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
        Use a separate token for each CI job or OpenTelemetry service. Pair a personal AI draft
        runner in Investigations.
      </p>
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
                const state = tokenState(token, now);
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
                      {formatTime(token.expires_at)}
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
      <CreateTokenDialog open={creating} onClose={closeCreate} />
      <RevokeDialog
        token={revoking}
        onClose={(revoked) => {
          setRevoking(null);
          if (revoked) page.reload();
        }}
      />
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
  const [created, setCreated] = useState<{ name: string; value: string; scopes: Scope[] } | null>(
    null
  );
  const [copy, setCopy] = useState<'idle' | 'copied' | 'failed'>('idle');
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
      setCreated({ name: token.name, value: token.token, scopes: token.scopes });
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
      <div className="flex flex-col gap-4">
        <p className="text-sm">
          The token{' '}
          <span className="ph-no-capture font-medium [overflow-wrap:anywhere]">{created.name}</span>{' '}
          is ready. Copy it to your credential store now. You cannot view it again.
        </p>
        <code
          data-testid="token-value"
          className="ph-no-capture block rounded-[var(--radius-control)] bg-sunken p-3 font-mono text-sm [overflow-wrap:anywhere]"
        >
          {created.value}
        </code>
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="primary" onClick={() => void copyValue(created.value, created.scopes)}>
            Copy token
          </Button>
          <Button onClick={onClose}>Done</Button>
          <p role="status" className="text-sm">
            {copy === 'copied'
              ? 'Copied to the clipboard.'
              : copy === 'failed'
                ? 'Copying failed. Select the token and copy it by hand.'
                : ''}
          </p>
        </div>
      </div>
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
          Enter a token label, select at least one scope, and set an expiry between 1 and 365 days
          to enable creation.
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
