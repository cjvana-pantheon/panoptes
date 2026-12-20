import { useState, type FormEvent } from 'react';
import { z } from 'zod';
import { ArrowClockwise, Copy, UserPlus } from '@phosphor-icons/react';
import { gatewayMetaInfo } from '../access.js';
import { accountSchema, errorCodeOf } from '../api.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, Pager, ScreenHeader, useApp } from '../ui.js';
import { errorSentence } from '../errors.js';

const item = accountSchema.extend({
  disabled_at: z.iso.datetime().nullable(),
  created_at: z.iso.datetime(),
  sessions: z.int(),
  keys: z.int(),
});
const people = z.object({ items: z.array(item), more: z.boolean() });
const link = z.object({ signin_token: z.string(), expires_at: z.iso.datetime() });
const resetCredentialsResult = z.object({
  account_id: z.string(),
  password_cleared: z.boolean(),
  passkeys_cleared: z.int().min(0),
  sessions_revoked: z.int().min(0),
});
type Person = z.infer<typeof item>;
const labels = {
  suspend: 'Suspend access',
  restore: 'Restore access',
  admin: 'Make administrator',
  member: 'Make member',
  revoke: 'Revoke sessions and tokens',
  reset: 'Reset credentials',
  link: 'Create sign-in link',
};
type Action = keyof typeof labels;
type Plan = { person: Person; action: Action };

function changeNotice(action: Action, cloudflareAccess: boolean, gatewayName: string) {
  if (action === 'link')
    return 'This invalidates earlier unused links. The new link grants access to this account for one sign-in within 15 minutes.';
  if (action === 'reset')
    return 'Selected local credentials will be cleared immediately and all active sessions for this account will be revoked. You cannot undo this action.';
  if (action === 'restore')
    return cloudflareAccess
      ? `This restores the previous role. The person must sign in again through ${gatewayName}.`
      : 'This restores the previous role. The person will need a new sign-in link.';
  return cloudflareAccess
    ? 'This immediately revokes all desk sessions, API tokens and AI draft connections for this account. Your external access gateway policy stays the same.'
    : 'This immediately revokes all sessions, sign-in links, API tokens and AI draft connections for this account.';
}

export function PeopleScreen() {
  const { api, account, cloudflareAccess } = useApp();
  const gatewayName = gatewayMetaInfo().providerName;
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const [pages, setPages] = useState<string[]>([]);
  const after = pages.at(-1);
  const { data, error, loading, reload } = useLoad(
    () => api.call('people.list', { search, after }, people),
    JSON.stringify([search, after])
  );
  const [adding, setAdding] = useState(false);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const [notice, setNotice] = useState('');
  const [issued, setIssued] = useState<z.infer<typeof link> | null>(null);
  const [copied, setCopied] = useState(false);
  const [clearPassword, setClearPassword] = useState(true);
  const [clearPasskeys, setClearPasskeys] = useState(true);
  const close = () => {
    if (!busy) {
      setAdding(false);
      setPlan(null);
      setProblem('');
      setIssued(null);
      setCopied(false);
      setClearPassword(true);
      setClearPasskeys(true);
    }
  };
  const applySearch = (value: string) => {
    setPages([]);
    setSearch(value.trim());
    setDraft(value.trim());
    setNotice('');
  };
  const add = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busy) return;
    const form = new FormData(e.currentTarget);
    const display_name = z.string().catch('').parse(form.get('name')).trim();
    const email = z.string().catch('').parse(form.get('email')).trim();
    if (!display_name || !z.email().safeParse(email).success) {
      setProblem('Enter a name and a complete email address.');
      return;
    }
    setBusy(true);
    setProblem('');
    try {
      const user = await api.call(
        'accounts.create',
        { display_name, email, role: form.get('role') },
        accountSchema
      );
      setAdding(false);
      applySearch(user.email);
      setNotice(
        'Added ' +
          user.display_name +
          (cloudflareAccess
            ? `. Check that the desk and ${gatewayName} both allow this email address.`
            : '. Create a sign-in link to give them access.')
      );
      reload();
    } catch (err) {
      const code = errorCodeOf(err);
      setProblem(
        code === 'conflict'
          ? 'This email address is already registered. Search for the existing account.'
          : errorSentence(code)
      );
    } finally {
      setBusy(false);
    }
  };
  const confirm = async () => {
    if (!plan || busy) return;
    const { action, person } = plan;
    setBusy(true);
    setProblem('');
    try {
      if (action === 'link') {
        setIssued(await api.call('accounts.create_signin_link', { account_id: person.id }, link));
      } else if (action === 'reset') {
        if (!clearPassword && !clearPasskeys) {
          setProblem('Select local password, registered passkeys, or both.');
          return;
        }
        const cleared = await api.call(
          'accounts.reset_credentials',
          {
            account_id: person.id,
            clear_password: clearPassword,
            clear_passkeys: clearPasskeys,
          },
          resetCredentialsResult
        );
        setPlan(null);
        const parts: string[] = [];
        if (cleared.password_cleared) parts.push('local password cleared');
        if (cleared.passkeys_cleared > 0) {
          parts.push(
            `${cleared.passkeys_cleared} ${cleared.passkeys_cleared === 1 ? 'passkey' : 'passkeys'} removed`
          );
        }
        const summary =
          parts.length > 0 ? parts.join(', ') : 'no stored local password or passkeys found';
        setNotice(
          `Reset credentials for ${person.display_name}: ${summary}. Sessions revoked: ${cleared.sessions_revoked}.`
        );
        reload();
      } else {
        await api.call(
          'people.update',
          {
            id: person.id,
            was_role: person.role,
            was_active: !person.disabled_at,
            operation: action,
          },
          z.object({ id: z.string() })
        );
        setPlan(null);
        setNotice(
          action === 'restore'
            ? 'Access restored for ' +
                person.display_name +
                (cloudflareAccess
                  ? `. Ask them to sign in again through ${gatewayName}.`
                  : '. Issue a new sign-in link.')
            : 'Access updated for ' +
                person.display_name +
                (cloudflareAccess
                  ? '. Desk sessions and tokens were revoked.'
                  : '. Sessions, links and tokens were revoked.')
        );
        reload();
      }
    } catch (err) {
      const code = errorCodeOf(err);
      setProblem(
        code === 'conflict'
          ? 'This account changed. Close the dialog and check its current role and access.'
          : errorSentence(code)
      );
      if (code === 'conflict') reload();
    } finally {
      setBusy(false);
    }
  };
  const copy = async () => {
    if (!issued) return;
    setProblem('');
    setCopied(false);
    if (Date.parse(issued.expires_at) <= Date.now()) {
      setProblem('This link expired. Close the dialog and issue another link.');
      return;
    }
    try {
      const url = new URL('/signin', window.location.origin);
      url.searchParams.set('token', issued.signin_token);
      await navigator.clipboard.writeText(url.href);
      setCopied(true);
    } catch {
      setProblem(
        'Clipboard unavailable. Allow clipboard access in this browser and try again. A secure origin or localhost is required.'
      );
    }
  };
  return (
    <div className="space-y-5">
      <ScreenHeader title="Team access">
        <Button busy={loading} onClick={reload}>
          <ArrowClockwise size={16} />
          Refresh
        </Button>
        <Button
          variant="primary"
          onClick={() => {
            setNotice('');
            setAdding(true);
          }}
        >
          <UserPlus size={17} />
          Add person
        </Button>
      </ScreenHeader>
      <p className="max-w-3xl text-sm leading-6 text-muted">
        Members can review reports, manage cases and use personal investigation tools.
        Administrators also manage team access, integrations, approvals and workspace policy.
      </p>
      {cloudflareAccess ? (
        <p className="max-w-3xl text-sm leading-6 text-muted">
          Sign-in requires an active account here. The desk and {gatewayName} must both allow the
          same email address. Adding a person leaves both policies unchanged.
        </p>
      ) : null}
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          applySearch(draft);
        }}
      >
        <div className="min-w-36 max-w-lg flex-1">
          <Field htmlFor="people-search" label="Name or email">
            <input
              type="search"
              id="people-search"
              maxLength={254}
              className={`${INPUT} ph-no-capture`}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
          </Field>
        </div>
        <Button type="submit">Search</Button>
        {draft || search ? <Button onClick={() => applySearch('')}>Clear</Button> : null}
      </form>
      {notice ? (
        <p
          role="status"
          className="ph-no-capture text-sm font-semibold text-success [overflow-wrap:anywhere]"
        >
          {notice}
        </p>
      ) : null}
      {error ? (
        <div role="alert" className="space-y-2 text-sm text-danger">
          <p>{errorSentence(error)}</p>
          <Button onClick={reload}>Retry</Button>
        </div>
      ) : null}
      {loading ? (
        <p role="status" className="text-sm text-muted">
          Loading accounts...
        </p>
      ) : null}
      {data && !loading ? (
        <>
          {data.items.length === 0 ? (
            <p role="status" className="rounded-xl border border-line bg-surface p-6 text-sm">
              No matching accounts. Try a shorter name or clear the search.
            </p>
          ) : (
            <ul className="divide-y divide-line rounded-xl border border-line bg-surface">
              {data.items.map((person) => {
                const self = account.id === person.id;
                const actions: Action[] = person.disabled_at
                  ? ['restore']
                  : [person.role === 'admin' ? 'member' : 'admin', 'revoke', 'suspend'];
                if (!cloudflareAccess && !person.disabled_at) {
                  actions.unshift('link');
                  actions.splice(3, 0, 'reset');
                }
                return (
                  <li
                    key={person.id}
                    className="flex flex-wrap items-center justify-between gap-3 p-4 text-sm"
                  >
                    <div className="ph-no-capture min-w-0 space-y-1 [overflow-wrap:anywhere]">
                      <h2 className="font-bold">
                        {person.display_name} {self ? '(you)' : ''}
                      </h2>
                      <p>{person.email}</p>
                      <p className="text-xs leading-5 text-muted">
                        {person.role === 'admin' ? 'Administrator' : 'Member'} &middot;{' '}
                        {person.disabled_at
                          ? 'Suspended ' + formatTime(person.disabled_at)
                          : 'Active'}{' '}
                        &middot; Sessions {person.sessions} &middot; Tokens {person.keys}
                      </p>
                    </div>
                    {self ? (
                      <p className="max-w-xs text-xs text-muted">
                        A second administrator manages your access.
                      </p>
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        {actions.map((action) => (
                          <Button
                            key={action}
                            variant={action === 'suspend' ? 'danger' : 'secondary'}
                            aria-label={`${labels[action]} for ${person.display_name}`}
                            onClick={() => {
                              setNotice('');
                              setProblem('');
                              setClearPassword(true);
                              setClearPasskeys(true);
                              setPlan({ person, action });
                            }}
                          >
                            {labels[action]}
                          </Button>
                        ))}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </>
      ) : null}
      <Pager
        canPrevious={pages.length > 0}
        canNext={!!data?.more}
        onPrevious={() => setPages((p) => p.slice(0, -1))}
        onNext={() => {
          const id = data?.items.at(-1)?.id;
          if (id) setPages((p) => [...p, id]);
        }}
        busy={loading}
      />
      <Dialog open={adding} title="Add person" onClose={close}>
        {adding ? (
          <form onSubmit={(e) => void add(e)} className="space-y-4">
            <Field label="Full name" htmlFor="new-name">
              <input
                id="new-name"
                name="name"
                className={`${INPUT} ph-no-capture`}
                required
                maxLength={200}
                autoComplete="off"
              />
            </Field>
            <Field label="Email address" htmlFor="new-email">
              <input
                id="new-email"
                name="email"
                className={`${INPUT} ph-no-capture`}
                required
                maxLength={254}
                type="email"
                autoComplete="off"
              />
            </Field>
            <Field
              label="Role"
              htmlFor="new-role"
              hint="Administrators can grant access to other people."
            >
              <select id="new-role" name="role" className={INPUT} defaultValue="member">
                <option value="member">Member</option>
                <option value="admin">Administrator</option>
              </select>
            </Field>
            <p className="text-sm text-muted">
              {cloudflareAccess
                ? `No email is sent. Use the address approved for this desk and ${gatewayName}.`
                : 'No email is sent. You can issue a private sign-in link after creating this account.'}
            </p>
            {problem ? (
              <p role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button disabled={busy} onClick={close}>
                Cancel
              </Button>
              <Button busy={busy} busyLabel="Adding..." variant="primary" type="submit">
                Create account
              </Button>
            </div>
          </form>
        ) : null}
      </Dialog>
      <Dialog
        open={plan !== null}
        title={issued ? 'Sign-in link ready' : plan ? labels[plan.action] : 'Change access'}
        onClose={close}
      >
        {plan ? (
          <>
            <p className="ph-no-capture text-sm [overflow-wrap:anywhere]">
              <strong>{plan.person.display_name}</strong> &middot; {plan.person.email}
            </p>
            <p className="text-sm leading-6 text-muted">
              {issued
                ? 'Send this link only to the intended recipient through a private channel. It can be used once, until ' +
                  formatTime(issued.expires_at) +
                  '. Closing this dialog removes your copy here.'
                : changeNotice(plan.action, cloudflareAccess, gatewayName)}
            </p>
            {plan.action === 'reset' ? (
              <fieldset className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3">
                <legend className="text-xs font-semibold text-ink">Credentials to clear</legend>
                <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm text-ink">
                  <input
                    type="checkbox"
                    checked={clearPassword}
                    disabled={busy}
                    onChange={(e) => {
                      setClearPassword(e.target.checked);
                      if (problem) setProblem('');
                    }}
                  />
                  <span>Clear local password</span>
                </label>
                <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm text-ink">
                  <input
                    type="checkbox"
                    checked={clearPasskeys}
                    disabled={busy}
                    onChange={(e) => {
                      setClearPasskeys(e.target.checked);
                      if (problem) setProblem('');
                    }}
                  />
                  <span>Clear registered passkeys</span>
                </label>
              </fieldset>
            ) : null}
            {problem ? (
              <p role="alert" className="text-sm text-danger">
                {problem}
              </p>
            ) : null}
            {plan.action === 'suspend' || plan.action === 'restore' ? (
              <p className="text-sm leading-6 text-muted">
                The team can claim open tickets while access is suspended. Restoring access
                reactivates remaining assignments. Reassigned tickets stay with their new owners.
              </p>
            ) : null}
            {copied ? (
              <p className="text-sm text-success" role="status">
                Link copied. Clear your clipboard after sharing.
              </p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button disabled={busy} onClick={close}>
                {issued ? 'Close' : 'Cancel'}
              </Button>
              {issued ? (
                <Button variant="primary" onClick={() => void copy()}>
                  <Copy size={17} />
                  Copy link
                </Button>
              ) : (
                <Button
                  busy={busy}
                  busyLabel="Updating..."
                  onClick={() => void confirm()}
                  variant={
                    ['suspend', 'revoke', 'reset'].includes(plan.action) ? 'danger' : 'primary'
                  }
                >
                  {labels[plan.action]}
                </Button>
              )}
            </div>
          </>
        ) : null}
      </Dialog>
    </div>
  );
}
