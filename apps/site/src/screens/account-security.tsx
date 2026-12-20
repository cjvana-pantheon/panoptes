// Self-service Account Security modal dialog opened from the header Account menu.
// Allows any signed-in user (administrator or member) on a non-gateway installation with
// local authentication enabled to manage their own local password and WebAuthn passkeys.
import { Key, LockKey, Plus, ShieldCheck, Trash } from '@phosphor-icons/react';
import {
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';
import { errorCodeOf } from '../api.js';
import {
  deleteAccountPasskey,
  fetchAccountSecurity,
  removeAccountPassword,
  requestPasskeyRegisterOptions,
  setAccountPassword,
  validateLocalPassword,
  verifyPasskeyRegister,
  type AccountPasskey,
  type AccountSecurity,
} from '../auth-api.js';
import { errorSentence } from '../errors.js';
import { formatTime } from '../format.js';
import { Button, Dialog, Field, INPUT } from '../ui.js';
import {
  classifyWebAuthnError,
  invokePasskeyRegistration,
  isWebAuthnSupported,
} from '../webauthn.js';
import { StatusPill } from './parity-ui.js';

const MAX_PASSKEYS = 10;

export function AccountSecurityDialog({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}): ReactNode {
  const [security, setSecurity] = useState<AccountSecurity | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [revokeOthers, setRevokeOthers] = useState(false);
  const [pwBusy, setPwBusy] = useState(false);
  const [pwError, setPwError] = useState('');
  const [pwNotice, setPwNotice] = useState('');

  const [removeCurrentPassword, setRemoveCurrentPassword] = useState('');
  const [removePwBusy, setRemovePwBusy] = useState(false);
  const [removePwError, setRemovePwError] = useState('');

  const [passkeyLabel, setPasskeyLabel] = useState('');
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [passkeyError, setPasskeyError] = useState('');
  const [passkeyNotice, setPasskeyNotice] = useState('');

  const currentPwRef = useRef<HTMLInputElement>(null);
  const newPwRef = useRef<HTMLInputElement>(null);
  const confirmPwRef = useRef<HTMLInputElement>(null);
  const removePwRef = useRef<HTMLInputElement>(null);
  const passkeyLabelRef = useRef<HTMLInputElement>(null);

  const currentPwId = useId();
  const newPwId = useId();
  const confirmPwId = useId();
  const removePwId = useId();
  const passkeyLabelId = useId();

  const webAuthnSupported = isWebAuthnSupported();
  const anyBusy = pwBusy || removePwBusy || passkeyBusy || deletingId !== null;

  const resetFormState = useCallback(() => {
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
    setRevokeOthers(false);
    setPwError('');
    setPwNotice('');
    setRemoveCurrentPassword('');
    setRemovePwError('');
    setPasskeyLabel('');
    setPasskeyError('');
    setPasskeyNotice('');
  }, []);

  const load = useCallback((signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    void fetchAccountSecurity(signal)
      .then((data) => {
        if (signal?.aborted) return;
        setSecurity(data);
      })
      .catch((error: unknown) => {
        if (signal?.aborted) return;
        setLoadError(errorCodeOf(error));
      })
      .finally(() => {
        if (!signal?.aborted) setLoading(false);
      });
  }, []);

  useEffect(() => {
    if (!open) {
      resetFormState();
      return;
    }
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [load, open, resetFormState]);

  async function handleSavePassword(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!security || pwBusy) return;
    setPwError('');
    setPwNotice('');

    if (security.has_password && currentPassword.length === 0) {
      setPwError('Enter your current password.');
      currentPwRef.current?.focus();
      return;
    }
    const policyError = validateLocalPassword(newPassword);
    if (policyError) {
      setPwError(policyError);
      newPwRef.current?.focus();
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError('New password and confirmation do not match.');
      confirmPwRef.current?.focus();
      return;
    }

    setPwBusy(true);
    const wasReplacing = security.has_password;
    try {
      const reply = await setAccountPassword({
        ...(wasReplacing ? { current_password: currentPassword } : {}),
        new_password: newPassword,
        ...(wasReplacing && revokeOthers ? { revoke_other_sessions: true } : {}),
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setRevokeOthers(false);
      setSecurity((prev) =>
        prev
          ? {
              ...prev,
              has_password: true,
              password_updated_at: reply.updated_at,
            }
          : prev
      );
      setPwNotice(
        wasReplacing
          ? revokeOthers
            ? 'Password updated. Other sessions were signed out.'
            : 'Password updated.'
          : 'Local password set.'
      );
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === 'unauthenticated') {
        setPwError('Current password is incorrect.');
        currentPwRef.current?.focus();
      } else if (code === 'conflict') {
        setPwError('Password changed concurrently. Reloading current security state.');
        load();
      } else if (code === 'rate_limited') {
        setPwError('Too many attempts. Wait a minute and try again.');
      } else {
        setPwError(errorSentence(code));
      }
    } finally {
      setPwBusy(false);
    }
  }

  async function handleRemovePassword(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!security || !security.has_password || removePwBusy) return;
    setRemovePwError('');
    setPwNotice('');

    if (removeCurrentPassword.length === 0) {
      setRemovePwError('Enter your current password to remove it.');
      removePwRef.current?.focus();
      return;
    }

    setRemovePwBusy(true);
    try {
      await removeAccountPassword(removeCurrentPassword);
      setRemoveCurrentPassword('');
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSecurity((prev) =>
        prev
          ? {
              ...prev,
              has_password: false,
              password_updated_at: null,
            }
          : prev
      );
      setPwNotice('Local password removed.');
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === 'unauthenticated') {
        setRemovePwError('Current password is incorrect.');
        removePwRef.current?.focus();
      } else if (code === 'conflict') {
        setRemovePwError('Password changed concurrently. Reloading current security state.');
        load();
      } else if (code === 'rate_limited') {
        setRemovePwError('Too many attempts. Wait a minute and try again.');
      } else {
        setRemovePwError(errorSentence(code));
      }
    } finally {
      setRemovePwBusy(false);
    }
  }

  async function handleRegisterPasskey(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!security || passkeyBusy) return;
    setPasskeyError('');
    setPasskeyNotice('');

    const trimmed = passkeyLabel.trim();
    if (trimmed.length === 0 || trimmed.length > 80) {
      setPasskeyError('Enter a passkey label between 1 and 80 characters.');
      passkeyLabelRef.current?.focus();
      return;
    }
    if (!webAuthnSupported) {
      setPasskeyError('This browser does not support WebAuthn passkeys.');
      return;
    }

    setPasskeyBusy(true);
    try {
      const options = await requestPasskeyRegisterOptions();
      let attestation;
      try {
        attestation = await invokePasskeyRegistration(options);
      } catch (webAuthnError) {
        const classified = classifyWebAuthnError(webAuthnError, 'register');
        if (classified.cancelled) {
          setPasskeyNotice(classified.message);
        } else {
          setPasskeyError(classified.message);
        }
        return;
      }
      const created = await verifyPasskeyRegister(trimmed, attestation);
      setPasskeyLabel('');
      setSecurity((prev) =>
        prev
          ? {
              ...prev,
              passkeys: [created, ...prev.passkeys],
            }
          : prev
      );
      setPasskeyNotice(`Passkey "${created.label}" registered.`);
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === 'conflict') {
        setPasskeyError(
          'This passkey is already registered or the limit of 10 passkeys was reached.'
        );
      } else if (code === 'rate_limited') {
        setPasskeyError('Too many passkey requests. Wait a minute and try again.');
      } else {
        setPasskeyError(errorSentence(code));
      }
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function handleDeletePasskey(passkey: AccountPasskey): Promise<void> {
    if (!security || deletingId !== null) return;
    setPasskeyError('');
    setPasskeyNotice('');
    setDeletingId(passkey.id);
    try {
      await deleteAccountPasskey(passkey.id);
      setSecurity((prev) =>
        prev
          ? {
              ...prev,
              passkeys: prev.passkeys.filter((item) => item.id !== passkey.id),
            }
          : prev
      );
      setPasskeyNotice(`Passkey "${passkey.label}" deleted.`);
    } catch (error) {
      const code = errorCodeOf(error);
      if (code === 'not_found') {
        setSecurity((prev) =>
          prev
            ? {
                ...prev,
                passkeys: prev.passkeys.filter((item) => item.id !== passkey.id),
              }
            : prev
        );
        setPasskeyNotice(`Passkey "${passkey.label}" was already removed.`);
      } else {
        setPasskeyError(errorSentence(code));
      }
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <Dialog
      title="Account security"
      open={open}
      onClose={() => {
        if (!anyBusy) onClose();
      }}
    >
      <div className="ph-no-capture flex flex-col gap-5 text-sm">
        <p className="text-xs text-muted">
          Manage your local Panoptes sign-in credentials. Passwords are stored as salted scrypt
          hashes and passkeys verify hardware-backed WebAuthn assertions.
        </p>

        {loading && !security ? (
          <p role="status" className="text-sm text-muted">
            Loading account security settings...
          </p>
        ) : null}

        {loadError ? (
          <div role="alert" className="flex flex-col gap-2 text-sm text-danger">
            <p>
              {loadError === 'forbidden'
                ? 'Local password and passkey management is disabled on this installation.'
                : errorSentence(loadError)}
            </p>
            {loadError !== 'forbidden' ? (
              <div>
                <Button onClick={() => load()}>Retry</Button>
              </div>
            ) : null}
          </div>
        ) : null}

        {security ? (
          <>
            <section
              aria-labelledby="account-password-heading"
              className="flex flex-col gap-3 border-t border-line pt-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3
                  id="account-password-heading"
                  className="inline-flex items-center gap-2 text-sm font-semibold text-ink"
                >
                  <LockKey size={16} aria-hidden="true" />
                  Local password
                </h3>
                {security.has_password ? (
                  <StatusPill tone="go" dot>
                    Password set
                  </StatusPill>
                ) : (
                  <StatusPill tone="neutral">No local password set</StatusPill>
                )}
              </div>

              {security.has_password && security.password_updated_at ? (
                <p className="text-xs text-muted">
                  Last updated {formatTime(security.password_updated_at)}
                </p>
              ) : null}

              <form
                className="flex flex-col gap-3"
                onSubmit={(e) => void handleSavePassword(e)}
                noValidate
              >
                {security.has_password ? (
                  <Field label="Current password" htmlFor={currentPwId}>
                    <input
                      ref={currentPwRef}
                      id={currentPwId}
                      type="password"
                      autoComplete="current-password"
                      maxLength={128}
                      className={`${INPUT} ph-no-capture`}
                      value={currentPassword}
                      disabled={pwBusy}
                      aria-invalid={pwError.includes('Current password') || undefined}
                      onChange={(e) => {
                        setCurrentPassword(e.target.value);
                        if (pwError) setPwError('');
                      }}
                    />
                  </Field>
                ) : null}

                <Field
                  label="New password"
                  htmlFor={newPwId}
                  hint="12 to 128 characters. Avoid whitespace-only or single repeated characters."
                >
                  <input
                    ref={newPwRef}
                    id={newPwId}
                    type="password"
                    autoComplete="new-password"
                    maxLength={128}
                    className={`${INPUT} ph-no-capture`}
                    value={newPassword}
                    disabled={pwBusy}
                    aria-invalid={pwError.includes('Password must') || undefined}
                    onChange={(e) => {
                      setNewPassword(e.target.value);
                      if (pwError) setPwError('');
                    }}
                  />
                </Field>

                <Field label="Confirm password" htmlFor={confirmPwId}>
                  <input
                    ref={confirmPwRef}
                    id={confirmPwId}
                    type="password"
                    autoComplete="new-password"
                    maxLength={128}
                    className={`${INPUT} ph-no-capture`}
                    value={confirmPassword}
                    disabled={pwBusy}
                    aria-invalid={pwError.includes('do not match') || undefined}
                    onChange={(e) => {
                      setConfirmPassword(e.target.value);
                      if (pwError) setPwError('');
                    }}
                  />
                </Field>

                {security.has_password ? (
                  <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-xs text-ink">
                    <input
                      type="checkbox"
                      checked={revokeOthers}
                      disabled={pwBusy}
                      onChange={(e) => setRevokeOthers(e.target.checked)}
                    />
                    <span>Sign out other sessions</span>
                  </label>
                ) : null}

                {pwError ? (
                  <p role="alert" className="text-xs text-danger">
                    {pwError}
                  </p>
                ) : null}
                {pwNotice ? (
                  <p role="status" className="text-xs text-success">
                    {pwNotice}
                  </p>
                ) : null}

                <div className="flex flex-wrap justify-end gap-2">
                  <Button
                    type="submit"
                    variant="primary"
                    busy={pwBusy}
                    busyLabel="Saving..."
                    disabled={removePwBusy}
                  >
                    {security.has_password ? 'Change password' : 'Set password'}
                  </Button>
                </div>
              </form>

              {security.has_password ? (
                <details className="rounded-[var(--radius-control)] border border-line bg-sunken px-3 py-2">
                  <summary className="cursor-pointer py-1 text-xs font-medium text-danger">
                    Remove local password
                  </summary>
                  <form
                    className="mt-2 flex flex-col gap-3 pb-1"
                    onSubmit={(e) => void handleRemovePassword(e)}
                    noValidate
                  >
                    <p className="text-xs text-muted">
                      Removing your local password stops email-and-password sign-in. Ensure you can
                      still sign in with a passkey, SSO, or an administrator sign-in link.
                    </p>
                    <Field label="Current password to remove" htmlFor={removePwId}>
                      <input
                        ref={removePwRef}
                        id={removePwId}
                        type="password"
                        autoComplete="current-password"
                        maxLength={128}
                        className={`${INPUT} ph-no-capture`}
                        value={removeCurrentPassword}
                        disabled={removePwBusy}
                        aria-invalid={removePwError !== '' || undefined}
                        onChange={(e) => {
                          setRemoveCurrentPassword(e.target.value);
                          if (removePwError) setRemovePwError('');
                        }}
                      />
                    </Field>
                    {removePwError ? (
                      <p role="alert" className="text-xs text-danger">
                        {removePwError}
                      </p>
                    ) : null}
                    <div className="flex justify-end">
                      <Button
                        type="submit"
                        variant="danger"
                        busy={removePwBusy}
                        busyLabel="Removing..."
                        disabled={pwBusy}
                      >
                        Remove password
                      </Button>
                    </div>
                  </form>
                </details>
              ) : null}
            </section>

            <section
              aria-labelledby="account-passkeys-heading"
              className="flex flex-col gap-3 border-t border-line pt-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3
                  id="account-passkeys-heading"
                  className="inline-flex items-center gap-2 text-sm font-semibold text-ink"
                >
                  <Key size={16} aria-hidden="true" />
                  Passkeys (WebAuthn / FIDO2)
                </h3>
                <span className="font-mono text-xs text-muted">
                  {security.passkeys.length} / {MAX_PASSKEYS}
                </span>
              </div>

              {security.passkeys.length === 0 ? (
                <p className="text-xs text-muted">
                  No passkeys registered yet. Add a device passkey or hardware security key for
                  passwordless sign-in.
                </p>
              ) : (
                <ul className="divide-y divide-line rounded-[var(--radius-control)] border border-line bg-sunken">
                  {security.passkeys.map((passkey) => (
                    <li
                      key={passkey.id}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                    >
                      <div className="min-w-0 [overflow-wrap:anywhere]">
                        <p className="font-medium text-ink">{passkey.label}</p>
                        <p className="text-xs text-muted">
                          Added {formatTime(passkey.created_at)} &middot; Last used{' '}
                          {passkey.last_used_at ? formatTime(passkey.last_used_at) : 'Never'}
                        </p>
                      </div>
                      <Button
                        variant="danger"
                        aria-label={`Delete passkey ${passkey.label}`}
                        busy={deletingId === passkey.id}
                        busyLabel="Deleting..."
                        disabled={passkeyBusy || (deletingId !== null && deletingId !== passkey.id)}
                        onClick={() => void handleDeletePasskey(passkey)}
                      >
                        <Trash size={14} aria-hidden="true" />
                        Delete
                      </Button>
                    </li>
                  ))}
                </ul>
              )}

              <form
                className="flex flex-col gap-3"
                onSubmit={(e) => void handleRegisterPasskey(e)}
                noValidate
              >
                <Field
                  label="Passkey label"
                  htmlFor={passkeyLabelId}
                  hint="Name this device or hardware key (for example, MacBook Touch ID or YubiKey 5)."
                >
                  <input
                    ref={passkeyLabelRef}
                    id={passkeyLabelId}
                    type="text"
                    maxLength={80}
                    placeholder="MacBook Touch ID"
                    className={`${INPUT} ph-no-capture`}
                    value={passkeyLabel}
                    disabled={
                      !webAuthnSupported || passkeyBusy || security.passkeys.length >= MAX_PASSKEYS
                    }
                    aria-invalid={passkeyError !== '' || undefined}
                    onChange={(e) => {
                      setPasskeyLabel(e.target.value);
                      if (passkeyError) setPasskeyError('');
                    }}
                  />
                </Field>

                {!webAuthnSupported ? (
                  <p className="text-xs text-muted">
                    This browser does not support WebAuthn passkeys.
                  </p>
                ) : security.passkeys.length >= MAX_PASSKEYS ? (
                  <p className="text-xs text-muted">
                    Maximum of {MAX_PASSKEYS} passkeys reached. Delete an existing passkey before
                    registering another.
                  </p>
                ) : null}

                {passkeyError ? (
                  <p role="alert" className="text-xs text-danger">
                    {passkeyError}
                  </p>
                ) : null}
                {passkeyNotice ? (
                  <p role="status" className="text-xs text-success">
                    {passkeyNotice}
                  </p>
                ) : null}

                <div className="flex flex-wrap justify-end gap-2">
                  <Button
                    type="submit"
                    variant="secondary"
                    busy={passkeyBusy}
                    busyLabel="Waiting for passkey..."
                    disabled={
                      !webAuthnSupported ||
                      passkeyBusy ||
                      security.passkeys.length >= MAX_PASSKEYS ||
                      passkeyLabel.trim().length === 0
                    }
                  >
                    <Plus size={15} aria-hidden="true" />
                    Register passkey
                  </Button>
                </div>
              </form>
            </section>
          </>
        ) : null}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
          <span className="inline-flex items-center gap-1.5 text-xs text-muted">
            <ShieldCheck size={14} aria-hidden="true" />
            Protected by scrypt &amp; WebAuthn
          </span>
          <Button disabled={anyBusy} onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
