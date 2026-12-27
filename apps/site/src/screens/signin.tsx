import {
  CaretDown,
  Check,
  Copy,
  Key,
  SignIn,
  TerminalWindow,
  WarningCircle,
} from '@phosphor-icons/react';
import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import { z } from 'zod';
import type { SiteAnalytics } from '../analytics.js';
import { errorCodeOf, type Account } from '../api.js';
import {
  DEFAULT_AUTH_METHODS,
  fetchAuthMethods,
  requestPasskeyLoginOptions,
  signInWithPassword,
  verifyPasskeyLogin,
  type AuthMethods,
} from '../auth-api.js';
import { gatewayMetaInfo, signOutOfAccess, type AccessProblem } from '../access.js';
import {
  HTTP_COOKIE_BLOCKED_SENTENCE,
  PROXY_COOKIE_BLOCKED_SENTENCE,
  REMOTE_HTTP_WARNING_SENTENCE,
  SIGNIN_FAILED_SENTENCE,
  SessionCookieBlockedError,
  errorSentence,
  isRemotePlainHttp,
  type SessionCookieBlockedReason,
} from '../errors.js';
import { Button, Field, INPUT } from '../ui.js';
import { customInstanceTag, getInstanceName } from '../brand-mark.js';
import { classifyWebAuthnError, invokePasskeyLogin, isWebAuthnSupported } from '../webauthn.js';
import assembly from './assembly.webp';
import smallAssembly from './assembly-small.webp';
import './welcome.css';

export { authMethodsSchema, fetchAuthMethods, type AuthMethods } from '../auth-api.js';

export type SignedOutReason =
  'failed' | 'expired' | 'http_cookie_blocked' | 'proxy_cookie_blocked' | null;

function signedOutMessage(reason: Exclude<SignedOutReason, null>): string {
  if (reason === 'failed') return SIGNIN_FAILED_SENTENCE;
  if (reason === 'http_cookie_blocked') return HTTP_COOKIE_BLOCKED_SENTENCE;
  if (reason === 'proxy_cookie_blocked') return PROXY_COOKIE_BLOCKED_SENTENCE;
  return errorSentence('unauthenticated');
}

export const oidcStatusSchema = z.object({
  enabled: z.boolean(),
  label: z.string().min(1).max(48),
});
export type OidcStatus = z.infer<typeof oidcStatusSchema>;

const DEFAULT_OIDC_STATUS: OidcStatus = { enabled: false, label: 'SSO' };

export async function fetchOidcStatus(
  signal?: AbortSignal,
  fetcher: typeof fetch = fetch
): Promise<OidcStatus> {
  try {
    const response = await fetcher('/auth/oidc/status', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      credentials: 'same-origin',
      redirect: 'error',
      ...(signal ? { signal } : {}),
    });
    if (!response.ok) return DEFAULT_OIDC_STATUS;
    const parsed = oidcStatusSchema.safeParse(await response.json());
    return parsed.success ? parsed.data : DEFAULT_OIDC_STATUS;
  } catch {
    return DEFAULT_OIDC_STATUS;
  }
}

type SetupTarget = 'local' | 'compose' | 'k8s';

const SETUP_COMMANDS: Record<
  SetupTarget,
  { label: string; intro: string; command: string; outro: string }
> = {
  local: {
    label: 'Local checkout',
    intro:
      'For host checkouts using compose.db-loopback.yaml (or bare-metal PostgreSQL). For standard Docker Compose without a host database port, switch to the Docker Compose tab.',
    command:
      'pnpm admin:create --email you@example.com --name "Your name" --out "$HOME/first.signin"',
    outro:
      'Open the link in the private file within 15 minutes, then delete the file. Use a new filename to request another link.',
  },
  compose: {
    label: 'Docker Compose',
    intro:
      'Recommended for Docker Compose: runs inside the API container over internal db:5432 with no host database port or host Node/pnpm required.',
    command:
      'docker compose exec -T api node /opt/desk/api/bin/admin-create.js --email you@example.com --name "Your name" --password-stdin',
    outro:
      'Pipe a 12+ character password into standard input (never pass passwords as command-line arguments), then sign in above. Pass --out /tmp/first-<timestamp>.signin instead to issue a 15-minute one-time link inside container /tmp, then delete it after use.',
  },
  k8s: {
    label: 'Kubernetes',
    intro:
      'Run the bundled CLI inside the API Deployment to create an administrator with a local password.',
    command:
      'kubectl exec -i deploy/panoptes-api -- node /opt/desk/api/bin/admin-create.js --email you@example.com --name "Your name" --password-stdin',
    outro:
      'Pipe a 12+ character password into standard input (add -n panoptes if deployed in a dedicated namespace), then sign in above.',
  },
};

function SetupSteps() {
  const [target, setTarget] = useState<SetupTarget>('local');
  const [copy, setCopy] = useState<'copied' | 'failed' | 'idle'>('idle');
  const active = SETUP_COMMANDS[target];
  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(active.command);
      setCopy('copied');
    } catch {
      setCopy('failed');
    }
  }
  return (
    <details
      className="setup-steps"
      onToggle={(e) => {
        if (!e.currentTarget.open) setCopy('idle');
      }}
    >
      <summary>
        <TerminalWindow size={17} aria-hidden="true" />
        Setting up this installation?
        <CaretDown aria-hidden="true" size={16} />
      </summary>
      <div>
        <div className="option-track setup-targets" role="group" aria-label="Deployment method">
          {(['local', 'compose', 'k8s'] as const).map((key) => (
            <button
              key={key}
              type="button"
              aria-pressed={target === key}
              onClick={() => {
                setTarget(key);
                setCopy('idle');
              }}
            >
              {SETUP_COMMANDS[key].label}
            </button>
          ))}
        </div>
        <p>{active.intro}</p>
        <code dir="ltr" tabIndex={0}>
          {active.command}
        </code>
        <div className="copy-example">
          <Button onClick={() => void copyCommand()}>
            {copy === 'copied' ? (
              <Check aria-hidden="true" size={16} />
            ) : (
              <Copy size={16} aria-hidden="true" />
            )}
            Copy command
          </Button>
          <span role="status">
            {copy === 'copied'
              ? 'Command copied.'
              : copy === 'failed'
                ? 'Copy failed. Select the command and copy it manually.'
                : ''}
          </span>
        </div>
        <p>{active.outro}</p>
      </div>
    </details>
  );
}

const requestText = 'Please send me a new one-time sign-in link for Panoptes.';

function RequestLink({ variant = 'primary' }: { variant?: 'primary' | 'secondary' }) {
  const [copy, setCopy] = useState<'ready' | 'copying' | 'copied' | 'failed'>('ready');
  async function copyRequest() {
    setCopy('copying');
    try {
      await navigator.clipboard.writeText(requestText);
      setCopy('copied');
    } catch {
      setCopy('failed');
    }
  }
  return (
    <div className="link-request">
      <Button
        variant={variant}
        busy={copy === 'copying'}
        busyLabel="Copying..."
        onClick={() => void copyRequest()}
      >
        {copy === 'copied' ? (
          <Check size={18} weight="bold" aria-hidden="true" />
        ) : (
          <Copy size={18} aria-hidden="true" />
        )}
        Copy access request
      </Button>
      <div aria-live="polite" aria-atomic="true">
        {copy === 'copied' ? <p>Request copied. Send it to your workspace administrator.</p> : null}
        {copy === 'failed' ? (
          <>
            <p>Copy failed. Select this message and send it to your workspace administrator.</p>
            <p className="request-text" tabIndex={0}>
              {requestText}
            </p>
          </>
        ) : null}
      </div>
    </div>
  );
}

function Assembly() {
  const [fallback, setFallback] = useState(false);
  return (
    <div className="welcome-art" aria-hidden="true">
      <img
        src={fallback ? '/repository.svg' : assembly}
        srcSet={fallback ? undefined : smallAssembly + ' 800w, ' + assembly + ' 1800w'}
        sizes="(max-width: 680px) 80vw, (max-width: 999px) 50vw, min(48vw, 63vh, 840px)"
        onError={fallback ? undefined : () => setFallback(true)}
        width="1800"
        height="1692"
        alt=""
      />
    </div>
  );
}

export function EntryBrand() {
  const instanceName = getInstanceName();
  const tag = customInstanceTag(instanceName);
  return (
    <header className="welcome-header">
      <img src="/logo-panoptes.svg" alt="Panoptes" width="280" height="64" />
      {tag ? <span className="product-name">{tag}</span> : null}
    </header>
  );
}

export const accessSignOutNotice =
  'Signing out also ends your other Cloudflare Access sessions. You will need to sign in again to use those apps.';

export const accessCopy: Record<AccessProblem, { title: string; detail: string }> = {
  expired: {
    title: 'Your session has ended',
    detail: 'Retry to sign in through Cloudflare Access and return to this page.',
  },
  denied: {
    title: 'Workspace access denied',
    detail:
      'Ask an administrator to check your workspace account and approved email address. Sign out to use another account.',
  },
  limited: {
    title: 'Too many sign-in attempts',
    detail: 'Wait a minute before you try again.',
  },
  offline: {
    title: 'Unable to verify access',
    detail:
      'Check your connection and retry. You may need to sign in through Cloudflare Access again.',
  },
  changed: {
    title: 'Your account changed',
    detail: 'Retry to check your current account and permissions.',
  },
  'signed-out': {
    title: 'Signed out',
    detail: 'Retry to sign in again through Cloudflare Access.',
  },
};

// Keep the edit form mounted but out of reach until a read-only check
// confirms both its original owner and the same role.
export function AccessHold({
  state,
  retry,
}: {
  state: 'checking' | 'offline' | 'limited';
  retry: () => void;
}) {
  const checking = state === 'checking';
  const dialog = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const current = dialog.current;
    current?.showModal();
    return () => current?.close();
  }, []);
  return (
    <dialog
      className="access-hold"
      aria-labelledby="hold-title"
      ref={dialog}
      onCancel={(event) => event.preventDefault()}
    >
      <div className="opening">
        <EntryBrand />
        <h1 id="hold-title">Checking your access</h1>
        {checking ? (
          <p role="status">Verifying your workspace account...</p>
        ) : (
          <p role="alert">
            {state === 'limited'
              ? 'Wait a minute and try again. Your work stays hidden until the desk can verify your account.'
              : 'The connection was interrupted. Your work is hidden until the desk can verify your account. Check your connection and try again.'}
          </p>
        )}
        <Button variant="primary" busy={checking} busyLabel="Checking..." onClick={retry}>
          Retry
        </Button>
      </div>
    </dialog>
  );
}

export function AccessProblemScreen({ reason }: { reason: AccessProblem }) {
  const [leaving, setLeaving] = useState(false);
  const [failed, setFailed] = useState(false);
  const gw = gatewayMetaInfo();
  const base = accessCopy[reason];
  const title = base.title;
  const detail =
    gw.providerName === 'Cloudflare Access'
      ? base.detail
      : base.detail.replaceAll('Cloudflare Access', gw.providerName);
  const logoutNotice = gw.logoutNote ?? accessSignOutNotice;
  const main = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    window.scrollTo(0, 0);
    main.current?.focus({ preventScroll: true });
  }, [reason]);
  return (
    <main ref={main} tabIndex={-1} id="main" className="opening">
      <EntryBrand />
      <h1>{title}</h1>
      <p role="alert">{detail}</p>
      <Button variant="primary" onClick={() => window.location.reload()}>
        Retry
      </Button>
      {reason !== 'signed-out' && (gw.logoutUrl || gw.logoutNote) ? (
        <div className="grid gap-3 border-t border-line pt-4">
          <p id="cloudflare-logout-notice">{logoutNotice}</p>
          {gw.logoutUrl ? (
            <Button
              className="justify-self-start"
              aria-describedby="cloudflare-logout-notice"
              busy={leaving}
              onClick={() => {
                setLeaving(true);
                setFailed(false);
                void signOutOfAccess().catch(() => {
                  setFailed(true);
                  setLeaving(false);
                });
              }}
            >
              Sign out of {gw.providerName}
            </Button>
          ) : null}
          {failed ? (
            <p role="alert">Sign-out could not start. Close other desk tabs and try again.</p>
          ) : null}
        </div>
      ) : null}
    </main>
  );
}

export function SigninScreen({
  reason,
  analytics,
  oidcStatus,
  authMethods,
  verifySession,
  onSessionBlocked,
  onSignedIn,
}: {
  reason: SignedOutReason;
  analytics: SiteAnalytics;
  oidcStatus?: OidcStatus;
  authMethods?: AuthMethods;
  verifySession?: () => Promise<Account>;
  onSessionBlocked?: (reason: SessionCookieBlockedReason) => void;
  onSignedIn?: (account: Account) => void;
}): ReactNode {
  const main = useRef<HTMLElement>(null);
  const emailRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);

  const [loadedMethods, setLoadedMethods] = useState<AuthMethods>(
    authMethods ??
      (oidcStatus !== undefined
        ? { password: false, passkey: false, gateway: false, oidc: oidcStatus }
        : DEFAULT_AUTH_METHODS)
  );
  const methods: AuthMethods =
    authMethods ??
    (oidcStatus !== undefined
      ? { password: false, passkey: false, gateway: false, oidc: oidcStatus }
      : loadedMethods);

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [authError, setAuthError] = useState('');
  const [authStatus, setAuthStatus] = useState('');
  const [invalidField, setInvalidField] = useState<'email' | 'password' | null>(null);

  const webAuthnSupported = isWebAuthnSupported();
  const hasDirectSignIn = methods.password || methods.passkey || methods.oidc.enabled;
  const remotePlainHttp = isRemotePlainHttp();

  useLayoutEffect(() => {
    window.scrollTo(0, 0);
    main.current?.focus({ preventScroll: true });
  }, []);

  useEffect(() => {
    if (authMethods !== undefined || oidcStatus !== undefined) return;
    const controller = new AbortController();
    void fetchAuthMethods(controller.signal).then((result) => {
      if (!controller.signal.aborted) setLoadedMethods(result);
    });
    return () => controller.abort();
  }, [authMethods, oidcStatus]);

  useEffect(() => {
    if (reason === null) return;
    analytics.track('error_shown', { code: 'unauthenticated', surface: 'page', capability: null });
  }, [analytics, reason]);

  async function handlePasswordSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (passwordBusy || passkeyBusy) return;
    setAuthError('');
    setAuthStatus('');
    setInvalidField(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      setInvalidField('email');
      setAuthError('Enter your email address and password.');
      emailRef.current?.focus();
      return;
    }
    if (!password) {
      setInvalidField('password');
      setAuthError('Enter your email address and password.');
      passwordRef.current?.focus();
      return;
    }

    setPasswordBusy(true);
    try {
      const account = await signInWithPassword(trimmedEmail, password);
      setPassword('');
      const verified = verifySession ? await verifySession() : account;
      onSignedIn?.(verified);
    } catch (error) {
      if (error instanceof SessionCookieBlockedError) {
        if (onSessionBlocked) {
          onSessionBlocked(error.reason);
        } else {
          setAuthError(signedOutMessage(error.reason));
        }
        return;
      }
      const code = errorCodeOf(error);
      if (code === 'unauthenticated') {
        setAuthError('Invalid email or password.');
      } else if (code === 'rate_limited') {
        setAuthError('Too many sign-in attempts. Wait a minute and try again.');
      } else if (code === 'forbidden') {
        setAuthError('Local password sign-in is disabled on this installation.');
      } else {
        setAuthError('Sign-in failed. Check your connection and try again.');
      }
    } finally {
      setPasswordBusy(false);
    }
  }

  async function handlePasskeySignIn(): Promise<void> {
    if (passkeyBusy || passwordBusy || !webAuthnSupported) return;
    setAuthError('');
    setAuthStatus('');
    setInvalidField(null);
    setPasskeyBusy(true);
    try {
      const options = await requestPasskeyLoginOptions();
      let assertion;
      try {
        assertion = await invokePasskeyLogin(options);
      } catch (webAuthnError) {
        const classified = classifyWebAuthnError(webAuthnError, 'login');
        if (classified.cancelled) {
          setAuthStatus(classified.message);
        } else {
          setAuthError(classified.message);
        }
        return;
      }
      const account = await verifyPasskeyLogin(assertion);
      const verified = verifySession ? await verifySession() : account;
      onSignedIn?.(verified);
    } catch (error) {
      if (error instanceof SessionCookieBlockedError) {
        if (onSessionBlocked) {
          onSessionBlocked(error.reason);
        } else {
          setAuthError(signedOutMessage(error.reason));
        }
        return;
      }
      const code = errorCodeOf(error);
      if (code === 'unauthenticated') {
        setAuthError(
          'Passkey sign-in was not recognized. Try another passkey or sign in with your password.'
        );
      } else if (code === 'rate_limited') {
        setAuthError('Too many sign-in attempts. Wait a minute and try again.');
      } else if (code === 'forbidden') {
        setAuthError('Passkey sign-in is disabled on this installation.');
      } else {
        setAuthError('Passkey sign-in failed. Check your connection and try again.');
      }
    } finally {
      setPasskeyBusy(false);
    }
  }

  if (methods.gateway) {
    return <AccessProblemScreen reason={reason === 'expired' ? 'expired' : 'offline'} />;
  }

  return (
    <main ref={main} tabIndex={-1} id="main" className="welcome">
      <div className="welcome-inner">
        <EntryBrand />
        <div className="welcome-studio">
          <Assembly />
          <div className="welcome-intro">
            <p className="welcome-headline">
              One package.
              <br />
              <span>Which apps use it?</span>
            </p>
            <p>Trace a shared package from a CI report to the teams that own each app.</p>
          </div>
        </div>
        <section className="welcome-page" aria-labelledby="signin-title">
          <div className="welcome-card">
            <div className="entry-action">
              <h1 id="signin-title" className="display-type">
                Sign in
              </h1>
              {remotePlainHttp && reason !== 'http_cookie_blocked' ? (
                <div role="note" className="signin-warning">
                  <WarningCircle size={19} aria-hidden="true" />
                  <p>{REMOTE_HTTP_WARNING_SENTENCE}</p>
                </div>
              ) : null}
              {reason ? (
                <div role="alert" className="signin-error">
                  <WarningCircle size={19} aria-hidden="true" />
                  <p>{signedOutMessage(reason)}</p>
                </div>
              ) : null}
              {methods.password ? (
                <form
                  className="signin-form ph-no-capture"
                  onSubmit={(e) => void handlePasswordSubmit(e)}
                  noValidate
                >
                  <Field label="Email" htmlFor="signin-email">
                    <input
                      ref={emailRef}
                      id="signin-email"
                      name="email"
                      type="email"
                      autoComplete="username"
                      spellCheck={false}
                      maxLength={254}
                      className={`${INPUT} ph-no-capture`}
                      value={email}
                      disabled={passwordBusy || passkeyBusy}
                      aria-invalid={invalidField === 'email' || undefined}
                      onChange={(e) => {
                        setEmail(e.target.value);
                        if (invalidField === 'email') setInvalidField(null);
                        if (authError) setAuthError('');
                      }}
                    />
                  </Field>
                  <Field label="Password" htmlFor="signin-password">
                    <input
                      ref={passwordRef}
                      id="signin-password"
                      name="password"
                      type="password"
                      autoComplete="current-password"
                      maxLength={128}
                      className={`${INPUT} ph-no-capture`}
                      value={password}
                      disabled={passwordBusy || passkeyBusy}
                      aria-invalid={invalidField === 'password' || undefined}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (invalidField === 'password') setInvalidField(null);
                        if (authError) setAuthError('');
                      }}
                    />
                  </Field>
                  {authError ? (
                    <div role="alert" className="signin-error">
                      <WarningCircle size={19} aria-hidden="true" />
                      <p>{authError}</p>
                    </div>
                  ) : null}
                  {authStatus ? (
                    <p role="status" className="signin-note">
                      {authStatus}
                    </p>
                  ) : null}
                  <Button
                    type="submit"
                    variant="primary"
                    className="signin-submit"
                    busy={passwordBusy}
                    busyLabel="Signing in..."
                    disabled={passkeyBusy}
                  >
                    Sign in
                  </Button>
                </form>
              ) : null}
              {!methods.password && authError ? (
                <div role="alert" className="signin-error">
                  <WarningCircle size={19} aria-hidden="true" />
                  <p>{authError}</p>
                </div>
              ) : null}
              {!methods.password && authStatus ? (
                <p role="status" className="signin-note">
                  {authStatus}
                </p>
              ) : null}
              {methods.passkey ? (
                <div className="passkey-signin">
                  <Button
                    type="button"
                    variant={methods.password || methods.oidc.enabled ? 'secondary' : 'primary'}
                    className="passkey-signin-action"
                    busy={passkeyBusy}
                    busyLabel="Waiting for passkey..."
                    disabled={!webAuthnSupported || passwordBusy}
                    onClick={() => void handlePasskeySignIn()}
                  >
                    <Key size={18} aria-hidden="true" />
                    Sign in with Passkey
                  </Button>
                  {!webAuthnSupported ? (
                    <p className="signin-note">Passkeys are not supported in this browser.</p>
                  ) : null}
                </div>
              ) : null}
              {methods.oidc.enabled ? (
                <div className="oidc-signin">
                  <a
                    href="/auth/oidc/start"
                    className={
                      methods.password
                        ? 'press oidc-signin-action'
                        : 'primary-action oidc-signin-action'
                    }
                    data-variant={methods.password ? 'secondary' : undefined}
                  >
                    <SignIn size={18} weight="bold" aria-hidden="true" />
                    Sign in with {methods.oidc.label}
                  </a>
                </div>
              ) : null}
              {hasDirectSignIn ? (
                <p className="oidc-divider" aria-hidden="true">
                  <span>Or use a one-time link</span>
                </p>
              ) : null}
              {reason === 'failed' ? null : (
                <p>
                  Ask your workspace administrator for a sign-in link. Open it in this browser
                  within <strong>15 minutes</strong>. Each link works once.
                </p>
              )}
              <RequestLink variant={hasDirectSignIn ? 'secondary' : 'primary'} />
            </div>
            <div className="entry-help">
              <SetupSteps />
              <div className="signin-plan">
                <h2>AI case drafting</h2>
                <p>
                  Configure OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local
                  llama.cpp, or a LiteLLM AI gateway in <strong>Models &amp; budget</strong>, or
                  pair a workstation runner in <strong>Investigations</strong>. You can review cases
                  without connecting an AI provider.
                </p>
              </div>
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}
