import {
  CaretDown,
  Check,
  Copy,
  SignIn,
  TerminalWindow,
  WarningCircle,
} from '@phosphor-icons/react';
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { z } from 'zod';
import type { SiteAnalytics } from '../analytics.js';
import { gatewayMetaInfo, signOutOfAccess, type AccessProblem } from '../access.js';
import { SIGNIN_FAILED_SENTENCE, errorSentence } from '../errors.js';
import { Button } from '../ui.js';
import { customInstanceTag, getInstanceName } from '../brand-mark.js';
import assembly from './assembly.webp';
import smallAssembly from './assembly-small.webp';
import './welcome.css';

export type SignedOutReason = 'failed' | 'expired' | null;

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

const command =
  'pnpm admin:create --email you@example.com --name "Your name" --out "$HOME/first.signin"';

function SetupSteps() {
  const [copy, setCopy] = useState<'copied' | 'failed' | 'idle'>('idle');
  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(command);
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
        <p>
          On the host, open the project folder. Replace the email and name in this command with your
          own.
        </p>
        <code dir="ltr" tabIndex={0}>
          {command}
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
        <p>
          Open the link in the private file, then delete the file. Use a new filename to request
          another link.
        </p>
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
}: {
  reason: SignedOutReason;
  analytics: SiteAnalytics;
  oidcStatus?: OidcStatus;
}): ReactNode {
  const main = useRef<HTMLElement>(null);
  const [loadedOidc, setLoadedOidc] = useState<OidcStatus>(oidcStatus ?? DEFAULT_OIDC_STATUS);
  const oidc = oidcStatus ?? loadedOidc;
  useLayoutEffect(() => {
    window.scrollTo(0, 0);
    main.current?.focus({ preventScroll: true });
  }, []);
  useEffect(() => {
    if (oidcStatus !== undefined) return;
    const controller = new AbortController();
    void fetchOidcStatus(controller.signal).then((status) => {
      if (!controller.signal.aborted) setLoadedOidc(status);
    });
    return () => controller.abort();
  }, [oidcStatus]);
  useEffect(() => {
    if (reason === null) return;
    analytics.track('error_shown', { code: 'unauthenticated', surface: 'page', capability: null });
  }, [analytics, reason]);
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
              {reason ? (
                <div role="alert" className="signin-error">
                  <WarningCircle size={19} aria-hidden="true" />
                  <p>
                    {reason === 'failed'
                      ? SIGNIN_FAILED_SENTENCE
                      : errorSentence('unauthenticated')}
                  </p>
                </div>
              ) : null}
              {oidc.enabled ? (
                <div className="oidc-signin">
                  <a href="/auth/oidc/start" className="primary-action oidc-signin-action">
                    <SignIn size={18} weight="bold" aria-hidden="true" />
                    Sign in with {oidc.label}
                  </a>
                  <p className="oidc-divider" aria-hidden="true">
                    <span>Or use a one-time link</span>
                  </p>
                </div>
              ) : null}
              {reason === 'failed' ? null : (
                <p>
                  Ask your workspace administrator for a sign-in link. Open it in this browser
                  within <strong>15 minutes</strong>. Each link works once.
                </p>
              )}
              <RequestLink variant={oidc.enabled ? 'secondary' : 'primary'} />
            </div>
            <div className="entry-help">
              <SetupSteps />
              <div className="signin-plan">
                <h2>AI case drafting</h2>
                <p>
                  Configure OpenRouter, Anthropic, OpenAI, Google Gemini, or local Ollama in{' '}
                  <strong>Models &amp; budget</strong>, or pair a workstation runner in{' '}
                  <strong>Investigations</strong>. You can review cases without connecting an AI
                  provider.
                </p>
              </div>
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}
