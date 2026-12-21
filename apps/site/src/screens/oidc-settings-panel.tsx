// Live database-backed OpenID Connect (OIDC) SSO configuration panel rendered inside
// Settings -> Integrations (/providers) for workspace administrators.
// Consumes oidc.config_get, oidc.config_save, oidc.config_clear, and POST /api/v1/auth/oidc/test.
import { Check, Copy, PlugsConnected, SignIn, Trash } from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useEffect, useId, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import {
  oidcConfigSummarySchema,
  testOidcDiscoveryEndpoint,
  validateOidcConfigDraft,
  type OidcConfigSummary,
  type OidcDiscoveryTestResult,
  type OidcTrustMode,
} from '../auth-api.js';
import { errorSentence } from '../errors.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, ErrorNotice, Field, INPUT, useApp } from '../ui.js';
import { StatusPill, copyTextSafely } from './parity-ui.js';
import { useAction } from './workflow-ui.js';

const oidcClearResultSchema = z.object({ cleared: z.boolean() });

const OIDC_TRUST_MODE_OPTIONS: readonly {
  readonly value: OidcTrustMode;
  readonly label: string;
  readonly description: string;
}[] = [
  {
    value: 'allowlist',
    label: 'Allowlist (emails/domains)',
    description:
      'Requires the verified email or domain to match the allowlist below. Auto-provisions matching users as members (or administrators via Admin groups).',
  },
  {
    value: 'existing_accounts',
    label: 'Existing Panoptes accounts',
    description:
      'Signs in only users who already have an active account in Team access (/people). Unknown emails are rejected (403) without auto-provisioning.',
  },
  {
    value: 'idp_groups',
    label: 'IdP groups (allowedGroups / adminGroups)',
    description:
      'Authorizes users whose OIDC groups claim matches Allowed groups (member) or Admin groups (admin), regardless of email domain.',
  },
  {
    value: 'issuer',
    label: 'Issuer-wide (trust IdP app policy)',
    description:
      'Authorizes any email_verified user issued a valid ID token by this issuer, regardless of email domain. Enforce access restrictions in your IdP application policy.',
  },
];

function trustModeMeta(mode: OidcTrustMode): (typeof OIDC_TRUST_MODE_OPTIONS)[number] {
  return (
    OIDC_TRUST_MODE_OPTIONS.find((option) => option.value === mode) ?? OIDC_TRUST_MODE_OPTIONS[0]!
  );
}

export function OidcSettingsPanel(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';

  const configLoad = useLoad(
    () => api.call('oidc.config_get', {}, oidcConfigSummarySchema),
    account.id,
    { enabled: isAdmin }
  );

  const [draftEnabled, setDraftEnabled] = useState(false);
  const [draftIssuer, setDraftIssuer] = useState('');
  const [draftClientId, setDraftClientId] = useState('');
  const [draftClientSecret, setDraftClientSecret] = useState('');
  const [clearClientSecret, setClearClientSecret] = useState(false);
  const [draftLabel, setDraftLabel] = useState('SSO');
  const [draftTrustMode, setDraftTrustMode] = useState<OidcTrustMode>('allowlist');
  const [draftDomains, setDraftDomains] = useState('');
  const [draftEmails, setDraftEmails] = useState('');
  const [draftAllowedGroups, setDraftAllowedGroups] = useState('');
  const [draftAdminGroups, setDraftAdminGroups] = useState('');
  const [draftScopes, setDraftScopes] = useState('openid email profile');

  const [formError, setFormError] = useState('');
  const [copyStatus, setCopyStatus] = useState('');
  const [testBusy, setTestBusy] = useState(false);
  const [testResult, setTestResult] = useState<OidcDiscoveryTestResult | null>(null);
  const [testError, setTestError] = useState('');
  const [clearOpen, setClearOpen] = useState(false);

  const saveAction = useAction();
  const clearAction = useAction();

  const enabledId = useId();
  const trustModeId = useId();
  const issuerId = useId();
  const clientIdId = useId();
  const secretId = useId();
  const clearSecretId = useId();
  const labelId = useId();
  const domainsId = useId();
  const emailsId = useId();
  const allowedGroupsId = useId();
  const adminGroupsId = useId();
  const scopesId = useId();

  const config: OidcConfigSummary | null = configLoad.data;

  useEffect(() => {
    if (!config) return;
    setDraftEnabled(config.enabled);
    setDraftIssuer(config.issuer);
    setDraftClientId(config.client_id);
    setDraftClientSecret('');
    setClearClientSecret(false);
    setDraftLabel(config.label || 'SSO');
    setDraftTrustMode(config.trust_mode);
    setDraftDomains(config.allowed_domains.join(', '));
    setDraftEmails(config.allowed_emails.join(', '));
    setDraftAllowedGroups(config.allowed_groups.join(', '));
    setDraftAdminGroups(config.admin_groups.join(', '));
    setDraftScopes(config.scopes || 'openid email profile');
  }, [config]);

  if (!isAdmin) return null;

  async function handleCopyCallback(): Promise<void> {
    if (!config) return;
    const outcome = await copyTextSafely(config.callback_url);
    setCopyStatus(
      outcome === 'unavailable'
        ? 'Clipboard unavailable. Select and copy the callback URL manually.'
        : 'Callback URL copied.'
    );
  }

  async function handleTestDiscovery(): Promise<void> {
    if (!config || testBusy) return;
    setTestError('');
    setTestResult(null);
    const targetIssuer = config.locked_by_env ? '' : draftIssuer.trim();
    if (!config.locked_by_env && targetIssuer.length === 0 && !config.issuer) {
      setTestError('Enter an HTTPS issuer URL before testing discovery.');
      return;
    }
    setTestBusy(true);
    try {
      const result = await testOidcDiscoveryEndpoint(targetIssuer || undefined);
      setTestResult(result);
    } catch (error) {
      const code = errorCodeOf(error);
      setTestError(
        code === 'rate_limited'
          ? 'Too many discovery tests. Wait a minute and try again.'
          : errorSentence(code)
      );
    } finally {
      setTestBusy(false);
    }
  }

  function handleSave(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!config || config.locked_by_env || config.gateway_active || saveAction.busy) return;
    setFormError('');
    const useAllowlistFields =
      draftTrustMode === 'allowlist' || draftTrustMode === 'existing_accounts';
    const validated = validateOidcConfigDraft({
      enabled: draftEnabled,
      issuer: draftIssuer,
      clientId: draftClientId,
      clientSecret: draftClientSecret,
      clearClientSecret,
      vaultConfigured: config.vault_configured,
      label: draftLabel,
      trustMode: draftTrustMode,
      allowedDomainsText: useAllowlistFields ? draftDomains : '',
      allowedEmailsText: useAllowlistFields ? draftEmails : '',
      allowedGroupsText: draftTrustMode === 'idp_groups' ? draftAllowedGroups : '',
      adminGroupsText: draftAdminGroups,
      scopes: draftScopes,
    });
    if (!validated.ok) {
      setFormError(validated.error);
      return;
    }
    saveAction.run(async () => {
      const saved = await api.call('oidc.config_save', validated.payload, oidcConfigSummarySchema);
      setDraftClientSecret('');
      setClearClientSecret(false);
      configLoad.reload();
      return saved.enabled
        ? `Saved live OIDC SSO settings (${saved.label}). Sign in with ${saved.label} is now active.`
        : 'Saved OIDC SSO settings (currently disabled).';
    });
  }

  function handleConfirmClear(): void {
    if (clearAction.busy) return;
    clearAction.run(async () => {
      await api.call('oidc.config_clear', {}, oidcClearResultSchema);
      setClearOpen(false);
      setTestResult(null);
      setTestError('');
      setFormError('');
      configLoad.reload();
      saveAction.announce('OIDC SSO configuration cleared.');
    });
  }

  return (
    <section aria-labelledby="oidc-sso-heading" className="parity-panel ph-no-capture">
      <div className="parity-panel-head">
        <div>
          <h2 id="oidc-sso-heading" className="inline-flex items-center gap-2">
            <SignIn size={18} aria-hidden="true" />
            OIDC single sign-on (SSO)
          </h2>
          <p className="text-xs text-muted">
            Configure OpenID Connect Authorization Code + PKCE (S256) sign-in live across all API
            replicas with zero restarts. Optional client secrets are encrypted at rest with
            AES-256-GCM.
          </p>
        </div>
        {config ? (
          config.gateway_active ? (
            <StatusPill tone="neutral">Disabled by gateway</StatusPill>
          ) : config.locked_by_env ? (
            <StatusPill tone="go" dot>
              Managed by environment
            </StatusPill>
          ) : config.source === 'ui' && config.enabled ? (
            <StatusPill tone="go" dot>
              Enabled ({config.label})
            </StatusPill>
          ) : config.source === 'ui' ? (
            <StatusPill tone="warn" dot>
              Saved (disabled)
            </StatusPill>
          ) : (
            <StatusPill tone="neutral">Off</StatusPill>
          )
        ) : null}
      </div>

      {configLoad.error ? (
        <ErrorNotice
          code={configLoad.error}
          surface="page"
          capability="oidc.config_get"
          analytics={analytics}
        />
      ) : null}

      {configLoad.loading && !config ? (
        <p role="status" className="text-sm text-muted">
          Loading OIDC SSO configuration...
        </p>
      ) : null}

      {config ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-control)] border border-line bg-sunken px-3 py-2 text-xs">
            <div className="min-w-0 [overflow-wrap:anywhere]">
              <span className="font-medium text-ink">Callback URL: </span>
              <code className="font-mono text-ink">{config.callback_url}</code>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={() => void handleCopyCallback()}>
                <Copy size={14} aria-hidden="true" />
                Copy callback URL
              </Button>
              {copyStatus ? (
                <span role="status" className="text-xs text-success">
                  {copyStatus}
                </span>
              ) : null}
            </div>
          </div>

          {config.gateway_active ? (
            <p className="text-sm text-muted">
              OIDC single sign-on cannot be enabled while an upstream access gateway (Cloudflare
              Access, Trusted Proxy, or Gateway JWT) is active. Disable the upstream access gateway
              to configure OIDC SSO here.
            </p>
          ) : config.locked_by_env ? (
            <div className="flex flex-col gap-3">
              <p className="text-sm text-muted">
                Managed by environment / Helm. Settings supplied via{' '}
                <code className="font-mono">PANOPTES_OIDC_*</code> take read-only precedence over
                database configuration.
              </p>
              <dl className="grid grid-cols-1 gap-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-muted">Issuer URL</dt>
                  <dd className="font-mono text-ink [overflow-wrap:anywhere]">{config.issuer}</dd>
                </div>
                <div>
                  <dt className="text-muted">Client ID</dt>
                  <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                    {config.client_id || '-'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Button label</dt>
                  <dd className="text-ink">{config.label}</dd>
                </div>
                <div>
                  <dt className="text-muted">Client secret</dt>
                  <dd className="text-ink">
                    {config.has_client_secret ? 'Mounted secret file' : 'Not set (PKCE public)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Trust mode</dt>
                  <dd className="text-ink">
                    {trustModeMeta(config.trust_mode).label}{' '}
                    <code className="font-mono text-muted">({config.trust_mode})</code>
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Allowed email domains</dt>
                  <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                    {config.allowed_domains.length > 0 ? config.allowed_domains.join(', ') : 'None'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Allowed emails</dt>
                  <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                    {config.allowed_emails.length > 0 ? config.allowed_emails.join(', ') : 'None'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Allowed groups</dt>
                  <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                    {config.allowed_groups.length > 0
                      ? config.allowed_groups.join(', ')
                      : 'Not set'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Admin groups</dt>
                  <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                    {config.admin_groups.length > 0 ? config.admin_groups.join(', ') : 'Not mapped'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Scopes</dt>
                  <dd className="font-mono text-ink [overflow-wrap:anywhere]">{config.scopes}</dd>
                </div>
              </dl>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  busy={testBusy}
                  busyLabel="Testing..."
                  onClick={() => void handleTestDiscovery()}
                >
                  <PlugsConnected size={15} aria-hidden="true" />
                  Test discovery
                </Button>
              </div>
              {testError ? (
                <p role="alert" className="text-sm text-danger">
                  {testError}
                </p>
              ) : null}
              {testResult ? (
                testResult.ok ? (
                  <div
                    role="status"
                    className="rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs"
                  >
                    <p className="font-semibold text-success">OIDC discovery succeeded.</p>
                    <dl className="mt-1 grid gap-1 font-mono text-muted [overflow-wrap:anywhere]">
                      <div>Authorization: {testResult.authorization_endpoint}</div>
                      <div>Token: {testResult.token_endpoint}</div>
                      <div>JWKS: {testResult.jwks_uri}</div>
                    </dl>
                  </div>
                ) : (
                  <p role="alert" className="text-sm text-danger">
                    {testResult.error || 'OIDC discovery test failed.'}
                  </p>
                )
              ) : null}
            </div>
          ) : (
            <form className="flex flex-col gap-3" onSubmit={handleSave} noValidate>
              {config.updated_at ? (
                <p className="text-xs text-muted">Last updated {formatTime(config.updated_at)}</p>
              ) : null}

              <label
                htmlFor={enabledId}
                className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm font-medium text-ink"
              >
                <input
                  id={enabledId}
                  type="checkbox"
                  checked={draftEnabled}
                  disabled={saveAction.busy}
                  onChange={(e) => {
                    setDraftEnabled(e.target.checked);
                    if (formError) setFormError('');
                  }}
                />
                <span>Enable OIDC SSO</span>
              </label>

              <Field
                label="Trust mode"
                htmlFor={trustModeId}
                hint={trustModeMeta(draftTrustMode).description}
              >
                <select
                  id={trustModeId}
                  className={`${INPUT} ph-no-capture`}
                  value={draftTrustMode}
                  disabled={saveAction.busy}
                  onChange={(e) => {
                    setDraftTrustMode(e.target.value as OidcTrustMode);
                    if (formError) setFormError('');
                  }}
                >
                  {OIDC_TRUST_MODE_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </Field>

              {draftTrustMode === 'issuer' ? (
                <div
                  role="note"
                  className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-line bg-sunken px-3 py-2 text-xs text-muted"
                >
                  <StatusPill tone="warn" dot>
                    Caution: IdP policy required
                  </StatusPill>
                  <span className="min-w-0 flex-1">
                    Issuer-wide trust auto-provisions any user with{' '}
                    <code className="font-mono text-ink">email_verified: true</code> from this
                    issuer. Restrict access via your IdP application policy (for example, Authentik
                    Application Policy bindings, Keycloak client access, or Okta app assignments).
                  </span>
                </div>
              ) : null}

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <Field
                  label="Issuer URL"
                  htmlFor={issuerId}
                  hint="Canonical HTTPS issuer URL (private or loopback addresses are blocked)."
                >
                  <input
                    id={issuerId}
                    type="url"
                    maxLength={2048}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="https://auth.example.com/application/o/panoptes/"
                    className={`${INPUT} ph-no-capture font-mono`}
                    value={draftIssuer}
                    disabled={saveAction.busy}
                    aria-invalid={formError.includes('issuer') || undefined}
                    onChange={(e) => {
                      setDraftIssuer(e.target.value);
                      if (formError) setFormError('');
                    }}
                  />
                </Field>

                <Field label="Client ID" htmlFor={clientIdId}>
                  <input
                    id={clientIdId}
                    type="text"
                    maxLength={256}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="panoptes-web"
                    className={`${INPUT} ph-no-capture font-mono`}
                    value={draftClientId}
                    disabled={saveAction.busy}
                    aria-invalid={formError.includes('Client ID') || undefined}
                    onChange={(e) => {
                      setDraftClientId(e.target.value);
                      if (formError) setFormError('');
                    }}
                  />
                </Field>

                <Field
                  label="Client secret"
                  htmlFor={secretId}
                  hint={
                    config.vault_configured
                      ? config.has_client_secret
                        ? `Saved (${config.secret_masked ?? 'masked'}). Leave blank to keep the stored secret.`
                        : 'Optional for public PKCE (S256) clients. Encrypted at rest with AES-256-GCM.'
                      : 'Host vault key (PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE) is not configured. Leave blank for public PKCE (S256) clients.'
                  }
                >
                  <input
                    id={secretId}
                    type="password"
                    maxLength={2048}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder={config.has_client_secret ? 'Saved (masked)' : 'Optional'}
                    className={`${INPUT} ph-no-capture font-mono`}
                    value={draftClientSecret}
                    disabled={saveAction.busy}
                    aria-invalid={formError.includes('Client secret') || undefined}
                    onChange={(e) => {
                      setDraftClientSecret(e.target.value);
                      if (e.target.value.length > 0 && clearClientSecret) {
                        setClearClientSecret(false);
                      }
                      if (formError) setFormError('');
                    }}
                  />
                </Field>

                <Field
                  label="Button label"
                  htmlFor={labelId}
                  hint="Shown on /signin as Sign in with <label> (for example, Authentik, Keycloak, or Okta)."
                >
                  <input
                    id={labelId}
                    type="text"
                    maxLength={48}
                    placeholder="SSO"
                    className={`${INPUT} ph-no-capture`}
                    value={draftLabel}
                    disabled={saveAction.busy}
                    aria-invalid={formError.includes('Button label') || undefined}
                    onChange={(e) => {
                      setDraftLabel(e.target.value);
                      if (formError) setFormError('');
                    }}
                  />
                </Field>

                {draftTrustMode === 'allowlist' || draftTrustMode === 'existing_accounts' ? (
                  <>
                    <Field
                      label="Allowed email domains"
                      htmlFor={domainsId}
                      hint={
                        draftTrustMode === 'allowlist'
                          ? 'Required unless Allowed emails is set. Comma-separated domains allowed to sign in (for example, example.com).'
                          : 'Optional additional filter. Leave blank to allow any active Panoptes account regardless of email domain.'
                      }
                    >
                      <input
                        id={domainsId}
                        type="text"
                        spellCheck={false}
                        autoComplete="off"
                        placeholder="example.com"
                        className={`${INPUT} ph-no-capture font-mono`}
                        value={draftDomains}
                        disabled={saveAction.busy}
                        aria-invalid={formError.includes('domain') || undefined}
                        onChange={(e) => {
                          setDraftDomains(e.target.value);
                          if (formError) setFormError('');
                        }}
                      />
                    </Field>

                    <Field
                      label="Allowed emails"
                      htmlFor={emailsId}
                      hint={
                        draftTrustMode === 'allowlist'
                          ? 'Required unless Allowed email domains is set. Comma-separated exact email addresses allowed to sign in.'
                          : 'Optional exact email filter layered on top of existing Panoptes accounts.'
                      }
                    >
                      <input
                        id={emailsId}
                        type="text"
                        spellCheck={false}
                        autoComplete="off"
                        placeholder="security@example.com"
                        className={`${INPUT} ph-no-capture font-mono`}
                        value={draftEmails}
                        disabled={saveAction.busy}
                        aria-invalid={formError.includes('Allowed email') || undefined}
                        onChange={(e) => {
                          setDraftEmails(e.target.value);
                          if (formError) setFormError('');
                        }}
                      />
                    </Field>
                  </>
                ) : null}

                {draftTrustMode === 'idp_groups' ? (
                  <Field
                    label="Allowed groups"
                    htmlFor={allowedGroupsId}
                    hint="Required unless Admin groups is set. Comma-separated OIDC groups claim values granting member access."
                  >
                    <input
                      id={allowedGroupsId}
                      type="text"
                      spellCheck={false}
                      autoComplete="off"
                      placeholder="panoptes-users"
                      className={`${INPUT} ph-no-capture font-mono`}
                      value={draftAllowedGroups}
                      disabled={saveAction.busy}
                      aria-invalid={
                        formError.includes('Allowed groups') ||
                        formError.includes('allowed group') ||
                        undefined
                      }
                      onChange={(e) => {
                        setDraftAllowedGroups(e.target.value);
                        if (formError) setFormError('');
                      }}
                    />
                  </Field>
                ) : null}

                <Field
                  label="Admin groups"
                  htmlFor={adminGroupsId}
                  hint={
                    draftTrustMode === 'idp_groups'
                      ? 'Required unless Allowed groups is set. Comma-separated OIDC groups claim values granting administrator access.'
                      : draftTrustMode === 'existing_accounts'
                        ? 'Optional comma-separated OIDC groups claim values mapped to administrator. Leave blank to preserve each account role in Team access.'
                        : 'Optional comma-separated OIDC groups claim values mapped to administrator.'
                  }
                >
                  <input
                    id={adminGroupsId}
                    type="text"
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="security-admins"
                    className={`${INPUT} ph-no-capture font-mono`}
                    value={draftAdminGroups}
                    disabled={saveAction.busy}
                    aria-invalid={
                      formError.includes('Admin groups') ||
                      formError.includes('admin group') ||
                      undefined
                    }
                    onChange={(e) => {
                      setDraftAdminGroups(e.target.value);
                      if (formError) setFormError('');
                    }}
                  />
                </Field>

                <Field
                  label="Scopes"
                  htmlFor={scopesId}
                  hint={
                    draftTrustMode === 'idp_groups'
                      ? 'Space-separated OIDC scopes (must include openid; include groups if required by your IdP, for example openid email profile groups).'
                      : 'Space-separated OIDC scopes (must include openid).'
                  }
                >
                  <input
                    id={scopesId}
                    type="text"
                    maxLength={512}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="openid email profile"
                    className={`${INPUT} ph-no-capture font-mono`}
                    value={draftScopes}
                    disabled={saveAction.busy}
                    aria-invalid={formError.includes('Scopes') || undefined}
                    onChange={(e) => {
                      setDraftScopes(e.target.value);
                      if (formError) setFormError('');
                    }}
                  />
                </Field>
              </div>

              {config.has_client_secret ? (
                <div className="flex flex-wrap items-center gap-3">
                  <StatusPill tone="go" dot>
                    Saved ({config.secret_masked ?? 'masked'})
                  </StatusPill>
                  <label
                    htmlFor={clearSecretId}
                    className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-xs text-ink"
                  >
                    <input
                      id={clearSecretId}
                      type="checkbox"
                      checked={clearClientSecret}
                      disabled={saveAction.busy}
                      onChange={(e) => {
                        setClearClientSecret(e.target.checked);
                        if (e.target.checked) setDraftClientSecret('');
                        if (formError) setFormError('');
                      }}
                    />
                    <span>Clear saved client secret (switch to public PKCE client)</span>
                  </label>
                </div>
              ) : null}

              {formError ? (
                <p role="alert" className="text-sm text-danger">
                  {formError}
                </p>
              ) : null}
              {saveAction.feedback}

              {testError ? (
                <p role="alert" className="text-sm text-danger">
                  {testError}
                </p>
              ) : null}
              {testResult ? (
                testResult.ok ? (
                  <div
                    role="status"
                    className="rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs"
                  >
                    <p className="font-semibold text-success">OIDC discovery succeeded.</p>
                    <dl className="mt-1 grid gap-1 font-mono text-muted [overflow-wrap:anywhere]">
                      <div>Authorization: {testResult.authorization_endpoint}</div>
                      <div>Token: {testResult.token_endpoint}</div>
                      <div>JWKS: {testResult.jwks_uri}</div>
                    </dl>
                  </div>
                ) : (
                  <p role="alert" className="text-sm text-danger">
                    {testResult.error || 'OIDC discovery test failed.'}
                  </p>
                )
              ) : null}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button
                  type="submit"
                  variant="secondary"
                  busy={saveAction.busy}
                  busyLabel="Saving..."
                >
                  <Check size={15} aria-hidden="true" />
                  Save OIDC settings
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  busy={testBusy}
                  busyLabel="Testing..."
                  disabled={saveAction.busy}
                  onClick={() => void handleTestDiscovery()}
                >
                  <PlugsConnected size={15} aria-hidden="true" />
                  Test discovery
                </Button>
                <Button
                  type="button"
                  variant="danger"
                  disabled={config.source === 'none' || saveAction.busy || clearAction.busy}
                  onClick={() => {
                    clearAction.reset();
                    setClearOpen(true);
                  }}
                >
                  <Trash size={15} aria-hidden="true" />
                  Clear OIDC config
                </Button>
              </div>
            </form>
          )}
        </>
      ) : null}

      <Dialog
        open={clearOpen}
        title="Clear OIDC SSO configuration"
        onClose={() => {
          if (!clearAction.busy) setClearOpen(false);
        }}
      >
        <p className="text-sm text-muted">
          Remove the saved OIDC SSO configuration and any stored client secret? Sign in with SSO
          will stop immediately across all API replicas. You cannot undo this action.
        </p>
        {clearAction.feedback}
        <div className="flex flex-wrap justify-end gap-2">
          <Button disabled={clearAction.busy} onClick={() => setClearOpen(false)}>
            Cancel
          </Button>
          <Button
            variant="danger"
            busy={clearAction.busy}
            busyLabel="Removing..."
            onClick={handleConfirmClear}
          >
            Remove OIDC config
          </Button>
        </div>
      </Dialog>
    </section>
  );
}
