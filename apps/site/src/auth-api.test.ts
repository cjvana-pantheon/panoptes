import { describe, expect, it } from 'vitest';
import {
  isValidOidcIssuerUrl,
  validateLocalPassword,
  validateOidcConfigDraft,
} from './auth-api.js';
import {
  base64UrlToBytes,
  buildPasskeyCreationOptions,
  buildPasskeyRequestOptions,
  bytesToBase64Url,
  classifyWebAuthnError,
} from './webauthn.js';

describe('WebAuthn browser encoding helpers', () => {
  it('round-trips arbitrary bytes through base64url without padding', () => {
    const sample = new Uint8Array([0, 1, 2, 251, 252, 253, 254, 255, 62, 63]);
    const encoded = bytesToBase64Url(sample);
    expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Array.from(base64UrlToBytes(encoded))).toEqual(Array.from(sample));
  });

  it('converts passkey login and registration options into WebAuthn API structures', () => {
    const challengeBytes = new Uint8Array([10, 20, 30, 40]);
    const challenge = bytesToBase64Url(challengeBytes);
    const credId = bytesToBase64Url(new Uint8Array([1, 2, 3]));
    const userId = bytesToBase64Url(new TextEncoder().encode('user-123'));

    const req = buildPasskeyRequestOptions({
      challenge,
      rpId: 'localhost',
      timeout: 300_000,
      userVerification: 'preferred',
      allowCredentials: [{ type: 'public-key', id: credId, transports: ['internal', 'unknown'] }],
    });
    expect(req.rpId).toBe('localhost');
    expect(Array.from(new Uint8Array(req.challenge as ArrayBuffer))).toEqual([10, 20, 30, 40]);
    expect(req.allowCredentials?.[0]?.transports).toEqual(['internal']);

    const create = buildPasskeyCreationOptions({
      challenge,
      rp: { id: 'localhost', name: 'Panoptes' },
      user: { id: userId, name: 'ops@example.com', displayName: 'Operator' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: {
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'preferred',
      },
      excludeCredentials: [{ type: 'public-key', id: credId }],
      timeout: 300_000,
      attestation: 'none',
    });
    expect(create.rp.name).toBe('Panoptes');
    expect(create.user.name).toBe('ops@example.com');
    expect(create.excludeCredentials).toHaveLength(1);
  });

  it('classifies WebAuthn cancellations and security errors calmly', () => {
    expect(classifyWebAuthnError(new DOMException('cancel', 'NotAllowedError'), 'login')).toEqual({
      cancelled: true,
      message: 'Passkey sign-in was cancelled.',
    });
    expect(
      classifyWebAuthnError(new DOMException('bad origin', 'SecurityError'), 'register').message
    ).toContain('http://localhost');
  });
});

describe('Local password and OIDC config client validators', () => {
  it('enforces local password policy matching backend rules', () => {
    expect(validateLocalPassword('short')).toContain('12 and 128');
    expect(validateLocalPassword('            ')).toContain('whitespace');
    expect(validateLocalPassword('aaaaaaaaaaaa')).toContain('single repeated');
    expect(validateLocalPassword('Panoptes-Strong-2026!')).toBeNull();
  });

  it('validates OIDC issuer URLs against HTTPS and private/loopback blocks', () => {
    expect(isValidOidcIssuerUrl('https://auth.example.com/application/o/panoptes/')).toBe(true);
    expect(isValidOidcIssuerUrl('http://auth.example.com')).toBe(false);
    expect(isValidOidcIssuerUrl('https://127.0.0.1/oidc')).toBe(false);
    expect(isValidOidcIssuerUrl('https://localhost/oidc')).toBe(false);
    expect(isValidOidcIssuerUrl('https://idp.internal/oidc')).toBe(false);
    expect(isValidOidcIssuerUrl('https://auth.example.com/?foo=bar')).toBe(false);
  });

  it('validates full OIDC config drafts and rejects unsafe combinations before API calls', () => {
    const missingAllowlist = validateOidcConfigDraft({
      enabled: true,
      issuer: 'https://auth.example.com/application/o/panoptes/',
      clientId: 'panoptes-web',
      clientSecret: '',
      clearClientSecret: false,
      vaultConfigured: false,
      label: 'Authentik',
      allowedDomainsText: '',
      allowedEmailsText: '',
      adminGroupsText: '',
      scopes: 'openid email profile',
    });
    expect(missingAllowlist.ok).toBe(false);

    const noVaultWithSecret = validateOidcConfigDraft({
      enabled: true,
      issuer: 'https://auth.example.com/application/o/panoptes/',
      clientId: 'panoptes-web',
      clientSecret: 'super-secret-value',
      clearClientSecret: false,
      vaultConfigured: false,
      label: 'Authentik',
      allowedDomainsText: 'example.com',
      allowedEmailsText: '',
      adminGroupsText: 'security-admins',
      scopes: 'openid email profile',
    });
    expect(noVaultWithSecret.ok).toBe(false);

    const validPkce = validateOidcConfigDraft({
      enabled: true,
      issuer: 'https://auth.example.com/application/o/panoptes/',
      clientId: 'panoptes-web',
      clientSecret: '',
      clearClientSecret: false,
      vaultConfigured: false,
      label: 'Authentik',
      allowedDomainsText: 'Example.com, northwind.example',
      allowedEmailsText: 'Admin@Example.com',
      adminGroupsText: 'security-admins',
      scopes: 'openid email profile groups',
    });
    expect(validPkce).toEqual({
      ok: true,
      payload: {
        enabled: true,
        issuer: 'https://auth.example.com/application/o/panoptes/',
        client_id: 'panoptes-web',
        label: 'Authentik',
        trust_mode: 'allowlist',
        allowed_domains: ['example.com', 'northwind.example'],
        allowed_emails: ['admin@example.com'],
        allowed_groups: [],
        admin_groups: ['security-admins'],
        scopes: 'openid email profile groups',
      },
    });

    // existing_accounts allows empty allowlists and groups.
    const validExisting = validateOidcConfigDraft({
      enabled: true,
      issuer: 'https://auth.example.com/application/o/panoptes/',
      clientId: 'panoptes-web',
      clientSecret: '',
      clearClientSecret: false,
      vaultConfigured: false,
      label: 'Authentik',
      trustMode: 'existing_accounts',
      allowedDomainsText: '',
      allowedEmailsText: '',
      allowedGroupsText: '',
      adminGroupsText: '',
      scopes: 'openid email profile',
    });
    expect(validExisting).toMatchObject({
      ok: true,
      payload: {
        trust_mode: 'existing_accounts',
        allowed_domains: [],
        allowed_emails: [],
        allowed_groups: [],
      },
    });

    // idp_groups requires allowed_groups or admin_groups when enabled.
    const missingIdpGroups = validateOidcConfigDraft({
      enabled: true,
      issuer: 'https://auth.example.com/application/o/panoptes/',
      clientId: 'panoptes-web',
      clientSecret: '',
      clearClientSecret: false,
      vaultConfigured: false,
      label: 'Authentik',
      trustMode: 'idp_groups',
      allowedDomainsText: '',
      allowedEmailsText: '',
      allowedGroupsText: '',
      adminGroupsText: '',
      scopes: 'openid email profile groups',
    });
    expect(missingIdpGroups.ok).toBe(false);

    const validIdpGroups = validateOidcConfigDraft({
      enabled: true,
      issuer: 'https://auth.example.com/application/o/panoptes/',
      clientId: 'panoptes-web',
      clientSecret: '',
      clearClientSecret: false,
      vaultConfigured: false,
      label: 'Authentik',
      trustMode: 'idp_groups',
      allowedDomainsText: '',
      allowedEmailsText: '',
      allowedGroupsText: 'panoptes-users, panoptes-users',
      adminGroupsText: 'panoptes-admins',
      scopes: 'openid email profile groups',
    });
    expect(validIdpGroups).toMatchObject({
      ok: true,
      payload: {
        trust_mode: 'idp_groups',
        allowed_groups: ['panoptes-users'],
        admin_groups: ['panoptes-admins'],
      },
    });

    // issuer allows empty allowlists and groups.
    const validIssuer = validateOidcConfigDraft({
      enabled: true,
      issuer: 'https://auth.example.com/application/o/panoptes/',
      clientId: 'panoptes-web',
      clientSecret: '',
      clearClientSecret: false,
      vaultConfigured: false,
      label: 'Authentik',
      trustMode: 'issuer',
      allowedDomainsText: '',
      allowedEmailsText: '',
      allowedGroupsText: '',
      adminGroupsText: '',
      scopes: 'openid email profile',
    });
    expect(validIssuer).toMatchObject({
      ok: true,
      payload: {
        trust_mode: 'issuer',
        allowed_domains: [],
        allowed_emails: [],
        allowed_groups: [],
      },
    });
  });
});
