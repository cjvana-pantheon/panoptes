import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withRuntimeTestDb } from '@panoptes/db';
import { MODEL_KEY_ENCRYPTION_KEY_ENV } from '@panoptes/models';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  type OidcConfigSummary,
  loadRuntimeOidcSettings,
  oidcConfigCapabilities,
  oidcConfigClear,
  oidcConfigGet,
  oidcConfigSave,
} from './oidc-config.js';
import { NOW, auditRows, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

let tempDir: string;
let masterKeyFile: string;
let otherKeyFile: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-cap-oidc-'));
  masterKeyFile = join(tempDir, 'master.key');
  await writeFile(masterKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o400 });
  await chmod(masterKeyFile, 0o400);
  otherKeyFile = join(tempDir, 'other.key');
  await writeFile(otherKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o400 });
  await chmod(otherKeyFile, 0o400);
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('oidc-config capability metadata and MCP boundary', () => {
  it('marks all OIDC config capabilities admin-only, accountOnly, and excluded from MCP', () => {
    for (const cap of oidcConfigCapabilities) {
      expect(cap.name).toMatch(/^oidc\.config_[a-z_]+$/);
      expect(cap.scope).toBe('admin');
      expect(cap.accountOnly).toBe(true);
      expect(exposedOverMcp(cap)).toBe(false);
      expect(cap.description).not.toMatch(/127\.0\.0\.1|localhost|@/);
    }
    expect(oidcConfigGet.write).toBe(false);
    expect(oidcConfigSave.write).toBe(true);
    expect(oidcConfigClear.write).toBe(true);
  });
});

describe('oidc-config RBAC, encryption at rest, validation, and precedence', () => {
  it('enforces admin accountOnly RBAC across get, save, and clear', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const memberId = await insertAccount(db, { role: 'member' });
      const disabledAdminId = await insertAccount(db, { role: 'admin', disabled: true });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
      const member: Actor = { kind: 'account', id: memberId, scopes: ['read', 'triage', 'run'] };
      const disabledAdmin: Actor = { kind: 'account', id: disabledAdminId, scopes: ['admin'] };
      const adminToken = tokenActor(randomUUID(), ['admin']);
      const env = {
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: masterKeyFile,
      };

      for (const unauthorized of [member, adminToken]) {
        await expectCode(
          invokeWith(
            oidcConfigCapabilities,
            { ...ctxFor(db, unauthorized), env },
            'oidc.config_get',
            {}
          ),
          'forbidden'
        );
        await expectCode(
          invokeWith(
            oidcConfigCapabilities,
            { ...ctxFor(db, unauthorized), env },
            'oidc.config_save',
            {
              enabled: true,
              issuer: 'https://id.northwind.example',
              client_id: 'panoptes-web',
              allowed_domains: ['northwind.example'],
            }
          ),
          'forbidden'
        );
        await expectCode(
          invokeWith(
            oidcConfigCapabilities,
            { ...ctxFor(db, unauthorized), env },
            'oidc.config_clear',
            {}
          ),
          'forbidden'
        );
      }

      // Disabled admin account is rejected on writes via assertActiveAdmin.
      await expectCode(
        invokeWith(
          oidcConfigCapabilities,
          { ...ctxFor(db, disabledAdmin), env },
          'oidc.config_save',
          {
            enabled: false,
            issuer: 'https://id.northwind.example',
            client_id: 'panoptes-web',
          }
        ),
        'forbidden'
      );

      // Active admin reads clean unconfigured defaults.
      const initial = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env },
        'oidc.config_get',
        {}
      )) as OidcConfigSummary;
      expect(initial).toEqual({
        source: 'none',
        locked_by_env: false,
        gateway_active: false,
        vault_configured: true,
        enabled: false,
        issuer: '',
        client_id: '',
        label: 'SSO',
        trust_mode: 'allowlist',
        allowed_domains: [],
        allowed_emails: [],
        allowed_groups: [],
        admin_groups: [],
        scopes: 'openid email profile',
        has_client_secret: false,
        secret_masked: null,
        callback_url: 'https://desk.northwind.example/auth/oidc/callback',
        updated_at: null,
      });
    }));

  it('encrypts client_secret with AES-256-GCM, blocks missing vault key for confidential clients, and allows public PKCE clients without vault key', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
      const plainSecret = 'oidc-super-secret-value-987654321';
      const noVaultEnv = { PANOPTES_PUBLIC_URL: 'https://desk.northwind.example' };
      const vaultEnv = {
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: masterKeyFile,
      };

      // 1. Confidential client without host vault key fails closed with exact conflict message.
      const err = await expectCode(
        invokeWith(
          oidcConfigCapabilities,
          { ...ctxFor(db, admin), env: noVaultEnv },
          'oidc.config_save',
          {
            enabled: true,
            issuer: 'https://id.northwind.example',
            client_id: 'panoptes-web',
            client_secret: plainSecret,
            allowed_domains: ['northwind.example'],
          }
        ),
        'conflict'
      );
      expect(err.message).toBe(
        'Server-side secret encryption is not configured (set PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE).'
      );

      // Even failed save must never leak plaintext client_secret into audit_log.
      const failedAudits = await auditRows(db);
      expect(JSON.stringify(failedAudits)).not.toContain(plainSecret);

      // 2. Public PKCE client (no client_secret) saves cleanly WITHOUT vault key!
      const publicSaved = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env: noVaultEnv },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-pkce',
          label: 'Northwind PKCE',
          allowed_domains: ['Northwind.Example', 'northwind.example'],
          allowed_emails: ['Auditor@Partner.Example'],
          admin_groups: ['secops-admins'],
          scopes: 'openid email profile groups',
        }
      )) as OidcConfigSummary;

      expect(publicSaved).toEqual({
        source: 'ui',
        locked_by_env: false,
        gateway_active: false,
        vault_configured: false,
        enabled: true,
        issuer: 'https://id.northwind.example',
        client_id: 'panoptes-pkce',
        label: 'Northwind PKCE',
        trust_mode: 'allowlist',
        allowed_domains: ['northwind.example'],
        allowed_emails: ['auditor@partner.example'],
        allowed_groups: [],
        admin_groups: ['secops-admins'],
        scopes: 'openid email profile groups',
        has_client_secret: false,
        secret_masked: null,
        callback_url: 'https://desk.northwind.example/auth/oidc/callback',
        updated_at: NOW.toISOString(),
      });

      const [settingsRow1] = await db<{ state_cookie_key: string }[]>`
        select state_cookie_key from oidc_settings where singleton = true`;
      expect(settingsRow1?.state_cookie_key).toMatch(/^[0-9a-f]{64}$/);
      expect(JSON.stringify(publicSaved)).not.toContain(settingsRow1!.state_cookie_key);

      // Deterministic state cookie key across calls without vault key.
      const runtimePub1 = await loadRuntimeOidcSettings(db, noVaultEnv);
      const runtimePub2 = await loadRuntimeOidcSettings(db, noVaultEnv);
      expect(runtimePub1).not.toBeNull();
      expect(runtimePub1!.clientSecret).toBeUndefined();
      expect(runtimePub1!.secretDecryptionFailed).toBe(false);
      expect(runtimePub1!.stateCookieKey.length).toBe(32);
      expect(runtimePub1!.stateCookieKey.equals(runtimePub2!.stateCookieKey)).toBe(true);

      // 3. Upgrade to confidential client with vault key configured.
      const confSaved = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env: vaultEnv },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-conf',
          client_secret: plainSecret,
          label: 'Northwind SSO',
          allowed_domains: ['northwind.example'],
        }
      )) as OidcConfigSummary;

      expect(confSaved.has_client_secret).toBe(true);
      expect(confSaved.secret_masked).toBe('oidc...4321');
      expect(confSaved.vault_configured).toBe(true);
      expect(JSON.stringify(confSaved)).not.toContain(plainSecret);

      // Verify state_cookie_key was preserved across update and ciphertext does not hold plaintext.
      const [settingsRow2] = await db<{ state_cookie_key: string }[]>`
        select state_cookie_key from oidc_settings where singleton = true`;
      expect(settingsRow2?.state_cookie_key).toBe(settingsRow1!.state_cookie_key);

      const [secretRow] = await db<
        { ciphertext: string; secret_masked: string; secret_fingerprint: string }[]
      >`select ciphertext, secret_masked, secret_fingerprint from oidc_client_secrets where singleton = true`;
      expect(secretRow?.ciphertext).toMatch(
        /^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]+$/
      );
      expect(secretRow?.ciphertext).not.toContain(plainSecret);
      expect(secretRow?.secret_masked).toBe('oidc...4321');
      expect(secretRow?.secret_fingerprint).toMatch(/^[0-9a-f]{64}$/);

      // loadRuntimeOidcSettings decrypts confidential secret with matching key, and fails closed with wrong/missing key.
      const runtimeConf = await loadRuntimeOidcSettings(db, vaultEnv);
      expect(runtimeConf?.clientSecret).toBe(plainSecret);
      expect(runtimeConf?.secretDecryptionFailed).toBe(false);

      const runtimeMissingVault = await loadRuntimeOidcSettings(db, noVaultEnv);
      expect(runtimeMissingVault?.clientSecret).toBeUndefined();
      expect(runtimeMissingVault?.secretDecryptionFailed).toBe(true);

      const runtimeWrongVault = await loadRuntimeOidcSettings(db, {
        ...noVaultEnv,
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: otherKeyFile,
      });
      expect(runtimeWrongVault?.clientSecret).toBeUndefined();
      expect(runtimeWrongVault?.secretDecryptionFailed).toBe(true);

      // 4. Updating settings without supplying client_secret preserves existing encrypted secret.
      const preserved = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env: vaultEnv },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-conf',
          label: 'Updated Label',
          allowed_domains: ['northwind.example'],
        }
      )) as OidcConfigSummary;
      expect(preserved.label).toBe('Updated Label');
      expect(preserved.has_client_secret).toBe(true);
      expect(preserved.secret_masked).toBe('oidc...4321');
      expect((await loadRuntimeOidcSettings(db, vaultEnv))?.clientSecret).toBe(plainSecret);

      // 5. Clearing client_secret removes oidc_client_secrets while retaining settings.
      const clearedSecret = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env: vaultEnv },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-conf',
          clear_client_secret: true,
          allowed_domains: ['northwind.example'],
        }
      )) as OidcConfigSummary;
      expect(clearedSecret.has_client_secret).toBe(false);
      expect(clearedSecret.secret_masked).toBeNull();
      expect(await db`select 1 from oidc_client_secrets`).toHaveLength(0);

      // 6. Audit log must contain zero plaintext secret or state_cookie_key across all calls.
      const allAudits = await auditRows(db);
      const serializedAudits = JSON.stringify(allAudits);
      expect(serializedAudits).not.toContain(plainSecret);
      expect(serializedAudits).not.toContain(settingsRow1!.state_cookie_key);

      // 7. oidc.config_clear deletes settings + cascades secrets cleanly.
      const clearResult = await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env: vaultEnv },
        'oidc.config_clear',
        {}
      );
      expect(clearResult).toEqual({ cleared: true });
      const afterClear = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env: vaultEnv },
        'oidc.config_get',
        {}
      )) as OidcConfigSummary;
      expect(afterClear.source).toBe('none');
      expect(afterClear.enabled).toBe(false);
    }));

  it('enforces strict input validation, env-var read-only precedence, and gateway mutual exclusion', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
      const baseEnv = {
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: masterKeyFile,
      };

      // Invalid issuer / client_id / allowlists / scopes / conflicting secret flags.
      for (const badInput of [
        { enabled: false, issuer: 'http://id.northwind.example', client_id: 'c1' },
        { enabled: false, issuer: 'https://127.0.0.1', client_id: 'c1' },
        { enabled: false, issuer: 'https://169.254.169.254', client_id: 'c1' },
        { enabled: false, issuer: 'https://10.0.0.1', client_id: 'c1' },
        { enabled: false, issuer: 'https://idp.internal', client_id: 'c1' },
        { enabled: false, issuer: 'https://user:pass@id.northwind.example', client_id: 'c1' },
        { enabled: false, issuer: 'https://id.northwind.example?a=1', client_id: 'c1' },
        { enabled: false, issuer: 'https://id.northwind.example#frag', client_id: 'c1' },
        { enabled: false, issuer: 'https://id.northwind.example', client_id: 'has space' },
        {
          enabled: false,
          issuer: 'https://id.northwind.example',
          client_id: 'c1',
          label: '<b>x</b>',
        },
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'c1',
          allowed_domains: [],
          allowed_emails: [],
        },
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'c1',
          allowed_domains: ['127.0.0.1'],
        },
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'c1',
          allowed_emails: ['not-an-email'],
        },
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'c1',
          allowed_domains: ['northwind.example'],
          scopes: 'email profile',
        },
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'c1',
          allowed_domains: ['northwind.example'],
          client_secret: 'secret-1234',
          clear_client_secret: true,
        },
      ]) {
        await expectCode(
          invokeWith(
            oidcConfigCapabilities,
            { ...ctxFor(db, admin), env: baseEnv },
            'oidc.config_save',
            badInput
          ),
          'invalid_input'
        );
      }

      // Env-var OIDC precedence: read-only get returns source='env', save & clear refuse with conflict.
      const envOidc = {
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
        PANOPTES_OIDC_ISSUER: 'https://env-idp.northwind.example',
        PANOPTES_OIDC_CLIENT_ID: 'env-client',
        PANOPTES_OIDC_CLIENT_SECRET_FILE: '/run/secrets/oidc-client-secret',
        PANOPTES_OIDC_LABEL: 'Env SSO',
        PANOPTES_OIDC_ALLOWED_DOMAINS: 'northwind.example,acme.example',
        PANOPTES_OIDC_ALLOWED_EMAILS: 'guest@partner.example',
        PANOPTES_OIDC_ADMIN_GROUPS: 'platform-admins',
        PANOPTES_OIDC_SCOPES: 'openid email profile groups',
      };
      const envConfig = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env: envOidc },
        'oidc.config_get',
        {}
      )) as OidcConfigSummary;
      expect(envConfig).toEqual({
        source: 'env',
        locked_by_env: true,
        gateway_active: false,
        vault_configured: false,
        enabled: true,
        issuer: 'https://env-idp.northwind.example',
        client_id: 'env-client',
        label: 'Env SSO',
        trust_mode: 'allowlist',
        allowed_domains: ['northwind.example', 'acme.example'],
        allowed_emails: ['guest@partner.example'],
        allowed_groups: [],
        admin_groups: ['platform-admins'],
        scopes: 'openid email profile groups',
        has_client_secret: true,
        secret_masked: null,
        callback_url: 'https://desk.northwind.example/auth/oidc/callback',
        updated_at: null,
      });

      const envSaveErr = await expectCode(
        invokeWith(
          oidcConfigCapabilities,
          { ...ctxFor(db, admin), env: envOidc },
          'oidc.config_save',
          {
            enabled: true,
            issuer: 'https://id.northwind.example',
            client_id: 'panoptes-web',
            allowed_domains: ['northwind.example'],
          }
        ),
        'conflict'
      );
      expect(envSaveErr.message).toBe('OIDC is managed by environment configuration.');

      const envClearErr = await expectCode(
        invokeWith(
          oidcConfigCapabilities,
          { ...ctxFor(db, admin), env: envOidc },
          'oidc.config_clear',
          {}
        ),
        'conflict'
      );
      expect(envClearErr.message).toBe('OIDC is managed by environment configuration.');

      // Upstream access gateway mutual exclusion (Cloudflare Access, Trusted Proxy, Gateway JWT).
      for (const gatewayEnv of [
        { PANOPTES_ACCESS_ISSUER: 'https://northwind.cloudflareaccess.com' },
        { PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale' },
        { PANOPTES_GATEWAY_JWT_PROVIDER: 'pomerium' },
      ]) {
        const gwGet = (await invokeWith(
          oidcConfigCapabilities,
          { ...ctxFor(db, admin), env: { ...baseEnv, ...gatewayEnv } },
          'oidc.config_get',
          {}
        )) as OidcConfigSummary;
        expect(gwGet.gateway_active).toBe(true);

        await expectCode(
          invokeWith(
            oidcConfigCapabilities,
            { ...ctxFor(db, admin), env: { ...baseEnv, ...gatewayEnv } },
            'oidc.config_save',
            {
              enabled: true,
              issuer: 'https://id.northwind.example',
              client_id: 'panoptes-web',
              allowed_domains: ['northwind.example'],
            }
          ),
          'conflict'
        );
      }
    }));

  it('supports all four trust_mode policies, allowed_groups validation, cache invalidation, and env exposure', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
      const env = {
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: masterKeyFile,
      };

      // 1. existing_accounts succeeds with empty allowlists and groups.
      const existingSaved = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-web',
          trust_mode: 'existing_accounts',
          allowed_domains: [],
          allowed_emails: [],
        }
      )) as OidcConfigSummary;
      expect(existingSaved.trust_mode).toBe('existing_accounts');
      expect(existingSaved.allowed_domains).toEqual([]);
      expect(existingSaved.allowed_groups).toEqual([]);
      const rtExisting = await loadRuntimeOidcSettings(db, env);
      expect(rtExisting?.trustMode).toBe('existing_accounts');
      expect(rtExisting?.allowedGroups).toEqual([]);

      // 2. idp_groups rejects empty allowed_groups and admin_groups when enabled.
      await expectCode(
        invokeWith(oidcConfigCapabilities, { ...ctxFor(db, admin), env }, 'oidc.config_save', {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-web',
          trust_mode: 'idp_groups',
          allowed_groups: [],
          admin_groups: [],
        }),
        'invalid_input'
      );

      // Invalid group name in allowed_groups is rejected.
      await expectCode(
        invokeWith(oidcConfigCapabilities, { ...ctxFor(db, admin), env }, 'oidc.config_save', {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-web',
          trust_mode: 'idp_groups',
          allowed_groups: ['bad\ngroup'],
        }),
        'invalid_input'
      );

      // idp_groups succeeds with allowed_groups (deduplicated) and updates runtime cacheKey.
      const groupsSaved = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-web',
          trust_mode: 'idp_groups',
          allowed_groups: ['panoptes-users', 'panoptes-users', 'secops-analysts'],
          admin_groups: ['panoptes-admins'],
          scopes: 'openid email profile groups',
        }
      )) as OidcConfigSummary;
      expect(groupsSaved.trust_mode).toBe('idp_groups');
      expect(groupsSaved.allowed_groups).toEqual(['panoptes-users', 'secops-analysts']);
      expect(groupsSaved.admin_groups).toEqual(['panoptes-admins']);
      const rtGroups = await loadRuntimeOidcSettings(db, env);
      expect(rtGroups?.trustMode).toBe('idp_groups');
      expect(rtGroups?.allowedGroups).toEqual(['panoptes-users', 'secops-analysts']);
      expect(rtGroups?.cacheKey).not.toBe(rtExisting?.cacheKey);

      // idp_groups also accepts admin_groups alone (empty allowed_groups).
      const adminOnlyGroups = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-web',
          trust_mode: 'idp_groups',
          allowed_groups: [],
          admin_groups: ['panoptes-admins'],
        }
      )) as OidcConfigSummary;
      expect(adminOnlyGroups.trust_mode).toBe('idp_groups');
      expect(adminOnlyGroups.allowed_groups).toEqual([]);
      expect(adminOnlyGroups.admin_groups).toEqual(['panoptes-admins']);

      // 3. issuer succeeds with empty allowlists and empty groups.
      const issuerSaved = (await invokeWith(
        oidcConfigCapabilities,
        { ...ctxFor(db, admin), env },
        'oidc.config_save',
        {
          enabled: true,
          issuer: 'https://id.northwind.example',
          client_id: 'panoptes-web',
          trust_mode: 'issuer',
        }
      )) as OidcConfigSummary;
      expect(issuerSaved.trust_mode).toBe('issuer');
      expect(issuerSaved.allowed_domains).toEqual([]);
      expect(issuerSaved.allowed_groups).toEqual([]);
      const rtIssuer = await loadRuntimeOidcSettings(db, env);
      expect(rtIssuer?.trustMode).toBe('issuer');
      expect(rtIssuer?.cacheKey).not.toBe(rtGroups?.cacheKey);

      // 4. Env-managed config surfaces PANOPTES_OIDC_TRUST_MODE and PANOPTES_OIDC_ALLOWED_GROUPS.
      const envGroupsConfig = (await invokeWith(
        oidcConfigCapabilities,
        {
          ...ctxFor(db, admin),
          env: {
            PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
            PANOPTES_OIDC_ISSUER: 'https://env-idp.northwind.example',
            PANOPTES_OIDC_CLIENT_ID: 'env-client',
            PANOPTES_OIDC_CLIENT_SECRET_FILE: '/run/secrets/oidc-client-secret',
            PANOPTES_OIDC_TRUST_MODE: 'idp_groups',
            PANOPTES_OIDC_ALLOWED_GROUPS: 'panoptes-users, auditors',
            PANOPTES_OIDC_ADMIN_GROUPS: 'panoptes-admins',
            PANOPTES_OIDC_SCOPES: 'openid email profile groups',
          },
        },
        'oidc.config_get',
        {}
      )) as OidcConfigSummary;
      expect(envGroupsConfig.source).toBe('env');
      expect(envGroupsConfig.trust_mode).toBe('idp_groups');
      expect(envGroupsConfig.allowed_groups).toEqual(['panoptes-users', 'auditors']);
      expect(envGroupsConfig.admin_groups).toEqual(['panoptes-admins']);
    }));
});
