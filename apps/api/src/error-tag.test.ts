import { describe, expect, it } from 'vitest';
import {
  errorClassOf,
  extractSafeCode,
  extractSafeReason,
  formatDiagnostic,
  isTransientDbError,
} from './error-tag.js';

function codedError(message: string, code: string, name = 'Error'): Error & { code: string } {
  const err = new Error(message) as Error & { code: string };
  err.name = name;
  err.code = code;
  return err;
}

describe('secret-safe startup and migration diagnostics', () => {
  it('classifies known safe migration and config errors with actionable hints', () => {
    expect(formatDiagnostic(new Error('Missing database setup.'))).toBe(
      'reason: Missing DATABASE_URL or PANOPTES_APP_DB_PASSWORD'
    );
    expect(
      formatDiagnostic(
        new Error('Expected a URL-safe application password of 16 to 128 characters.')
      )
    ).toContain('openssl rand -hex 24');
    expect(formatDiagnostic(new Error('Expected a limited application role'))).toContain(
      'limited panoptes_app role'
    );
    expect(formatDiagnostic(new Error('Installed migration order differs from this release'))).toBe(
      'reason: Installed migration order differs from this release'
    );
    expect(formatDiagnostic(new Error('An installed migration changed: 0001_initial.sql'))).toBe(
      'reason: An installed migration changed: 0001_initial.sql'
    );
    expect(
      formatDiagnostic(new Error('The private client listener requires an Access installation.'))
    ).toBe('reason: The private client listener requires an active access mode');
    expect(formatDiagnostic(new Error('Enable at most one access gateway mode per server.'))).toBe(
      'reason: Enable at most one access gateway mode per server'
    );
    expect(
      formatDiagnostic(
        new Error(
          'Enable at most one access gateway mode, not multiple (Cloudflare Access, OIDC SSO).'
        )
      )
    ).toBe(
      'reason: Enable at most one access gateway mode, not multiple (Cloudflare Access, OIDC SSO)'
    );
    expect(
      formatDiagnostic(
        new Error(
          'Set PANOPTES_OIDC_TRUST_MODE to one of: allowlist, existing_accounts, idp_groups, issuer.'
        )
      )
    ).toBe(
      'reason: Set PANOPTES_OIDC_TRUST_MODE to one of: allowlist, existing_accounts, idp_groups, issuer'
    );
    expect(
      formatDiagnostic(
        new Error(
          'Configure PANOPTES_OIDC_ALLOWED_GROUPS or PANOPTES_OIDC_ADMIN_GROUPS when PANOPTES_OIDC_TRUST_MODE=idp_groups.'
        )
      )
    ).toBe(
      'reason: Configure PANOPTES_OIDC_ALLOWED_GROUPS or PANOPTES_OIDC_ADMIN_GROUPS when PANOPTES_OIDC_TRUST_MODE=idp_groups'
    );
  });

  it('combines migration filename with nested PostgreSQL SQLSTATE cause', () => {
    const pgCause = codedError(
      'permission denied to create role for postgresql://postgres:TOPSECRET@db.internal:5432/panoptes',
      '42501',
      'PostgresError'
    );
    const wrapped = new Error('Failed to apply 0001_initial.sql', { cause: pgCause });
    const diag = formatDiagnostic(wrapped);
    expect(diag).toContain('Failed to apply 0001_initial.sql');
    expect(diag).toContain('42501');
    expect(diag).toContain('CREATEROLE');
    expect(diag).not.toContain('TOPSECRET');
    expect(diag).not.toContain('db.internal');
    expect(diag).not.toContain('postgresql://');
  });

  it('classifies Node, TLS, URL, and PostgreSQL error codes including AggregateError', () => {
    expect(
      formatDiagnostic(codedError('connect ECONNREFUSED 10.0.0.5:5432', 'ECONNREFUSED'))
    ).toContain('code: ECONNREFUSED');
    expect(
      formatDiagnostic(codedError('getaddrinfo ENOTFOUND secret.host', 'ENOTFOUND'))
    ).toContain('5353');
    expect(
      formatDiagnostic(codedError('self-signed cert for secret.host', 'SELF_SIGNED_CERT_IN_CHAIN'))
    ).toContain('NODE_EXTRA_CA_CERTS');
    expect(formatDiagnostic(codedError('depth zero', 'DEPTH_ZERO_SELF_SIGNED_CERT'))).toContain(
      'NODE_EXTRA_CA_CERTS'
    );
    expect(
      formatDiagnostic(codedError('hostname mismatch', 'ERR_TLS_CERT_ALTNAME_INVALID'))
    ).toContain('ERR_TLS_CERT_ALTNAME_INVALID');
    expect(
      formatDiagnostic(
        codedError(
          'Invalid URL: postgresql://postgres:bad/pw+1@db.internal:5432/panoptes',
          'ERR_INVALID_URL',
          'TypeError'
        )
      )
    ).toContain('openssl rand -hex 24');
    expect(
      formatDiagnostic(codedError('password auth failed for user', '28P01', 'PostgresError'))
    ).toContain('code: 28P01');
    expect(
      formatDiagnostic(codedError('database "x" does not exist', '3D000', 'PostgresError'))
    ).toContain('code: 3D000');
    expect(formatDiagnostic(codedError('connection failure', '08006', 'PostgresError'))).toContain(
      'PostgreSQL connection failure'
    );

    const agg = new AggregateError(
      [codedError('connect ECONNREFUSED 127.0.0.1:5432', 'ECONNREFUSED')],
      'secret aggregate message with token=ghp_1234567890abcdef'
    );
    expect(extractSafeCode(agg)).toBe('ECONNREFUSED');
    expect(isTransientDbError(agg)).toBe(true);
    expect(formatDiagnostic(agg)).not.toContain('ghp_');
  });

  it('identifies transient database startup errors without retrying auth or schema failures', () => {
    for (const code of [
      'ECONNREFUSED',
      'EAI_AGAIN',
      'ENOTFOUND',
      'ETIMEDOUT',
      'ECONNRESET',
      '57P03',
    ]) {
      expect(isTransientDbError(codedError('transient', code)), code).toBe(true);
    }
    for (const code of [
      '28P01',
      '3D000',
      '42501',
      'SELF_SIGNED_CERT_IN_CHAIN',
      'ERR_INVALID_URL',
    ]) {
      expect(isTransientDbError(codedError('permanent', code)), code).toBe(false);
    }
    expect(
      isTransientDbError(
        new Error('Expected a URL-safe application password of 16 to 128 characters.')
      )
    ).toBe(false);
  });

  it('never leaks DSNs, passwords, tokens, hostnames, SQL, or throwing/cyclic properties', () => {
    const secrets = [
      'SuperSecretPassword987654321',
      'postgresql://postgres:SuperSecretPassword987654321@prod-db.private.internal:5432/panoptes',
      'Bearer panoptes_tok_live_secret_value',
      'SELECT password_hash FROM accounts WHERE email = "alice@example.com"',
      'sk-ant-api03-verysecretkeyvalue',
    ];

    for (const secret of secrets) {
      const plain = new Error(`Unhandled failure: ${secret}`);
      const diagPlain = formatDiagnostic(plain);
      expect(diagPlain).toBe('error: Error');
      expect(diagPlain).not.toContain(secret);

      const withPgCode = codedError(`SQL failed: ${secret}`, '42601', 'PostgresError');
      const diagPg = formatDiagnostic(withPgCode);
      expect(diagPg).toBe('code: 42601');
      expect(diagPg).not.toContain(secret);

      const forgedMigration = new Error(`Failed to apply 0001_initial.sql ${secret}`);
      expect(extractSafeReason(forgedMigration)).toBeNull();
      expect(formatDiagnostic(forgedMigration)).not.toContain(secret);
    }

    // Throwing getters and cyclic cause references must not crash or leak.
    const cyclic: Record<string, unknown> = {};
    cyclic.cause = cyclic;
    expect(formatDiagnostic(cyclic)).toBe('error: Unknown');

    const badName = new Error('boom');
    Object.defineProperty(badName, 'name', {
      get() {
        throw new Error('getter failed');
      },
    });
    expect(errorClassOf(badName)).toBe('Unknown');
    expect(formatDiagnostic(badName)).toBe('error: Unknown');

    const secretName = new Error('boom');
    secretName.name = 'Error postgresql://postgres:secret@host';
    expect(errorClassOf(secretName)).toBe('Unknown');
    expect(formatDiagnostic(secretName)).toBe('error: Unknown');
  });
});
