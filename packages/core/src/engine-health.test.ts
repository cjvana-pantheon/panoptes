import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  ENGINE_FAILURE_REASON_MAX,
  SCAN_ENGINE_RUN_OUTCOMES,
  TABLE_RECORDS,
  sanitizeEngineFailureReason,
  sanitizeEngineTargetLabel,
  scanEngineRunFromRow,
} from './index.js';

describe('engine health sanitization and scan_engine_runs contract', () => {
  it('preserves canonical failure codes and scrubs URLs, credentials, secrets, paths, and control chars', () => {
    expect(sanitizeEngineFailureReason(null)).toBeNull();
    expect(sanitizeEngineFailureReason(undefined)).toBeNull();
    expect(sanitizeEngineFailureReason('   \r\n\t  ')).toBeNull();
    expect(sanitizeEngineFailureReason('trivy_db_unavailable')).toBe('trivy_db_unavailable');
    expect(sanitizeEngineFailureReason('trivy_exit_1')).toBe('trivy_exit_1');
    expect(sanitizeEngineFailureReason('binary_missing')).toBe('binary_missing');

    const withUrlCreds = sanitizeEngineFailureReason(
      'fetch failed for https://alice:supersecretpass@github.com/acme/private.git?token=ghp_1234567890abcdef1234567890'
    );
    expect(withUrlCreds).not.toBeNull();
    expect(withUrlCreds).not.toContain('supersecretpass');
    expect(withUrlCreds).not.toContain('github.com');
    expect(withUrlCreds).not.toContain('ghp_');
    expect(withUrlCreds).toContain('[url]');

    const withBearerAndKey = sanitizeEngineFailureReason(
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890 key=AKIAIOSFODNN7EXAMPLE password=topsecret'
    );
    expect(withBearerAndKey).not.toBeNull();
    expect(withBearerAndKey).not.toContain('eyJhbGci');
    expect(withBearerAndKey).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(withBearerAndKey).not.toContain('topsecret');

    const withTokens = sanitizeEngineFailureReason(
      'leaked ghp_abcdefghijklmnopqrstuvwxyz123456 sk-or-v1-1234567890abcdef1234 panoptes_abcd1234_0123456789abcdef0123456789abcdef'
    );
    expect(withTokens).not.toContain('ghp_');
    expect(withTokens).not.toContain('sk-or-v1-');
    expect(withTokens).not.toContain('panoptes_');

    const withPaths = sanitizeEngineFailureReason(
      'trivy failed reading /Users/operator/private/repo/trivy.db and /tmp/scan-xyz/home/cache and C:\\Users\\admin\\secrets.env'
    );
    expect(withPaths).not.toContain('/Users/operator');
    expect(withPaths).not.toContain('/tmp/scan-xyz');
    expect(withPaths).not.toContain('C:\\Users\\admin');
    expect(withPaths).toContain('[path]');

    const withAnsiAndCtrl = sanitizeEngineFailureReason(
      '\u001b[31mERROR\u001b[0m\x00 line1\nline2\t\u2603'
    );
    expect(withAnsiAndCtrl).toBe('ERROR line1 line2');

    const overlong = sanitizeEngineFailureReason('trivy_error_' + 'a'.repeat(400));
    expect(overlong).not.toBeNull();
    expect(overlong!.length).toBeLessThanOrEqual(ENGINE_FAILURE_REASON_MAX);
  });

  it('bounds target labels and registers scan_engine_runs in TABLE_RECORDS', () => {
    expect(sanitizeEngineTargetLabel('  acme/api  ')).toBe('acme/api');
    expect(sanitizeEngineTargetLabel('a'.repeat(200), 100)?.length).toBe(100);
    expect(sanitizeEngineTargetLabel('   ')).toBeNull();

    expect(SCAN_ENGINE_RUN_OUTCOMES).toEqual(['ok', 'partial', 'failed', 'not_run']);
    expect(TABLE_RECORDS).toHaveProperty('scan_engine_runs');

    const now = new Date('2026-12-20T12:00:00.000Z');
    const parsed = scanEngineRunFromRow({
      id: randomUUID(),
      job_id: randomUUID(),
      job_kind: 'code.scan',
      repo_id: randomUUID(),
      repo_name: 'acme/api',
      branch: 'main',
      engine: 'trivy',
      outcome: 'failed',
      findings_count: 0,
      failure_reason: 'trivy_db_unavailable',
      partial_coverage: false,
      started_at: now,
      finished_at: now,
      extra: 'ignored',
    });
    expect(parsed.failure_reason).toEqual({ untrusted: true, text: 'trivy_db_unavailable' });
    expect(parsed).not.toHaveProperty('extra');
  });
});
