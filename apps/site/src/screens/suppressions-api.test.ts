// Unit tests for suppression UI schemas/validators and AI posture MCP tool contract parsing.
import { describe, expect, it } from 'vitest';
import { aiPostureSchema } from './ai-posture.js';
import {
  suppressionActionLabel,
  suppressionPreviewSchema,
  suppressionRuleSchema,
  suppressionStatusOf,
  validateSuppressionDraft,
  validateSuppressionRevokeReason,
} from './suppressions-api.js';

describe('suppressions UI schemas and helpers', () => {
  it('parses untrusted suppression rules and rejects raw unwrapped text', () => {
    const valid = {
      id: '11111111-1111-4111-8111-111111111111',
      name: { untrusted: true as const, text: 'Ignore catalog keys' },
      repo_name: { untrusted: true as const, text: 'acme.example' },
      source: { untrusted: true as const, text: 'scanner' },
      rule_pattern: { untrusted: true as const, text: 'gitleaks:generic-api-key' },
      path_glob: { untrusted: true as const, text: 'apps/hub/src/features/*/data/**' },
      action: 'auto_false_positive' as const,
      target_severity: null,
      reason: { untrusted: true as const, text: 'Hardware catalog model identifiers' },
      expires_at: '2027-03-01T00:00:00.000Z',
      allow_critical: false,
      created_by: '22222222-2222-4222-8222-222222222222',
      created_at: '2026-12-19T00:00:00.000Z',
      revoked_at: null,
      revoked_by: null,
      hit_count: 14,
      last_hit_at: '2026-12-19T01:00:00.000Z',
    };
    expect(suppressionRuleSchema.safeParse(valid).success).toBe(true);
    expect(suppressionRuleSchema.safeParse({ ...valid, name: 'raw string' }).success).toBe(false);

    const now = Date.parse('2026-12-20T00:00:00.000Z');
    expect(suppressionStatusOf(valid, now)).toBe('active');
    expect(suppressionStatusOf({ ...valid, expires_at: '2026-12-19T00:00:00.000Z' }, now)).toBe(
      'expired'
    );
    expect(suppressionStatusOf({ ...valid, revoked_at: '2026-12-19T12:00:00.000Z' }, now)).toBe(
      'revoked'
    );
    expect(suppressionActionLabel('suppress_at_scan', null)).toBe('Suppress at scan');
    expect(suppressionActionLabel('auto_false_positive', null)).toBe('Auto false positive');
    expect(suppressionActionLabel('lower_severity', 'info')).toBe('Lower to info');
  });

  it('validates suppression drafts and preview payloads cleanly', () => {
    const base = {
      name: 'Suppress AV catalog',
      repo_name: 'acme.example',
      source: 'scanner',
      rule_pattern: 'gitleaks:generic-api-key',
      path_glob: 'apps/hub/src/features/*/data/**',
      action: 'suppress_at_scan' as const,
      target_severity: null,
      reason: 'Reviewed hardware model identifiers',
      expires_days: 90,
      allow_critical: false,
    };
    expect(validateSuppressionDraft(base)).toBeNull();
    expect(
      validateSuppressionDraft({
        ...base,
        rule_pattern: '*',
        repo_name: null,
        source: null,
        path_glob: null,
      })
    ).toContain('Narrow a wildcard');
    expect(
      validateSuppressionDraft({
        ...base,
        rule_pattern: '*:*',
        repo_name: null,
        source: null,
        path_glob: null,
      })
    ).toContain('Narrow a wildcard');
    expect(
      validateSuppressionDraft({
        ...base,
        rule_pattern: '*?*',
        repo_name: null,
        source: null,
        path_glob: '**',
      })
    ).toContain('Narrow a wildcard');
    expect(validateSuppressionDraft({ ...base, expires_days: 400 })).toContain('365');
    expect(validateSuppressionDraft({ ...base, reason: 'ok' })).toContain('4 characters');
    expect(validateSuppressionDraft({ ...base, action: 'lower_severity' })).toContain(
      'target severity'
    );
    expect(validateSuppressionRevokeReason('')).toBeNull();
    expect(validateSuppressionRevokeReason('   ')).toBeNull();
    expect(validateSuppressionRevokeReason('abc')).toContain('4 characters');
    expect(validateSuppressionRevokeReason('Fixed upstream')).toBeNull();

    expect(
      suppressionPreviewSchema.safeParse({
        count: 2,
        stamp: '1700000000.' + 'a'.repeat(64),
        sample: [
          {
            id: '33333333-3333-4333-8333-333333333333',
            severity: 'medium',
            rule_id: 'gitleaks:generic-api-key',
            title: { untrusted: true, text: 'Catalog hit' },
            path: { untrusted: true, text: 'apps/hub/src/features/catalog/data/itemsCatalog.ts' },
          },
        ],
      }).success
    ).toBe(true);
  });

  it('parses posture.ai responses with branch mcp_tools and rejects raw unwrapped tool names', () => {
    const valid = {
      branches: [
        {
          repo: 'acme.example',
          branch: 'staging',
          commit: 'a'.repeat(40),
          scanned_at: '2026-12-19T00:00:00.000Z',
          complete: true,
          projects: [],
          mcp_tools: [
            {
              name: { untrusted: true as const, text: 'acme_build_show' },
              server: { untrusted: true as const, text: 'packages/mcp' },
              access: 'write' as const,
              path: { untrusted: true as const, text: 'packages/mcp/src/registry.ts' },
              line: 19,
              has_additional_properties_false: false,
              has_confirmation_guard: true,
            },
          ],
        },
      ],
      counts: {
        functions: 1,
        keys: 1,
        tools_read: 0,
        tools_write: 1,
        switches: 1,
        mcp_tools: 1,
      },
      findings: [],
    };
    const parsed = aiPostureSchema.safeParse(valid);
    expect(parsed.success).toBe(true);
    expect(
      aiPostureSchema.safeParse({
        ...valid,
        branches: [
          {
            ...valid.branches[0],
            mcp_tools: [{ ...valid.branches[0]!.mcp_tools[0], name: 'raw_unwrapped' }],
          },
        ],
      }).success
    ).toBe(false);
  });
});
