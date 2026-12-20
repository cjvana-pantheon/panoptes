import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mintToken } from '@panoptes/capabilities';
import {
  type ModelProfileSettings,
  type ModelProvider,
  type ModelRequest,
  type RemediationBriefBody,
  untrustedModelObject,
} from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { startServer } from './server.js';

const SAMPLE_BRIEF: RemediationBriefBody = {
  root_cause: 'The endpoint lacks an authentication check on organization lookup.',
  impact: 'Callers can enumerate organization identifiers without membership.',
  fix_steps: [
    'Validate caller membership before querying organization details.',
    'Add an integration test covering unauthorized callers.',
  ],
  suggested_diff_guidance: 'if (!member) throw new PanoptesError("forbidden", "access denied");',
  verification_commands: ['pnpm --filter @acme/hub exec vitest run'],
  pr_checklist: ['Verify unauthorized callers receive 403.', 'Check audit trail behavior.'],
  caveats: ['Confirm public share links use the dedicated verifier endpoint.'],
};

function stubProvider() {
  let count = 0;
  let delayMs = 0;
  const provider: ModelProvider = {
    name: 'openrouter',
    keyPresent: () => Promise.resolve(true),
    keyStatus: () => Promise.resolve({ ok: false, error: 'unreachable' }),
    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings) {
      return {
        ok: true as const,
        call: {
          profile: request.profile,
          purpose: request.purpose,
          router: profile.router,
          requestedModels: [...profile.models],
          boundMicros: 15_000,
          redactions: 0,
          async send() {
            count += 1;
            const callNumber = count;
            if (delayMs > 0) {
              await new Promise((resolve) => setTimeout(resolve, delayMs));
            }
            return {
              ok: true as const,
              result: {
                modelUsed: profile.models[0] ?? null,
                tokensIn: 300,
                tokensOut: 150,
                tokensCached: 0,
                costMicros: 3_500,
                providerRequestId: 'gen-api-' + String(callNumber),
                finishReason: 'stop' as const,
                output: { kind: 'object' as const, value: untrustedModelObject(SAMPLE_BRIEF as T) },
              },
            };
          },
        },
      };
    },
  };
  return {
    provider,
    calls: () => count,
    setDelay: (ms: number) => {
      delayMs = ms;
    },
  };
}

it('serves findings.remediation_brief outside DB tx over HTTP, caches at $0, enforces scopes, and exposes executive posture digest', () =>
  withRuntimeTestDb(async (db, owner) => {
    const stub = stubProvider();
    const now = new Date('2026-12-19T12:00:00Z');
    const server = await startServer({
      db,
      hostname: '127.0.0.1',
      port: 0,
      now: () => now,
      modelProvider: stub.provider,
    });
    const origin = 'http://127.0.0.1:' + String(server.port);
    try {
      const accountId = randomUUID();
      const signin = 'pansl_' + randomBytes(16).toString('hex');
      const signinHash = createHash('sha256').update(signin).digest('hex');
      await owner`insert into accounts (id, email, role, display_name) values
        (${accountId}, 'ops@example.test', 'member', 'Ops engineer')`;
      await owner`insert into signin_links (account_id, token_hash, expires_at) values
        (${accountId}, ${signinHash}, ${new Date(now.getTime() + 60_000)})`;

      const login = await fetch(origin + '/api/v1/session', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin },
        body: JSON.stringify({ signin_token: signin }),
      });
      expect(login.status).toBe(200);
      const cookie = login.headers.get('set-cookie')?.split(';')[0] ?? '';
      const browser = { cookie, origin, 'content-type': 'application/json' };

      const readToken = mintToken();
      await owner`insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
        values (${accountId}, 'Read only', ${readToken.hash}, ${readToken.prefix}, array['read'],
          ${new Date(now.getTime() + 60_000)})`;
      const readHeaders = {
        authorization: 'Bearer ' + readToken.token,
        'content-type': 'application/json',
      };

      // Capability discovery exposes remediation_brief_get (mcp=true) and remediation_brief (mcp=false).
      const capsRes = await fetch(origin + '/api/v1/capabilities', { headers: { cookie } });
      expect(capsRes.status).toBe(200);
      const { capabilities } = z
        .object({ capabilities: z.array(z.object({ name: z.string(), mcp: z.boolean() })) })
        .parse(await capsRes.json());
      expect(capabilities.find((c) => c.name === 'findings.remediation_brief_get')?.mcp).toBe(true);
      expect(capabilities.find((c) => c.name === 'findings.remediation_brief')?.mcp).toBe(false);

      // Seed one finding.
      const [asset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme.example', 'acme.example') returning id`;
      const [finding] = await owner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
        values (${asset!.id}, 'fp-http-1', 'scanner', 'panoptes:auth-check', 'high', 'Missing auth check', 'open', ${now}, ${now})
        returning id`;

      // Read-only token is denied on findings.remediation_brief.
      const denied = await fetch(origin + '/api/v1/capabilities/findings.remediation_brief', {
        method: 'POST',
        headers: readHeaders,
        body: JSON.stringify({ finding_id: finding!.id }),
      });
      expect(denied.status).toBe(403);

      // With AI disabled by default, returns structured refusal at 200 without calling provider.
      const disabledRes = await fetch(origin + '/api/v1/capabilities/findings.remediation_brief', {
        method: 'POST',
        headers: browser,
        body: JSON.stringify({ finding_id: finding!.id }),
      });
      expect(disabledRes.status).toBe(200);
      expect(await disabledRes.json()).toMatchObject({
        result: { status: 'refused', refusal_reason: 'switched_off', cached: false },
      });
      expect(stub.calls()).toBe(0);

      // Enable models -> drafts once, then serves cached at $0 on second POST and via _get.
      await owner`
        update model_settings
        set enabled = true, monthly_cap_micros = 50000000, daily_cap_micros = 10000000, key_present = true`;

      const firstRes = await fetch(origin + '/api/v1/capabilities/findings.remediation_brief', {
        method: 'POST',
        headers: browser,
        body: JSON.stringify({ finding_id: finding!.id }),
      });
      expect(firstRes.status).toBe(200);
      const firstJson = (await firstRes.json()) as {
        result: { status: string; cached: boolean; brief: { id: string; cost_micros: number } };
      };
      expect(firstJson.result).toMatchObject({
        status: 'ok',
        cached: false,
        brief: { cost_micros: 3_500 },
      });
      expect(stub.calls()).toBe(1);

      const secondRes = await fetch(origin + '/api/v1/capabilities/findings.remediation_brief', {
        method: 'POST',
        headers: browser,
        body: JSON.stringify({ finding_id: finding!.id }),
      });
      expect(secondRes.status).toBe(200);
      expect(await secondRes.json()).toMatchObject({
        result: { status: 'ok', cached: true, brief: { id: firstJson.result.brief.id } },
      });
      expect(stub.calls()).toBe(1);

      const getRes = await fetch(origin + '/api/v1/capabilities/findings.remediation_brief_get', {
        method: 'POST',
        headers: readHeaders,
        body: JSON.stringify({ finding_id: finding!.id }),
      });
      expect(getRes.status).toBe(200);
      expect(await getRes.json()).toMatchObject({
        result: { stale: false, brief: { id: firstJson.result.brief.id } },
      });

      // Executive posture digest over HTTP includes all 6 new structured sections.
      const reportRes = await fetch(origin + '/api/v1/capabilities/reports.posture', {
        method: 'POST',
        headers: browser,
        body: JSON.stringify({ days: 30 }),
      });
      expect(reportRes.status).toBe(200);
      const reportJson = (await reportRes.json()) as { result: Record<string, unknown> };
      for (const section of [
        'kev_exposure',
        'attack_paths_summary',
        'ciem_dspm_summary',
        'hosted_and_desktop_drift',
        'framework_readiness',
        'live_telemetry_health',
      ]) {
        expect(reportJson.result[section], section).toBeDefined();
      }

      // Concurrent HTTP calls for an uncached finding coalesce onto ONE provider call,
      // and exceeding per-actor rate limits returns HTTP 429 (rate_limited).
      const [f2] = await owner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
        values (${asset!.id}, 'fp-http-coal', 'scanner', 'panoptes:auth-check', 'high', 'Coalesce test', 'open', ${now}, ${now})
        returning id`;
      const beforeCalls = stub.calls();
      stub.setDelay(150);
      let c1: Response;
      let c2: Response;
      try {
        [c1, c2] = await Promise.all([
          fetch(origin + '/api/v1/capabilities/findings.remediation_brief', {
            method: 'POST',
            headers: browser,
            body: JSON.stringify({ finding_id: f2!.id }),
          }),
          fetch(origin + '/api/v1/capabilities/findings.remediation_brief', {
            method: 'POST',
            headers: browser,
            body: JSON.stringify({ finding_id: f2!.id }),
          }),
        ]);
      } finally {
        stub.setDelay(0);
      }
      expect(c1.status).toBe(200);
      expect(c2.status).toBe(200);
      expect(stub.calls()).toBe(beforeCalls + 1);

      // Exceeding the per-actor rolling window limit returns HTTP 429 (rate_limited).
      let got429 = false;
      for (let i = 0; i < 12; i += 1) {
        const [fx] = await owner<{ id: string }[]>`
          insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status, first_seen_at, last_seen_at)
          values (${asset!.id}, ${'fp-http-rl-' + String(i)}, 'scanner', 'panoptes:auth-check', 'high', 'Rate limit test', 'open', ${now}, ${now})
          returning id`;
        const rlRes = await fetch(origin + '/api/v1/capabilities/findings.remediation_brief', {
          method: 'POST',
          headers: browser,
          body: JSON.stringify({ finding_id: fx!.id }),
        });
        if (rlRes.status === 429) {
          got429 = true;
          expect(await rlRes.json()).toMatchObject({ error: { code: 'rate_limited' } });
          break;
        }
      }
      expect(got429).toBe(true);
    } finally {
      await server.stop(500);
    }
  }));
