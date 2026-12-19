// posture.ai: each enabled repository's AI inventory per branch, as its last code scan stored it
// (every name as outside text), with the open AI posture findings and counts. Real Postgres.

import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { exposedOverMcp } from './define.js';
import { fileFinding, invoke, registry, repositoryAsset } from './index.js';
import { ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000f2', ['read']);
const NOW = new Date('2026-12-11T12:00:00.000Z');
const outside = (text: string) => ({ untrusted: true, text });

async function seed(db: Sql): Promise<void> {
  const state = {
    main: {
      commit: 'abc',
      scanned_at: NOW.toISOString(),
      complete: true,
      projects: [
        {
          root: outside('supabase'),
          functions: [
            {
              name: outside('assistant-chat'),
              providers: ['anthropic'],
              path: outside('supabase/functions/assistant-chat/anthropic.ts'),
              line: 19,
            },
          ],
          keys: [
            {
              name: outside('ANTHROPIC_API_KEY'),
              provider: 'anthropic',
              function: outside('assistant-chat'),
              path: outside('supabase/functions/assistant-chat/index.ts'),
              line: 140,
            },
          ],
          tools: [
            {
              name: outside('get_current_view_details'),
              surface: outside('assistant-chat'),
              access: 'read',
              needs: outside('a signed-in user'),
              path: outside('t.ts'),
              line: 1,
            },
            {
              name: outside('propose_project_change'),
              surface: outside('assistant-chat'),
              access: 'write',
              needs: outside('approval'),
              path: outside('p.ts'),
              line: 2,
            },
          ],
          switches: [],
          gaps: [],
        },
      ],
    },
  };
  await db`
    insert into repos (name, url, branches, enabled, ai_state)
    values ('acme.example', 'https://github.com/acme/app.git', array['main'], true,
            ${db.json(state)}),
           ('off', '/repos/off', array['main'], false, ${db.json(state)})`;
  await db.begin(async (tx) => {
    await repositoryAsset(tx, 'acme.example', NOW);
    await fileFinding(
      tx,
      NOW,
      {
        source: 'scanner',
        rule_id: 'panoptes:ai-no-kill-switch',
        asset_key: 'repo:acme.example',
        title: '11 of 13 edge functions that call a model read no switch that turns them off',
        severity: 'low',
        anchor: 'supabase:ai:switch',
        ref: 'main',
      },
      true
    );
    await fileFinding(
      tx,
      NOW,
      {
        source: 'scanner',
        rule_id: 'panoptes:supabase-rls-missing',
        asset_key: 'repo:acme.example',
        title: 'not an AI finding',
        severity: 'high',
      },
      true
    );
  });
}

const resultSchema = z.object({
  branches: z.array(
    z.object({
      repo: z.string(),
      branch: z.string(),
      commit: z.string().nullable(),
      projects: z.array(z.object({ untrusted: z.literal(true), text: z.string() })),
    })
  ),
  counts: z.object({
    functions: z.number(),
    keys: z.number(),
    tools_read: z.number(),
    tools_write: z.number(),
    switches: z.number(),
  }),
  findings: z.array(
    z.object({
      rule_id: z.string(),
      severity: z.string(),
      title: z.object({ untrusted: z.literal(true), text: z.string() }),
      asset_key: z.string(),
    })
  ),
});

describe('posture.ai', () => {
  it('lists the AI inventory of the enabled repositories, the counts and the open AI findings', () =>
    withRuntimeTestDb(async (db) => {
      await seed(db);
      const result = resultSchema.parse(await invoke(ctxFor(db, READER, NOW), 'posture.ai', {}));
      expect(result.branches.map((one) => [one.repo, one.branch, one.commit])).toEqual([
        ['acme.example', 'main', 'abc'],
      ]);
      expect(result.branches[0]?.projects).toHaveLength(1);
      expect(result.branches[0]?.projects[0]?.untrusted).toBe(true);
      expect(JSON.parse(result.branches[0]?.projects[0]?.text ?? '{}')).toMatchObject({
        root: outside('supabase'),
      });
      expect(result.counts).toEqual({
        functions: 1,
        keys: 1,
        tools_read: 1,
        tools_write: 1,
        switches: 0,
      });
      expect(result.findings.map((finding) => [finding.rule_id, finding.severity])).toEqual([
        ['panoptes:ai-no-kill-switch', 'low'],
      ]);
    }));

  it('is a read capability, also over MCP', () =>
    withRuntimeTestDb(async (db) => {
      const capability = registry.find((one) => one.name === 'posture.ai');
      expect(capability).toMatchObject({ scope: 'read', write: false });
      expect(capability === undefined ? false : exposedOverMcp(capability)).toBe(true);
      await expectCode(invoke(ctxFor(db, READER, NOW), 'posture.ai', { x: 1 }), 'invalid_input');
    }));

  it('returns branch mcp_tools inventory and includes panoptes:mcp-* and panoptes:cli-* findings', () =>
    withRuntimeTestDb(async (db) => {
      const state = {
        staging: {
          commit: 'def456',
          scanned_at: NOW.toISOString(),
          complete: true,
          projects: [],
          mcp_tools: [
            {
              name: outside('acme_build_show'),
              server: outside('packages/mcp'),
              access: 'write',
              path: outside('packages/mcp/src/registry.ts'),
              line: 19,
              has_additional_properties_false: false,
              has_confirmation_guard: true,
            },
          ],
        },
      };
      await db`
        insert into repos (name, url, branches, enabled, ai_state)
        values ('acme.example', 'https://github.com/acme/app.git', array['staging'], true,
                ${db.json(state)})`;
      await db.begin(async (tx) => {
        await repositoryAsset(tx, 'acme.example', NOW);
        await fileFinding(
          tx,
          NOW,
          {
            source: 'scanner',
            rule_id: 'panoptes:mcp-tool-schema-unbounded',
            asset_key: 'repo:acme.example',
            title: 'MCP tool acme_build_show has an unbounded inputSchema',
            severity: 'medium',
            anchor: 'mcp:packages/mcp/src/registry.ts:acme_build_show',
            ref: 'staging',
          },
          true
        );
        await fileFinding(
          tx,
          NOW,
          {
            source: 'scanner',
            rule_id: 'panoptes:cli-plaintext-credential-store',
            asset_key: 'repo:acme.example',
            title: 'CLI stores credentials in plaintext JSON',
            severity: 'medium',
            anchor: 'cli:packages/cli/src/credential-store.ts',
            ref: 'staging',
          },
          true
        );
      });
      const result = (await invoke(ctxFor(db, READER, NOW), 'posture.ai', {})) as {
        branches: { mcp_tools: { name: { text: string }; access: string }[] }[];
        counts: { mcp_tools: number };
        findings: { rule_id: string }[];
      };
      expect(result.counts.mcp_tools).toBe(1);
      expect(result.branches[0]?.mcp_tools).toHaveLength(1);
      expect(result.branches[0]?.mcp_tools[0]?.name.text).toBe('acme_build_show');
      expect(result.findings.map((f) => f.rule_id).sort()).toEqual([
        'panoptes:cli-plaintext-credential-store',
        'panoptes:mcp-tool-schema-unbounded',
      ]);
    }));
});
