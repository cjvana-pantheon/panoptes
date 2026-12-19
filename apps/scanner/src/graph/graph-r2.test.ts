import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { runChecks } from '../code/checks/platform.js';
import type { MigrationModel } from '../code/checks/migrations.js';
import { buildGraph } from './build.js';
import { cutLine, extractGraph } from './extract.js';

describe('Round 2 graph hardening', () => {
  it('redacts CLI auth tokens, env assignments, unclosed templates, and NUL/surrogates in cutLine', () => {
    const cli = cutLine('netlify deploy --prod --auth nfp_AbCdEfGhIjKlMnOpQrStUvWxYz');
    expect(cli).not.toContain('nfp_AbCdEfGhIjKlMnOpQrStUvWxYz');
    expect(cli).toContain('--auth [value]');

    const syntheticStripeKey = ['sk', 'live', 'AbCdEfGhIjKlMnOpQrStUvWxYz'].join('_');
    const env = cutLine(`STRIPE_SECRET_KEY=${syntheticStripeKey} run`);
    expect(env).not.toContain(syntheticStripeKey);

    const unclosed = cutLine('const s = `superSecretTokenValueNoClosingTick');
    expect(unclosed).not.toContain('superSecretTokenValueNoClosingTick');

    const splitEmoji = cutLine(`${'a'.repeat(299)}\uD83D\uDE00\u0000tail`);
    expect(splitEmoji.isWellFormed()).toBe(true);
    expect(splitEmoji).not.toContain('\u0000');
  });

  it('ignores comments in edge functions and step name: production in workflows', async () => {
    const files: Record<string, string> = {
      'supabase/migrations/001.sql': 'create table public.orders (id int);',
      'supabase/config.toml': '[functions.f]\nverify_jwt = false\n',
      'supabase/functions/f/index.ts': [
        '// SERVICE_ROLE should not trigger acts_as',
        "/* admin.from('orders').delete() */",
        'Deno.serve(() => new Response("ok"));',
      ].join('\n'),
      '.github/workflows/ci.yml': [
        'on: push',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - name: production',
        '        run: echo ok',
        '      # netlify deploy --prod',
      ].join('\n'),
      '.github/workflows/real-deploy.yml': [
        'on: push',
        'jobs:',
        '  ship:',
        '    runs-on: ubuntu-latest',
        '    environment:',
        '      name: production',
        '    steps:',
        '      - run: echo deploy',
      ].join('\n'),
    };
    const paths = Object.keys(files);
    const read = (p: string) => Promise.resolve(files[p]);
    const models: MigrationModel[] = [];
    await runChecks({ paths, read, models });
    const graph = await extractGraph({ paths, read, models, inventory: [], domains: [] });

    expect(
      graph.edges.some((e) => e.from === 'edge_function:f' && e.to === 'role:service_role')
    ).toBe(false);
    expect(
      graph.edges.some((e) => e.from === 'edge_function:f' && e.to === 'table:public.orders')
    ).toBe(false);
    expect(
      graph.edges.some(
        (e) => e.from === 'workflow:.github/workflows/ci.yml' && e.to === 'deploy:production'
      )
    ).toBe(false);
    expect(
      graph.edges.some(
        (e) =>
          e.from === 'workflow:.github/workflows/real-deploy.yml' && e.to === 'deploy:production'
      )
    ).toBe(true);
  });

  it('marks buildGraph incomplete when workflows or config.toml fail to parse', () =>
    withRuntimeTestDb(async (db) => {
      const [repo] = await db<{ id: string }[]>`
        insert into repos (name, url, branches) values ('g-r2', '/srv/git/g.git', array['main'])
        returning id`;
      const files: Record<string, string> = {
        '.github/workflows/broken.yml': 'on: [\nbad: : yaml',
      };
      const built = await buildGraph(db, {
        repo: 'g-r2',
        repoId: repo!.id,
        branch: 'main',
        commit: 'a'.repeat(40),
        treeComplete: true,
        paths: Object.keys(files),
        read: (p) => Promise.resolve(files[p]),
        models: [],
        at: new Date('2026-12-19T00:00:00.000Z'),
      });
      expect(built.graph_complete).toBe(0);
    }));
});
