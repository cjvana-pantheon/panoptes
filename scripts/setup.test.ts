import { execFile, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseEnv, promisify } from 'node:util';
import { describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { posthogUsage } from '../packages/analytics/src/posthog.js';

const run = promisify(execFile);
const template = parseEnv(readFileSync(new URL('../.env.example', import.meta.url), 'utf8'));
const posix = process.platform !== 'win32';

async function inNewCheckout(
  check: (input: { folder: string; file: string; script: string }) => void | Promise<void>
) {
  const folder = mkdtempSync(join(tmpdir(), 'desk-setup-'));
  try {
    mkdirSync(join(folder, 'scripts'));
    const script = join(folder, 'scripts', 'setup.mjs');
    copyFileSync(new URL('./setup.mjs', import.meta.url), script);
    await check({ folder, file: join(folder, '.env'), script });
    expect(readdirSync(folder).some((name) => name.startsWith('.env.setup-'))).toBe(false);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

describe('local setup', () => {
  it('creates a private file with independent secrets and host URLs without importing shell credentials', async () => {
    const unique = new Set<string>();
    for (let i = 0; i < 2; i++)
      await inNewCheckout(async ({ file, script }) => {
        const inherited = 'unrelated-shell-value';
        const { stdout, stderr } = await run(process.execPath, [script], {
          env: {
            CI: 'true',
            PANOPTES_USAGE_ENABLED: 'true',
            PANOPTES_POSTHOG_HOST: inherited,
            PANOPTES_POSTHOG_KEY: inherited,
            PANOPTES_POSTHOG_FINGERPRINT: inherited,
            PANOPTES_USAGE_SECRET: inherited,
            PANOPTES_PROVIDER_STRIPE_KEY: inherited,
            PANOPTES_SINK_WEBHOOK_HOSTS: 'jira.example.com',
            PANOPTES_DISCORD_WEBHOOK_URL: inherited,
            POSTGRES_PASSWORD: inherited,
            PANOPTES_APP_DB_PASSWORD: inherited,
            DATABASE_URL: inherited,
          },
        });
        expect(stdout).toContain('Created');
        expect(stderr).toBe('');
        if (posix) expect(statSync(file).mode & 0o777).toBe(0o600);
        const content = readFileSync(file, 'utf8');
        expect(content.includes(inherited)).toBe(false);
        const settings = parseEnv(content);
        expect(Object.keys(settings).sort()).toEqual(Object.keys(template).sort());
        for (const [key, value] of Object.entries(template)) {
          if (
            [
              'POSTGRES_PASSWORD',
              'PANOPTES_APP_DB_PASSWORD',
              'PANOPTES_USAGE_SECRET',
              'DATABASE_URL',
              'PANOPTES_APP_DATABASE_URL',
            ].includes(key)
          ) {
            expect(value).toBe('');
          } else expect(settings[key]).toBe(value);
          if (key.startsWith('PANOPTES_PROVIDER_') || key.startsWith('PANOPTES_DISCORD_'))
            expect(value).toBe('');
        }
        expect(settings.PANOPTES_SINK_WEBHOOK_HOSTS).toBe('');
        expect(settings.PANOPTES_USAGE_ENABLED).toBe('false');
        expect(settings.PANOPTES_POSTHOG_HOST).toBe('');
        expect(settings.PANOPTES_POSTHOG_KEY).toBe('');
        expect(settings.PANOPTES_POSTHOG_FINGERPRINT).toBe('');
        const usageSecret = settings.PANOPTES_USAGE_SECRET ?? '';
        expect(/^[a-f0-9]{64}$/.test(usageSecret)).toBe(true);
        expect((stdout + stderr).includes(usageSecret)).toBe(false);
        unique.add(usageSecret);
        for (const [role, name, key] of [
          ['postgres', 'POSTGRES_PASSWORD', 'DATABASE_URL'],
          ['panoptes_app', 'PANOPTES_APP_DB_PASSWORD', 'PANOPTES_APP_DATABASE_URL'],
        ] as const) {
          const secret = settings[name] ?? '';
          expect(/^[a-f0-9]{64}$/.test(secret)).toBe(true);
          unique.add(secret);
          expect((stdout + stderr).includes(secret)).toBe(false);
          const parsed = new URL(settings[key] ?? '');
          expect(parsed.username).toBe(role);
          expect(parsed.password === secret).toBe(true);
          expect(parsed.host).toBe('127.0.0.1:55432');
          expect(parsed.pathname).toBe('/panoptes');
        }
      });
    expect(unique.size).toBe(6);
  });

  it('leaves an installation that predates usage sharing untouched', () =>
    inNewCheckout(async ({ file, script }) => {
      const original = 'COMPOSE_PROJECT_NAME=legacy-desk\nPANOPTES_PORT=58110\n';
      writeFileSync(file, original, { mode: 0o600 });
      const { stdout } = await run(process.execPath, [script], {
        env: { PANOPTES_USAGE_ENABLED: 'true' },
      });
      expect(stdout).toContain('unchanged');
      expect(readFileSync(file, 'utf8')).toBe(original);
    }));

  it('keeps usage settings optional and passes them only to the API and worker', () => {
    const service = z.object({ environment: z.record(z.string(), z.unknown()).default({}) });
    const { services } = z
      .object({ services: z.record(z.string(), service) })
      .parse(
        parse(readFileSync(new URL('../compose.yaml', import.meta.url), 'utf8'), { merge: true })
      );
    const usageKeys = Object.keys(template).filter((key) => /^PANOPTES_(USAGE|POSTHOG)_/.test(key));
    expect(usageKeys).toHaveLength(5);
    for (const key of usageKeys) {
      const fallback = key === 'PANOPTES_USAGE_ENABLED' ? 'false' : '';
      const expression = '${' + key + ':-' + fallback + '}';
      expect(services.api?.environment[key]).toBe(expression);
      expect(services.worker?.environment[key]).toBe(expression);
      for (const [name, value] of Object.entries(services))
        if (name !== 'api' && name !== 'worker') expect(value.environment).not.toHaveProperty(key);
    }
  });

  it('accepts the generated secret only with an explicit destination, switch and independent pin', () =>
    inNewCheckout(async ({ file, script }) => {
      await run(process.execPath, [script], { env: {} });
      const fresh = parseEnv(readFileSync(file, 'utf8'));
      const key = 'phc_' + randomBytes(24).toString('hex');
      const approved = {
        ...fresh,
        PANOPTES_POSTHOG_HOST: 'https://us.i.posthog.com',
        PANOPTES_POSTHOG_KEY: key,
        PANOPTES_POSTHOG_FINGERPRINT: createHash('sha256').update(key).digest('hex'),
      };
      const request = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 204 }));
      const options = { request, warn: vi.fn() };
      expect(posthogUsage(fresh, options)).toBeUndefined();
      expect(posthogUsage(approved, options)).toBeUndefined();
      expect(
        posthogUsage({ ...approved, PANOPTES_USAGE_ENABLED: undefined }, options)
      ).toBeUndefined();
      const enabled = { ...approved, PANOPTES_USAGE_ENABLED: 'true' };
      expect(
        posthogUsage({ ...enabled, PANOPTES_POSTHOG_KEY: key + 'a' }, options)
      ).toBeUndefined();
      expect(request).not.toHaveBeenCalled();
      const usage = posthogUsage(enabled, options);
      if (!usage) throw new Error('Expected an enabled test receiver.');
      await usage.deliver(usage.visitor('fixture'), {
        event: 'security_page_viewed',
        screen: 'overview',
        layout: 'phone',
      });
      expect(request).toHaveBeenCalledTimes(1);
      usage.close();
    }));

  it('supports isolated installations and never replaces an existing file', () =>
    inNewCheckout(async ({ file, script }) => {
      const env = {
        PANOPTES_PORT: '58111',
        PANOPTES_DB_PORT: '55423',
        PANOPTES_DB_NAME: 'sample_data',
        COMPOSE_PROJECT_NAME: 'sample-check',
      };
      const results = await Promise.all(
        Array.from({ length: 4 }, () => run(process.execPath, [script], { env }))
      );
      expect(results.filter((r) => r.stdout.includes('Created')).length).toBe(1);
      const original = readFileSync(file, 'utf8');
      const parsed = parseEnv(original);
      expect(parsed.COMPOSE_PROJECT_NAME).toBe(env.COMPOSE_PROJECT_NAME);
      expect(parsed.PANOPTES_PUBLIC_URL).toBe('http://127.0.0.1:58111');
      expect(parsed.PANOPTES_INVESTIGATOR_ORIGIN).toBe(parsed.PANOPTES_PUBLIC_URL);
      for (const key of ['DATABASE_URL', 'PANOPTES_APP_DATABASE_URL']) {
        const url = new URL(parsed[key] ?? '');
        expect(url.host).toBe('127.0.0.1:55423');
        expect(url.pathname).toBe('/sample_data');
      }
      const result = await run(process.execPath, [script], { env: {} });
      expect(result.stdout).toContain('unchanged');
      expect(readFileSync(file, 'utf8') === original).toBe(true);
    }));

  it('validates all operator-selected settings before writing anything and allows a corrected retry', () =>
    inNewCheckout(async ({ file, script }) => {
      for (const env of [
        { PANOPTES_PORT: '65536' },
        { PANOPTES_PORT: '-2' },
        { PANOPTES_PORT: '0' },
        { PANOPTES_DB_PORT: '58080' },
        { PANOPTES_DB_PORT: '5432:5432' },
        { PANOPTES_DB_PORT: '1\nOTHER=1' },
        { PANOPTES_DB_NAME: 'postgres' },
        { PANOPTES_DB_NAME: 'pg_trial' },
        { PANOPTES_DB_NAME: 'db?option=1' },
        { COMPOSE_PROJECT_NAME: 'unsupported/path' },
        { COMPOSE_PROJECT_NAME: '-flag' },
      ]) {
        const result = spawnSync(process.execPath, [script], { env, encoding: 'utf8' });
        expect(result.status).toBe(1);
        expect(result.stderr).toContain('Choose');
        expect(existsSync(file)).toBe(false);
      }
      await run(process.execPath, [script], { env: {} });
      expect(existsSync(file)).toBe(true);
    }));

  it.runIf(posix)('refuses links and broad permissions without rewriting either file', () =>
    inNewCheckout(({ folder, file, script }) => {
      const target = join(folder, 'existing');
      writeFileSync(target, 'preserve', { mode: 0o600 });
      symlinkSync(target, file);
      const link = spawnSync(process.execPath, [script], { env: {}, encoding: 'utf8' });
      expect(link.status).toBe(1);
      expect(link.stderr).toContain('regular file');
      expect(readFileSync(target, 'utf8')).toBe('preserve');
      rmSync(file);
      writeFileSync(file, 'preserve');
      chmodSync(file, 0o644);
      const broad = spawnSync(process.execPath, [script], { env: {}, encoding: 'utf8' });
      expect(broad.status).toBe(1);
      expect(broad.stderr).toContain('0600');
      expect(readFileSync(file, 'utf8')).toBe('preserve');
      expect(statSync(file).mode & 0o777).toBe(0o644);
    })
  );
});
