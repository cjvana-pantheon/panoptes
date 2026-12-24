// Exercise the actual Compose merge for the optional model provider overlay. All settings are
// synthetic; no daemon or installation is needed and no key exists.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { devNull, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, expect, it } from 'vitest';
import { z } from 'zod';

const folder = mkdtempSync(join(tmpdir(), 'models-compose-'));
const keyFile = join(folder, 'openrouter.key');
writeFileSync(keyFile, 'not-a-key\n', { mode: 0o600 });
const gatewayKeyFile = join(folder, 'gateway.key');
writeFileSync(gatewayKeyFile, 'not-a-key\n', { mode: 0o600 });
afterAll(() => rmSync(folder, { recursive: true, force: true }));

function compose(files: string[], keyPath?: string, extra: NodeJS.ProcessEnv = {}) {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    COMPOSE_PROJECT_NAME: 'models-config-check',
    PANOPTES_PORT: '58236',
    POSTGRES_PASSWORD: 'owner-fixture',
    PANOPTES_APP_DB_PASSWORD: 'runtime-fixture',
    PANOPTES_ACCESS_ORIGIN: 'https://desk.example.test',
    PANOPTES_ACCESS_EMAILS: 'one@example.test',
    PANOPTES_ACCESS_ISSUER: 'https://example-team.cloudflareaccess.com',
    PANOPTES_ACCESS_AUDIENCE: 'c'.repeat(64),
    // A local stand-in address must never reach a packaged service.
    PANOPTES_OPENROUTER_BASE_URL: 'http://127.0.0.1:4010',
    ...(keyPath === undefined ? {} : { PANOPTES_OPENROUTER_KEY_FILE: keyPath }),
    ...extra,
  };
  return spawnSync(
    'docker',
    [
      'compose',
      '--env-file',
      devNull,
      ...files.flatMap((file) => ['-f', file]),
      'config',
      '--format',
      'json',
    ],
    { cwd: resolve(import.meta.dirname, '..'), env, encoding: 'utf8', timeout: 12000 }
  );
}

const service = z.object({
  environment: z.record(z.string(), z.string().nullable()),
  secrets: z.array(z.object({ source: z.string(), target: z.string().optional() })).default([]),
  volumes: z.array(z.unknown()).default([]),
  read_only: z.boolean().optional(),
});
function model(files: string[], keyPath?: string, extra?: NodeJS.ProcessEnv) {
  const result = compose(files, keyPath, extra);
  expect(result.status, result.stderr).toBe(0);
  return z
    .object({
      services: z.record(z.string(), service),
      secrets: z.record(z.string(), z.object({ file: z.string() })).default({}),
    })
    .parse(JSON.parse(result.stdout));
}

it('mounts the key file into the worker alone, as a secret, and names it there', () => {
  for (const files of [
    ['compose.yaml', 'compose.models.yaml'],
    ['compose.yaml', 'compose.access.yaml', 'compose.models.yaml'],
  ]) {
    const { services, secrets } = model(files, keyFile);
    expect(secrets).toEqual({ openrouter_key: { file: keyFile } });
    const worker = services.worker;
    expect(worker?.secrets).toEqual([
      { source: 'openrouter_key', target: '/run/secrets/openrouter_key' },
    ]);
    expect(worker?.environment.PANOPTES_OPENROUTER_KEY_FILE).toBe('/run/secrets/openrouter_key');
    expect(worker?.read_only).toBe(true);
    for (const [name, entry] of Object.entries(services)) {
      expect(entry.environment.PANOPTES_OPENROUTER_BASE_URL, name).toBeUndefined();
      expect(JSON.stringify(entry), name).not.toContain(keyFile);
      if (name === 'worker') continue;
      expect(entry.secrets, name).toEqual([]);
      expect(entry.environment.PANOPTES_OPENROUTER_KEY_FILE, name).toBeUndefined();
    }
  }
});

it('refuses the overlay without a key file path', () => {
  const result = compose(['compose.yaml', 'compose.models.yaml']);
  expect(result.status).not.toBe(0);
  expect(result.stderr).toContain('PANOPTES_OPENROUTER_KEY_FILE');
});

it('gives the API and worker one gateway address, and only the worker its key file', () => {
  const settings = {
    PANOPTES_LITELLM_BASE_URL: 'https://gateway.example.com',
    PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com',
    PANOPTES_LITELLM_KEY_FILE: gatewayKeyFile,
  };
  for (const base of ['compose.yaml', 'docker-compose.yml']) {
    // No OpenRouter file is needed.
    const { services, secrets } = model([base, 'compose.litellm.yaml'], undefined, settings);
    expect(secrets).toEqual({ litellm_key: { file: gatewayKeyFile } });
    for (const name of ['api', 'worker']) {
      expect(services[name]?.environment).toMatchObject({
        PANOPTES_LITELLM_BASE_URL: 'https://gateway.example.com',
        PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com',
      });
    }
    expect(services.worker?.environment.PANOPTES_LITELLM_KEY_FILE).toBe('/run/secrets/litellm_key');
    for (const name of ['api', 'migrate', 'db']) {
      expect(services[name]?.environment.PANOPTES_LITELLM_KEY_FILE, name).toBeUndefined();
      expect(services[name]?.secrets, name).toEqual([]);
      expect(JSON.stringify(services[name]), name).not.toContain(gatewayKeyFile);
    }
  }
  const missing = compose(['compose.yaml', 'compose.litellm.yaml']);
  expect(missing.status).not.toBe(0);
  expect(missing.stderr).toContain('PANOPTES_LITELLM_KEY_FILE');
});

it('leaves the default and shared installations without the key, even when a path is set', () => {
  for (const files of [['compose.yaml'], ['compose.yaml', 'compose.access.yaml']]) {
    const { services, secrets } = model(files, keyFile);
    expect(secrets).toEqual({});
    for (const [name, entry] of Object.entries(services)) {
      expect(entry.secrets, name).toEqual([]);
      expect(entry.environment.PANOPTES_OPENROUTER_KEY_FILE, name).toBeUndefined();
      expect(entry.environment.PANOPTES_OPENROUTER_BASE_URL, name).toBeUndefined();
      expect(JSON.stringify(entry), name).not.toContain(keyFile);
      if (name === 'api' || name === 'worker') {
        expect(entry.environment.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE, name).toBe('');
      } else {
        expect(entry.environment.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE, name).toBeUndefined();
      }
    }
  }
});
