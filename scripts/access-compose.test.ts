// Exercise the actual Compose merge. All settings are synthetic; no daemon or installation needed.
import { spawnSync } from 'node:child_process';
import { devNull } from 'node:os';
import { resolve } from 'node:path';
import { it, expect } from 'vitest';
import { z } from 'zod';

function compose(shared: boolean, remove?: string) {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    COMPOSE_PROJECT_NAME: 'shared-config-check',
    PANOPTES_PORT: '58236',
    PANOPTES_CLIENT_PORT: '58081',
    POSTGRES_PASSWORD: 'owner-fixture',
    PANOPTES_APP_DB_PASSWORD: 'runtime-fixture',
    PANOPTES_ACCESS_ORIGIN: 'https://desk.example.test',
    PANOPTES_ACCESS_EMAILS: 'one@example.test,two@example.test',
    PANOPTES_ACCESS_ISSUER: 'https://example-team.cloudflareaccess.com',
    PANOPTES_ACCESS_AUDIENCE: 'c'.repeat(64),
    PANOPTES_PROVIDER_GITHUB_TOKEN: 'worker-fixture',
    PANOPTES_SINK_WEBHOOK_HOSTS: 'jira.example.com,alerts.example.com',
  };
  if (remove) delete env[remove];
  return spawnSync(
    'docker',
    [
      'compose',
      '--env-file',
      devNull,
      '-f',
      'compose.yaml',
      ...(shared ? ['-f', 'compose.access.yaml'] : []),
      'config',
      '--format',
      'json',
    ],
    {
      cwd: resolve(import.meta.dirname, '..'),
      env,
      encoding: 'utf8',
      timeout: 12000,
    }
  );
}
function model(shared: boolean) {
  const r = compose(shared);
  expect(r.status, r.stderr).toBe(0);
  const service = z.object({
    environment: z.record(z.string(), z.string()),
    volumes: z.array(z.unknown()).default([]),
  });
  const port = z.object({ target: z.number(), published: z.string(), host_ip: z.string() });
  return z
    .object({
      services: z.object({
        api: service.extend({
          ports: z.array(port),
          healthcheck: z.object({ test: z.array(z.string()) }),
        }),
        worker: service,
      }),
    })
    .parse(JSON.parse(r.stdout)).services;
}
it('keeps host checks, health and the two independent loopback ports aligned', () => {
  const { api, worker } = model(true);
  expect(api.ports).toEqual([
    { target: 58236, published: '58236', host_ip: '127.0.0.1' },
    { target: 58081, published: '58081', host_ip: '127.0.0.1' },
  ]);
  expect(api.environment).toMatchObject({
    PANOPTES_PORT: '58236',
    PANOPTES_ACCESS_CLIENT_PORT: '58081',
    PANOPTES_CHATGPT_LOCAL_DIR: '',
    PANOPTES_PUBLIC_URL: 'https://desk.example.test',
    PANOPTES_CLIENT_ADDRESS_HEADER: 'cf-connecting-ip',
  });
  expect(api.healthcheck.test.join(' ')).toContain('process.env.PANOPTES_PORT');
  expect(api.volumes).toHaveLength(0);
  expect(api.environment.PANOPTES_PROVIDER_GITHUB_TOKEN).toBeUndefined();
  expect(worker.environment.PANOPTES_ACCESS_EMAILS).toBeUndefined();
  expect(worker.environment.PANOPTES_PROVIDER_GITHUB_TOKEN).toBe('worker-fixture');
  expect(worker.environment.PANOPTES_PUBLIC_URL).toBe(api.environment.PANOPTES_PUBLIC_URL);
});
it('rejects incomplete shared settings before a service can start', () => {
  for (const key of ['ORIGIN', 'ISSUER', 'AUDIENCE', 'EMAILS']) {
    const r = compose(true, 'PANOPTES_ACCESS_' + key);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain('PANOPTES_ACCESS_' + key);
  }
});
it('preserves the standalone installation and its local profile', () => {
  const { api } = model(false);
  expect(api.ports).toEqual([{ target: 58080, published: '58236', host_ip: '127.0.0.1' }]);
  expect(api.environment.PANOPTES_PUBLIC_URL).toBe('http://127.0.0.1:58236');
  expect(api.environment.PANOPTES_ACCESS_ISSUER).toBeUndefined();
  expect(api.environment.PANOPTES_ACCESS_CLIENT_PORT).toBeUndefined();
  expect(api.volumes).toHaveLength(1);
});

it.each([false, true])(
  'passes Jira and webhook hosts to the worker only (shared: %s)',
  (shared) => {
    const { api, worker } = model(shared);
    expect(api.environment.PANOPTES_SINK_WEBHOOK_HOSTS).toBeUndefined();
    expect(worker.environment.PANOPTES_SINK_WEBHOOK_HOSTS).toBe(
      'jira.example.com,alerts.example.com'
    );
  }
);
