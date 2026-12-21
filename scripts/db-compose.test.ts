// Exercise the actual Compose merge for internal-only PostgreSQL default and opt-in loopback
// access (compose.db-loopback.yaml). All settings are synthetic; no daemon or installation needed.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { devNull } from 'node:os';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { parseAdminCreateArgs } from './admin-create.js';
import { isProtectedConfigFile } from './autoupdate.mjs';

const root = resolve(import.meta.dirname, '..');

function compose(files: string[], extra: NodeJS.ProcessEnv = {}, profiles: string[] = []) {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    COMPOSE_PROJECT_NAME: 'db-loopback-config-check',
    PANOPTES_PORT: '58236',
    PANOPTES_CLIENT_PORT: '58081',
    POSTGRES_PASSWORD: 'owner-fixture',
    PANOPTES_APP_DB_PASSWORD: 'runtime-fixture',
    PANOPTES_ACCESS_ORIGIN: 'https://desk.example.test',
    PANOPTES_ACCESS_EMAILS: 'one@example.test',
    PANOPTES_ACCESS_ISSUER: 'https://example-team.cloudflareaccess.com',
    PANOPTES_ACCESS_AUDIENCE: 'c'.repeat(64),
    ...extra,
  };
  const r = spawnSync(
    'docker',
    [
      'compose',
      '--env-file',
      devNull,
      ...files.flatMap((file) => ['-f', file]),
      ...profiles.flatMap((profile) => ['--profile', profile]),
      'config',
      '--format',
      'json',
    ],
    { cwd: root, env, encoding: 'utf8', timeout: 12000 }
  );
  expect(r.status, r.stderr).toBe(0);
  const port = z.object({ target: z.number(), published: z.string(), host_ip: z.string() });
  const service = z.object({
    environment: z.record(z.string(), z.string().nullable()).default({}),
    ports: z.array(port).optional(),
  });
  return z
    .object({
      services: z.record(z.string(), service),
    })
    .parse(JSON.parse(r.stdout)).services;
}

describe('PostgreSQL internal-only default and compose.db-loopback.yaml opt-in', () => {
  it('publishes no host PostgreSQL port by default in compose.yaml and docker-compose.yml', () => {
    for (const [files, profiles] of [
      [['compose.yaml'], []],
      [['compose.yaml', 'compose.access.yaml'], []],
      [['compose.yaml', 'compose.scanner.yaml'], []],
      [['docker-compose.yml'], []],
      [['docker-compose.yml'], ['scanner']],
    ] as const) {
      const services = compose([...files], {}, [...profiles]);
      expect(services.db?.ports, files.join(':')).toBeUndefined();
      expect(services.migrate?.environment.DATABASE_URL, files.join(':')).toContain('@db:5432/');
      expect(services.api?.environment.PANOPTES_APP_DATABASE_URL, files.join(':')).toContain(
        '@db:5432/'
      );
      expect(services.worker?.environment.PANOPTES_APP_DATABASE_URL, files.join(':')).toContain(
        '@db:5432/'
      );
      if (services.scanner) {
        expect(services.scanner.environment.PANOPTES_APP_DATABASE_URL, files.join(':')).toContain(
          '@db:5432/'
        );
      }
    }
  });

  it('opts into loopback-only 127.0.0.1:${PANOPTES_DB_PORT:-55432}:5432 via compose.db-loopback.yaml', () => {
    for (const base of ['compose.yaml', 'docker-compose.yml']) {
      const plain = compose([base]);
      const defaultPort = compose([base, 'compose.db-loopback.yaml']);
      expect(defaultPort.db?.ports, base).toEqual([
        { host_ip: '127.0.0.1', published: '55432', target: 5432 },
      ]);
      for (const name of ['api', 'worker', 'migrate']) {
        expect(defaultPort[name], `${base}:${name}`).toEqual(plain[name]);
      }

      const customPort = compose([base, 'compose.db-loopback.yaml'], {
        PANOPTES_DB_PORT: '55532',
      });
      expect(customPort.db?.ports, `${base}:custom`).toEqual([
        { host_ip: '127.0.0.1', published: '55532', target: 5432 },
      ]);
    }
  });

  it('keeps backup, restore, admin-create, autoupdate, and installer compatible without a host DB port', () => {
    // Backup and restore talk directly to PostgreSQL over the container Unix socket via exec.
    const backupSource = readFileSync(resolve(root, 'scripts/backup.mjs'), 'utf8');
    const restoreSource = readFileSync(resolve(root, 'scripts/restore.mjs'), 'utf8');
    expect(backupSource).toContain('psql -h /var/run/postgresql');
    expect(backupSource).not.toContain('55432');
    expect(backupSource).not.toContain('PANOPTES_DB_PORT');
    expect(restoreSource).not.toContain('55432');
    expect(restoreSource).not.toContain('PANOPTES_DB_PORT');

    // Bundled admin-create inside the api container accepts internal @db:5432 URLs.
    const parsed = parseAdminCreateArgs(
      ['--email', 'admin@example.test', '--name', 'Operator', '--password-stdin'],
      {
        PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app:synthetic-pw@db:5432/panoptes',
        PANOPTES_PUBLIC_URL: 'http://127.0.0.1:58080',
      }
    );
    expect(parsed.databaseUrl).toBe('postgresql://panoptes_app:synthetic-pw@db:5432/panoptes');
    expect(parsed.passwordStdin).toBe(true);

    // Autoupdate preserves compose.db-loopback.yaml and install.sh stages it.
    expect(isProtectedConfigFile('compose.db-loopback.yaml')).toBe(true);
    const installer = readFileSync(resolve(root, 'install.sh'), 'utf8');
    expect(installer).toContain('compose.db-loopback.yaml');

    // Wizard next-steps prefer the container-first admin-create path over host pnpm admin:create.
    const wizard = readFileSync(resolve(root, 'scripts/install-wizard.mjs'), 'utf8');
    expect(wizard).toContain('/opt/desk/api/bin/admin-create.js');
    expect(wizard).toContain('Host pnpm admin:create requires compose.db-loopback.yaml.');
  });
});
