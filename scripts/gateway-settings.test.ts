// Each AI gateway setting has to reach the API, worker and scanner in every kind of installation.
// The API attests the address the other two call, so a setting that only one of them gets keeps
// the gateway blocked. These checks read the deployment files and need neither Docker nor Helm.
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { LITELLM_SETTINGS } from '@panoptes/models';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { readSettings } from '../apps/scanner/src/settings.js';

const root = resolve(import.meta.dirname, '..');
const read = (file: string) => readFileSync(join(root, file), 'utf8');

const composeSchema = z.object({
  services: z.record(
    z.string(),
    z.object({
      environment: z.record(z.string(), z.unknown()).default({}),
      secrets: z.array(z.unknown()).default([]),
    })
  ),
  secrets: z.record(z.string(), z.unknown()).default({}),
});
const compose = (file: string) =>
  composeSchema.parse(parse(read(file), { merge: true, logLevel: 'error' }));
const gatewayNames = (environment: Record<string, unknown>) =>
  Object.keys(environment).filter((name) => name.startsWith('PANOPTES_LITELLM_'));

describe('AI gateway settings', () => {
  it.each([
    ['compose.yaml', 'api'],
    ['compose.yaml', 'worker'],
    ['docker-compose.yml', 'api'],
    ['docker-compose.yml', 'worker'],
    ['docker-compose.yml', 'scanner'],
    ['compose.scanner.yaml', 'scanner'],
  ])('%s gives %s every setting from .env, and no key', (file, service) => {
    const environment = compose(file).services[service]?.environment ?? {};
    expect(gatewayNames(environment).sort()).toEqual([...LITELLM_SETTINGS].sort());
    for (const name of LITELLM_SETTINGS) expect(environment[name]).toBe(`\${${name}:-}`);
  });

  it('mounts the key file into the worker alone, without another provider in the way', () => {
    const overlay = compose('compose.litellm.yaml');
    expect(overlay).toEqual({
      services: {
        worker: {
          environment: { PANOPTES_LITELLM_KEY_FILE: '/run/secrets/litellm_key' },
          secrets: [{ source: 'litellm_key', target: '/run/secrets/litellm_key' }],
        },
      },
      secrets: {
        litellm_key: {
          file: '${PANOPTES_LITELLM_KEY_FILE:?Set the host path of the LiteLLM gateway key file}',
        },
      },
    });
    expect(gatewayNames(compose('compose.models.yaml').services.worker!.environment)).toEqual([]);
  });

  it('passes every setting on to the scanner process', () => {
    const values = Object.fromEntries(LITELLM_SETTINGS.map((name) => [name, 'value of ' + name]));
    const { modelEnv } = readSettings({
      ...values,
      PANOPTES_LITELLM_KEY_FILE: '/run/secrets/litellm_key',
      PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app:fixture@127.0.0.1:5432/panoptes',
    });
    expect(modelEnv).toMatchObject({
      ...values,
      PANOPTES_LITELLM_KEY_FILE: '/run/secrets/litellm_key',
    });
  });

  it('renders every setting for the three Deployments of the chart', () => {
    const helpers = read('charts/panoptes/templates/_helpers.tpl');
    const settings = /define "panoptes\.litellmEnv"[\s\S]*?\n\{\{- end \}\}\n\n/.exec(helpers)?.[0];
    const rendered = [...(settings ?? '').matchAll(/- name: (PANOPTES_LITELLM_\w+)/g)].map(
      (match) => match[1]
    );
    expect(rendered.sort()).toEqual([...LITELLM_SETTINGS].sort());
    for (const service of ['api', 'worker', 'scanner']) {
      const template = read(`charts/panoptes/templates/deployment-${service}.yaml`);
      expect(template, service).toContain('include "panoptes.litellmEnv" .');
      expect(template.includes('PANOPTES_LITELLM_KEY_FILE'), service).toBe(service !== 'api');
      expect(template.includes('panoptes.litellmMountsIdentity'), service).toBe(service !== 'api');
    }
  });

  it("refuses a chart whose worker and scanner would revoke each other's keys", () => {
    const helpers = read('charts/panoptes/templates/_helpers.tpl');
    const guard =
      /\{\{- if and \$gateway\.oidc\.brokerUrl ([^}]*)-\}\}\s*\{\{- fail "Deep audit/.exec(
        helpers
      )?.[1];
    for (const condition of [
      '(not $gateway.existingSecret)',
      '.Values.scanner.enabled',
      '.Values.scanner.engines.deepAudit',
      '(eq $workerIdentity $scannerIdentity)',
    ]) {
      expect(guard).toContain(condition);
    }
  });

  it('documents every setting', () => {
    const configuration = read('docs/configuration.md');
    for (const name of [...LITELLM_SETTINGS, 'PANOPTES_LITELLM_KEY_FILE']) {
      expect(configuration, name).toContain('`' + name + '`');
    }
  });
});
