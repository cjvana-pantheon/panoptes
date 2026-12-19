import { describe, expect, it } from 'vitest';
import { imageRefOf } from './reference.js';

const DIGEST = `sha256:${'a'.repeat(64)}`;

describe('imageRefOf', () => {
  it('reads a name as Docker resolves it', () => {
    expect(imageRefOf('node', '24-slim')).toMatchObject({
      registry: 'docker.io',
      repository: 'library/node',
      tag: '24-slim',
      digest: null,
      canonical: 'docker.io/library/node:24-slim',
    });
    expect(imageRefOf('docker.io/grafana/k6', `1.8.3@${DIGEST}`)).toMatchObject({
      registry: 'docker.io',
      repository: 'grafana/k6',
      tag: '1.8.3',
      digest: DIGEST,
    });
    expect(imageRefOf('denoland/deno', '2.9.5')?.canonical).toBe('docker.io/denoland/deno:2.9.5');
    expect(imageRefOf('ghcr.io/o/app', `@${DIGEST}`)).toMatchObject({
      registry: 'ghcr.io',
      repository: 'o/app',
      tag: null,
    });
    expect(imageRefOf('localhost:5000/app', 'dev')?.registry).toBe('localhost:5000');
  });

  it('refuses what Docker would not read', () => {
    expect(imageRefOf('Node', 'latest')).toBeUndefined();
    expect(imageRefOf('node', '')).toBeUndefined();
    expect(imageRefOf('node', '@sha256:short')).toBeUndefined();
    expect(imageRefOf('${BASE}', 'latest')).toBeUndefined();
    expect(imageRefOf('node', 'a b')).toBeUndefined();
  });
});
