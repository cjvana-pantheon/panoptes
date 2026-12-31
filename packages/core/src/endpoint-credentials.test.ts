import { describe, expect, it } from 'vitest';
import {
  classifyEndpointCredentialPath,
  hashNormalizedEndpointPath,
  normalizeEndpointPath,
  resolveEndpointPath,
} from './endpoint-credentials.js';

describe('endpoint credential path normalization and classifier', () => {
  it('classifies common plaintext credential file paths across operating systems', () => {
    expect(classifyEndpointCredentialPath('~/.ssh/id_ed25519')).toBe('ssh_private_key');
    expect(classifyEndpointCredentialPath('~/.ssh/id_ed25519.pub')).toBeNull();
    expect(classifyEndpointCredentialPath('C:\\work\\.aws\\credentials')).toBe('aws_credentials');
    expect(classifyEndpointCredentialPath('~/.kube/config')).toBe('kubeconfig');
    expect(classifyEndpointCredentialPath('~/.docker/config.json')).toBe('docker_auth');
    expect(classifyEndpointCredentialPath('~/.git-credentials')).toBe('git_credentials');
    expect(classifyEndpointCredentialPath('~/.netrc')).toBe('netrc');
    expect(classifyEndpointCredentialPath('~/.npmrc')).toBe('npmrc');
    expect(classifyEndpointCredentialPath('~/.pgpass')).toBe('db_password_file');
    expect(
      classifyEndpointCredentialPath('~/.config/gcloud/application_default_credentials.json')
    ).toBe('cloud_user_creds');
    expect(classifyEndpointCredentialPath('~/projects/app/.env.local')).toBe('dotenv');
    expect(classifyEndpointCredentialPath('~/projects/app/.env.example')).toBeNull();
    expect(classifyEndpointCredentialPath('~/downloads/prod-service-account.json')).toBe(
      'cloud_sa_key'
    );
  });

  it('normalizes dot-segments, trailing slashes, surrogate boundaries, relative paths, and OS case rules', () => {
    const a = normalizeEndpointPath('C:\\Work\\\\sub\\..\\.aws\\.\\Credentials\\');
    const b = normalizeEndpointPath('c:/work/.aws/credentials');
    expect(a).toBe('C:/Work/.aws/Credentials');
    expect(hashNormalizedEndpointPath(a, 'windows')).toBe(hashNormalizedEndpointPath(b, 'windows'));
    expect(hashNormalizedEndpointPath(a)).toMatch(/^[0-9a-f]{64}$/);

    // POSIX dot-segment resolution collapses equivalent paths to identical hashes.
    expect(normalizeEndpointPath('/Users/alex/work/../.ssh/./id_ed25519')).toBe(
      '/Users/alex/.ssh/id_ed25519'
    );
    // Linux hashing stays case-sensitive while macOS/Windows fold case.
    expect(hashNormalizedEndpointPath('/home/dev/.env.DEV', 'linux')).not.toBe(
      hashNormalizedEndpointPath('/home/dev/.env.dev', 'linux')
    );
    expect(hashNormalizedEndpointPath('/Users/dev/.env.DEV', 'macos')).toBe(
      hashNormalizedEndpointPath('/Users/dev/.env.dev', 'macos')
    );
    // Relative paths classify reliably without a leading slash.
    expect(classifyEndpointCredentialPath('.ssh/id_ed25519')).toBe('ssh_private_key');
    expect(classifyEndpointCredentialPath('.aws/credentials')).toBe('aws_credentials');
    expect(classifyEndpointCredentialPath('.kube/config')).toBe('kubeconfig');
    expect(classifyEndpointCredentialPath('.netrc')).toBe('netrc');
    // Surrogate pair at char 500 is never split.
    const longEmojiPath = '/' + 'a'.repeat(498) + '\u{1f511}';
    expect(normalizeEndpointPath(longEmojiPath).isWellFormed()).toBe(true);
    expect(normalizeEndpointPath(longEmojiPath).length).toBeLessThanOrEqual(500);
  });

  it('classifies and tells apart paths that only differ past the stored length', () => {
    const deep = `/home/dev/${'nested/'.repeat(150)}`;
    const [one, two] = [`${deep}one/.ssh/id_rsa`, `${deep}two/.ssh/id_rsa`];
    expect(classifyEndpointCredentialPath(one)).toBe('ssh_private_key');
    expect(normalizeEndpointPath(one)).toBe(normalizeEndpointPath(two));
    expect(hashNormalizedEndpointPath(resolveEndpointPath(one), 'linux')).not.toBe(
      hashNormalizedEndpointPath(resolveEndpointPath(two), 'linux')
    );
  });
});
