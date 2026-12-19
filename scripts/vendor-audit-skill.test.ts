import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { VENDOR_DIR, VENDORED_FILES, verifyVendoredSkill } from './vendor-audit-skill.mjs';

describe('vendored cloudflare/security-audit-skill', () => {
  const temps: string[] = [];
  afterEach(() => {
    while (temps.length > 0) {
      const dir = temps.pop();
      if (dir) rmSync(dir, { recursive: true, force: true });
    }
  });

  function copyVendor(): string {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-vendor-skill-'));
    temps.push(dir);
    cpSync(VENDOR_DIR, dir, { recursive: true });
    return dir;
  }

  it('verifies the checked-in manifest, commit SHA, MIT license, and every file hash', () => {
    const manifest = verifyVendoredSkill();
    expect(manifest.commit).toBe('ff8913ca900023b4b50b7d0db54fb9c321d7d29f');
    expect(manifest.shortCommit).toBe('ff8913c');
    expect(manifest.license).toBe('MIT');
    expect(manifest.copyright).toBe('Copyright (c) 2025-2026 Cloudflare, Inc.');
    expect(Object.keys(manifest.files).sort()).toEqual([...VENDORED_FILES].sort());
    expect(manifest.skillVersion).toMatch(/^[0-9a-f]{12}$/);

    const thirdParty = readFileSync('THIRD_PARTY_NOTICES.md', 'utf8');
    expect(thirdParty).toContain(manifest.commit);
    expect(thirdParty).toContain(manifest.copyright);
  });

  it('passes CLI --check with zero network calls', () => {
    const result = spawnSync(process.execPath, ['scripts/vendor-audit-skill.mjs', '--check'], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('Verified cloudflare/security-audit-skill@ff8913c');
  });

  it('rejects a modified vendored file', () => {
    const dir = copyVendor();
    writeFileSync(
      join(dir, 'skills/security-audit/unit-review/instructions.md'),
      'tampered instructions\n'
    );
    expect(() => verifyVendoredSkill(dir)).toThrow(/Byte size mismatch|SHA-256 mismatch/);
  });

  it('rejects an unexpected extra file in the vendor directory', () => {
    const dir = copyVendor();
    writeFileSync(join(dir, 'extra.txt'), 'unexpected\n');
    expect(() => verifyVendoredSkill(dir)).toThrow('do not match manifest');
  });

  it('rejects a missing vendored file', () => {
    const dir = copyVendor();
    rmSync(join(dir, 'skills/security-audit/diff-review/verify.md'));
    expect(() => verifyVendoredSkill(dir)).toThrow('do not match manifest');
  });
});
