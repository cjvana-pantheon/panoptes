import { describe, expect, it } from 'vitest';
import { matchWorkspace } from './workspaces.js';

describe('matchWorkspace', () => {
  it('picks the longest matching workspace prefix on segment boundaries', () => {
    const workspaces = ['.', 'apps/hub', 'apps/hub/admin', 'packages/core'];
    expect(matchWorkspace('apps/hub/admin/src/index.ts', workspaces)).toBe('apps/hub/admin');
    expect(matchWorkspace('apps/hub/src/App.tsx', workspaces)).toBe('apps/hub');
    expect(matchWorkspace('apps/hub', workspaces)).toBe('apps/hub');
    // Sibling prefix must not match apps/hub; falls back to root '.'.
    expect(matchWorkspace('apps/hub-v2/src/App.tsx', workspaces)).toBe('.');
    expect(matchWorkspace('README.md', workspaces)).toBe('.');
    expect(matchWorkspace('./packages/core/src/index.ts', workspaces)).toBe('packages/core');
  });

  it('returns null when no workspace matches or list is empty', () => {
    expect(matchWorkspace('apps/other/index.ts', ['apps/hub', 'packages/core'])).toBeNull();
    expect(matchWorkspace('apps/hub-v2/index.ts', ['apps/hub'])).toBeNull();
    expect(matchWorkspace('apps/hub/index.ts', [])).toBeNull();
    expect(matchWorkspace('', ['.'])).toBeNull();
  });
});
