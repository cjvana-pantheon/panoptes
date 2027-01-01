import { afterEach, describe, expect, it, vi } from 'vitest';
import { openSignin, returnPath } from './navigation.js';

const finding = '/findings/7b0f5a52-6f0e-4c1c-9d3c-0a4b6b1f2c11';

function openTab(pathname: string, state: unknown = null) {
  const location = { pathname, search: '', hash: '' };
  const history = {
    state,
    replaceState: vi.fn((next: unknown, _title: string, path: string) => {
      history.state = next;
      location.pathname = path;
    }),
    pushState: vi.fn(),
  };
  vi.stubGlobal('window', { location, history });
  return { location, history };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('the page sign-in interrupted', () => {
  it('keeps only the path, in this history entry, and leaves the address at /signin', () => {
    const { location, history } = openTab(finding, { chain: 'screen state' });
    openSignin({ keepPage: true });
    expect(location.pathname).toBe('/signin');
    expect(history.state).toEqual({ next: finding });
    expect(history.pushState).not.toHaveBeenCalled();
  });

  it('survives a second refusal and a reload of Sign in', () => {
    const { history } = openTab('/signin', { next: finding });
    openSignin({ keepPage: true });
    expect(history.state).toEqual({ next: finding });
  });

  it('is forgotten on an explicit sign-out, even when a refusal reached Sign in first', () => {
    const { location, history } = openTab('/signin', { next: '/cases' });
    openSignin({ keepPage: false });
    expect(location.pathname).toBe('/signin');
    expect(history.state).toBeNull();

    const working = openTab('/cases');
    openSignin({ keepPage: false });
    expect(working.location.pathname).toBe('/signin');
    expect(working.history.state).toBeNull();
  });

  it('opens a known page the account can use and otherwise Rundown', () => {
    expect(returnPath(finding, false)).toBe(finding);
    expect(returnPath('/cases', false)).toBe('/cases');
    expect(returnPath('/cloud-posture/runtime', false)).toBe('/cloud-posture/runtime');
    expect(returnPath('/people', true)).toBe('/people');
    expect(returnPath('/people', false)).toBe('/');
    for (const path of [
      '/',
      '',
      '/signin',
      '/unknown',
      '/findings/not-an-id',
      '//cases',
      '//evil.example/cases',
      'https://evil.example/cases',
      'cases',
      null,
      undefined,
      7,
      { next: '/cases' },
    ])
      expect(returnPath(path, true)).toBe('/');
  });
});
