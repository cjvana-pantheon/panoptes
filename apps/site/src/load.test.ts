import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './api.js';
import { isTransientReadError, projectLoadState, useLoad } from './load.js';

describe('useLoad enabled and keepOnReadFailure behavior', () => {
  it('stays idle without loading when enabled is false', () => {
    const loader = vi.fn(() => Promise.resolve('loaded'));
    let snapshot: { data: string | null; loading: boolean; error: string | null } | null = null;
    function Probe({ enabled }: { enabled: boolean }) {
      const state = useLoad(loader, 'tab-key', { enabled });
      snapshot = { data: state.data, loading: state.loading, error: state.error };
      return createElement('span', null, state.loading ? 'loading' : 'idle');
    }

    const disabledHtml = renderToStaticMarkup(createElement(Probe, { enabled: false }));
    expect(disabledHtml).toContain('idle');
    expect(snapshot).toEqual({ data: null, loading: false, error: null });
    expect(loader).not.toHaveBeenCalled();

    const enabledHtml = renderToStaticMarkup(createElement(Probe, { enabled: true }));
    expect(enabledHtml).toContain('loading');
    expect(snapshot).toEqual({ data: null, loading: true, error: null });
  });

  it('projects disabled, loading, loaded, and keepPreviousData transitions cleanly', () => {
    const req1 = { key: 'a', round: 0 };
    const req2 = { key: 'b', round: 0 };
    const res1 = { request: req1, data: 'first', error: null };

    // Disabled after having loaded clears data by default and stays non-loading with no error.
    expect(projectLoadState(false, 'a', null, res1)).toEqual({
      data: null,
      error: null,
      loading: false,
    });

    // Disabled with keepPreviousData preserves same-key cached data while staying idle.
    expect(projectLoadState(false, 'a', null, res1, { keepPreviousData: true })).toEqual({
      data: 'first',
      error: null,
      loading: false,
    });

    // Switching key while enabled starts loading and clears stale data unless keepPreviousData is set.
    expect(projectLoadState(true, 'b', req2, res1)).toEqual({
      data: null,
      error: null,
      loading: true,
    });
    expect(projectLoadState(true, 'b', req2, res1, { keepPreviousData: true })).toEqual({
      data: 'first',
      error: null,
      loading: true,
    });
  });

  it('identifies transient 5xx and missing-response errors for keepOnReadFailure', () => {
    expect(isTransientReadError(new ApiError('internal', 503, [], false), 'internal')).toBe(true);
    expect(isTransientReadError(new ApiError('internal', 0, [], true), 'internal')).toBe(true);
    expect(isTransientReadError(new ApiError('forbidden', 403, [], false), 'forbidden')).toBe(
      false
    );
    expect(
      isTransientReadError(new ApiError('unauthenticated', 401, [], false), 'unauthenticated')
    ).toBe(false);
    expect(isTransientReadError(new Error('boom'), 'internal')).toBe(false);
  });
});
