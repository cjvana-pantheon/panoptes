// A different filter, subject or cursor clears stale results by default. A
// labelled snapshot may stay visible while another period loads.
import { useCallback, useEffect, useMemo, useState } from 'react';
import { ApiError, errorCodeOf } from './api.js';

export interface Loaded<T> {
  data: T | null;
  loading: boolean;
  /** The error code of the last failed read, or null. */
  error: string | null;
  reload: () => void;
}

export interface LoadOptions {
  keepPreviousData?: boolean;
  /** Retain a dated result only for the same query on a transient read failure. */
  keepOnReadFailure?: boolean;
  /** When false, stay idle without invoking `load`. Defaults to true. */
  enabled?: boolean;
}

export interface LoadRequest {
  key: string;
  round: number;
}

export interface LoadResult<T> {
  request: LoadRequest;
  data: T | null;
  error: string | null;
}

/** True when a failed read is a transient transport or 5xx error eligible for cached fallback. */
export function isTransientReadError(error: unknown, code: string): boolean {
  return (
    error instanceof ApiError &&
    code === 'internal' &&
    (error.responseMissing || error.status >= 500)
  );
}

/** Pure projection of `useLoad` state for render and unit testing. */
export function projectLoadState<T>(
  enabled: boolean,
  key: string,
  request: LoadRequest | null,
  result: LoadResult<T> | null,
  options?: Pick<LoadOptions, 'keepPreviousData'>
): Omit<Loaded<T>, 'reload'> {
  if (!enabled || request === null) {
    return {
      data: options?.keepPreviousData && result && result.request.key === key ? result.data : null,
      error: null,
      loading: false,
    };
  }
  return {
    data: result && (result.request.key === key || options?.keepPreviousData) ? result.data : null,
    error: result?.request === request ? result.error : null,
    loading: result?.request !== request,
  };
}

export function useLoad<T>(load: () => Promise<T>, key: string, options?: LoadOptions): Loaded<T> {
  const enabled = options?.enabled ?? true;
  const [round, setRound] = useState(0);
  // Give every read its own identity, including a return to an earlier page.
  // Derive loading during render, before the new effect can start.
  const request = useMemo<LoadRequest | null>(
    () => (enabled ? { key, round } : null),
    [enabled, key, round]
  );
  const [result, setResult] = useState<LoadResult<T> | null>(null);
  useEffect(() => {
    if (request === null) return;
    let current = true;
    const activeRequest = request;
    async function read() {
      try {
        const data = await load();
        if (current) setResult({ request: activeRequest, data, error: null });
      } catch (error) {
        if (!current) return;
        const code = errorCodeOf(error);
        const transient = isTransientReadError(error, code);
        setResult((previous) => ({
          request: activeRequest,
          data:
            options?.keepOnReadFailure && transient && previous?.request.key === activeRequest.key
              ? previous.data
              : null,
          error: code,
        }));
      }
    }
    void read();
    return () => {
      current = false;
    };
    // `key` names everything `load` reads. `load` itself is new each render.
  }, [request]);
  const reload = useCallback(() => setRound((value) => value + 1), []);
  return {
    ...projectLoadState(enabled, key, request, result, options),
    reload,
  };
}
