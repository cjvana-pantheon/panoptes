import { useSyncExternalStore } from 'react';

/** Whether a media query matches now, re-rendering when the answer changes. */
export function useMedia(query: string): boolean {
  return useSyncExternalStore(
    (notify) => {
      const list = window.matchMedia(query);
      list.addEventListener('change', notify);
      return () => list.removeEventListener('change', notify);
    },
    () => window.matchMedia(query).matches
  );
}

/** The sidebar sits in the frame from this width. Below it, a menu button opens it over the page. */
export const SIDEBAR_QUERY = '(min-width: 1024px)';
/** The inspector sits in the frame from this width. Below it, it opens as a sheet. */
export const INSPECTOR_QUERY = '(min-width: 1280px)';
