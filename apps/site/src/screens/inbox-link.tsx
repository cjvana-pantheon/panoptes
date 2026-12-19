import { Bell } from '@phosphor-icons/react';
import { useEffect } from 'react';
import { z } from 'zod';
import { useLoad } from '../load.js';
import { Link, useApp } from '../ui.js';

const unreadSchema = z.object({ unread: z.int().nonnegative() });
const changed = 'desk:inbox-count';
export function refreshBadge() {
  window.dispatchEvent(new Event(changed));
}

export function InboxLink() {
  const { api, account } = useApp();
  const badge = useLoad(() => api.call('notifications.count', {}, unreadSchema), account.id);
  const refresh = badge.reload;
  useEffect(() => {
    const whenVisible = () => {
      if (!document.hidden) refresh();
    };
    window.addEventListener(changed, refresh);
    document.addEventListener('visibilitychange', whenVisible);
    const interval = window.setInterval(whenVisible, 60000);
    return () => {
      window.clearInterval(interval);
      window.removeEventListener(changed, refresh);
      document.removeEventListener('visibilitychange', whenVisible);
    };
  }, [refresh]);
  const n = badge.data?.unread;
  return (
    <Link
      to="/inbox"
      current={window.location.pathname === '/inbox'}
      className="press inline-flex min-h-10 min-w-10 shrink-0 items-center justify-center gap-1 rounded-[var(--radius-control)] px-1.5 text-sm hover:bg-sunken aria-[current=page]:text-accent"
    >
      <Bell aria-hidden="true" size={18} weight={n ? 'fill' : 'regular'} />
      <span className="sr-only">
        Inbox{n === undefined ? (badge.error ? ', count unavailable' : '') : `, ${n} unread`}
      </span>
      {n !== undefined && n > 0 ? (
        <span aria-hidden="true" className="data-type text-ink">
          {n > 99 ? '99+' : n}
        </span>
      ) : null}
    </Link>
  );
}
