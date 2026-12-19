import { type ReactNode, useState } from 'react';
import { ApiError } from '../api.js';
import { useLoad } from '../load.js';
import { Button, useApp } from '../ui.js';

// A refusal can arrive without a JSON error body.
function ticketReadError(error: unknown): never {
  if (error instanceof ApiError && error.code === 'internal') {
    if (error.status === 403) throw new ApiError('forbidden', 403);
    if (error.status === 404) throw new ApiError('not_found', 404);
  }
  throw error;
}

// Keep the editor mounted but hidden during a transient read failure. Its form
// state belongs to this operator and ticket only. Never retain a refused read.
export function useTicketDetail<T extends object>(id: string, read: () => Promise<T>) {
  const { account } = useApp();
  const key = account.id + ':' + account.role + ':' + id;
  const detail = useLoad(() => read().catch(ticketReadError), key);
  const [last, setLast] = useState<{ key: string; data: T } | null>(null);
  const retrying = detail.loading || detail.error === 'internal' || detail.error === 'rate_limited';
  const editor = detail.data ?? (retrying && last?.key === key ? last.data : null);
  if (editor !== (last?.data ?? null)) setLast(editor ? { key, data: editor } : null);
  return { ...detail, editor };
}

export const inactiveOwnerLabel = 'Unassigned (inactive owner)';

export function expectedOwner(id: string | null, inactive: boolean) {
  return id === null ? null : { id, inactive };
}

export function OwnerConflict({ refresh }: { refresh: () => void }): ReactNode {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <p role="alert" className="text-sm text-danger">
        The owner changed. Refresh to check the current assignment.
      </p>
      <Button onClick={refresh}>Refresh owner</Button>
    </div>
  );
}
