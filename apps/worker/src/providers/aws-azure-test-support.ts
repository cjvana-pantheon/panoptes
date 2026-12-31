import { vi } from 'vitest';
import type { PageClock } from './read.js';

/**
 * Runs `work` with a service that takes `ms` for each page and a clock that only moves with those
 * pages and with waits. The client's own time limits end a request by the same clock.
 */
export async function withSlowPages<Result>(
  ms: number,
  work: (slow: (answer: typeof fetch) => typeof fetch, clock: PageClock) => Promise<Result>
): Promise<Result> {
  let elapsed = 0;
  const limits: { readonly at: number; readonly controller: AbortController }[] = [];
  const pass = (time: number) => {
    elapsed += time;
    for (const { at, controller } of limits) {
      if (at <= elapsed) controller.abort(new DOMException('Too slow', 'TimeoutError'));
    }
  };
  const clock: PageClock = {
    now: () => elapsed,
    sleep: (time) => {
      pass(time);
      return Promise.resolve();
    },
  };
  const timeout = vi.spyOn(AbortSignal, 'timeout').mockImplementation((limit) => {
    const controller = new AbortController();
    limits.push({ at: elapsed + limit, controller });
    return controller.signal;
  });
  try {
    return await work(
      (answer) => async (input, init) => {
        const next = Math.min(...limits.map(({ at }) => at).filter((at) => at > elapsed));
        pass(Math.min(ms, next - elapsed));
        init?.signal?.throwIfAborted();
        // Another client's limit ended first, so this request goes on.
        return answer(input, init);
      },
      clock
    );
  } finally {
    timeout.mockRestore();
  }
}
