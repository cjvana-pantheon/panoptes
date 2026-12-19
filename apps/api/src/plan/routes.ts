import type { Hono } from 'hono';
import { emptyPlan, planAction, planStatus } from '@panoptes/core/chatgpt';
import { PanoptesError } from '@panoptes/core';
import type { Access } from '../auth.js';
import { jsonObject } from '../request.js';
import type { LocalPlan } from './service.js';

// Codex owns the authorization callback. This route never accepts OAuth codes,
// API keys, token payloads, provider URLs or caller-supplied profile paths.
export function planRoutes(app: Hono, access: Access, getOrigin: () => URL, plan?: LocalPlan) {
  app.post('/api/v1/chatgpt', async (c) => {
    const user = await access.session(c);
    const parsed = planAction.safeParse(await jsonObject(c, 2048));
    if (!parsed.success) throw new PanoptesError('invalid_input', 'invalid account request');
    const action = parsed.data;
    const origin = getOrigin();
    if (
      !plan ||
      origin.protocol !== 'http:' ||
      origin.hostname !== '127.0.0.1' ||
      new URL(c.req.url).origin !== origin.origin
    ) {
      if (action.action === 'status') return c.json(emptyPlan);
      throw new PanoptesError('forbidden', 'local sign-in unavailable');
    }
    if (c.req.header('origin') !== origin.origin)
      throw new PanoptesError('forbidden', 'different local site');
    c.header('cache-control', 'no-store');
    return c.json(planStatus.parse(await plan.act(user, action)));
  });
}
