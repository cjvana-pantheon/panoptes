// Deterministic substitute for the local Codex process. No browser navigation,
// network traffic, provider tokens or credentials in desk test runs.
import { type PlanTransport } from '../wire.js';
import { PlanError } from '../errors.js';
import { casePrompt, type Brief } from '@panoptes/core';

export const success: Brief = {
  summary: 'One sign-in failed.',
  rationale: 'Activity alone cannot establish intent.',
  verdict: 'needs_more_data',
  next_step: 'ask_owner',
  evidence: [1],
};

export function exampleProvider() {
  let finish: ((problem?: PlanError) => void) | undefined;
  const setup = {
    offline: false,
    remaining: 80 as number | null,
    catalog: true,
    models: [
      { slug: 'example-small', name: 'Example small' },
      { slug: 'example-large', name: 'Example large' },
    ],
    revocation: true,
    draftLimit: false,
    attempts: 0,
    logouts: 0,
    auto: false,
    inspections: 0,
    responses: [] as string[],
    signed: new Set<string>(),
    lastMode: '' as string,
    approve: () => finish?.(),
    deny: () => finish?.(new PlanError('denied')),
    draft: (signal: AbortSignal) => {
      signal.throwIfAborted();
      return Promise.resolve(success);
    },
  };
  const transport: PlanTransport = {
    login: (home, mode, signal) => {
      if (setup.offline) throw new PlanError('network');
      setup.lastMode = mode;
      const completed = new Promise<void>((resolve, reject) => {
        const cancel = () => done(new PlanError('cancelled'));
        function done(problem?: PlanError) {
          if (finish === done) finish = undefined;
          signal.removeEventListener('abort', cancel);
          if (problem) reject(problem);
          else {
            setup.signed.add(home);
            resolve();
          }
        }
        finish = done;
        signal.addEventListener('abort', cancel, { once: true });
        if (signal.aborted) cancel();
        else if (setup.auto) done();
      });
      const start =
        mode === 'browser'
          ? { mode, authorize: 'https://auth.openai.com/oauth/authorize?example=1' }
          : { mode, authorize: 'https://auth.openai.com/codex/device', code: 'ABCD-1234' };
      return Promise.resolve({ start, completed });
    },
    inspect: (home, signal) => {
      setup.inspections++;
      if (!setup.signed.has(home)) throw new PlanError('expired_grant');
      if (setup.offline || signal.aborted) throw new PlanError('network');
      if (!setup.catalog) throw new PlanError('model');
      return Promise.resolve({
        models: setup.models.map((m) => ({ ...m })),
        remaining: setup.remaining,
      });
    },
    logout: (home) => {
      setup.logouts++;
      if (!setup.revocation) throw new PlanError('remote');
      setup.signed.delete(home);
      return Promise.resolve();
    },
    draft: async (home, model, evidence, signal) => {
      if (!setup.signed.has(home)) throw new PlanError('expired_grant');
      setup.attempts++;
      if (setup.draftLimit) throw new PlanError('limit');
      setup.responses.push(casePrompt(evidence));
      if (!model) throw new PlanError('model');
      const brief = await setup.draft(signal);
      return { brief, input_tokens: 31, output_tokens: 44 };
    },
  };
  return { setup, transport };
}
