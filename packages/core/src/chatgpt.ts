import { z } from 'zod';

export const planProblem = z.enum([
  'denied',
  'invalid',
  'expired',
  'cancelled',
  'session',
  'permission',
  'limit',
  'region',
  'network',
  'remote',
  'model',
  'unavailable',
  'busy',
  'changed',
  'validation',
  'renew',
  'storage',
  'expired_grant',
]);
export type PlanProblem = z.infer<typeof planProblem>;
const modelId = z.string().regex(/^[A-Za-z0-9._:-]{1,160}$/);
export const modelChoice = z.strictObject({ slug: modelId, name: z.string().min(1).max(200) });
const loginBase = { attempt: z.guid(), expires: z.iso.datetime() };
const authorized = z
  .url()
  .max(8192)
  .refine((value) => {
    const url = new URL(value);
    return (
      !url.username &&
      !url.password &&
      !url.hash &&
      ['https://auth.openai.com', 'https://chatgpt.com'].includes(url.origin)
    );
  });
export const planLogin = z.discriminatedUnion('mode', [
  z.strictObject({ ...loginBase, mode: z.literal('browser'), authorize: authorized }),
  z.strictObject({
    ...loginBase,
    mode: z.literal('device'),
    authorize: z.literal('https://auth.openai.com/codex/device'),
    code: z.string().regex(/^[a-zA-Z0-9-]{4,32}$/),
  }),
]);
export type PlanLogin = z.infer<typeof planLogin>;
export const planStatus = z.strictObject({
  available: z.boolean(),
  mode: z.enum(['browser', 'device']),
  login: planLogin.nullable(),
  profile: z.guid().nullable(),
  model: modelId.nullable(),
  models: z.array(modelChoice).max(200),
  remaining: z.number().min(0).max(100).nullable(),
  direct: z.boolean(),
  welcome: z.boolean(),
  problem: planProblem.nullable(),
  notice: planProblem.nullable(),
});
export type PlanStatus = z.infer<typeof planStatus>;
export const planAction = z.discriminatedUnion('action', [
  z.strictObject({ action: z.literal('status') }),
  z.strictObject({ action: z.literal('start'), revision: z.int().nonnegative() }),
  z.strictObject({ action: z.literal('complete'), attempt: z.guid() }),
  z.strictObject({ action: z.literal('cancel'), attempt: z.guid() }),
  z.strictObject({ action: z.literal('signout'), profile: z.guid() }),
  z.strictObject({ action: z.literal('dismiss') }),
  z.strictObject({ action: z.literal('retry'), profile: z.guid() }),
  z.strictObject({ action: z.literal('model'), profile: z.guid(), slug: modelId }),
]);
export type PlanAction = z.infer<typeof planAction>;
export const planResult = planStatus;
export const emptyPlan: PlanStatus = {
  available: false,
  mode: 'browser',
  login: null,
  profile: null,
  model: null,
  models: [],
  remaining: null,
  direct: false,
  welcome: false,
  problem: null,
  notice: null,
};
