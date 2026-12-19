import { z } from 'zod';
import { parseCaseBrief } from './case-prompt.js';
import type { Brief } from './investigator.js';

// The pinned CLI emits this one diagnostic on startup when the local execution
// host is deliberately off. An unknown diagnostic, duplicate or later one is fatal.
const hostDisabled = z.strictObject({
  type: z.literal('item.completed'),
  item: z.strictObject({
    id: z.string().min(1).max(128),
    type: z.literal('error'),
    message: z.literal(
      'Code Mode is unavailable because code-mode host is disabled. Code mode will fail closed; enable `features.code_mode_host` and install `codex-code-mode-host`.'
    ),
  }),
});
const frame = z.object({
  type: z.string(),
  item: z
    .object({ type: z.enum(['agent_message', 'reasoning']), text: z.string().optional() })
    .optional(),
  usage: z.unknown().optional(),
});
const count = z.int().nonnegative().max(100_000_000);
const costs = z.object({ input_tokens: count, output_tokens: count });
export class DraftReplyError extends Error {
  constructor(readonly reason: 'invalid' | 'remote' = 'invalid') {
    super(reason);
  }
}

// One complete run with one validated final message. Never surface a raw
// transcript, provider error or schema diagnostic to logs or to an operator.
export class CaseTranscript {
  private state: 'new' | 'thread' | 'started' | 'answered' | 'complete' = 'new';
  private notice = false;
  private reply: Brief | undefined;
  private usage: z.infer<typeof costs> | undefined;
  constructor(private readonly signalCount: number) {}
  push(input: unknown): void {
    if (this.state === 'thread' && !this.notice && hostDisabled.safeParse(input).success) {
      this.notice = true;
      return;
    }
    const row = frame.safeParse(input);
    if (!row.success || this.state === 'complete') throw new DraftReplyError();
    const { type, item, usage } = row.data;
    if (type === 'turn.failed' || type === 'error') throw new DraftReplyError('remote');
    if (type === 'thread.started' && this.state === 'new' && !item) this.state = 'thread';
    else if (type === 'turn.started' && this.state === 'thread' && !item) this.state = 'started';
    else if (
      this.state === 'started' &&
      item &&
      ['item.started', 'item.updated', 'item.completed'].includes(type)
    ) {
      if (type === 'item.completed' && item.type === 'agent_message') {
        if (!item.text) throw new DraftReplyError();
        try {
          this.reply = parseCaseBrief(JSON.parse(item.text), this.signalCount);
        } catch {
          throw new DraftReplyError();
        }
        this.state = 'answered';
      }
    } else if (type === 'turn.completed' && this.state === 'answered' && !item) {
      const parsed = costs.safeParse(usage);
      if (!parsed.success) throw new DraftReplyError();
      this.usage = parsed.data;
      this.state = 'complete';
    } else throw new DraftReplyError();
  }
  finish() {
    if (!this.usage || !this.reply || this.state !== 'complete') throw new DraftReplyError();
    return { brief: this.reply, ...this.usage };
  }
}
