import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
  authenticateToken,
  invoke,
  mintToken,
  pendingInvestigations,
  type Actor,
} from '@panoptes/capabilities';
import { assignmentSchema, PanoptesError, limitsSchema } from '@panoptes/core';
import {
  emptyPlan,
  planLogin,
  type PlanLogin,
  type PlanStatus,
  type PlanAction,
  type PlanProblem,
} from '@panoptes/core/chatgpt';
import type { Sql } from '@panoptes/db';
import { PlanFiles, type DeferredProblem, type ProfileLock, type State } from './files.js';
import { PlanError, explain } from './errors.js';
import { PlanProvider, type PlanTransport } from './wire.js';
import { managedDraft } from './draft.js';

type User = { actor: Extract<Actor, { kind: 'account' }>; session_id: string };
type Mode = PlanStatus['mode'];
type Login = {
  session: string;
  revision: number;
  home: string;
  prompt: PlanLogin;
  controller: AbortController;
  completed: Promise<void>;
  done: boolean;
  problem: PlanProblem | null;
};
const sync = z.object({ revision: z.int(), available: z.boolean(), reserve_percent: z.int() });
function clear(s: State) {
  s.selected = null;
  s.local = null;
  s.models = [];
  s.model = null;
  s.needsModelChoice = false;
  s.remaining = null;
  s.problem = null;
  s.welcomed = false;
  s.nextAttempt = 0;
}
function problem(e: unknown): PlanProblem {
  return e instanceof PanoptesError ? (e.code === 'conflict' ? 'busy' : 'changed') : explain(e);
}
function allowanceProblem(remaining: number | null, reserve: number) {
  return remaining === null ? 'unavailable' : remaining <= reserve ? 'limit' : null;
}
export interface PlanOptions {
  db: Sql;
  directory: string;
  now: () => Date;
  transport?: PlanTransport;
  mode: Mode;
}
export class LocalPlan {
  private readonly files: PlanFiles;
  private readonly provider: PlanTransport;
  private readonly pending = new Map<string, Login>();
  private readonly inFlight = new Map<string, AbortController>();
  private readonly shutdown = new AbortController();
  private timer: NodeJS.Timeout | undefined;
  private cycle: Promise<void> | undefined;
  private sweepAt = 0;
  constructor(private readonly opts: PlanOptions) {
    this.files = new PlanFiles(opts.directory, opts.db);
    this.provider = opts.transport ?? new PlanProvider();
  }
  async initialize() {
    await this.files.initialize();
  }
  private call(actor: Actor, operation: string, body: object = {}) {
    return invoke(
      { db: this.opts.db, actor, now: this.opts.now },
      'investigator.' + operation,
      body
    );
  }
  private async check(user: User) {
    const [row] = await this.opts.db`select 1 from sessions s join accounts a on a.id=s.account_id
      where s.id=${user.session_id} and s.account_id=${user.actor.id} and s.expires_at>${this.opts.now()} and a.disabled_at is null`;
    if (!row) throw new PlanError('session');
  }
  private async abandon(id: string, login: Login) {
    if (this.pending.get(id) !== login) return;
    this.pending.delete(id);
    login.controller.abort();
    await login.completed;
    await this.files.discard(id, login.home);
  }
  private async begin(user: User, s: State, revision: number) {
    const id = user.actor.id;
    if (s.local) throw new PlanError('changed');
    if (this.pending.has(id) || this.pending.size >= 8) throw new PlanError('busy');
    const details = limitsSchema.parse(await this.call(user.actor, 'limits'));
    if (details.revision !== revision) throw new PlanError('changed');
    const home = await this.files.create(id);
    const controller = new AbortController();
    const signal = AbortSignal.any([
      controller.signal,
      this.shutdown.signal,
      AbortSignal.timeout(300_000),
    ]);
    let completed: Promise<void> | undefined;
    try {
      const started = await this.provider.login(
        this.files.directory(id, home),
        this.opts.mode,
        signal
      );
      completed = started.completed;
      const prompt = planLogin.parse({
        ...started.start,
        attempt: randomUUID(),
        expires: new Date(this.opts.now().getTime() + 300_000).toISOString(),
      });
      const login: Login = {
        session: user.session_id,
        revision,
        home,
        prompt,
        controller,
        completed: Promise.resolve(),
        done: false,
        problem: null,
      };
      login.completed = completed.then(
        () => {
          login.done = true;
        },
        (err: unknown) => {
          login.done = true;
          login.problem = signal.aborted ? 'expired' : problem(err);
        }
      );
      await this.check(user);
      if (signal.aborted) throw new PlanError('cancelled');
      this.pending.set(id, login);
      s.problem = null;
    } catch (error) {
      controller.abort();
      await completed?.catch(() => undefined);
      await this.files.discard(id, home);
      throw error;
    }
  }

  private async connect(user: User, s: State, login: Login) {
    if (login.problem) throw new PlanError(login.problem);
    const owner = user.actor.id;
    // Only the original signed-in browser may exchange a successful local
    // login for a desk grant. Never resume a previous draft setting silently.
    await this.check(user);
    const limits = limitsSchema.parse(await this.call(user.actor, 'limits'));
    if (s.local || limits.revision !== login.revision) throw new PlanError('changed');
    const fresh = mintToken();
    const pair = {
      fingerprint: fresh.hash,
      prefix: fresh.prefix,
      pairing_code: createHash('sha256').update(fresh.hash).digest('hex').slice(0, 6).toUpperCase(),
    };
    await this.call(user.actor, 'configure', {
      attempt_limit: limits.attempt_limit,
      reserve_percent: limits.reserve_percent,
      enabled: false,
      revision: limits.revision,
      pair,
    });
    this.pending.delete(owner);
    clear(s);
    s.selected = login.home;
    s.local = fresh.token;
    await this.inspect(owner, s, limits.reserve_percent, this.shutdown.signal);
  }

  private async inspect(owner: string, s: State, reserve: number, signal: AbortSignal) {
    if (!s.selected) return;
    const home = this.files.directory(owner, s.selected);
    // Older profiles could lose the selection but keep the alternatives.
    // Preserve this hold even if the first retry returns an empty catalog.
    s.needsModelChoice ||= !s.model && s.models.length > 0;
    try {
      const result = await this.provider.inspect(home, signal, s.model);
      s.needsModelChoice ||= s.model !== null && !result.models.some((m) => m.slug === s.model);
      s.models = result.models;
      s.remaining = result.remaining;
      if (!s.models.length) throw new PlanError('model');
      if (!s.needsModelChoice) s.model ??= s.models[0]?.slug ?? null;
      s.problem = s.needsModelChoice ? 'model' : allowanceProblem(s.remaining, reserve);
    } catch (e) {
      s.problem = problem(e);
      s.remaining = null;
      if (s.problem === 'model' && s.model) s.needsModelChoice = true;
      if (s.problem === 'model' || s.needsModelChoice) s.models = [];
    }
    s.nextAttempt = s.problem ? this.opts.now().getTime() + 120000 : 0;
  }
  private async forget(owner: string, s: State) {
    this.inFlight.get(owner)?.abort();
    const selected = s.selected;
    clear(s);
    if (!selected) return;
    try {
      await this.provider.logout(this.files.directory(owner, selected), this.shutdown.signal);
    } catch {
      s.problem = 'remote';
    } finally {
      await this.files.discard(owner, selected);
    }
  }
  private async disconnect(user: User, s: State) {
    const id = user.actor.id;
    if (await this.actor(id, s)) {
      const limits = limitsSchema.parse(await this.call(user.actor, 'limits'));
      await this.call(user.actor, 'configure', {
        attempt_limit: limits.attempt_limit,
        reserve_percent: limits.reserve_percent,
        enabled: false,
        revision: limits.revision,
        disconnect: true,
      });
    }
    await this.forget(id, s);
  }
  private async actor(owner: string, s: State) {
    if (!s.local) return null;
    try {
      const actor = await authenticateToken(this.opts.db, s.local, this.opts.now());
      if (
        actor.kind === 'token' &&
        actor.ownerAccountId === owner &&
        actor.scopes.length === 1 &&
        actor.scopes[0] === 'investigate'
      )
        return actor;
      return null;
    } catch (error) {
      if (error instanceof PanoptesError && error.code === 'unauthenticated') return null;
      throw error;
    }
  }
  private async pulse(owner: string, s: State) {
    const actor = await this.actor(owner, s);
    if (!actor) {
      await this.forget(owner, s);
      s.problem ??= 'expired_grant';
      return null;
    }
    const state =
      s.problem === 'limit' ? 'limited' : s.problem || !s.model ? 'unavailable' : 'online';
    const status = sync.parse(await this.call(actor, 'sync', { state }));
    // Changing the reserve takes effect even before a new live check.
    if (s.remaining !== null && (s.problem === null || s.problem === 'limit')) {
      const next = s.remaining <= status.reserve_percent ? 'limit' : null;
      if (next !== s.problem) {
        s.problem = next;
        s.nextAttempt = 0;
        await this.call(actor, 'sync', { state: next ? 'limited' : 'online' });
      }
    }
    return { actor, ...status };
  }

  private async applyProblem(owner: string, s: State, update: DeferredProblem) {
    if (s.selected !== update.profile || (update.issue === 'model' && s.model !== update.model))
      return false;
    if ((await this.actor(owner, s))?.id !== update.runner) return false;
    s.problem = update.issue;
    if (update.issue === 'model') {
      s.needsModelChoice = true;
      s.models = [];
    }
    s.remaining = null;
    s.nextAttempt = update.retryAt;
    return true;
  }

  private useProfile<T>(
    id: string,
    use: (s: State) => Promise<T>,
    mode: ProfileLock = 'immediate'
  ) {
    const restore = async (s: State, update: DeferredProblem) => {
      await this.applyProblem(id, s, update);
    };
    return this.files.use(id, use, restore, mode);
  }

  async act(user: User, action: PlanAction): Promise<PlanStatus> {
    const id = user.actor.id;
    if (this.shutdown.signal.aborted) throw new PanoptesError('conflict', 'local service stopped');
    const apply = async (s: State): Promise<PlanStatus> => {
      let notice: PlanProblem | null = null;
      const current = this.pending.get(id);
      try {
        await this.check(user);
        if (current && Date.parse(current.prompt.expires) <= this.opts.now().getTime()) {
          await this.abandon(id, current);
          if (action.action !== 'start' && current.session === user.session_id)
            throw new PlanError('expired');
        }
        if (action.action === 'start') await this.begin(user, s, action.revision);
        else if (action.action === 'complete' || action.action === 'cancel') {
          if (
            !current ||
            current.session !== user.session_id ||
            current.prompt.attempt !== action.attempt
          )
            throw new PlanError('session');
          if (action.action === 'cancel') {
            await this.abandon(id, current);
            notice = 'cancelled';
          } else if (current.done) {
            try {
              await this.connect(user, s, current);
            } catch (e) {
              await this.abandon(id, current);
              throw e;
            }
          }
        } else if (action.action === 'dismiss') s.welcomed = true;
        else if (action.action !== 'status') {
          if (!s.local || !s.selected || s.selected !== action.profile)
            throw new PlanError('changed');
          if (action.action === 'signout') await this.disconnect(user, s);
          else {
            const limits = limitsSchema.parse(await this.call(user.actor, 'limits'));
            if (limits.pending || this.inFlight.has(id)) throw new PlanError('busy');
            if (action.action === 'retry') {
              // A successful refresh removes an unknown hold. Do not let
              // a stale tab put a delayed draft back in service by checking.
              if (s.problem === 'remote' && limits.enabled) throw new PlanError('changed');
              if (!(await this.actor(id, s))) throw new PlanError('expired_grant');
              await this.inspect(id, s, limits.reserve_percent, this.shutdown.signal);
            } else if (action.action === 'model') {
              if (limits.enabled) throw new PlanError('changed');
              if (!s.models.some((m) => m.slug === action.slug)) throw new PlanError('model');
              s.model = action.slug;
              s.needsModelChoice = false;
              if (s.problem === 'model') {
                s.problem = allowanceProblem(s.remaining, limits.reserve_percent);
                s.nextAttempt = 0;
              }
            }
          }
        }
      } catch (e) {
        notice = problem(e);
      }
      if (s.local && notice !== 'session') {
        try {
          await this.pulse(id, s);
        } catch (e) {
          notice ??= problem(e);
        }
      }
      const waiting = this.pending.get(id);
      return {
        ...emptyPlan,
        available: true,
        mode: this.opts.mode,
        login: waiting?.session === user.session_id && notice !== 'session' ? waiting.prompt : null,
        direct: !!s.local,
        profile: s.selected,
        model: s.model,
        models: s.models,
        remaining: s.remaining,
        welcome: !!s.local && !s.welcomed,
        problem: s.problem,
        notice,
      };
    };
    return this.useProfile(id, apply, action.action === 'status' ? 'status' : 'immediate');
  }

  private async prepare(id: string, signal: AbortSignal) {
    return this.useProfile(id, async (s) => {
      if (!s.local || !s.selected || signal.aborted) return null;
      const pulse = await this.pulse(id, s);
      if (
        !pulse?.available ||
        s.needsModelChoice ||
        s.nextAttempt > this.opts.now().getTime() ||
        (s.problem && !['network', 'unavailable', 'limit'].includes(s.problem))
      )
        return null;
      const { db } = this.opts;
      const pending = await db`select 1 ${pendingInvestigations(db, this.opts.now())} limit 1`;
      if (!pending.length) return null;
      // A quota check cannot spend an attempt. Missing windows and an exact
      // reserve both block a claim. A fresh poll precedes every new claim.
      await this.inspect(id, s, pulse.reserve_percent, signal);
      const state = await this.pulse(id, s);
      if (
        !state?.available ||
        state.revision !== pulse.revision ||
        signal.aborted ||
        !s.selected ||
        !s.model ||
        s.problem ||
        s.remaining === null ||
        s.remaining <= state.reserve_percent
      )
        return null;
      const task = assignmentSchema
        .nullable()
        .parse(await this.call(state.actor, 'take', { revision: state.revision }));
      if (!task) return null;
      return {
        actor: state.actor,
        profile: s.selected,
        home: this.files.directory(id, s.selected),
        model: s.model,
        task,
        revision: state.revision,
      };
    });
  }

  private async recordProblem(owner: string, update: DeferredProblem) {
    try {
      await this.useProfile(owner, async (s) => {
        if (await this.applyProblem(owner, s, update)) await this.pulse(owner, s);
      });
    } catch (error) {
      // The provider already responded. Retry only its local status at the
      // next connection check or worker pass, even after an API restart.
      await this.files.defer(owner, update);
      throw error;
    }
  }

  // The last permitted attempt can exhaust the budget. A status read for
  // that attempt needs a current grant and settings, not another attempt.
  private async currentReserve(owner: string, runner: string, revision: number) {
    const [fresh] = await this.opts.db<{ reserve_percent: number }[]>`
      select p.reserve_percent from investigator_preferences p join accounts a on p.account_id=a.id
      join api_tokens t on p.paired_id=t.id and t.owner_account_id=p.account_id
      where a.id=${owner} and a.disabled_at is null and t.id=${runner} and t.revoked_at is null
        and t.expires_at>${this.opts.now()} and t.scopes=array['investigate']
        and p.enabled and p.revision=${revision}`;
    return fresh?.reserve_percent ?? null;
  }

  async step(owner: string) {
    if (this.shutdown.signal.aborted || this.inFlight.has(owner)) return;
    const stop = new AbortController();
    const signal = AbortSignal.any([stop.signal, this.shutdown.signal]);
    this.inFlight.set(owner, stop);
    try {
      const job = await this.prepare(owner, signal);
      if (!job) return;
      try {
        const response = await managedDraft(
          this.provider,
          { home: job.home, model: job.model, evidence: job.task.evidence },
          signal,
          () => this.currentReserve(owner, job.actor.id, job.revision)
        );
        if (signal.aborted) throw new PlanError('changed');
        await this.call(job.actor, 'finish', { id: job.task.id, ...response });
      } catch (e) {
        const issue = signal.aborted ? 'changed' : problem(e);
        // A reader observing a settled attempt must be able to recover its
        // status. Always finalize the attempt even if local storage failed.
        try {
          if (issue !== 'changed') {
            await this.recordProblem(owner, {
              issue,
              profile: job.profile,
              runner: job.actor.id,
              model: job.model,
              retryAt: this.opts.now().getTime() + 120000,
            });
          }
        } finally {
          await this.call(job.actor, 'finish', {
            id: job.task.id,
            failure:
              issue === 'changed'
                ? 'interrupted'
                : issue === 'validation'
                  ? 'invalid'
                  : 'unavailable',
          }).catch(() => this.warn());
        }
      }
    } finally {
      this.inFlight.delete(owner);
    }
  }
  private async sweep() {
    const now = this.opts.now().getTime();
    for (const [id, login] of this.pending) {
      if (Date.parse(login.prompt.expires) > now) continue;
      await this.files.use(id, async () => this.abandon(id, login)).catch(() => this.warn());
    }
    if (now >= this.sweepAt) {
      this.sweepAt = now + 15 * 60_000;
      await this.files.prune().catch(() => this.warn());
    }
  }
  startLoop(schedule: (run: () => void, delay: number) => NodeJS.Timeout = setInterval) {
    if (this.timer) return;
    const run = () => {
      if (this.cycle || this.shutdown.signal.aborted) return;
      this.cycle = this.sweep()
        .then(() => this.files.accounts())
        .then(async (ids) => {
          const workers = Array.from({ length: Math.min(2, ids.length) }, async () => {
            while (ids.length && !this.shutdown.signal.aborted) {
              const id = ids.shift();
              if (id) await this.step(id).catch(() => this.warn());
            }
          });
          await Promise.all(workers);
        })
        .catch(() => this.warn())
        .finally(() => {
          this.cycle = undefined;
        });
    };
    this.timer = schedule(run, 30_000);
    this.timer.unref();
    run();
  }
  private warn() {
    process.stderr.write(
      'Local plan sync did not finish. Check the connection in Investigations.\n'
    );
  }
  async stop() {
    this.shutdown.abort();
    clearInterval(this.timer);
    await this.cycle;
    for (const [id, login] of this.pending) await this.abandon(id, login).catch(() => this.warn());
  }
}
