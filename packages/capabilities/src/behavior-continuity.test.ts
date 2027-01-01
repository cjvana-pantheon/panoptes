import { BEHAVIORAL_MODEL_VERSION } from '@panoptes/core/behavioral-ml';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { behaviorInsightReview, runBehavioralAnalysis } from './behavior.js';
import { insertAccount, NOW } from './test-support.js';

const source = 'northwind-ledger';
const network = '203.0.113.0/24';

async function seedActivity(db: Sql) {
  await db`
    insert into events (source, actor_kind, at, action, outcome, ip, asn, country,
                        user_agent, target_kind, target_id, ingest_key)
    select ${source}, 'anonymous', ${NOW}::timestamptz - n * interval '40 seconds',
           'sign_in_failed', 'failure', '203.0.113.9', 64900, 'US', 'curl/8.8.0',
           'account', 'person-' || n, 'event-' || n
    from generate_series(1,12) as n`;
}

async function seedOpen(db: Sql, origin: string, subject: string, window: string) {
  const [row] = await db<{ id: string }[]>`
    insert into behavioral_insights (
      fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
      anomaly_score, ml_confidence, autoencoder_error, title, summary, evidence,
      model_version, first_seen_at, last_seen_at
    ) values (
      ${[origin, subject, window].join(':')}, ${origin}, 'network', ${subject},
      'benign_routine', 'medium', 'open', 45, 0.6, 0, 'Earlier rating', 'Earlier evidence',
      ${db.json({ window })}, ${BEHAVIORAL_MODEL_VERSION}, ${NOW}, ${NOW}
    ) returning id`;
  return row!.id;
}

it('keeps a concurrent dismissal on the class reviewed and opens the new class separately', () =>
  withRuntimeTestDb(async (db) => {
    await seedActivity(db);
    const id = await seedOpen(db, source, network, '24h');
    const reviewer = await insertAccount(db);
    const reviewed = Promise.withResolvers<void>();
    await Promise.all([
      reviewed.promise.then(() => runBehavioralAnalysis({ db, now: () => NOW })),
      db.begin(async (tx) => {
        await behaviorInsightReview.handler(
          {
            db: tx,
            actor: { kind: 'account', id: reviewer, scopes: ['triage'] },
            now: () => NOW,
            track: () => {},
          },
          { id, status: 'dismissed', pattern_class: 'benign_routine', note: 'Expected activity' }
        );
        reviewed.resolve();
        // Commit only when analysis is waiting for this exact transaction's row lock.
        const waiting = async () => {
          const [row] = await tx<{ blocked: boolean }[]>`
            select exists (
              select 1 from pg_locks where not granted and locktype = 'transactionid'
                and pg_backend_pid() = any(pg_blocking_pids(pid))
            ) as blocked`;
          return row?.blocked;
        };
        await expect.poll(waiting, { timeout: 5000, interval: 20 }).toBe(true);
      }),
    ]);

    const rows = await db`
      select id, pattern_class, status, summary, reviewed_by_account_id, review_note
      from behavioral_insights order by status`;
    expect(rows).toMatchObject([
      {
        id,
        pattern_class: 'benign_routine',
        status: 'dismissed',
        summary: 'Earlier evidence',
        reviewed_by_account_id: reviewer,
        review_note: 'Expected activity',
      },
      {
        pattern_class: 'credential_stuffing_spray',
        status: 'open',
        reviewed_by_account_id: null,
        review_note: null,
      },
    ]);
  }));

it('does not wait for reviews of a different source, subject or window', () =>
  withRuntimeTestDb(async (db) => {
    await seedActivity(db);
    await seedOpen(db, 'acme-cloud', network, '24h');
    await seedOpen(db, source, '192.0.2.0/24', '24h');
    await seedOpen(db, source, network, '7d');
    await db.begin(async (review) => {
      await review`select id from behavioral_insights for update`;
      await db.begin(async (analysis) => {
        await analysis`set local lock_timeout = '2s'`;
        const result = await runBehavioralAnalysis({ db: analysis, now: () => NOW }, { source });
        expect(result.insights_upserted).toBe(1);
      });
    });
    const [row] = await db`select count(*)::int as total from behavioral_insights`;
    expect(row?.total).toBe(4);
  }));
