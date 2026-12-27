import { renderNote } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  FAKE_EMAIL,
  FAKE_SITE,
  FAKE_TOKEN,
  type Fault,
  FakeJira,
  PERSON,
  SYNC_ACCOUNT,
} from './jira-fake.js';
import { JiraClient, type JiraClientOptions, JiraSyncStopped } from './jira-sync.js';

const MARKER = `panoptes-${'a'.repeat(24)}`;
const endpoint = { siteUrl: FAKE_SITE, secret: FAKE_TOKEN, email: FAKE_EMAIL };

function setUp(options: JiraClientOptions = {}) {
  const jira = new FakeJira();
  const waits: number[] = [];
  const client = new JiraClient(endpoint, {
    fetcher: jira.fetcher,
    resolve: () => Promise.resolve(['93.184.216.34']),
    sleep: (ms) => {
      waits.push(ms);
      return Promise.resolve();
    },
    ...options,
  });
  return { jira, client, waits };
}
const newTicket = (summary = 'Example', labels = [MARKER]) => ({
  project: { key: 'SEC' },
  issuetype: { name: 'Task' },
  summary,
  labels,
});

describe('signing in', () => {
  it('uses Basic auth with an account address, and a bearer token without one', async () => {
    const sent: string[] = [];
    const fetcher: typeof fetch = (_url, init) => {
      sent.push(new Headers(init?.headers).get('authorization') ?? '');
      return Promise.resolve(Response.json({ accountId: 'a' }));
    };
    const resolve = () => Promise.resolve(['93.184.216.34']);
    const basic = `Basic ${Buffer.from(`${FAKE_EMAIL}:${FAKE_TOKEN}`).toString('base64')}`;
    for (const login of [
      endpoint,
      { siteUrl: FAKE_SITE, secret: `${FAKE_EMAIL}:${FAKE_TOKEN}` },
      { siteUrl: FAKE_SITE, secret: FAKE_TOKEN },
    ]) {
      await new JiraClient(login, { fetcher, resolve }).myself();
    }
    expect(sent).toEqual([basic, basic, `Bearer ${FAKE_TOKEN}`]);
  });

  it('refuses a site that is more than an origin, and sends nothing to another host', async () => {
    for (const siteUrl of [
      'http://acme.atlassian.net',
      `${FAKE_SITE}/wiki`,
      `${FAKE_SITE}?next=https://example.com`,
      'https://user:pass@acme.atlassian.net',
      'not a url',
    ]) {
      expect(() => new JiraClient({ ...endpoint, siteUrl }), siteUrl).toThrow('plain https origin');
    }
    const { jira } = setUp();
    const other = new JiraClient(
      { ...endpoint, siteUrl: 'https://example.com' },
      { fetcher: jira.fetcher, sleep: () => Promise.resolve() }
    );
    expect(await other.myself()).toMatchObject({ ok: false, kind: 'unsent' });
    expect(jira.requests).toEqual([]);
  });

  it('never builds a path from something that is not an issue key', async () => {
    const { client, jira } = setUp();
    for (const ref of ['../myself', 'SEC-1/comment', 'sec-1', 'SEC-1?x=1', '']) {
      await expect(client.issue(ref, []), ref).rejects.toThrow('issue key');
    }
    await expect(client.byMarker('x" or project = "SEC')).rejects.toThrow('marker');
    expect(jira.requests).toEqual([]);
  });
});

describe('sorting answers', () => {
  it('says whether a create was done, was not done, or is not known', async () => {
    const cases: [Fault, object][] = [
      [{ status: 400, body: '{"errors":{"summary":"Too long"}}' }, { kind: 'refused' }],
      [{ status: 401 }, { kind: 'denied', status: 401 }],
      [{ status: 403 }, { kind: 'denied', status: 403 }],
      [{ status: 404 }, { kind: 'not_found' }],
      [{ status: 410 }, { kind: 'not_found' }],
      [
        { status: 429, headers: { 'Retry-After': '120' } },
        { kind: 'rate_limited', retryAfterMs: 120_000 },
      ],
      [{ status: 408 }, { kind: 'lost' }],
      [{ status: 500 }, { kind: 'lost' }],
      [{ status: 503 }, { kind: 'lost' }],
      // A proxy's sign-in page in place of an answer, and an answer with no key in it.
      [
        { status: 200, body: '<html>Sign in</html>' },
        { kind: 'lost', status: 200 },
      ],
      [
        { status: 201, body: '{"id":"1"}' },
        { kind: 'lost', status: 201 },
      ],
      ['lost', { kind: 'lost', status: null }],
    ];
    for (const [fault, expected] of cases) {
      const { client, jira } = setUp();
      jira.fail(/^POST \/issue$/, fault, 9);
      expect(await client.create(newTicket()), JSON.stringify(fault)).toMatchObject({
        ok: false,
        ...expected,
      });
      expect(jira.requests, JSON.stringify(fault)).toHaveLength(1);
      expect(jira.issues).toHaveLength(fault === 'lost' ? 1 : 0);
    }
  });

  it('keeps what Jira said on one line, without the sink credentials', async () => {
    const { client, jira } = setUp();
    const basic = Buffer.from(`${FAKE_EMAIL}:${FAKE_TOKEN}`).toString('base64');
    jira.fail(/myself/, {
      status: 400,
      body: JSON.stringify({
        errorMessages: [`Bad header Basic ${basic}\nfor ${FAKE_EMAIL} with ${FAKE_TOKEN}`],
        errors: { summary: 'Too long \u202e' },
      }),
    });
    const result = await client.myself();
    expect(result).toMatchObject({
      message:
        'Jira answered 400: Bad header Basic [redacted] for [redacted] with [redacted] summary: Too long',
    });
    jira.fail(/myself/, {
      status: 400,
      body: JSON.stringify({ errorMessages: ['x'.repeat(9_000)] }),
    });
    const long = await client.myself();
    expect(long.ok ? 0 : long.message.length).toBe(400);
  });
});

describe('sending again', () => {
  it('repeats a read or a field write after a lost answer, but never a create or a comment', async () => {
    const { client, jira, waits } = setUp();
    const { key } = jira.add({ fields: newTicket() });
    jira.fail(/myself/, { status: 503 }, 2);
    expect(await client.myself()).toEqual({ ok: true, value: SYNC_ACCOUNT });
    expect(waits).toEqual([500, 1_000]);

    jira.fail(/^PUT/, 'lost');
    expect(await client.setFields(key, { summary: 'New' })).toMatchObject({ ok: true });
    expect(jira.writes).toEqual([`PUT /issue/${key}`, `PUT /issue/${key}`]);

    jira.fail(/comment|transitions|attachments/, 'lost', 3);
    for (const sent of [
      client.comment(key, renderNote('Hello')),
      client.transition(key, '31'),
      client.attach(key, 'findings.csv', 'a,b\r\n'),
    ]) {
      expect(await sent).toMatchObject({ ok: false, kind: 'lost' });
    }
    expect(jira.issue(key)).toMatchObject({ status: 'Done', comments: [{}], attachments: [{}] });
  });

  it('gives up on a read after three tries', async () => {
    const { client, jira } = setUp();
    jira.fail(/myself/, { status: 500 }, 9);
    expect(await client.myself()).toMatchObject({ ok: false, kind: 'lost' });
    expect(jira.requests).toHaveLength(3);
  });

  it('sends a create again only when the first one can not have worked', async () => {
    const { client, jira, waits } = setUp();
    jira.fail(/^POST \/issue$/, 'dropped');
    expect(await client.create(newTicket())).toMatchObject({ ok: true });
    jira.fail(/^POST \/issue$/, { status: 429, headers: { 'Retry-After': '3' } });
    expect(await client.create(newTicket('Second'))).toMatchObject({ ok: true });
    expect(jira.issues).toHaveLength(2);
    expect(waits).toEqual([500, 3_000]);

    // No wait is given, or one too long to sit through.
    for (const headers of [{}, { 'Retry-After': '60' }]) {
      jira.fail(/^POST \/issue$/, { status: 429, headers });
      expect(await client.create(newTicket('Third'))).toMatchObject({ kind: 'rate_limited' });
    }
    expect(jira.issues).toHaveLength(2);
  });

  it('gives a slow Jira the time it is told to, and no more', async () => {
    const hang: typeof fetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init!.signal!.addEventListener('abort', () => reject(new Error('timed out')));
      });
    const { client } = setUp({ fetcher: hang, timeoutMs: 20 });
    const started = Date.now();
    expect(await client.create(newTicket())).toMatchObject({ ok: false, kind: 'lost' });
    expect(Date.now() - started).toBeLessThan(2_000);
  });
});

describe('stopping', () => {
  it('asks before every write, and not before a read', async () => {
    let asked = 0;
    const { client, jira } = setUp({
      beforeWrite: () => {
        asked += 1;
        return asked > 2 ? Promise.reject(new JiraSyncStopped('no lease')) : Promise.resolve();
      },
    });
    const { key } = jira.add({ fields: newTicket() });
    await client.myself();
    await client.byMarker(MARKER);
    await client.issues([key], []);
    await client.createFields('SEC', 'Task');
    expect(asked).toBe(0);
    jira.fail(/^PUT/, { status: 500 }, 9);
    await expect(client.setFields(key, { summary: 'New' })).rejects.toThrow('no lease');
    expect(jira.writes).toHaveLength(2);
  });

  it('lets a write that was sent finish, and starts no other request', async () => {
    const stop = new AbortController();
    const { client, jira } = setUp({ signal: stop.signal });
    jira.onRequest = () => stop.abort();
    expect(await client.create(newTicket())).toMatchObject({ ok: true, value: { key: 'SEC-100' } });
    await expect(client.create(newTicket())).rejects.toThrow(JiraSyncStopped);
    await expect(client.myself()).rejects.toThrow(JiraSyncStopped);
    expect(jira.issues).toHaveLength(1);
  });
});

describe('reading lists', () => {
  it('reads every page of the create fields, the history and a search', async () => {
    const { client, jira } = setUp();
    jira.issueTypes = ['Bug', 'Epic', 'Story', 'Task'].map((value, index) => ({
      id: String(index + 1),
      value,
    }));
    const meta = await client.createFields('SEC', 'Task');
    expect(meta).toMatchObject({ ok: true, value: { id: '4' } });
    expect(meta.ok && meta.value?.fields.map(({ fieldId }) => fieldId)).toEqual(
      jira.fields.map(({ fieldId }) => fieldId)
    );
    expect(await client.createFields('SEC', 'task')).toEqual({ ok: true, value: null });
    expect(await client.createFields('OPS', 'Task')).toMatchObject({ kind: 'not_found' });

    const { key } = jira.add({ fields: newTicket() });
    for (const name of ['One', 'Two', 'Three']) jira.edit(key, 'summary', name);
    jira.move(key, 'Done');
    const history = await client.history(key);
    expect(history.ok && history.value.map(({ field, by }) => [field, by])).toEqual([
      ['summary', PERSON],
      ['summary', PERSON],
      ['summary', PERSON],
      ['resolution', PERSON],
      ['status', PERSON],
    ]);

    for (let index = 0; index < 4; index += 1) jira.add({ fields: newTicket() });
    jira.add({ fields: newTicket('Other', [`panoptes-${'b'.repeat(24)}`]) });
    const found = await client.byMarker(MARKER);
    expect(found.ok && found.value).toHaveLength(5);
  });

  it('fails instead of returning part of a list', async () => {
    const { client, jira } = setUp();
    const { key } = jira.add({ fields: newTicket() });
    for (let index = 0; index < 5; index += 1) jira.edit(key, 'summary', `Edit ${index}`);
    let pages = 0;
    jira.onRequest = () => {
      pages += 1;
      if (pages === 2) jira.fail(/changelog/, { status: 500 }, 9);
    };
    expect(await client.history(key)).toMatchObject({ ok: false, kind: 'lost' });

    jira.onRequest = undefined;
    jira.recover();
    jira.pageSize = 1;
    for (let index = 0; index < 30; index += 1) jira.add({ fields: newTicket() });
    expect(await client.byMarker(MARKER)).toMatchObject({ ok: false, kind: 'refused' });

    // A total that says there is more than the pages held.
    jira.fail(/changelog/, { status: 200, body: '{"values":[],"total":3}' });
    expect(await client.history(key)).toMatchObject({
      ok: false,
      message: 'Jira returned an incomplete list.',
    });
  });

  it('leaves out an issue the account can not see, and follows a moved one', async () => {
    const { client, jira } = setUp();
    const [first, second] = [0, 1].map(() => jira.add({ fields: newTicket() }));
    jira.hide(second!.key);
    jira.rename(first!.key, 'OPS-7');
    const seen = await client.issues(['SEC-100', 'SEC-101'], ['customfield_10001']);
    expect(seen.ok && seen.value.map(({ key, done }) => [key, done])).toEqual([['OPS-7', false]]);
    expect(await client.issue('SEC-101', [])).toMatchObject({ kind: 'not_found' });
  });
});

it('attaches a CSV as it was rendered', async () => {
  const { client, jira } = setUp();
  const { key } = jira.add({ fields: newTicket() });
  const csv = 'vulnerability,resource\r\nCVE-2026-90001,"app ""01"""\r\n';
  expect(await client.attach(key, 'panoptes-findings.csv', csv)).toMatchObject({ ok: true });
  expect(jira.issue(key).attachments).toEqual([{ filename: 'panoptes-findings.csv', text: csv }]);
  await expect(client.attach(key, 'a"; name="b', csv)).rejects.toThrow('plain file name');
});
