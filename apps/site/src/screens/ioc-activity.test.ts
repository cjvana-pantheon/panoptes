import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import {
  type IocActivity,
  IocActivityResult,
  resultNote,
  verdictSentence,
} from './ioc-activity.js';

const outsideText = (text: string) => ({ untrusted: true as const, text });
type Result = IocActivity['results'][number];
const result = (over: Partial<Result> = {}): Result => ({
  host: outsideText('app-1.example.com'),
  source_type: 'custom',
  source_name: outsideText('edge-firewall'),
  status: 'stopped',
  unclear_reason: null,
  hits: 1200,
  refused: 1200,
  outbound: 1200,
  last_seen: '2026-01-05T10:00:00.000Z',
  quiet_seconds: 3600,
  required_quiet_seconds: 900,
  host_through: '2026-01-05T11:00:00.000Z',
  ...over,
});
const answer = (over: Partial<IocActivity> = {}): IocActivity => ({
  checked_at: '2026-01-05T11:00:05.000Z',
  verdict: 'stopped',
  hits: 1200,
  hits_before_added: 0,
  hosts_total: 1,
  results_total: 1,
  results: [result()],
  logs_searched_total: 3,
  logs_behind: 0,
  logs_searched: [],
  ...over,
});
const html = (activity: IocActivity) =>
  renderToStaticMarkup(createElement(IocActivityResult, { activity }));

describe('indicator activity', () => {
  it('says when a refused connection still means a running program', () => {
    const active = result({ status: 'active', quiet_seconds: 20 });
    expect(resultNote(active)).toContain('something on this host is still making them');
    expect(resultNote({ ...active, refused: 3 })).toBeNull();
    expect(resultNote({ ...active, outbound: 0 })).toBeNull();
    expect(resultNote(result())).toBeNull();
  });

  it('says why it cannot tell', () => {
    const unclear = { status: 'unclear' as const };
    expect(resultNote(result({ ...unclear, unclear_reason: 'log_behind' }))).toContain(
      'check that its log still arrives'
    );
    expect(resultNote(result({ ...unclear, unclear_reason: 'clock_ahead' }))).toContain(
      'Check the clock'
    );
  });

  it('never presents missing evidence as a pass', () => {
    const none = { hits: 0, hosts_total: 0, results_total: 0, results: [] };
    const notSeen = html(answer({ ...none, verdict: 'not_seen', logs_behind: 2 }));
    expect(notSeen).toContain(
      'No matches in the 3 logs searched. 2 of them sent nothing for over an hour. Other logs may still hold some.'
    );
    const behind = html(answer({ ...none, verdict: 'unclear', logs_behind: 3 }));
    expect(behind).toContain('Every log searched has sent nothing for over an hour');
    const noLogs = html(answer({ ...none, verdict: 'no_logs', logs_searched_total: 0 }));
    expect(noLogs).toContain('this says nothing about the indicator');
    for (const page of [notSeen, behind, noLogs]) expect(page).not.toContain('data-tone="go"');
  });

  it('counts a host once, whatever the number of logs that name it', () => {
    const active = result({ status: 'active' });
    const twice = [active, { ...active, source_name: outsideText('dns') }];
    const activity = answer({ verdict: 'active', results: twice, results_total: 2 });
    expect(verdictSentence(activity)).toBe('Still seen on 1 host.');
    expect(verdictSentence({ ...activity, results_total: 412 })).toBe(
      'Still seen on at least 1 host.'
    );
    expect(html({ ...activity, results_total: 412 })).toContain('Showing 2 of 412 results.');
  });

  it('escapes names that came from a log', () => {
    const page = html(answer({ results: [result({ host: outsideText('<img src=x>') })] }));
    expect(page).not.toContain('<img');
  });
});
