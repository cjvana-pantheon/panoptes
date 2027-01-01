import { describe, expect, it } from 'vitest';
import {
  SINK_TOPICS,
  jiraCredential,
  sinkTargetConfig,
  storedSinkConfig,
  topicLabel,
  topicsFor,
} from './alert-sinks-form.js';

const JIRA = {
  site_url: 'https://acme-cloud.atlassian.net',
  project_key: 'SEC',
  email: 'desk@example.com',
  issue_type: 'Bug',
  labels: ['panoptes', 'desk'],
};
const LINEAR = { team_id: 'TEAM-SEC', label_ids: ['label-1'], project_id: 'project-1' };
const jiraFields = {
  target: JIRA.site_url,
  projectKey: JIRA.project_key,
  email: JIRA.email,
};
const outside = (value: string) => ({ text: value, untrusted: true as const });

describe('editing a sink', () => {
  it('keeps every Jira setting the form does not change', () => {
    expect(sinkTargetConfig('jira', JIRA, jiraFields)).toEqual(JIRA);
    expect(sinkTargetConfig('jira', JIRA, { ...jiraFields, projectKey: ' ops ' })).toEqual({
      ...JIRA,
      project_key: 'OPS',
    });
    expect(sinkTargetConfig('jira', JIRA, { ...jiraFields, email: ' audit@example.com ' })).toEqual(
      { ...JIRA, email: 'audit@example.com' }
    );
  });

  it('removes only the Jira email when it is cleared', () => {
    const config = sinkTargetConfig('jira', JIRA, { ...jiraFields, email: ' ' });
    expect(config).not.toHaveProperty('email');
    expect({ ...config, email: JIRA.email }).toEqual(JIRA);
  });

  it('keeps Linear labels and project, and starts empty for a new sink', () => {
    const fields = { target: 'TEAM-OPS', projectKey: '', email: '' };
    expect(sinkTargetConfig('linear', LINEAR, fields)).toEqual({ ...LINEAR, team_id: 'TEAM-OPS' });
    expect(sinkTargetConfig('linear', {}, fields)).toEqual({ team_id: 'TEAM-OPS' });
    expect(sinkTargetConfig('slack', {}, fields)).toEqual({});
  });

  it('tells settings it cannot read from settings that are empty', () => {
    expect(storedSinkConfig(outside(JSON.stringify(JIRA)))).toEqual(JIRA);
    expect(storedSinkConfig(outside('{}'))).toEqual({});
    for (const text of ['{"site_url":', '[]', 'null', '"text"']) {
      expect(storedSinkConfig(outside(text))).toBeNull();
    }
    expect(storedSinkConfig(undefined)).toBeNull();
  });
});

describe('the Jira login', () => {
  const stored = { storedEmail: 'desk@example.com', credentialStored: true };

  it('sends only the token when the account email is set', () => {
    for (const secret of ['fixture-token-1', 'desk@example.com:fixture-token-1']) {
      expect(jiraCredential({ ...stored, email: 'desk@example.com', secret })).toEqual({
        ok: true,
        secret: 'fixture-token-1',
      });
    }
    expect(jiraCredential({ ...stored, email: 'desk@example.com', secret: '' })).toEqual({
      ok: true,
      secret: '',
    });
  });

  it('leaves email:token alone without an account email', () => {
    const secret = 'desk@example.com:fixture-token-1';
    expect(jiraCredential({ storedEmail: '', credentialStored: true, email: '', secret })).toEqual({
      ok: true,
      secret,
    });
  });

  it.each([
    ['another account in the token', 'desk@example.com', 'audit@example.com:fixture-token-1'],
    ['an address that is not an email', 'desk', 'fixture-token-1'],
    // The saved credential may be email:token, or belong to the old account.
    ['a new email without its token', 'audit@example.com', ''],
    ['a cleared email without a token', '', ''],
  ])('refuses %s', (_case, email, secret) => {
    expect(jiraCredential({ ...stored, email, secret }).ok).toBe(false);
  });
});

describe('topics', () => {
  it('offers what needs someone, and nothing that is never sent', () => {
    for (const topic of [
      'proposal',
      'response',
      'provider_stale',
      'log_source_stopped',
      'digest',
    ]) {
      expect(SINK_TOPICS).toContain(topic);
    }
    expect(SINK_TOPICS).not.toContain('autoupdate');
    expect(SINK_TOPICS).not.toContain('case_raised');
  });

  it('names topics as the inbox does, and says new cases include escalations', () => {
    expect(topicLabel('proposal')).toBe('Approval requests');
    expect(topicLabel('case_opened')).toBe('New cases and escalations');
    expect(topicLabel('autoupdate')).toBe('Autoupdate');
  });

  it('shows a saved topic the form does not offer, so it can be removed', () => {
    expect(topicsFor('slack', ['finding', 'autoupdate'])).toEqual([...SINK_TOPICS, 'autoupdate']);
    expect(topicsFor('jira', ['finding', 'unanswered'])).toEqual(
      SINK_TOPICS.filter((topic) => topic !== 'unanswered')
    );
  });
});
