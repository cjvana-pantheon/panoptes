// Unit tests for shared client-side form validators and Field aria-describedby wiring.
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { Field, fieldHintId } from '../ui.js';
import { NON_CHECKABLE_DOMAIN_REASON, domainActionGuard } from './domains.js';
import {
  isAddressOrBlock,
  isIpv4Address,
  isIpv6Address,
  isValidBranchName,
  isValidCommitSha,
  isValidDomainName,
  isValidIdentifier,
  isValidPublicHttpsUrl,
  isValidSource,
  normalizeDomainInput,
  validateAlertSinkForm,
  validateListEntryValue,
} from './form-validation.js';

describe('Shared form validation helpers', () => {
  it('validates activity event sources and identifiers strictly', () => {
    expect(isValidSource('github')).toBe(true);
    expect(isValidSource('cloudflare_access.v2')).toBe(true);
    expect(isValidSource('Bad Source')).toBe(false);
    expect(isValidSource('UPPERCASE')).toBe(false);
    expect(isValidSource('')).toBe(false);

    expect(isValidIdentifier('demo/api-service')).toBe(true);
    expect(isValidIdentifier('rule-123:prod')).toBe(true);
    expect(isValidIdentifier('invalid space value')).toBe(false);
    expect(isValidIdentifier('')).toBe(false);
  });

  it('validates IPv4, IPv6, and CIDR network blocks accurately', () => {
    expect(isIpv4Address('198.51.100.42')).toBe(true);
    expect(isIpv4Address('01.2.3.4')).toBe(false);
    expect(isIpv4Address('256.1.1.1')).toBe(false);

    expect(isIpv6Address('2001:db8::1')).toBe(true);
    expect(isIpv6Address('::1')).toBe(true);
    expect(isIpv6Address('2001:db8::1::2')).toBe(false);
    expect(isIpv6Address('fe80::1%eth0')).toBe(false);

    expect(isAddressOrBlock('198.51.100.0/24')).toBe(true);
    expect(isAddressOrBlock('2001:db8::/32')).toBe(true);
    expect(isAddressOrBlock('198.51.100.0/33')).toBe(false);
    expect(isAddressOrBlock('2001:db8::/129')).toBe(false);
    expect(isAddressOrBlock('not-an-ip')).toBe(false);
  });

  it('normalizes and validates domains, public HTTPS URLs, git branches, and commit SHAs', () => {
    expect(normalizeDomainInput('https://App.Northwind.com:8443/login?x=1')).toBe(
      'app.northwind.com'
    );
    expect(normalizeDomainInput('API.ACME.ORG./status')).toBe('api.acme.org');
    expect(isValidDomainName('app.northwind.com')).toBe(true);
    expect(isValidDomainName('api.acme.example.com')).toBe(true);
    expect(isValidDomainName('localhost')).toBe(false);
    expect(isValidDomainName('internal.local')).toBe(false);
    expect(isValidDomainName('demo.example')).toBe(false);
    expect(isValidDomainName('api.acme.example')).toBe(false);
    expect(domainActionGuard('api.acme.example.com')).toEqual({ allowed: true });
    expect(domainActionGuard('api.acme.example')).toEqual({
      allowed: false,
      title: NON_CHECKABLE_DOMAIN_REASON,
    });

    expect(isValidPublicHttpsUrl('https://status.northwind.com/health')).toBe(true);
    expect(isValidPublicHttpsUrl('https://acme.atlassian.net', true)).toBe(true);
    expect(isValidPublicHttpsUrl('https://acme.atlassian.net/path', true)).toBe(false);
    expect(isValidPublicHttpsUrl('http://status.northwind.com')).toBe(false);
    expect(isValidPublicHttpsUrl('https://127.0.0.1/admin')).toBe(false);
    expect(isValidPublicHttpsUrl('https://user:pass@northwind.com')).toBe(false);
    expect(isValidPublicHttpsUrl('https://app.northwind.com#hash')).toBe(false);

    expect(isValidBranchName('main')).toBe(true);
    expect(isValidBranchName('release/2026.12')).toBe(true);
    expect(isValidBranchName('feat..bad')).toBe(false);
    expect(isValidBranchName('branch.lock')).toBe(false);
    expect(isValidBranchName('has space')).toBe(false);

    expect(isValidCommitSha('a'.repeat(40))).toBe(true);
    expect(isValidCommitSha('0123456789abcdef'.repeat(4))).toBe(true);
    expect(isValidCommitSha('deadbeef')).toBe(false);
    expect(isValidCommitSha('g'.repeat(40))).toBe(false);
  });

  it('validates reference list entries per value_type', () => {
    expect(validateListEntryValue('address', '198.51.100.0/24')).toBeNull();
    expect(validateListEntryValue('address', 'hello')).toContain('IPv4/IPv6');
    expect(validateListEntryValue('country', 'US')).toBeNull();
    expect(validateListEntryValue('country', 'USA')).toContain('two-letter');
    expect(validateListEntryValue('asn', '64512')).toBeNull();
    expect(validateListEntryValue('asn', '9999999999')).toContain('4294967295');
    expect(validateListEntryValue('identity', 'user:alex@northwind.com')).toBeNull();
    expect(validateListEntryValue('identity', 'alex')).toContain('user:');
    expect(validateListEntryValue('email_domain', 'northwind.com')).toBeNull();
    expect(validateListEntryValue('email_domain', '@northwind.com')).toContain('domain name');
    expect(validateListEntryValue('string', 'custom-marker')).toBeNull();
  });

  it('validates all 6 alert sink kinds and enforces non-empty topics', () => {
    expect(
      validateAlertSinkForm({
        kind: 'slack',
        name: 'SOC Slack',
        editing: false,
        enabled: true,
        credentialStored: false,
        secret: 'https://hooks.slack.com/services/T0000001/B0000001/abcdefghijklmnop1234',
        targetValue: '',
        jiraProjectKey: '',
        topics: ['finding.critical'],
      })
    ).toBeNull();
    expect(
      validateAlertSinkForm({
        kind: 'slack',
        name: 'SOC Slack',
        editing: false,
        enabled: true,
        credentialStored: false,
        secret: 'https://example.com/not-slack',
        targetValue: '',
        jiraProjectKey: '',
        topics: ['finding.critical'],
      })
    ).toContain('Slack incoming webhook');
    expect(
      validateAlertSinkForm({
        kind: 'slack',
        name: 'SOC Slack',
        editing: false,
        enabled: true,
        credentialStored: false,
        secret: 'https://hooks.slack.com/services/T0000001/B0000001/abcdefghijklmnop1234',
        targetValue: '',
        jiraProjectKey: '',
        topics: [],
      })
    ).toContain('at least one alert topic');
    expect(
      validateAlertSinkForm({
        kind: 'webhook',
        name: 'SIEM Hook',
        editing: false,
        enabled: true,
        credentialStored: false,
        secret: 'short',
        targetValue: 'https://siem.northwind.com/hook',
        jiraProjectKey: '',
        topics: ['alert.opened'],
      })
    ).toContain('16 to 512 characters');
    expect(
      validateAlertSinkForm({
        kind: 'jira',
        name: 'Sec Jira',
        editing: false,
        enabled: true,
        credentialStored: false,
        secret: 'jira-token-123456',
        targetValue: 'https://northwind.atlassian.net',
        jiraProjectKey: 'SEC',
        topics: ['case.created'],
      })
    ).toBeNull();
    expect(
      validateAlertSinkForm({
        kind: 'pagerduty',
        name: 'On-Call',
        editing: false,
        enabled: true,
        credentialStored: false,
        secret: 'short',
        targetValue: '',
        jiraProjectKey: '',
        topics: ['alert.opened'],
      })
    ).toContain('PagerDuty');
  });

  it('asks for the credential before an existing sink without one is enabled', () => {
    const jira = {
      kind: 'jira' as const,
      name: 'Acme Jira',
      editing: true,
      enabled: true,
      credentialStored: false,
      secret: '',
      targetValue: 'https://jira.example.com',
      jiraProjectKey: 'SEC',
      topics: ['finding'],
    };
    expect(validateAlertSinkForm(jira)).toContain('No credential is stored');
    expect(validateAlertSinkForm({ ...jira, enabled: false })).toBeNull();
    expect(validateAlertSinkForm({ ...jira, credentialStored: true })).toBeNull();
    expect(validateAlertSinkForm({ ...jira, secret: 'desk@example.com:token-1234' })).toBeNull();
  });
});

describe('Accessible Field hint wiring', () => {
  it('links Field hint id to the child control via aria-describedby automatically', () => {
    expect(fieldHintId('repo-input')).toBe('repo-input-hint');
    const html = renderToStaticMarkup(
      createElement(Field, {
        label: 'Repository',
        htmlFor: 'repo-input',
        hint: 'Use owner/name format.',
        children: createElement('input', { id: 'repo-input', type: 'text' }),
      })
    );
    expect(html).toContain('id="repo-input-hint"');
    expect(html).toContain('aria-describedby="repo-input-hint"');
  });

  it('merges existing aria-describedby values without overwriting them', () => {
    const html = renderToStaticMarkup(
      createElement(Field, {
        label: 'Repository',
        htmlFor: 'repo-input',
        hint: 'Use owner/name format.',
        children: createElement('input', {
          id: 'repo-input',
          type: 'text',
          'aria-describedby': 'repo-input-error',
        }),
      })
    );
    expect(html).toContain('aria-describedby="repo-input-error repo-input-hint"');
  });
});
