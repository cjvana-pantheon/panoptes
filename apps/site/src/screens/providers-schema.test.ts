import {
  PROVIDER_NAMES,
  PROVIDER_ERRORS,
  PROVIDER_STATES,
  PROVIDER_DEPLOYMENTS,
  PROVIDER_ENVIRONMENTS,
  EVENT_ACTIONS,
} from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  activitySchema,
  feedSchema,
  historySchema,
  providerSourceFromHistory,
} from './providers-schema.js';

describe('provider browser contract', () => {
  it('aligns supported labels, status codes and action types with shared records', () => {
    const fields = feedSchema.shape;
    expect(fields.provider.options).toEqual(PROVIDER_NAMES);
    expect(fields.last_error.unwrap().options).toEqual(PROVIDER_ERRORS);
    expect(fields.state.options).toEqual(PROVIDER_STATES);
    expect(fields.deployment_state.unwrap().options).toEqual(PROVIDER_DEPLOYMENTS);
    expect(fields.deployment_environment.unwrap().options).toEqual(PROVIDER_ENVIRONMENTS);
    expect(activitySchema.shape.items.element.shape.action.options).toEqual(EVENT_ACTIONS);
    expect(historySchema.shape.items.element.shape.error.unwrap().options).toEqual(PROVIDER_ERRORS);
  });

  it('allows a single managed scope in browser navigation and discards all other values', () => {
    const suffix = 'e'.repeat(16);
    for (const provider of PROVIDER_NAMES) {
      const source = 'provider-' + provider + '-' + suffix;
      expect(providerSourceFromHistory(JSON.stringify({ providerSource: source }))).toBe(
        provider === 'dependabot' ? '' : source
      );
      expect(
        providerSourceFromHistory(JSON.stringify({ providerSource: source, query: 'text' }))
      ).toBe('');
    }
    for (const text of ['', '{}', 'null', 'not JSON', '42', '[]'])
      expect(providerSourceFromHistory(text)).toBe('');
    for (const bad of [
      'provider-github',
      'provider-other-' + suffix,
      'provider-github-' + suffix + '0',
      'provider-github-' + suffix.toUpperCase(),
      'provider-github-' + suffix + '?a',
      'application',
      5,
      null,
      {},
    ]) {
      expect(providerSourceFromHistory(JSON.stringify({ providerSource: bad }))).toBe('');
    }
  });
});
