import { afterEach, describe, expect, it, vi } from 'vitest';
import { importOpenApiSurface } from './surface.js';

const BUDGET = {
  maxSurfaces: 5000,
  maxInputs: 100,
  maxTags: 38,
  maxSchemes: 40,
  maxLocationLength: 2000,
  maxDescriptionLength: 4000,
};

function openApi(servers: unknown[]) {
  return { openapi: '3.0.0', servers, paths: { '/invoices': { get: {} } } };
}

afterEach(() => vi.restoreAllMocks());

describe('bounded OpenAPI server resolution', () => {
  it('refuses a repeated-placeholder large default before any replacement allocation', () => {
    const replace = vi.spyOn(String.prototype, 'replaceAll').mockImplementation(() => {
      throw new Error('Oversized expansion must not be attempted.');
    });
    const result = importOpenApiSurface(
      openApi([
        {
          url: `https://example.test/${'{x}'.repeat(500)}`,
          variables: { x: { default: 'v'.repeat(512 * 1024) } },
        },
      ]),
      [],
      BUDGET
    );
    expect(replace).not.toHaveBeenCalled();
    expect(result.surfaces).toEqual([]);
    expect(result.stats.truncated).toBe(true);
    expect(result.refusals.some((refusal) => refusal.reason.includes('variable default'))).toBe(
      true
    );
    expect(JSON.stringify(result).length).toBeLessThan(2000);
  });

  it('checks projected expansion before replacing even individually bounded defaults', () => {
    const replace = vi.spyOn(String.prototype, 'replaceAll').mockImplementation(() => {
      throw new Error('Projected oversized expansion must not be attempted.');
    });
    const result = importOpenApiSurface(
      openApi([
        { url: 'https://example.test/{x}/{x}', variables: { x: { default: 'v'.repeat(1500) } } },
      ]),
      [],
      BUDGET
    );
    expect(replace).not.toHaveBeenCalled();
    expect(result.surfaces).toEqual([]);
    expect(result.stats.truncated).toBe(true);
    expect(
      result.refusals.some((refusal) => refusal.reason.includes('Expanded server variables'))
    ).toBe(true);
  });

  it('refuses oversized raw URLs before reading variable metadata', () => {
    const server = {
      url: `https://example.test/${'folder/'.repeat(400)}`,
      get variables() {
        throw new Error('Variable metadata must not be inspected.');
      },
    };
    const result = importOpenApiSurface(openApi([server]), [], BUDGET);
    expect(result.surfaces).toEqual([]);
    expect(result.stats.truncated).toBe(true);
    expect(result.refusals.some((refusal) => refusal.reason.includes('declared server'))).toBe(
      true
    );
  });

  it('does not store credential fragments from oversized server declarations', () => {
    const result = importOpenApiSurface(
      openApi([{ url: `https://user:${'synthetic-value'.repeat(300)}@example.test` }]),
      [],
      BUDGET
    );
    expect(result.surfaces).toEqual([]);
    expect(result.stats.truncated).toBe(true);
    expect(JSON.stringify(result)).not.toContain('synthetic-value');
    expect(JSON.stringify(result)).not.toContain('user:');
  });

  it('bounds variable-key lengths before looking up a default', () => {
    const variables = Object.defineProperty({}, 'k'.repeat(3000), {
      enumerable: true,
      get() {
        throw new Error('Oversized key must not be dereferenced.');
      },
    });
    const result = importOpenApiSurface(
      openApi([{ url: 'https://example.test', variables }]),
      [],
      BUDGET
    );
    expect(result.surfaces).toEqual([]);
    expect(result.stats.truncated).toBe(true);
    expect(
      result.refusals.some((refusal) => refusal.reason.includes('server variable exceeds'))
    ).toBe(true);
  });

  it('stops variable traversal at the budget without copying or reading later values', () => {
    const variables = Object.defineProperty({ first: { default: 'v' } }, 'second', {
      enumerable: true,
      get() {
        throw new Error('Variable budget must stop before this getter.');
      },
    });
    const result = importOpenApiSurface(
      openApi([{ url: 'https://example.test/{first}', variables }]),
      [],
      { ...BUDGET, maxInputs: 1 }
    );
    expect(result.surfaces).toEqual([]);
    expect(result.stats.truncated).toBe(true);
    expect(result.refusals.some((refusal) => refusal.reason.includes('variable budget'))).toBe(
      true
    );
  });

  it('bounds the raw server array before reading additional server records', () => {
    const servers: unknown[] = [
      { url: 'https://one.example.test' },
      { url: 'https://two.example.test' },
    ];
    Object.defineProperty(servers, 2, {
      get() {
        throw new Error('Server budget must stop before this getter.');
      },
    });
    const result = importOpenApiSurface(openApi(servers), [], { ...BUDGET, maxSurfaces: 2 });
    expect(result.surfaces).toHaveLength(2);
    expect(result.stats.truncated).toBe(true);
  });

  it('refuses an oversized Swagger schemes array without copying or inspecting it', () => {
    const schemes = new Array<unknown>(3);
    Object.defineProperty(schemes, 0, {
      get() {
        throw new Error('Oversized schemes must be refused before traversal.');
      },
    });
    const result = importOpenApiSurface(
      { swagger: '2.0', host: 'example.test', schemes, paths: { '/invoices': { get: {} } } },
      [],
      { ...BUDGET, maxSchemes: 2 }
    );
    expect(result.surfaces).toEqual([]);
    expect(result.stats.truncated).toBe(true);
    expect(result.refusals.some((refusal) => refusal.reason.includes('scheme budget'))).toBe(true);
  });

  it('checks Swagger host, scheme and combined URL length before construction', () => {
    for (const field of [
      { host: 'v'.repeat(3000) },
      { host: 'example.test', schemes: ['v'.repeat(3000)] },
      { host: 'example.test', basePath: `/${'folder/'.repeat(284)}` },
    ]) {
      const result = importOpenApiSurface(
        { swagger: '2.0', ...field, paths: { '/invoices': { get: {} } } },
        [],
        BUDGET
      );
      expect(result.surfaces).toEqual([]);
      expect(result.stats.truncated).toBe(true);
      expect(result.refusals.some((refusal) => refusal.reason.includes('location budget'))).toBe(
        true
      );
    }
  });

  it('treats bounded variable defaults as literal text rather than replacement directives', () => {
    const result = importOpenApiSurface(
      openApi([{ url: 'https://example.test/{x}', variables: { x: { default: '$&' } } }]),
      [],
      BUDGET
    );
    expect(result.surfaces[0]?.path).toBe('/$&/invoices');
    expect(result.stats.truncated).toBe(false);
  });

  it('never substitutes a relative target after all declared servers were budget-refused', () => {
    const result = importOpenApiSurface(
      openApi([
        { url: 'https://example.test/{x}', variables: { x: { default: 'v'.repeat(3000) } } },
      ]),
      [],
      BUDGET
    );
    expect(result.surfaces).toEqual([]);
    expect(result.stats.refused).toBeGreaterThan(0);
    expect(
      result.refusals.some((refusal) => refusal.reason.includes('All declared OpenAPI servers'))
    ).toBe(true);
  });

  it('preserves generic dogfood variable behavior without explicit resolver budgets', () => {
    const large = importOpenApiSurface(
      openApi([
        { url: 'https://example.test/{x}', variables: { x: { default: 'folder/'.repeat(400) } } },
      ]),
      []
    );
    expect(large.surfaces[0]?.path?.length).toBeGreaterThan(2000);
    expect(large.stats.truncated).toBe(false);
    const legacyReplacement = importOpenApiSurface(
      openApi([{ url: 'https://example.test/{x}', variables: { x: { default: '$&' } } }]),
      []
    );
    expect(legacyReplacement.surfaces[0]?.path).toBe('/%7Bx%7D/invoices');
    expect(legacyReplacement.stats.truncated).toBe(false);
  });
});
