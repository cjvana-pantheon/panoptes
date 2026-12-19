// Desktop release & update-feed integrity monitor tests against real Postgres as the
// least-privilege `panoptes_scanner` role (verifying column-scoped updates, append-only checks,
// all 5 invariants, SSRF redirect pinning, graceful GitHub 401/429 not_run, and complete-ok auto-close).

import { createHash } from 'node:crypto';
import { type Job, jobFromRow } from '@panoptes/core';
import { type Sql, withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { JobContext } from '../loop.js';
import {
  DESKTOP_RULE_HASH_MISMATCH,
  DESKTOP_RULE_HYGIENE,
  DESKTOP_RULE_INVALID,
  DESKTOP_RULE_ROLLBACK,
  DESKTOP_RULE_SKEW,
  DESKTOP_RULE_UNRELEASED,
  DESKTOP_YAML_MAX_BYTES,
  desktopIntegrityCheck,
  isCloudflareChallenge,
  isValidSha512Base64,
} from './desktop-integrity.js';

const NOW = new Date('2026-12-19T08:00:00.000Z');
const PUBLIC_DNS = () => Promise.resolve([{ address: '93.184.216.34', family: 4 as const }]);

function sha512Of(seed: string): string {
  return createHash('sha512').update(seed).digest('base64');
}

function manifestYaml(opts: {
  version: string;
  fileUrl: string;
  sha512?: string;
  size?: number;
  releaseDate?: string;
}): string {
  const lines = [
    `version: ${opts.version}`,
    'files:',
    `  - url: ${opts.fileUrl}`,
    ...(opts.sha512 === undefined ? [] : [`    sha512: ${opts.sha512}`]),
    ...(opts.size === undefined ? [] : [`    size: ${opts.size}`]),
    ...(opts.releaseDate === undefined ? [] : [`releaseDate: '${opts.releaseDate}'`]),
  ];
  return lines.join('\n') + '\n';
}

function jobOf(payload: Record<string, unknown> = {}): Job {
  return jobFromRow({
    id: '00000000-0000-4000-8000-0000000000e1',
    kind: 'desktop.integrity',
    payload,
    state: 'claimed',
    priority: -20,
    run_after: NOW,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: null,
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: 'desktop.integrity:all',
    created_at: NOW,
    finished_at: null,
  });
}

function ctxFor(db: JobContext['db'], signal = new AbortController().signal): JobContext {
  return {
    db,
    heartbeat: () => Promise.resolve(),
    signal,
  };
}

async function withSeededScannerDb(fn: (scanner: Sql, owner: Sql) => Promise<void>): Promise<void> {
  return withScannerTestDb(async (scanner, owner) => {
    await owner`
      insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
      values
        (
          'acme-console',
          'acme/app',
          'acme-console-v',
          'https://downloads.example.com/acme-console/latest',
          array['latest-arm64-mac.yml', 'latest-x64-mac.yml', 'latest-x64.yml']
        ),
        (
          'acme-studio',
          'acme/app',
          'acme-studio-v',
          'https://downloads.example.com/acme-studio/latest',
          array['latest-mac.yml', 'latest.yml']
        )
      on conflict (app_key) do nothing`;
    await fn(scanner, owner);
  });
}

describe('desktop.integrity monitor', () => {
  it('stays opt-in when disabled and validates base64 sha512 digests', async () => {
    expect(isValidSha512Base64(sha512Of('hello'))).toBe(true);
    expect(isValidSha512Base64('not-a-sha512')).toBe(false);
    expect(isValidSha512Base64('')).toBe(false);

    const handler = desktopIntegrityCheck({ enabled: false });
    const result = await handler(jobOf(), ctxFor(null as unknown as JobContext['db']));
    expect(result).toMatchObject({ not_run: 1 });
  });

  it('passes all 5 invariants as panoptes_scanner, records checks, updates summary columns, and auto-closes prior findings only on complete ok', () =>
    withSeededScannerDb(async (scanner, owner) => {
      const macArmHash = sha512Of('arm64-binary');
      const macX64Hash = sha512Of('x64-mac-binary');
      const winX64Hash = sha512Of('x64-win-binary');
      const releaseDate = '2026-12-19T06:00:00.000Z';

      const manifests: Record<string, { yaml: string; file: string; size: number }> = {
        'latest-arm64-mac.yml': {
          file: 'Acme-Console-1.5.0-arm64.zip',
          size: 50_000_001,
          yaml: manifestYaml({
            version: '1.5.0',
            fileUrl: 'Acme-Console-1.5.0-arm64.zip',
            sha512: macArmHash,
            size: 50_000_001,
            releaseDate,
          }),
        },
        'latest-x64-mac.yml': {
          file: 'Acme-Console-1.5.0-x64.zip',
          size: 52_000_002,
          yaml: manifestYaml({
            version: '1.5.0',
            fileUrl: 'Acme-Console-1.5.0-x64.zip',
            sha512: macX64Hash,
            size: 52_000_002,
            releaseDate,
          }),
        },
        'latest-x64.yml': {
          file: 'Acme-Console-Setup-1.5.0.exe',
          size: 48_000_003,
          yaml: manifestYaml({
            version: '1.5.0',
            fileUrl: 'Acme-Console-Setup-1.5.0.exe',
            sha512: winX64Hash,
            size: 48_000_003,
            releaseDate,
          }),
        },
      };

      const stubFetch = (url: string, init: RequestInit): Promise<Response> => {
        const parsed = new URL(url);
        if (parsed.hostname === 'downloads.example.com') {
          const base = parsed.pathname.split('/').at(-1) ?? '';
          if (init.method === 'HEAD') {
            const match = Object.values(manifests).find((m) => m.file === base);
            if (match) {
              return Promise.resolve(
                new Response(null, {
                  status: 200,
                  headers: { 'content-length': String(match.size) },
                })
              );
            }
            return Promise.resolve(new Response(null, { status: 404 }));
          }
          const manifest = manifests[base];
          if (manifest) return Promise.resolve(new Response(manifest.yaml, { status: 200 }));
          return Promise.resolve(new Response('not found', { status: 404 }));
        }
        if (
          parsed.hostname === 'api.github.com' &&
          parsed.pathname === '/repos/acme/app/releases/tags/acme-console-v1.5.0'
        ) {
          return Promise.resolve(
            Response.json({
              tag_name: 'acme-console-v1.5.0',
              draft: false,
              assets: Object.entries(manifests).flatMap(([name, m], idx) => [
                {
                  name,
                  size: Buffer.byteLength(m.yaml),
                  url: `https://api.github.com/repos/acme/app/releases/assets/${idx + 1}`,
                },
                {
                  name: m.file,
                  size: m.size,
                },
              ]),
            })
          );
        }
        if (parsed.hostname === 'api.github.com' && parsed.pathname.includes('/releases/assets/')) {
          const id = Number(parsed.pathname.split('/').at(-1));
          const entries = Object.values(manifests);
          const item = entries[id - 1];
          if (item) {
            return Promise.resolve(
              new Response(null, {
                status: 302,
                headers: {
                  location: `https://objects.githubusercontent.com/asset/${id}`,
                },
              })
            );
          }
        }
        if (parsed.hostname === 'objects.githubusercontent.com') {
          // Verify Authorization header was stripped across origin redirect by fetchWithSafeRedirects.
          const headers = new Headers(init.headers);
          expect(headers.get('authorization')).toBeNull();
          const id = Number(parsed.pathname.split('/').at(-1));
          const item = Object.values(manifests)[id - 1];
          if (item) return Promise.resolve(new Response(item.yaml, { status: 200 }));
        }
        return Promise.resolve(new Response('unexpected', { status: 404 }));
      };

      const handler = desktopIntegrityCheck({
        enabled: true,
        fetch: stubFetch,
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('test-gh-token'),
        now: () => NOW,
      });

      const result = await handler(jobOf({ app_key: 'acme-console' }), ctxFor(scanner));
      expect(result).toEqual({
        feeds_checked: 1,
        feeds_ok: 1,
        feeds_drifted: 0,
        feeds_not_run: 0,
        feeds_error: 0,
        findings_created: 0,
        findings_closed: 0,
      });

      const [feed] = await owner<
        { last_status: string; last_version: string; last_checked_at: Date }[]
      >`select last_status, last_version, last_checked_at from desktop_release_feeds where app_key = 'acme-console'`;
      expect(feed).toMatchObject({
        last_status: 'ok',
        last_version: '1.5.0',
        last_checked_at: NOW,
      });
      const checks = await owner<
        { status: string; live_version: string; github_release_tag: string }[]
      >`
        select status, live_version, github_release_tag from desktop_release_checks`;
      expect(checks).toEqual([
        {
          status: 'ok',
          live_version: '1.5.0',
          github_release_tag: 'acme-console-v1.5.0',
        },
      ]);

      // Now simulate a CRITICAL rollback (1.4.0 < 1.5.0) and verify last_version stays monotonic at 1.5.0!
      const rollbackYaml = manifestYaml({
        version: '1.4.0',
        fileUrl: 'Acme-Console-1.4.0.zip',
        sha512: sha512Of('old'),
        size: 1000,
        releaseDate,
      });
      const rollbackFetch = (url: string, init: RequestInit): Promise<Response> => {
        const parsed = new URL(url);
        if (parsed.hostname === 'downloads.example.com') {
          if (init.method === 'HEAD') {
            return Promise.resolve(
              new Response(null, { status: 200, headers: { 'content-length': '1000' } })
            );
          }
          return Promise.resolve(new Response(rollbackYaml, { status: 200 }));
        }
        // GitHub returns 401 -> graceful not_run on GitHub, while rollback finding STILL fires!
        return Promise.resolve(
          new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401 })
        );
      };
      const rollbackHandler = desktopIntegrityCheck({
        enabled: true,
        fetch: rollbackFetch,
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 60_000),
      });
      const rollbackResult = await rollbackHandler(
        jobOf({ app_key: 'acme-console' }),
        ctxFor(scanner)
      );
      expect(rollbackResult).toMatchObject({
        feeds_drifted: 1,
        findings_created: 1,
        findings_closed: 0,
      });
      const openFindings = await owner<{ rule_id: string; severity: string; status: string }[]>`
        select rule_id, severity, status from findings where rule_id like 'supply:desktop_feed_%'`;
      expect(openFindings).toEqual([
        { rule_id: DESKTOP_RULE_ROLLBACK, severity: 'critical', status: 'open' },
      ]);
      // Monotonic last_version stayed at 1.5.0 so rollback is never forgotten.
      const [afterRollback] = await owner<{ last_version: string; last_status: string }[]>`
        select last_version, last_status from desktop_release_feeds where app_key = 'acme-console'`;
      expect(afterRollback).toEqual({ last_version: '1.5.0', last_status: 'drifted' });

      // When R2 recovers to 1.5.0 BUT GitHub returns 429 rate_limited -> status is not_run, finding MUST NOT auto-close!
      const rateLimitedFetch = (url: string, init: RequestInit): Promise<Response> => {
        const parsed = new URL(url);
        if (parsed.hostname === 'api.github.com') {
          return Promise.resolve(new Response('rate limited', { status: 429 }));
        }
        return stubFetch(url, init);
      };
      const partialRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: rateLimitedFetch,
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 120_000),
      })(jobOf({ app_key: 'acme-console' }), ctxFor(scanner));
      expect(partialRes).toMatchObject({
        feeds_not_run: 1,
        findings_closed: 0,
      });
      expect(
        await owner`select status from findings where rule_id = ${DESKTOP_RULE_ROLLBACK}`
      ).toEqual([{ status: 'open' }]);

      // Once complete check returns `ok`, the rollback finding auto-closes!
      const recovered = await desktopIntegrityCheck({
        enabled: true,
        fetch: stubFetch,
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('test-gh-token'),
        now: () => new Date(NOW.getTime() + 180_000),
      })(jobOf({ app_key: 'acme-console' }), ctxFor(scanner));
      expect(recovered).toMatchObject({
        feeds_ok: 1,
        findings_closed: 1,
      });
      expect(
        await owner`select status from findings where rule_id = ${DESKTOP_RULE_ROLLBACK}`
      ).toEqual([{ status: 'fixed' }]);
    }));

  it('detects hash mismatch, unreleased version, R2 HEAD Content-Length mismatch, skew past grace window, off-origin redirect, path traversal, and hygiene violations', () =>
    withSeededScannerDb(async (scanner, owner) => {
      await owner`
        update desktop_release_feeds set tag_prefix = 'acme-studio-v' where app_key = 'acme-studio'`;
      const releaseDateOld = '2026-12-19T01:00:00.000Z'; // > 2h before NOW -> skew triggers immediately
      const realHash = sha512Of('real-acme-studio');
      const tamperedHash = sha512Of('tampered-acme-studio');

      // Test 1: Hash mismatch against GitHub Release + R2 HEAD Content-Length mismatch + cross-platform skew.
      const macYaml = manifestYaml({
        version: '2.1.0',
        fileUrl: 'AcmeStudio-2.1.0.dmg',
        sha512: tamperedHash,
        size: 30_000,
        releaseDate: releaseDateOld,
      });
      const winYaml = manifestYaml({
        version: '2.0.9',
        fileUrl: 'AcmeStudio-2.0.9.exe',
        sha512: realHash,
        size: 25_000,
        releaseDate: releaseDateOld,
      });
      const ghMacYaml = manifestYaml({
        version: '2.1.0',
        fileUrl: 'AcmeStudio-2.1.0.dmg',
        sha512: realHash,
        size: 30_000,
        releaseDate: releaseDateOld,
      });

      const mismatchFetch = (url: string, init: RequestInit): Promise<Response> => {
        const parsed = new URL(url);
        if (parsed.hostname === 'downloads.example.com') {
          if (init.method === 'HEAD') {
            // Content-Length mismatch on mac artifact (returns 30_999 instead of 30_000).
            const len = parsed.pathname.endsWith('.dmg') ? '30999' : '25000';
            return Promise.resolve(
              new Response(null, { status: 200, headers: { 'content-length': len } })
            );
          }
          if (parsed.pathname.endsWith('latest-mac.yml')) {
            return Promise.resolve(new Response(macYaml, { status: 200 }));
          }
          return Promise.resolve(new Response(winYaml, { status: 200 }));
        }
        if (parsed.pathname.endsWith('/tags/acme-studio-v2.1.0')) {
          return Promise.resolve(
            Response.json({
              tag_name: 'acme-studio-v2.1.0',
              draft: false,
              assets: [
                {
                  name: 'latest-mac.yml',
                  size: Buffer.byteLength(ghMacYaml),
                  url: 'https://api.github.com/repos/acme/app/releases/assets/99',
                },
              ],
            })
          );
        }
        if (parsed.pathname.endsWith('/releases/assets/99')) {
          return Promise.resolve(new Response(ghMacYaml, { status: 200 }));
        }
        if (parsed.pathname.endsWith('/tags/acme-studio-v2.0.9')) {
          // 404 with token -> unreleased version!
          return Promise.resolve(new Response('not found', { status: 404 }));
        }
        return Promise.resolve(new Response('unexpected', { status: 404 }));
      };

      const res = await desktopIntegrityCheck({
        enabled: true,
        fetch: mismatchFetch,
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('test-gh-token'),
        now: () => NOW,
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(res).toMatchObject({ feeds_drifted: 1 });

      const rules = (
        await owner<{ rule_id: string; severity: string }[]>`
          select rule_id, severity from findings where rule_id like 'supply:desktop_feed_%' order by rule_id`
      ).map((r) => `${r.rule_id}:${r.severity}`);
      expect(rules).toEqual([
        `${DESKTOP_RULE_HASH_MISMATCH}:critical`,
        `${DESKTOP_RULE_SKEW}:medium`,
        `${DESKTOP_RULE_UNRELEASED}:high`,
      ]);

      // Test 2: Off-origin redirect + path traversal + missing sha512 + oversized YAML (>256 KiB).
      const traversalYaml = manifestYaml({
        version: '3.0.0',
        fileUrl: '../../evil.exe',
        size: 1234,
        releaseDate: '2099-01-01T00:00:00.000Z', // future date + missing sha512
      });
      const hostileFetch = (url: string): Promise<Response> => {
        const parsed = new URL(url);
        if (parsed.pathname.endsWith('latest-arm64-mac.yml')) {
          // Off-origin redirect attempt!
          return Promise.resolve(
            new Response(null, {
              status: 302,
              headers: { location: 'https://evil.example.com/latest.yml' },
            })
          );
        }
        if (parsed.pathname.endsWith('latest-x64-mac.yml')) {
          // Oversized body > 256 KiB
          return Promise.resolve(
            new Response('a'.repeat(DESKTOP_YAML_MAX_BYTES + 10), { status: 200 })
          );
        }
        if (parsed.pathname.endsWith('latest-x64.yml')) {
          return Promise.resolve(new Response(traversalYaml, { status: 200 }));
        }
        return Promise.resolve(new Response('rate limited', { status: 429 }));
      };
      const hostileRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: hostileFetch,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      })(jobOf({ app_key: 'acme-console' }), ctxFor(scanner));
      expect(hostileRes).toMatchObject({ feeds_drifted: 1 });

      const consoleRules = (
        await owner<{ rule_id: string; severity: string }[]>`
          select rule_id, severity from findings
          where rule_id like 'supply:desktop_feed_%' and location ->> 'app_key' = 'acme-console'
          order by rule_id`
      ).map((r) => `${r.rule_id}:${r.severity}`);
      expect(consoleRules).toEqual([
        `${DESKTOP_RULE_HYGIENE}:high`,
        `${DESKTOP_RULE_INVALID}:critical`,
      ]);
    }));

  it('respects the cross-platform skew grace window when a release is still rolling out', () =>
    withSeededScannerDb(async (scanner, owner) => {
      const recentDate = new Date(NOW.getTime() - 15 * 60_000).toISOString(); // 15 min ago (< 2h grace)
      const h1 = sha512Of('v2.2.0');
      const h2 = sha512Of('v2.1.0');
      const m1 = manifestYaml({
        version: '2.2.0',
        fileUrl: 'AcmeStudio-2.2.0.dmg',
        sha512: h1,
        size: 1000,
        releaseDate: recentDate,
      });
      const m2 = manifestYaml({
        version: '2.1.0',
        fileUrl: 'AcmeStudio-2.1.0.exe',
        sha512: h2,
        size: 1000,
        releaseDate: recentDate,
      });
      const stubFetch = (url: string, init: RequestInit): Promise<Response> => {
        const parsed = new URL(url);
        if (parsed.hostname === 'downloads.example.com') {
          if (init.method === 'HEAD') {
            return Promise.resolve(
              new Response(null, { status: 200, headers: { 'content-length': '1000' } })
            );
          }
          return Promise.resolve(
            new Response(parsed.pathname.endsWith('latest-mac.yml') ? m1 : m2, { status: 200 })
          );
        }
        return Promise.resolve(new Response('rate limited', { status: 429 }));
      };

      const res = await desktopIntegrityCheck({
        enabled: true,
        fetch: stubFetch,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(res).toMatchObject({ feeds_drifted: 0, feeds_not_run: 1, findings_created: 0 });
      expect(await owner`select 1 from findings where rule_id = ${DESKTOP_RULE_SKEW}`).toHaveLength(
        0
      );
    }));

  it('blocks private IP SSRF, flags http:// artifact URLs, and honors ctx.signal aborts', () =>
    withSeededScannerDb(async (scanner, owner) => {
      let fetchCalls = 0;
      const neverFetch = () => {
        fetchCalls += 1;
        return Promise.resolve(new Response('should never be reached', { status: 200 }));
      };
      const privateRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: neverFetch,
        resolve: () => Promise.resolve([{ address: '127.0.0.1', family: 4 as const }]),
        now: () => NOW,
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(privateRes).toMatchObject({ feeds_drifted: 1, findings_created: 1 });
      expect(fetchCalls).toBe(0);
      expect(
        await owner<{ rule_id: string; severity: string }[]>`
          select rule_id, severity from findings
          where rule_id = ${DESKTOP_RULE_INVALID} and location ->> 'app_key' = 'acme-studio'`
      ).toEqual([{ rule_id: DESKTOP_RULE_INVALID, severity: 'critical' }]);

      // Transient DNS failure degrades to error without filing a finding.
      const dnsFailRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: neverFetch,
        resolve: () => Promise.reject(new Error('EAI_AGAIN')),
        now: () => NOW,
      })(jobOf({ app_key: 'acme-console' }), ctxFor(scanner));
      expect(dnsFailRes).toMatchObject({ feeds_error: 1, findings_created: 0 });

      // Non-HTTPS artifact URL triggers hygiene finding.
      const httpYaml = manifestYaml({
        version: '2.5.0',
        fileUrl: 'http://downloads.example.com/acme-studio/latest/AcmeStudio-2.5.0.dmg',
        sha512: sha512Of('http-artifact'),
        size: 500,
        releaseDate: NOW.toISOString(),
      });
      await desktopIntegrityCheck({
        enabled: true,
        fetch: (url) => {
          if (new URL(url).hostname === 'downloads.example.com') {
            return Promise.resolve(new Response(httpYaml, { status: 200 }));
          }
          return Promise.resolve(new Response('rate limited', { status: 429 }));
        },
        resolve: PUBLIC_DNS,
        now: () => NOW,
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(
        await owner`select rule_id from findings where rule_id = ${DESKTOP_RULE_HYGIENE} and location ->> 'app_key' = 'acme-studio'`
      ).toHaveLength(1);

      // Pre-aborted signal throws cleanly instead of recording a fake check.
      const controller = new AbortController();
      controller.abort();
      await expect(
        desktopIntegrityCheck({
          enabled: true,
          fetch: neverFetch,
          resolve: PUBLIC_DNS,
          now: () => NOW,
        })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner, controller.signal))
      ).rejects.toThrow(/stopped/);
    }));

  it('prevents staggered-rollout rollback false positives, tamper lockouts, non-canonical semver, SSRF policy evasion, unauth 404 false positives, transient HEAD 5xx diffs, and incomplete GitHub manifest verification', () =>
    withSeededScannerDb(async (scanner, owner) => {
      await owner`
        update desktop_release_feeds set tag_prefix = 'acme-studio-v', last_version = '1.9.0'
        where app_key = 'acme-studio'`;
      const recentDate = new Date(NOW.getTime() - 10 * 60_000).toISOString();
      const h19 = sha512Of('st-1.9.0');
      const h110 = sha512Of('st-1.10.0');
      const m110 = manifestYaml({
        version: '1.10.0+build.1',
        fileUrl: 'AcmeStudio-1.10.0.dmg',
        sha512: h110,
        size: 1000,
        releaseDate: recentDate,
      });
      const m19 = manifestYaml({
        version: '1.9.0',
        fileUrl: 'AcmeStudio-1.9.0.exe',
        sha512: h19,
        size: 1000,
        releaseDate: recentDate,
      });
      const ghReleaseFor = (ver: string, file: string, name: string, yaml: string) =>
        Response.json({
          tag_name: `acme-studio-v${ver}`,
          draft: false,
          assets: [
            {
              name,
              size: Buffer.byteLength(yaml),
              url: `https://api.github.com/repos/acme/app/releases/assets/${ver}`,
            },
            { name: file, size: 1000 },
          ],
        });

      // 1) Staggered rollout within grace window: Mac on 1.10.0, Win on 1.9.0.
      // last_version MUST remain 1.9.0 so a subsequent check 20m later does NOT fire rollback!
      const staggeredFetch = (url: string, init: RequestInit): Promise<Response> => {
        const parsed = new URL(url);
        if (parsed.hostname === 'downloads.example.com') {
          if (init.method === 'HEAD') {
            return Promise.resolve(
              new Response(null, { status: 200, headers: { 'content-length': '1000' } })
            );
          }
          return Promise.resolve(
            new Response(parsed.pathname.endsWith('latest-mac.yml') ? m110 : m19, { status: 200 })
          );
        }
        if (parsed.pathname.endsWith('/tags/acme-studio-v1.10.0')) {
          return Promise.resolve(
            ghReleaseFor('1.10.0', 'AcmeStudio-1.10.0.dmg', 'latest-mac.yml', m110)
          );
        }
        if (parsed.pathname.endsWith('/tags/acme-studio-v1.9.0')) {
          return Promise.resolve(ghReleaseFor('1.9.0', 'AcmeStudio-1.9.0.exe', 'latest.yml', m19));
        }
        if (parsed.pathname.endsWith('/assets/1.10.0')) {
          return Promise.resolve(new Response(m110, { status: 200 }));
        }
        if (parsed.pathname.endsWith('/assets/1.9.0')) {
          return Promise.resolve(new Response(m19, { status: 200 }));
        }
        return Promise.resolve(new Response('not found', { status: 404 }));
      };

      const check1 = await desktopIntegrityCheck({
        enabled: true,
        fetch: staggeredFetch,
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('tok'),
        now: () => NOW,
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(check1).toMatchObject({ feeds_ok: 1, feeds_drifted: 0, findings_created: 0 });
      const [afterStagger1] = await owner<{ last_version: string }[]>`
        select last_version from desktop_release_feeds where app_key = 'acme-studio'`;
      expect(afterStagger1?.last_version).toBe('1.9.0');

      const check2 = await desktopIntegrityCheck({
        enabled: true,
        fetch: staggeredFetch,
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('tok'),
        now: () => new Date(NOW.getTime() + 20 * 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(check2).toMatchObject({ feeds_ok: 1, feeds_drifted: 0, findings_created: 0 });

      // 2) Tampered/unreleased 99.0.0 must NOT advance last_version (preventing recovery lockout).
      const tamperedYaml = manifestYaml({
        version: '99.0.0',
        fileUrl: 'AcmeStudio-99.0.0.dmg',
        sha512: h110,
        size: 1000,
        releaseDate: recentDate,
      });
      await desktopIntegrityCheck({
        enabled: true,
        fetch: (url, init) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'downloads.example.com') {
            if (init.method === 'HEAD') {
              return Promise.resolve(
                new Response(null, { status: 200, headers: { 'content-length': '1000' } })
              );
            }
            return Promise.resolve(new Response(tamperedYaml, { status: 200 }));
          }
          return Promise.resolve(new Response('not found', { status: 404 }));
        },
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('tok'),
        now: () => new Date(NOW.getTime() + 25 * 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      const [afterTamper] = await owner<{ last_version: string }[]>`
        select last_version from desktop_release_feeds where app_key = 'acme-studio'`;
      expect(afterTamper?.last_version).toBe('1.9.0');

      // 3) Build metadata normalization (`1.10.0+a` vs `1.10.0+b` -> canonical `1.10.0`, no skew)
      //    and GitHub 404 WITHOUT token -> not_run (not false DESKTOP_RULE_UNRELEASED!).
      const m110a = manifestYaml({
        version: '1.10.0+a',
        fileUrl: 'AcmeStudio-1.10.0.dmg',
        sha512: h110,
        size: 1000,
        releaseDate: recentDate,
      });
      const m110b = manifestYaml({
        version: '1.10.0+b',
        fileUrl: 'AcmeStudio-1.10.0.exe',
        sha512: h110,
        size: 1000,
        releaseDate: recentDate,
      });
      const unauth404Res = await desktopIntegrityCheck({
        enabled: true,
        fetch: (url, init) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'downloads.example.com') {
            if (init.method === 'HEAD') {
              return Promise.resolve(
                new Response(null, { status: 200, headers: { 'content-length': '1000' } })
              );
            }
            return Promise.resolve(
              new Response(parsed.pathname.endsWith('latest-mac.yml') ? m110a : m110b, {
                status: 200,
              })
            );
          }
          return Promise.resolve(new Response('not found', { status: 404 }));
        },
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 30 * 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(unauth404Res).toMatchObject({ feeds_not_run: 1, feeds_drifted: 0 });

      // 4) Non-canonical `v1.10.0`, embedded credentials, off-prefix full same-origin URL, and
      //    HTTP-downgrade redirect on manifest/HEAD all raise DESKTOP_RULE_INVALID; transient HEAD 503 -> not_run.
      const badManifestYaml = [
        'version: v1.10.0',
        'files:',
        '  - url: AcmeStudio-1.10.0.dmg',
        `    sha512: ${h110}`,
        '    size: 1000',
        `releaseDate: '${recentDate}'`,
      ].join('\n');
      const badUrlYaml = [
        'version: 1.10.0',
        'files:',
        '  - url: https://u:p@downloads.example.com/acme-studio/latest/a.dmg',
        `    sha512: ${h110}`,
        '    size: 1000',
        '  - url: https://downloads.example.com/other-app/latest/b.dmg',
        `    sha512: ${h110}`,
        '    size: 1000',
        `releaseDate: '${recentDate}'`,
      ].join('\n');
      const policyRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: (url) => {
          const parsed = new URL(url);
          if (parsed.pathname.endsWith('latest-mac.yml')) {
            return Promise.resolve(new Response(badManifestYaml, { status: 200 }));
          }
          if (parsed.pathname.endsWith('latest.yml')) {
            return Promise.resolve(new Response(badUrlYaml, { status: 200 }));
          }
          return Promise.resolve(new Response('rate limited', { status: 429 }));
        },
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 35 * 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(policyRes).toMatchObject({ feeds_drifted: 1 });
      const [latestCheck] = await owner<{ diffs: { rule: string; message: string }[] }[]>`
        select diffs from desktop_release_checks order by checked_at desc limit 1`;
      const messages = (latestCheck?.diffs ?? []).map((d) => d.message).join('\n');
      expect(messages).toContain('canonical semver');
      expect(messages).toContain('embedded credentials');
      expect(messages).toContain('outside the feed prefix');

      // 5) HTTP downgrade redirect on R2 HEAD fires critical DESKTOP_RULE_INVALID;
      //    transient 503 on R2 HEAD marks not_run (not critical hash mismatch);
      //    GitHub manifest missing sha512 marks not_run (not ok).
      const cleanYaml = manifestYaml({
        version: '1.10.0',
        fileUrl: 'AcmeStudio-1.10.0.dmg',
        sha512: h110,
        size: 1000,
        releaseDate: recentDate,
      });
      const ghMissingShaYaml = manifestYaml({
        version: '1.10.0',
        fileUrl: 'AcmeStudio-1.10.0.dmg',
        size: 1000,
        releaseDate: recentDate,
      });
      const headDowngradeRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: (url, init) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'downloads.example.com') {
            if (init.method === 'HEAD') {
              return Promise.resolve(
                new Response(null, {
                  status: 302,
                  headers: { location: 'http://downloads.example.com/evil.dmg' },
                })
              );
            }
            return Promise.resolve(new Response(cleanYaml, { status: 200 }));
          }
          return Promise.resolve(new Response('rate limited', { status: 429 }));
        },
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 40 * 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(headDowngradeRes).toMatchObject({ feeds_drifted: 1 });

      const transientHeadAndMissingGhSha = await desktopIntegrityCheck({
        enabled: true,
        fetch: (url, init) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'downloads.example.com') {
            if (init.method === 'HEAD') {
              return Promise.resolve(new Response(null, { status: 503 }));
            }
            return Promise.resolve(new Response(cleanYaml, { status: 200 }));
          }
          if (parsed.pathname.endsWith('/tags/acme-studio-v1.10.0')) {
            return Promise.resolve(
              Response.json({
                tag_name: 'acme-studio-v1.10.0',
                draft: false,
                assets: [
                  {
                    name: 'latest-mac.yml',
                    size: Buffer.byteLength(ghMissingShaYaml),
                    url: 'https://api.github.com/repos/acme/app/releases/assets/55',
                  },
                  {
                    name: 'latest.yml',
                    size: Buffer.byteLength(ghMissingShaYaml),
                    url: 'https://api.github.com/repos/acme/app/releases/assets/55',
                  },
                ],
              })
            );
          }
          if (parsed.pathname.endsWith('/assets/55')) {
            return Promise.resolve(new Response(ghMissingShaYaml, { status: 200 }));
          }
          return Promise.resolve(new Response('not found', { status: 404 }));
        },
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('tok'),
        now: () => new Date(NOW.getTime() + 45 * 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(transientHeadAndMissingGhSha).toMatchObject({
        feeds_not_run: 1,
        feeds_drifted: 0,
        feeds_ok: 0,
      });

      // 6) Exceeding MAX_HEAD_CHECKS_PER_FEED (24) sets status = not_run (never ok), and
      //    Authorization is only sent to exact githubApiOrigin (not prefix-matching hosts).
      const buildManyFilesYaml = (prefix: string) =>
        [
          'version: 1.11.0',
          'files:',
          ...Array.from({ length: 15 }, (_, i) => [
            `  - url: ${prefix}-${i}.bin`,
            `    sha512: ${h110}`,
            '    size: 100',
          ]).flat(),
          `releaseDate: '${recentDate}'`,
        ].join('\n');
      const manyMac = buildManyFilesYaml('mac');
      const manyWin = buildManyFilesYaml('win');
      let sawAuthOnLookalikeOrigin = false;
      const capRes = await desktopIntegrityCheck({
        enabled: true,
        allowedGithubHosts: [
          'api.github.com',
          'api.github.com.evil.test',
          'objects.githubusercontent.com',
        ],
        fetch: (url, init) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'downloads.example.com') {
            if (init.method === 'HEAD') {
              return Promise.resolve(
                new Response(null, { status: 200, headers: { 'content-length': '100' } })
              );
            }
            return Promise.resolve(
              new Response(parsed.pathname.endsWith('latest-mac.yml') ? manyMac : manyWin, {
                status: 200,
              })
            );
          }
          if (
            parsed.hostname === 'api.github.com' &&
            parsed.pathname.endsWith('/tags/acme-studio-v1.11.0')
          ) {
            return Promise.resolve(
              Response.json({
                tag_name: 'acme-studio-v1.11.0',
                draft: false,
                assets: [
                  {
                    name: 'latest-mac.yml',
                    size: Buffer.byteLength(manyMac),
                    url: 'https://api.github.com.evil.test/asset/mac',
                  },
                  {
                    name: 'latest.yml',
                    size: Buffer.byteLength(manyWin),
                    url: 'https://api.github.com.evil.test/asset/win',
                  },
                ],
              })
            );
          }
          if (parsed.hostname === 'api.github.com.evil.test') {
            if (new Headers(init.headers).get('authorization') !== null) {
              sawAuthOnLookalikeOrigin = true;
            }
            return Promise.resolve(
              new Response(parsed.pathname.endsWith('/mac') ? manyMac : manyWin, { status: 200 })
            );
          }
          return Promise.resolve(new Response('not found', { status: 404 }));
        },
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('super-secret-token'),
        now: () => new Date(NOW.getTime() + 50 * 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(sawAuthOnLookalikeOrigin).toBe(false);
      expect(capRes).toMatchObject({ feeds_not_run: 1, feeds_ok: 0, feeds_drifted: 0 });
    }));

  it('records honest not_run on Cloudflare Managed Challenge (HTTP 403 cf-mitigated: challenge) for manifests and HEAD without false findings or closing open findings', () =>
    withSeededScannerDb(async (scanner, owner) => {
      // Unit assertions for isCloudflareChallenge across header and body markers.
      expect(isCloudflareChallenge(403, new Headers({ 'cf-mitigated': 'challenge' }), '')).toBe(
        true
      );
      expect(
        isCloudflareChallenge(
          403,
          new Headers({ server: 'cloudflare' }),
          '<html><title>Just a moment...</title></html>'
        )
      ).toBe(true);
      expect(
        isCloudflareChallenge(
          403,
          new Headers({ 'content-security-policy': "script-src 'self' challenges.cloudflare.com" }),
          ''
        )
      ).toBe(true);
      expect(
        isCloudflareChallenge(
          403,
          new Headers({ server: 'cloudflare' }),
          '<Error>AccessDenied</Error>'
        )
      ).toBe(false);

      // First establish a last_version and an open rollback finding to prove challenge neither
      // files new findings nor auto-closes existing open findings nor clobbers last_version.
      const releaseDate = '2026-12-19T06:00:00.000Z';
      const h1 = sha512Of('acme-studio-1.5.0');
      await owner`
        update desktop_release_feeds set last_version = '1.6.0'
        where app_key = 'acme-studio'`;
      const rollbackYaml = manifestYaml({
        version: '1.5.0',
        fileUrl: 'AcmeStudio-1.5.0.dmg',
        sha512: h1,
        size: 1000,
        releaseDate,
      });
      const seededRollback = await desktopIntegrityCheck({
        enabled: true,
        fetch: (url, init) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'downloads.example.com') {
            if (init.method === 'HEAD') {
              return Promise.resolve(
                new Response(null, { status: 200, headers: { 'content-length': '1000' } })
              );
            }
            return Promise.resolve(new Response(rollbackYaml, { status: 200 }));
          }
          return Promise.resolve(new Response('rate limited', { status: 429 }));
        },
        resolve: PUBLIC_DNS,
        now: () => NOW,
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(seededRollback).toMatchObject({ feeds_drifted: 1, findings_created: 1 });

      // 1) Cloudflare Managed Challenge (HTTP 403 + cf-mitigated: challenge) on manifest GETs ->
      //    honest status = not_run, zero findings created, existing rollback finding stays open!
      const cfChallengeRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: () =>
          Promise.resolve(
            new Response('<html><title>Just a moment...</title></html>', {
              status: 403,
              headers: {
                server: 'cloudflare',
                'cf-mitigated': 'challenge',
              },
            })
          ),
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 60_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(cfChallengeRes).toEqual({
        feeds_checked: 1,
        feeds_ok: 0,
        feeds_drifted: 0,
        feeds_not_run: 1,
        feeds_error: 0,
        findings_created: 0,
        findings_closed: 0,
      });

      const [feedAfterChallenge] = await owner<
        { last_status: string; last_version: string | null }[]
      >`
        select last_status, last_version from desktop_release_feeds
        where app_key = 'acme-studio'`;
      expect(feedAfterChallenge).toEqual({ last_status: 'not_run', last_version: '1.6.0' });

      const [checkAfterChallenge] = await owner<
        {
          status: string;
          observed: {
            manifests: Record<string, { status: string; reason?: string; http_status?: number }>;
          };
        }[]
      >`
        select status, observed from desktop_release_checks
        order by checked_at desc limit 1`;
      expect(checkAfterChallenge?.status).toBe('not_run');
      expect(checkAfterChallenge?.observed.manifests).toEqual({
        'latest-mac.yml': {
          status: 'not_run',
          reason: 'cloudflare_challenge',
          http_status: 403,
        },
        'latest.yml': {
          status: 'not_run',
          reason: 'cloudflare_challenge',
          http_status: 403,
        },
      });
      expect(
        await owner<{ status: string }[]>`
          select status from findings where rule_id = ${DESKTOP_RULE_ROLLBACK}`
      ).toEqual([{ status: 'open' }]);

      // 2) Challenge detected from HTML markers alone (no cf-mitigated header) -> honest not_run.
      const bodyMarkerRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: () =>
          Promise.resolve(
            new Response(
              '<html><head><title>Just a moment...</title></head><body><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></body></html>',
              {
                status: 403,
                headers: { server: 'cloudflare', 'content-type': 'text/html' },
              }
            )
          ),
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 120_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(bodyMarkerRes).toMatchObject({
        feeds_not_run: 1,
        feeds_error: 0,
        feeds_drifted: 0,
        findings_created: 0,
        findings_closed: 0,
      });

      // 3) Manifests pass 200 OK & GitHub Release matches, while R2 artifact HEAD gets challenged ->
      //    honest not_run with reason: 'cloudflare_challenge', zero findings, open finding untouched.
      const okYaml = manifestYaml({
        version: '1.6.0',
        fileUrl: 'AcmeStudio-1.6.0.dmg',
        sha512: h1,
        size: 1000,
        releaseDate,
      });
      const headChallengeRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: (url, init) => {
          const parsed = new URL(url);
          if (parsed.hostname === 'downloads.example.com') {
            if (init.method === 'HEAD') {
              return Promise.resolve(
                new Response(null, {
                  status: 403,
                  headers: { server: 'cloudflare', 'cf-mitigated': 'challenge' },
                })
              );
            }
            return Promise.resolve(new Response(okYaml, { status: 200 }));
          }
          if (parsed.pathname.endsWith('/tags/acme-studio-v1.6.0')) {
            return Promise.resolve(
              Response.json({
                tag_name: 'acme-studio-v1.6.0',
                draft: false,
                assets: [
                  {
                    name: 'latest-mac.yml',
                    size: Buffer.byteLength(okYaml),
                    url: 'https://api.github.com/repos/acme/app/releases/assets/160',
                  },
                  {
                    name: 'latest.yml',
                    size: Buffer.byteLength(okYaml),
                    url: 'https://api.github.com/repos/acme/app/releases/assets/160',
                  },
                  { name: 'AcmeStudio-1.6.0.dmg', size: 1000 },
                ],
              })
            );
          }
          if (parsed.pathname.endsWith('/assets/160')) {
            return Promise.resolve(new Response(okYaml, { status: 200 }));
          }
          return Promise.resolve(new Response('not found', { status: 404 }));
        },
        resolve: PUBLIC_DNS,
        token: () => Promise.resolve('tok'),
        now: () => new Date(NOW.getTime() + 180_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(headChallengeRes).toMatchObject({
        feeds_not_run: 1,
        feeds_ok: 0,
        feeds_error: 0,
        feeds_drifted: 0,
        findings_created: 0,
        findings_closed: 0,
      });
      const [headCheck] = await owner<
        {
          status: string;
          observed: {
            artifact_head: Record<
              string,
              { status: string; reason?: string; http_status?: number }
            >;
          };
        }[]
      >`
        select status, observed from desktop_release_checks
        order by checked_at desc limit 1`;
      expect(headCheck?.status).toBe('not_run');
      expect(headCheck?.observed.artifact_head['AcmeStudio-1.6.0.dmg']).toEqual({
        status: 'not_run',
        reason: 'cloudflare_challenge',
        http_status: 403,
      });

      // 4) Non-challenge HTTP 403 (plain R2 ACL error without challenge headers/markers) still records error.
      const aclErrorRes = await desktopIntegrityCheck({
        enabled: true,
        fetch: () =>
          Promise.resolve(
            new Response('<Error><Code>AccessDenied</Code></Error>', {
              status: 403,
              headers: { 'content-type': 'application/xml' },
            })
          ),
        resolve: PUBLIC_DNS,
        now: () => new Date(NOW.getTime() + 240_000),
      })(jobOf({ app_key: 'acme-studio' }), ctxFor(scanner));
      expect(aclErrorRes).toMatchObject({
        feeds_error: 1,
        feeds_not_run: 0,
        feeds_drifted: 0,
        findings_created: 0,
      });
    }));
});
