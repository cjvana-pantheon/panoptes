import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  SCANNER_TOOLS,
  assertSafeReleaseUrl,
  buildReleaseApiUrl,
  fetchReleaseMetadata,
  fetchToolRelease,
  fetchWithRetry,
  normalizeArch,
  parseApiDigest,
  parseChecksumFile,
  resolveToolVersion,
  selectReleaseAsset,
  verifyBufferSha256,
} from './install-scanner-tools.mjs';

describe('install-scanner-tools', () => {
  it('defines all 9 permissively licensed scanner engines', () => {
    expect(SCANNER_TOOLS.map((t) => t.name)).toEqual([
      'opengrep',
      'gitleaks',
      'kingfisher',
      'trivy',
      'syft',
      'osv-scanner',
      'zizmor',
      'actionlint',
      'nuclei',
    ]);
    for (const tool of SCANNER_TOOLS) {
      expect(['MIT', 'Apache-2.0', 'LGPL-2.1']).toContain(tool.license);
    }
  });

  it('normalizes architectures and rejects unsupported targets', () => {
    expect(normalizeArch('amd64')).toBe('amd64');
    expect(normalizeArch('x86_64')).toBe('amd64');
    expect(normalizeArch('arm64')).toBe('arm64');
    expect(normalizeArch('aarch64')).toBe('arm64');
    expect(() => normalizeArch('mips')).toThrow(/Unsupported target architecture/);
  });

  it('defaults every tool to latest and validates explicit version overrides', () => {
    const trivy = SCANNER_TOOLS.find((t) => t.name === 'trivy')!;
    expect(resolveToolVersion(trivy, {})).toBe('latest');
    expect(resolveToolVersion(trivy, { TRIVY_VERSION: 'v0.77.0' })).toBe('v0.77.0');
    expect(buildReleaseApiUrl(trivy.repo, 'latest')).toBe(
      'https://api.github.com/repos/aquasecurity/trivy/releases/latest'
    );
    expect(buildReleaseApiUrl(trivy.repo, 'v0.77.0')).toBe(
      'https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.77.0'
    );
    expect(() => resolveToolVersion(trivy, { TRIVY_VERSION: '../bad' })).toThrow(
      /Invalid version override/
    );
  });

  it('matches exact amd64 and arm64 assets for all 9 upstream naming conventions', () => {
    const sampleAssets: Record<string, { amd64: string; arm64: string; noise: string[] }> = {
      opengrep: {
        amd64: 'opengrep_linux_x86',
        arm64: 'opengrep_linux_aarch64',
        noise: ['opengrep_linux_x86.cert', 'opengrep_osx_arm64'],
      },
      gitleaks: {
        amd64: 'gitleaks_8.30.1_linux_x64.tar.gz',
        arm64: 'gitleaks_8.30.1_linux_arm64.tar.gz',
        noise: ['gitleaks_8.30.1_linux_armv7.tar.gz', 'gitleaks_8.30.1_checksums.txt'],
      },
      kingfisher: {
        amd64: 'kingfisher-linux-x64.tgz',
        arm64: 'kingfisher-linux-arm64.tgz',
        noise: ['kingfisher-darwin-arm64.tgz'],
      },
      trivy: {
        amd64: 'trivy_0.77.0_Linux-64bit.tar.gz',
        arm64: 'trivy_0.77.0_Linux-ARM64.tar.gz',
        noise: ['trivy_0.77.0_Linux-64bit.tar.gz.sigstore.json', 'trivy_0.77.0_Linux-ARM.tar.gz'],
      },
      syft: {
        amd64: 'syft_1.58.0_linux_amd64.tar.gz',
        arm64: 'syft_1.58.0_linux_arm64.tar.gz',
        noise: ['syft_1.58.0_linux_s390x.tar.gz'],
      },
      'osv-scanner': {
        amd64: 'osv-scanner_linux_amd64',
        arm64: 'osv-scanner_linux_arm64',
        noise: ['osv-scanner_SHA256SUMS'],
      },
      zizmor: {
        amd64: 'zizmor-x86_64-unknown-linux-gnu.tar.gz',
        arm64: 'zizmor-aarch64-unknown-linux-gnu.tar.gz',
        noise: ['zizmor-aarch64-apple-darwin.tar.gz'],
      },
      actionlint: {
        amd64: 'actionlint_1.7.12_linux_amd64.tar.gz',
        arm64: 'actionlint_1.7.12_linux_arm64.tar.gz',
        noise: ['actionlint_1.7.12_linux_386.tar.gz'],
      },
      nuclei: {
        amd64: 'nuclei_3.11.1_linux_amd64.zip',
        arm64: 'nuclei_3.11.1_linux_arm64.zip',
        noise: ['nuclei_3.11.1_linux_arm.zip'],
      },
    };

    for (const tool of SCANNER_TOOLS) {
      const sample = sampleAssets[tool.name]!;
      const assets = [sample.amd64, sample.arm64, ...sample.noise].map((name) => ({
        name,
        browser_download_url: `https://github.com/${tool.repo}/releases/download/v1.0.0/${name}`,
      }));
      expect(selectReleaseAsset(tool, assets, 'amd64').name).toBe(sample.amd64);
      expect(selectReleaseAsset(tool, assets, 'arm64').name).toBe(sample.arm64);
    }
  });

  it('verifies SHA-256 digests, checksum files, and download URL allowlists', () => {
    const payload = Buffer.from('panoptes-scanner-binary');
    const digest = createHash('sha256').update(payload).digest('hex');

    expect(parseApiDigest(`sha256:${digest.toUpperCase()}`)).toBe(digest);
    expect(parseApiDigest('md5:1234')).toBeNull();
    expect(verifyBufferSha256(payload, digest, 'demo')).toBe(digest);
    expect(() => verifyBufferSha256(payload, '0'.repeat(64), 'demo')).toThrow(/SHA-256 mismatch/);

    const checksumText = [
      `${'a'.repeat(64)}  other.tar.gz`,
      `${digest}  *tool_1.0.0_linux_amd64.tar.gz`,
    ].join('\n');
    expect(parseChecksumFile(checksumText, 'tool_1.0.0_linux_amd64.tar.gz')).toBe(digest);
    expect(parseChecksumFile(checksumText, 'missing.tar.gz')).toBeNull();

    expect(
      assertSafeReleaseUrl('https://github.com/org/repo/releases/download/v1/a.tgz')
    ).toContain('https://github.com/');
    expect(() => assertSafeReleaseUrl('http://github.com/org/repo/a.tgz')).toThrow(/Refusing/);
    expect(() => assertSafeReleaseUrl('https://evil.example/a.tgz')).toThrow(/Refusing/);
  });

  it('falls back to unauthenticated public fetch when an org enforces an IP allow list on GITHUB_TOKEN', async () => {
    const seenAuth: boolean[] = [];
    const fakeFetch = ((_input: string | URL | Request, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const hasAuth = Object.keys(headers).some((k) => k.toLowerCase() === 'authorization');
      seenAuth.push(hasAuth);
      if (hasAuth) {
        return Promise.resolve({
          ok: false,
          status: 403,
          text: () =>
            Promise.resolve(
              '{"message":"Although you appear to have the correct authorization credentials, the `aquasecurity` organization has an IP allow list enabled"}'
            ),
        } as Response);
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        text: () => Promise.resolve('{"tag_name":"v0.77.0"}'),
      } as Response);
    }) as typeof fetch;

    const resp = await fetchWithRetry(
      'https://api.github.com/repos/aquasecurity/trivy/releases/latest',
      { headers: { authorization: 'Bearer ghs_fake', 'user-agent': 'panoptes-test' } },
      3,
      fakeFetch
    );
    expect(resp.ok).toBe(true);
    expect(seenAuth).toEqual([true, false]);
  });

  it('validates redirect targets manually against allowed GitHub hosts and strips Authorization across hosts', async () => {
    const visited: Array<{ url: string; hasAuth: boolean; redirect: string | undefined }> = [];
    const safeRedirectFetch = ((input: string | URL | Request, init?: RequestInit) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      visited.push({
        url,
        hasAuth: Object.keys(headers).some((k) => k.toLowerCase() === 'authorization'),
        redirect: init?.redirect,
      });
      if (url.startsWith('https://github.com/')) {
        return Promise.resolve({
          ok: false,
          status: 302,
          headers: new Headers({
            location:
              'https://objects.githubusercontent.com/github-production-release-asset/bin.tgz',
          }),
        } as Response);
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers(),
      } as Response);
    }) as typeof fetch;

    const okResp = await fetchWithRetry(
      'https://github.com/org/repo/releases/download/v1/bin.tgz',
      { headers: { authorization: 'Bearer ghs_secret', 'user-agent': 'panoptes-test' } },
      2,
      safeRedirectFetch
    );
    expect(okResp.ok).toBe(true);
    expect(visited).toEqual([
      {
        url: 'https://github.com/org/repo/releases/download/v1/bin.tgz',
        hasAuth: true,
        redirect: 'manual',
      },
      {
        url: 'https://objects.githubusercontent.com/github-production-release-asset/bin.tgz',
        hasAuth: false,
        redirect: 'manual',
      },
    ]);

    const evilRedirectFetch = (() =>
      Promise.resolve({
        ok: false,
        status: 302,
        headers: new Headers({ location: 'https://evil.example/payload.tgz' }),
      } as Response)) as unknown as typeof fetch;

    await expect(
      fetchWithRetry(
        'https://github.com/org/repo/releases/download/v1/bin.tgz',
        { headers: { 'user-agent': 'panoptes-test' } },
        2,
        evilRedirectFetch
      )
    ).rejects.toThrow(/Refusing download URL outside GitHub release hosts/);

    const downgradeRedirectFetch = (() =>
      Promise.resolve({
        ok: false,
        status: 302,
        headers: new Headers({ location: 'http://objects.githubusercontent.com/bin.tgz' }),
      } as Response)) as unknown as typeof fetch;

    await expect(
      fetchWithRetry(
        'https://github.com/org/repo/releases/download/v1/bin.tgz',
        { headers: { 'user-agent': 'panoptes-test' } },
        2,
        downgradeRedirectFetch
      )
    ).rejects.toThrow(/Refusing download URL outside GitHub release hosts/);
  });

  it('falls back to github.com web release endpoints when api.github.com returns HTTP 403 rate limit', async () => {
    const calls: string[] = [];
    const fakeFetch = ((input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      calls.push(url);
      if (url === 'https://api.github.com/repos/aquasecurity/trivy/releases/latest') {
        return Promise.resolve(
          new Response('{"message":"API rate limit exceeded"}', { status: 403 })
        );
      }
      if (url === 'https://github.com/aquasecurity/trivy/releases/latest') {
        return Promise.resolve(
          new Response('', {
            status: 302,
            headers: { location: 'https://github.com/aquasecurity/trivy/releases/tag/v0.77.0' },
          })
        );
      }
      if (url === 'https://github.com/aquasecurity/trivy/releases/expanded_assets/v0.77.0') {
        return Promise.resolve(
          new Response(
            `<ul>
              <li><a href="/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz">bin</a></li>
              <li><a href="/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_checksums.txt">sums</a></li>
            </ul>`,
            { status: 200 }
          )
        );
      }
      return Promise.reject(new Error(`Unexpected URL: ${url}`));
    }) as typeof fetch;

    const release = await fetchReleaseMetadata(
      'aquasecurity/trivy',
      'latest',
      { authorization: 'Bearer test-token' },
      { 'user-agent': 'panoptes-test' },
      fakeFetch
    );
    expect(release.tag_name).toBe('v0.77.0');
    expect(release.assets.map((a) => a.name)).toEqual([
      'trivy_0.77.0_Linux-64bit.tar.gz',
      'trivy_0.77.0_checksums.txt',
    ]);
    expect(release.assets[0]?.browser_download_url).toBe(
      'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz'
    );
    expect(calls).toEqual([
      'https://api.github.com/repos/aquasecurity/trivy/releases/latest',
      'https://github.com/aquasecurity/trivy/releases/latest',
      'https://github.com/aquasecurity/trivy/releases/expanded_assets/v0.77.0',
    ]);
  });
});

describe('choosing the release of a scanner', () => {
  const nuclei = SCANNER_TOOLS.find((t) => t.name === 'nuclei')!;
  const api = 'https://api.github.com/repos/projectdiscovery/nuclei/releases';
  const latestUrl = `${api}/latest`;
  const listUrl = `${api}?per_page=30`;
  const now = Date.parse('2026-06-10T12:00:00Z');
  const anHourAgo = '2026-06-10T11:00:00Z';
  const aWeekAgo = '2026-06-03T12:00:00Z';

  interface Release {
    tag_name: string;
    published_at: string;
    draft: boolean;
    prerelease: boolean;
    assets: Array<{ name: string; state: string; browser_download_url: string }>;
  }

  function release(
    tag: string,
    files: string[] = ['linux_amd64', 'linux_arm64'],
    extra: Partial<Release> = {}
  ): Release {
    return {
      tag_name: tag,
      published_at: aWeekAgo,
      draft: false,
      prerelease: false,
      assets: files.map((file) => {
        const name = `nuclei_${tag.slice(1)}_${file}.zip`;
        return {
          name,
          state: 'uploaded',
          browser_download_url: `https://github.com/projectdiscovery/nuclei/releases/download/${tag}/${name}`,
        };
      }),
      ...extra,
    };
  }

  function github(pages: Record<string, unknown>) {
    const calls: string[] = [];
    const fetchImpl = ((input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      calls.push(url);
      return Promise.resolve(
        url in pages
          ? new Response(JSON.stringify(pages[url]), { status: 200 })
          : new Response('{"message":"Not Found"}', { status: 404 })
      );
    }) as typeof fetch;
    return { calls, fetchImpl };
  }

  function choose(fetchImpl: typeof fetch, version = 'latest') {
    return fetchToolRelease(nuclei, version, {}, {}, fetchImpl, now);
  }

  const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  afterEach(() => {
    warn.mockClear();
  });

  it('uses the newest release and asks for nothing else when it has its files', async () => {
    const { calls, fetchImpl } = github({ [latestUrl]: release('v9.3.0') });
    expect((await choose(fetchImpl)).tag_name).toBe('v9.3.0');
    expect(calls).toEqual([latestUrl]);
    expect(warn).not.toHaveBeenCalled();
  });

  it('uses the release before the newest one while that has no files, and says so', async () => {
    for (const published_at of [anHourAgo, aWeekAgo]) {
      warn.mockClear();
      const newest = release('v9.3.0', [], { published_at });
      const { calls, fetchImpl } = github({
        [latestUrl]: newest,
        [listUrl]: [newest, release('v9.2.1'), release('v9.2.0')],
      });
      const chosen = await choose(fetchImpl);
      expect(chosen.tag_name).toBe('v9.2.1');
      expect(selectReleaseAsset(nuclei, chosen.assets, 'arm64').name).toBe(
        'nuclei_9.2.1_linux_arm64.zip'
      );
      expect(calls).toEqual([latestUrl, listUrl]);
      expect(warn.mock.calls).toEqual([
        [expect.stringMatching(/^nuclei v9\.3\.0 .* using v9\.2\.1/)],
      ]);
    }
  });

  it('waits for the files of both architectures while a new release is being uploaded', async () => {
    const onlyOne = release('v9.3.0', ['linux_amd64'], { published_at: anHourAgo });
    const unfinished = release('v9.3.0', undefined, { published_at: anHourAgo });
    unfinished.assets[1]!.state = 'starter';
    for (const newest of [onlyOne, unfinished]) {
      const { fetchImpl } = github({
        [latestUrl]: newest,
        [listUrl]: [newest, release('v9.2.1')],
      });
      expect((await choose(fetchImpl)).tag_name).toBe('v9.2.1');
    }
  });

  it('chooses the highest earlier version, never a draft, prerelease or newer line', async () => {
    const newest = release('v9.10.0', [], { published_at: anHourAgo });
    const { fetchImpl } = github({
      [latestUrl]: newest,
      [listUrl]: [
        release('v10.0.0'),
        newest,
        release('v8.7.9'),
        release('v9.9.3', undefined, { draft: true }),
        release('v9.9.2', undefined, { prerelease: true }),
        release('v9.9.2-rc.1'),
        release('v9.9.1', []),
        release('v9.2.0'),
        release('v9.9.0'),
      ],
    });
    expect((await choose(fetchImpl)).tag_name).toBe('v9.9.0');
  });

  it('skips an earlier release that lacks a file for one architecture, however old it is', async () => {
    const newest = release('v9.3.0', [], { published_at: anHourAgo });
    const { fetchImpl } = github({
      [latestUrl]: newest,
      [listUrl]: [newest, release('v9.2.1', ['linux_amd64']), release('v9.2.0')],
    });
    expect((await choose(fetchImpl)).tag_name).toBe('v9.2.0');
  });

  it('stops when GitHub does not list the earlier releases', async () => {
    const { fetchImpl } = github({ [latestUrl]: release('v9.3.0', []) });
    await expect(choose(fetchImpl)).rejects.toThrow(/^HTTP 404 for .*per_page=30/);
  });

  it('stops when no earlier release has files', async () => {
    const newest = release('v9.3.0', []);
    const { fetchImpl } = github({
      [latestUrl]: newest,
      [listUrl]: [newest, release('v9.2.1', [])],
    });
    await expect(choose(fetchImpl)).rejects.toThrow(
      /nuclei v9\.3\.0 has no usable files yet, and neither does an earlier release/
    );
  });

  it('never replaces a version that was asked for', async () => {
    const pinned = release('v9.3.0', [], { published_at: anHourAgo });
    const { calls, fetchImpl } = github({
      [`${api}/tags/v9.3.0`]: pinned,
      [listUrl]: [pinned, release('v9.2.1')],
    });
    const chosen = await choose(fetchImpl, 'v9.3.0');
    expect(calls).toEqual([`${api}/tags/v9.3.0`]);
    expect(() => selectReleaseAsset(nuclei, chosen.assets, 'amd64')).toThrow(
      /Expected exactly 1 release asset for nuclei \(amd64\), found 0/
    );
  });

  it('still stops when a release names its files differently', async () => {
    const renamed = release('v9.3.0', ['lin_x64', 'lin_arm']);
    const { calls, fetchImpl } = github({
      [latestUrl]: renamed,
      [listUrl]: [renamed, release('v9.2.1')],
    });
    const chosen = await choose(fetchImpl);
    expect(calls).toEqual([latestUrl]);
    expect(() => selectReleaseAsset(nuclei, chosen.assets, 'amd64')).toThrow(
      /Expected exactly 1 release asset for nuclei \(amd64\), found 0/
    );
  });
});
