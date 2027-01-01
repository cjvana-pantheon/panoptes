export interface ScannerToolSpec {
  name: string;
  bin: string;
  repo: string;
  envVar: string;
  license: string;
  format: 'raw' | 'tar.gz' | 'zip';
  patterns: { amd64: RegExp; arm64: RegExp };
}

export interface ReleaseAsset {
  name: string;
  browser_download_url: string;
  digest?: string | null;
  state?: string;
}

export const SCANNER_TOOLS: readonly ScannerToolSpec[];
export function normalizeArch(raw: string): 'amd64' | 'arm64';
export function resolveToolVersion(
  tool: ScannerToolSpec,
  env?: Readonly<Record<string, string | undefined>>
): string;
export function buildReleaseApiUrl(repo: string, version: string): string;
export function assertSafeReleaseUrl(rawUrl: string): string;
export function selectReleaseAsset(
  tool: ScannerToolSpec,
  assets: readonly ReleaseAsset[],
  arch: 'amd64' | 'arm64'
): ReleaseAsset;
export function parseApiDigest(digest: unknown): string | null;
export function parseChecksumFile(text: string, assetName: string): string | null;
export function verifyBufferSha256(buffer: Buffer, expectedHex: string, label: string): string;
export function fetchWithRetry(
  url: string,
  init?: RequestInit,
  attempts?: number,
  fetchImpl?: typeof fetch
): Promise<Response>;
export function fetchReleaseMetadata(
  repo: string,
  requestedVersion: string,
  apiHeaders: Readonly<Record<string, string>>,
  downloadHeaders: Readonly<Record<string, string>>,
  fetchImpl?: typeof fetch
): Promise<{ tag_name: string; assets: ReleaseAsset[] }>;
export function fetchToolRelease(
  tool: ScannerToolSpec,
  requestedVersion: string,
  apiHeaders: Readonly<Record<string, string>>,
  downloadHeaders: Readonly<Record<string, string>>,
  fetchImpl?: typeof fetch,
  now?: number
): Promise<{ tag_name: string; assets: ReleaseAsset[] }>;
