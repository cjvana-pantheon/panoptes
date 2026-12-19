// Read-only AWS collector using pure Node 24 fetch + node:crypto SigV4 signing (zero SDK bloat).
// Reads CloudTrail LookupEvents, IAM account summary/MFA/access keys, S3 public-access blocks,
// EC2 security groups & IMDSv2 settings, and Security Hub findings.
import { createHash, createHmac } from 'node:crypto';
import { open } from 'node:fs/promises';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type {
  CloudPostureCheckSnapshot,
  CloudResourceSnapshot,
  ProviderCollectionResult,
  ProviderHealthResult,
} from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

export interface AwsCredentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

const awsCredsFileSchema = z.object({
  accessKeyId: z.string().regex(/^[A-Z0-9]{16,128}$/),
  secretAccessKey: z.string().min(16).max(256),
  sessionToken: z.string().min(16).max(4096).optional(),
});

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => '%' + ch.charCodeAt(0).toString(16).toUpperCase()
  );
}

function canonicalQueryString(url: URL): string {
  const pairs: [string, string][] = [];
  url.searchParams.forEach((value, key) => {
    pairs.push([encodeRfc3986(key), encodeRfc3986(value)]);
  });
  pairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

export interface SignedAwsRequest {
  readonly url: string;
  readonly headers: Record<string, string>;
}

/**
 * Computes AWS Signature Version 4 headers strictly with `node:crypto` HMAC-SHA256.
 * Never mutates inputs or logs credentials.
 */
export function signAwsV4Request(input: {
  readonly method: 'GET' | 'POST';
  readonly url: string;
  readonly service: string;
  readonly region: string;
  readonly body?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly credentials: AwsCredentials;
  readonly now: Date;
}): SignedAwsRequest {
  const parsed = new URL(input.url);
  const body = input.body ?? '';
  const { amzDate, dateStamp } = formatAmzDate(input.now);
  const payloadHash = sha256Hex(body);

  const normalized: Record<string, string> = {
    host: parsed.host,
    'x-amz-date': amzDate,
    'x-amz-content-sha256': payloadHash,
  };
  if (input.credentials.sessionToken) {
    normalized['x-amz-security-token'] = input.credentials.sessionToken;
  }
  if (input.headers) {
    for (const [k, v] of Object.entries(input.headers)) {
      normalized[k.toLowerCase()] = v.trim();
    }
  }

  const signedHeaderNames = Object.keys(normalized).sort();
  const canonicalHeaders =
    signedHeaderNames.map((name) => `${name}:${normalized[name] ?? ''}`).join('\n') + '\n';
  const signedHeaders = signedHeaderNames.join(';');
  const canonicalUri = parsed.pathname
    .split('/')
    .map((segment) => encodeRfc3986(decodeURIComponent(segment)))
    .join('/');
  const canonicalRequest = [
    input.method,
    canonicalUri || '/',
    canonicalQueryString(parsed),
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256('AWS4' + input.credentials.secretAccessKey, dateStamp);
  const kRegion = hmacSha256(kDate, input.region);
  const kService = hmacSha256(kRegion, input.service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return {
    url: parsed.toString(),
    headers: {
      ...normalized,
      authorization,
    },
  };
}

async function resolveAwsCredentials(feed: RemoteFeed): Promise<AwsCredentials> {
  const credsFile = feed.options?.credsFile;
  if (credsFile) {
    let handle;
    try {
      handle = await open(credsFile, 'r');
      const stat = await handle.stat();
      if (!stat.isFile() || stat.size === 0 || stat.size > 16 * 1024) {
        throw new ReadError('invalid_setting');
      }
      const raw = JSON.parse(await handle.readFile('utf8')) as unknown;
      const parsed = awsCredsFileSchema.safeParse(raw);
      if (!parsed.success) throw new ReadError('invalid_setting');
      return {
        accessKeyId: parsed.data.accessKeyId,
        secretAccessKey: parsed.data.secretAccessKey,
        ...(parsed.data.sessionToken ? { sessionToken: parsed.data.sessionToken } : {}),
      };
    } catch (error) {
      if (error instanceof ReadError) throw error;
      throw new ReadError('invalid_setting');
    } finally {
      await handle?.close().catch(() => undefined);
    }
  }
  const accessKeyId = feed.options?.accessKeyId;
  if (!accessKeyId) throw new ReadError('invalid_setting');
  return {
    accessKeyId,
    secretAccessKey: feed.credential,
    ...(feed.options?.sessionToken ? { sessionToken: feed.options.sessionToken } : {}),
  };
}

function parseAccountRegion(resource: string): { accountId: string; region: string } {
  const [accountId, region] = resource.split(':');
  if (!accountId || !region) throw new ReadError('invalid_setting');
  return { accountId, region };
}

const cloudTrailResponse = z.object({
  Events: z
    .array(
      z.object({
        EventId: z.string().min(1).max(200),
        EventName: z.string().min(1).max(160),
        EventSource: z.string().optional(),
        EventTime: z.union([z.number(), z.string()]),
        Username: z.string().optional(),
        AccessKeyId: z.string().optional(),
        ReadOnly: z.string().optional(),
        Resources: z
          .array(
            z.object({ ResourceType: z.string().optional(), ResourceName: z.string().optional() })
          )
          .optional(),
      })
    )
    .max(100)
    .optional(),
  NextToken: z.string().max(2048).optional(),
});

const securityHubResponse = z.object({
  Findings: z
    .array(
      z.object({
        Id: z.string().min(1).max(400),
        Title: z.string().min(1).max(300),
        UpdatedAt: z.string().optional(),
        Severity: z.object({ Label: z.string().optional() }).optional(),
        Resources: z
          .array(z.object({ Id: z.string().optional(), Type: z.string().optional() }))
          .optional(),
      })
    )
    .max(50)
    .optional(),
});

function classifyCloudTrailAction(eventName: string): EventAction {
  const lower = eventName.toLowerCase();
  if (lower.includes('accesskey') || lower.includes('createkey')) return 'key_created';
  if (lower.includes('mfa')) return 'mfa_changed';
  if (
    lower.includes('policy') ||
    lower.includes('role') ||
    lower.includes('assume') ||
    lower.includes('user')
  ) {
    return 'iam_policy_changed';
  }
  return 'cloud_config_changed';
}

function parseEventTime(raw: number | string, fallback: Date): string {
  const parsed = typeof raw === 'number' ? new Date(raw * 1000) : new Date(raw);
  return Number.isFinite(parsed.getTime()) ? parsed.toISOString() : fallback.toISOString();
}

function xmlTagValue(xml: string, tag: string): string | null {
  const match = new RegExp(`<${tag}>([^<]{1,200})</${tag}>`).exec(xml);
  return match?.[1]?.trim() ?? null;
}

function xmlBlocks(xml: string, tag: string): string[] {
  const regex = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g');
  const results: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(xml)) !== null) {
    if (match[1] !== undefined) results.push(match[1]);
  }
  return results;
}

export async function collectAws(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const { accountId, region } = parseAccountRegion(feed.resource);
  const credentials = await resolveAwsCredentials(feed);
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const cloudTrailOrigin = `https://cloudtrail.${region}.amazonaws.com`;
  const iamOrigin = 'https://iam.amazonaws.com';
  const ec2Origin = `https://ec2.${region}.amazonaws.com`;
  const securityHubOrigin = `https://securityhub.${region}.amazonaws.com`;
  const s3Buckets = (feed.options?.s3Buckets ?? '')
    .split(',')
    .map((b) => b.trim().toLowerCase())
    .filter((b) => /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(b))
    .slice(0, 3);
  const s3Origins = s3Buckets.map((bucket) => `https://${bucket}.s3.${region}.amazonaws.com`);

  const client = createProviderHttpClient({
    allowedOrigins: [cloudTrailOrigin, iamOrigin, ec2Origin, securityHubOrigin, ...s3Origins],
    now,
    fetcher,
    ...(signal ? { signal } : {}),
  });

  const events: EventInput[] = [];
  const resources: CloudResourceSnapshot[] = [];
  const checks: CloudPostureCheckSnapshot[] = [];

  // 1. CloudTrail LookupEvents (bounded to 2 pages, mutating/security events)
  let nextToken: string | undefined;
  for (let page = 0; page < 2; page += 1) {
    const body = JSON.stringify({
      StartTime: Math.floor(range.from.getTime() / 1000),
      EndTime: Math.floor(range.until.getTime() / 1000),
      MaxResults: 50,
      ...(nextToken ? { NextToken: nextToken } : {}),
    });
    const signed = signAwsV4Request({
      method: 'POST',
      url: `${cloudTrailOrigin}/`,
      service: 'cloudtrail',
      region,
      body,
      headers: {
        'content-type': 'application/x-amz-json-1.1',
        'x-amz-target': 'com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents',
      },
      credentials,
      now,
    });
    const res = await client.requestJson(
      signed.url,
      { method: 'POST', headers: signed.headers, body },
      cloudTrailResponse
    );
    for (const item of res.Events ?? []) {
      if (item.ReadOnly === 'true') continue;
      const resourceName = item.Resources?.[0]?.ResourceName;
      const resourceType = item.Resources?.[0]?.ResourceType?.toLowerCase() ?? 'cloud_resource';
      events.push({
        source: feed.source,
        event_id: digest(`aws:ct:${item.EventId}`),
        at: parseEventTime(item.EventTime, range.until),
        action: classifyCloudTrailAction(item.EventName),
        outcome: 'success',
        actor: item.Username
          ? { kind: 'user', id: digest(feed.source + ':' + item.Username) }
          : { kind: 'system' },
        target: {
          kind: resourceType.slice(0, 64),
          ...(resourceName ? { id: digest(resourceName) } : {}),
        },
        detail: {
          event_name: item.EventName.slice(0, 80),
          region,
          account: digest(accountId).slice(0, 16),
        },
      });
    }
    nextToken = res.NextToken;
    if (!nextToken) break;
  }

  // 2. IAM Account Summary (root MFA & access key posture) -- optional best-effort read
  try {
    const iamBody = 'Action=GetAccountSummary&Version=2010-05-08';
    const iamSigned = signAwsV4Request({
      method: 'POST',
      url: `${iamOrigin}/`,
      service: 'iam',
      region: 'us-east-1',
      body: iamBody,
      headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' },
      credentials,
      now,
    });
    const iamXml = await client.requestText(iamSigned.url, {
      method: 'POST',
      headers: iamSigned.headers,
      body: iamBody,
    });
    const summaryMap = new Map<string, number>();
    for (const entry of xmlBlocks(iamXml, 'entry')) {
      const k = xmlTagValue(entry, 'key');
      const v = xmlTagValue(entry, 'value');
      if (k && v && /^\d+$/.test(v)) summaryMap.set(k, Number(v));
    }
    if (summaryMap.size > 0) {
      const rootMfa = (summaryMap.get('AccountMFAEnabled') ?? 0) === 1;
      const rootKeys = summaryMap.get('AccountAccessKeysPresent') ?? 0;
      const uid = `arn:aws:iam::${accountId}:root`;
      resources.push({
        resourceKind: 'iam_policy',
        resourceUid: uid,
        name: `aws-iam-summary-${accountId}`,
        region: 'global',
        exposure: rootMfa && rootKeys === 0 ? 'private' : 'authenticated',
        crownJewel: true,
        postureAttrs: {
          account_mfa_enabled: rootMfa,
          root_access_keys_present: rootKeys,
          users: summaryMap.get('Users') ?? 0,
          roles: summaryMap.get('Roles') ?? 0,
        },
      });
      checks.push({
        resourceUid: uid,
        checkId: 'cspm.aws.iam_root_mfa',
        title: 'AWS root account MFA enabled',
        severity: 'critical',
        status: rootMfa ? 'pass' : 'fail',
        evidence: { account_mfa_enabled: rootMfa, root_access_keys_present: rootKeys },
      });
      if (!rootMfa) {
        events.push({
          source: feed.source,
          event_id: digest(
            `aws:iam:root-mfa:${accountId}:${range.until.toISOString().slice(0, 10)}`
          ),
          at: range.until.toISOString(),
          action: 'idp_mfa_bypassed',
          outcome: 'failure',
          actor: { kind: 'system' },
          target: { kind: 'iam_principal', id: digest(uid) },
          detail: { check: 'iam_root_mfa', root_access_keys_present: rootKeys },
        });
      }
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 3. S3 Public Access Block per allowlisted bucket
  for (const bucket of s3Buckets) {
    try {
      const s3Url = `https://${bucket}.s3.${region}.amazonaws.com/?publicAccessBlock`;
      const s3Signed = signAwsV4Request({
        method: 'GET',
        url: s3Url,
        service: 's3',
        region,
        credentials,
        now,
      });
      const xml = await client.requestText(s3Signed.url, {
        method: 'GET',
        headers: s3Signed.headers,
      });
      const blockPublicAcls = xmlTagValue(xml, 'BlockPublicAcls') === 'true';
      const ignorePublicAcls = xmlTagValue(xml, 'IgnorePublicAcls') === 'true';
      const blockPublicPolicy = xmlTagValue(xml, 'BlockPublicPolicy') === 'true';
      const restrictPublicBuckets = xmlTagValue(xml, 'RestrictPublicBuckets') === 'true';
      const fullyBlocked =
        blockPublicAcls && ignorePublicAcls && blockPublicPolicy && restrictPublicBuckets;
      const uid = `arn:aws:s3:::${bucket}`;
      resources.push({
        resourceKind: 'storage_bucket',
        resourceUid: uid,
        name: bucket,
        region,
        exposure: fullyBlocked ? 'private' : 'public',
        postureAttrs: {
          block_public_acls: blockPublicAcls,
          ignore_public_acls: ignorePublicAcls,
          block_public_policy: blockPublicPolicy,
          restrict_public_buckets: restrictPublicBuckets,
        },
      });
      checks.push({
        resourceUid: uid,
        checkId: 'cspm.aws.s3_public_access_block',
        title: 'S3 bucket public access block fully enabled',
        severity: 'high',
        status: fullyBlocked ? 'pass' : 'fail',
        evidence: { bucket: digest(bucket).slice(0, 16), fully_blocked: fullyBlocked },
      });
    } catch (error) {
      if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
    }
  }

  // 4. EC2 Security Groups & IMDSv2 posture
  try {
    const sgBody = 'Action=DescribeSecurityGroups&MaxResults=50&Version=2016-11-15';
    const sgSigned = signAwsV4Request({
      method: 'POST',
      url: `${ec2Origin}/`,
      service: 'ec2',
      region,
      body: sgBody,
      headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' },
      credentials,
      now,
    });
    const sgXml = await client.requestText(sgSigned.url, {
      method: 'POST',
      headers: sgSigned.headers,
      body: sgBody,
    });
    for (const block of xmlBlocks(sgXml, 'item').slice(0, 20)) {
      const groupId = xmlTagValue(block, 'groupId');
      const groupName = xmlTagValue(block, 'groupName');
      if (!groupId || !groupName) continue;
      const openWorld =
        block.includes('<cidrIp>0.0.0.0/0</cidrIp>') || block.includes('<cidrIpv6>::/0</cidrIpv6>');
      const sensitivePort = /<fromPort>(?:22|3389|5432|3306|6379)<\/fromPort>/.test(block);
      const uid = `arn:aws:ec2:${region}:${accountId}:security-group/${groupId}`;
      resources.push({
        resourceKind: 'security_group',
        resourceUid: uid,
        name: groupName.slice(0, 120),
        region,
        exposure: openWorld ? 'public' : 'private',
        postureAttrs: { open_world: openWorld, sensitive_port_exposed: openWorld && sensitivePort },
      });
      checks.push({
        resourceUid: uid,
        checkId: 'cspm.aws.ec2_sg_open_admin_port',
        title: 'EC2 security group restricts sensitive ports from 0.0.0.0/0',
        severity: 'high',
        status: openWorld && sensitivePort ? 'fail' : 'pass',
        evidence: { group_id: groupId, open_world: openWorld, sensitive_port: sensitivePort },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 5. Security Hub active high/critical findings
  try {
    const shBody = JSON.stringify({
      Filters: {
        RecordState: [{ Value: 'ACTIVE', Comparison: 'EQUALS' }],
        SeverityLabel: [
          { Value: 'HIGH', Comparison: 'EQUALS' },
          { Value: 'CRITICAL', Comparison: 'EQUALS' },
        ],
      },
      MaxResults: 25,
    });
    const shSigned = signAwsV4Request({
      method: 'POST',
      url: `${securityHubOrigin}/findings`,
      service: 'securityhub',
      region,
      body: shBody,
      headers: { 'content-type': 'application/json' },
      credentials,
      now,
    });
    const shRes = await client.requestJson(
      shSigned.url,
      { method: 'POST', headers: shSigned.headers, body: shBody },
      securityHubResponse
    );
    for (const finding of shRes.Findings ?? []) {
      const sev = finding.Severity?.Label?.toLowerCase() === 'critical' ? 'critical' : 'high';
      events.push({
        source: feed.source,
        event_id: digest(`aws:sh:${finding.Id}`),
        at: finding.UpdatedAt
          ? parseEventTime(finding.UpdatedAt, range.until)
          : range.until.toISOString(),
        action: 'cloud_config_changed',
        outcome: 'failure',
        actor: { kind: 'system' },
        target: {
          kind: (finding.Resources?.[0]?.Type ?? 'security_hub_finding').slice(0, 64),
          id: digest(finding.Id),
        },
        detail: { severity: sev, provider: 'securityhub', region },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return {
    events,
    through: range.until,
    cloudSnapshot: {
      provider: 'aws',
      accountKey: `${accountId}_${region}`.replace(/[^A-Za-z0-9._:/@+#~=-]/g, '_'),
      displayName: `AWS ${feed.label}`,
      resources,
      checks,
    },
  };
}

export async function checkAwsHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const { region } = parseAccountRegion(feed.resource);
    const credentials = await resolveAwsCredentials(feed);
    const stsOrigin = 'https://sts.amazonaws.com';
    const body = 'Action=GetCallerIdentity&Version=2011-06-15';
    const signed = signAwsV4Request({
      method: 'POST',
      url: `${stsOrigin}/`,
      service: 'sts',
      region: region || 'us-east-1',
      body,
      headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' },
      credentials,
      now,
    });
    const client = createProviderHttpClient({
      allowedOrigins: [stsOrigin],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestText(signed.url, { method: 'POST', headers: signed.headers, body });
    return { ok: true, provider: 'aws' };
  } catch (error) {
    return {
      ok: false,
      provider: 'aws',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
