import { createVerify, generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { eventInputSchema } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { collectProviders } from './providers.js';
import { checkAuth0Health, collectAuth0 } from './providers/auth0.js';
import { checkAwsHealth, signAwsV4Request } from './providers/aws.js';
import { checkAzureHealth } from './providers/azure.js';
import { checkDatadogHealth } from './providers/datadog.js';
import { checkGcpHealth, createGoogleServiceAccountJwt } from './providers/gcp.js';
import { checkGitLabHealth } from './providers/gitlab.js';
import { checkGoogleWorkspaceHealth } from './providers/google-workspace.js';
import { checkOktaHealth } from './providers/okta.js';
import { checkSentryHealth } from './providers/sentry.js';
import { configuredFeeds, type RemoteFeed } from './providers/settings.js';
import { checkVercelHealth } from './providers/vercel.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const OBSERVED = new Date('2026-12-10T11:40:00.000Z');
const COMMIT_SHA = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';

const urlOf = (input: Parameters<typeof fetch>[0]): URL =>
  new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);

/** Time that moves only when a test or the collector under test moves it. */
const fakeClock = () => {
  let at = 0;
  const advance = (ms: number) => {
    at += ms;
  };
  return {
    now: () => at,
    advance,
    sleep: (ms: number) => {
      advance(ms);
      return Promise.resolve();
    },
  };
};

let tempDir: string;
let rsaPrivateKeyPem: string;
let rsaPublicKeyPem: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-providers-v2-'));
  const pair = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  rsaPrivateKeyPem = pair.privateKey;
  rsaPublicKeyPem = pair.publicKey;
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('native cryptography helpers (AWS SigV4 & GCP RS256 JWT)', () => {
  it('computes deterministic AWS SigV4 Authorization headers with session token support', () => {
    const signed = signAwsV4Request({
      method: 'POST',
      url: 'https://cloudtrail.us-east-1.amazonaws.com/',
      service: 'cloudtrail',
      region: 'us-east-1',
      body: '{"MaxResults":50}',
      headers: { 'content-type': 'application/x-amz-json-1.1' },
      credentials: {
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        sessionToken: 'FwoGZXIvYXdzEBYaDTestSessionToken',
      },
      now: NOW,
    });
    expect(signed.headers['x-amz-date']).toBe('20261210T120000Z');
    expect(signed.headers['x-amz-security-token']).toBe('FwoGZXIvYXdzEBYaDTestSessionToken');
    expect(signed.headers['x-amz-content-sha256']).toMatch(/^[0-9a-f]{64}$/);
    expect(signed.headers.authorization).toMatch(
      /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20261210\/us-east-1\/cloudtrail\/aws4_request, SignedHeaders=[^,]+, Signature=[0-9a-f]{64}$/
    );
  });

  it('signs verifiable RS256 Google service-account JWT assertions with optional delegation sub', () => {
    const jwt = createGoogleServiceAccountJwt({
      serviceAccount: {
        client_email: 'reader@acme-cloud.iam.gserviceaccount.com',
        private_key: rsaPrivateKeyPem,
      },
      scopes: ['https://www.googleapis.com/auth/logging.read'],
      now: NOW,
      subject: 'admin@example.com',
    });
    const parts = jwt.split('.');
    expect(parts).toHaveLength(3);
    const header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8')) as Record<
      string,
      unknown
    >;
    const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as Record<
      string,
      unknown
    >;
    expect(header).toEqual({ alg: 'RS256', typ: 'JWT' });
    expect(payload.iss).toBe('reader@acme-cloud.iam.gserviceaccount.com');
    expect(payload.sub).toBe('admin@example.com');

    const verifier = createVerify('RSA-SHA256');
    verifier.update(`${parts[0]!}.${parts[1]!}`, 'utf8');
    verifier.end();
    expect(verifier.verify(rsaPublicKeyPem, Buffer.from(parts[2]!, 'base64url'))).toBe(true);
  });
});

describe('10 new read-only provider configuration validation', () => {
  it('validates all 10 provider env scopes and rejects malformed or unsafe origins', () => {
    for (const invalidEnv of [
      { PANOPTES_PROVIDER_AWS_ACCOUNTS: 'bad-account' },
      { PANOPTES_PROVIDER_GCP_PROJECTS: 'BAD_PROJECT', PANOPTES_PROVIDER_GCP_TOKEN: 'tok-123' },
      { PANOPTES_PROVIDER_AZURE_TENANTS: 'not-a-uuid', PANOPTES_PROVIDER_AZURE_TOKEN: 'tok-123' },
      {
        PANOPTES_PROVIDER_GITLAB_PROJECTS: 'acme/api',
        PANOPTES_PROVIDER_GITLAB_TOKEN: 'glpat-fixture',
        PANOPTES_PROVIDER_GITLAB_ORIGIN: 'http://gitlab.example.com',
      },
      {
        PANOPTES_PROVIDER_GITLAB_PROJECTS: 'acme/api',
        PANOPTES_PROVIDER_GITLAB_TOKEN: 'glpat-fixture',
        PANOPTES_PROVIDER_GITLAB_ORIGIN: 'https://169.254.169.254',
      },
      { PANOPTES_PROVIDER_VERCEL_PROJECTS: 'web', PANOPTES_PROVIDER_VERCEL_TOKEN: '' },
      { PANOPTES_PROVIDER_OKTA_ORG: 'evil.example.com', PANOPTES_PROVIDER_OKTA_TOKEN: 'tok-123' },
      { PANOPTES_PROVIDER_AUTH0_DOMAIN: 'evil.example.com', PANOPTES_PROVIDER_AUTH0_TOKEN: 'tok' },
      {
        PANOPTES_PROVIDER_GOOGLE_WORKSPACE_CUSTOMER: 'bad customer',
        PANOPTES_PROVIDER_GOOGLE_WORKSPACE_TOKEN: 'tok',
      },
      {
        PANOPTES_PROVIDER_SENTRY_ORG: 'acme',
        PANOPTES_PROVIDER_SENTRY_TOKEN: 'sntrys-fixture',
        PANOPTES_PROVIDER_SENTRY_ORIGIN: 'https://127.0.0.1',
      },
      {
        PANOPTES_PROVIDER_DATADOG_SITE: 'evil.example.com',
        PANOPTES_PROVIDER_DATADOG_API_KEY: 'a',
        PANOPTES_PROVIDER_DATADOG_APP_KEY: 'b',
      },
    ]) {
      const feeds = configuredFeeds(invalidEnv);
      expect(feeds.some((f) => !f.configured && f.error === 'invalid_setting')).toBe(true);
    }
  });
});

describe('10 new read-only providers end-to-end collection & health checks', () => {
  it('collects AWS CloudTrail, IAM, S3, EC2 SG, and Security Hub + persists cloud posture', () =>
    withRuntimeTestDb(async (db) => {
      const credsPath = join(tempDir, 'aws-creds.json');
      await writeFile(
        credsPath,
        JSON.stringify({
          accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
          secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        }),
        { mode: 0o600 }
      );
      const env = {
        PANOPTES_PROVIDER_AWS_ACCOUNTS: 'Prod=123456789012:us-east-1',
        PANOPTES_PROVIDER_AWS_CREDS_FILE: credsPath,
        PANOPTES_PROVIDER_AWS_S3_BUCKETS: 'acme-ledger-bucket',
      };

      const stub: typeof fetch = (input) => {
        const url = urlOf(input);
        if (url.hostname === 'cloudtrail.us-east-1.amazonaws.com') {
          return Promise.resolve(
            Response.json({
              Events: [
                {
                  EventId: 'ct-evt-1',
                  EventName: 'CreateAccessKey',
                  EventTime: OBSERVED.toISOString(),
                  Username: 'alice',
                  ReadOnly: 'false',
                  Resources: [{ ResourceType: 'AWS::IAM::User', ResourceName: 'alice' }],
                },
                {
                  EventId: 'ct-evt-ro',
                  EventName: 'GetObject',
                  EventTime: OBSERVED.toISOString(),
                  ReadOnly: 'true',
                },
              ],
            })
          );
        }
        if (url.hostname === 'iam.amazonaws.com') {
          return Promise.resolve(
            new Response(
              '<GetAccountSummaryResponse><SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry><entry><key>AccountAccessKeysPresent</key><value>1</value></entry></SummaryMap></GetAccountSummaryResponse>',
              { status: 200 }
            )
          );
        }
        if (url.hostname === 'acme-ledger-bucket.s3.us-east-1.amazonaws.com') {
          return Promise.resolve(
            new Response(
              '<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>',
              { status: 200 }
            )
          );
        }
        if (url.hostname === 'ec2.us-east-1.amazonaws.com') {
          return Promise.resolve(
            new Response(
              '<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-12345</groupId><groupName>ssh-open</groupName><ipPermissions><item><fromPort>22</fromPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>',
              { status: 200 }
            )
          );
        }
        if (url.hostname === 'securityhub.us-east-1.amazonaws.com') {
          return Promise.resolve(
            Response.json({
              Findings: [
                {
                  Id: 'arn:aws:securityhub:us-east-1:123456789012:finding/1',
                  Title: 'S3 bucket public',
                  UpdatedAt: OBSERVED.toISOString(),
                  Severity: { Label: 'CRITICAL' },
                  Resources: [{ Type: 'AwsS3Bucket', Id: 'arn:aws:s3:::acme-ledger-bucket' }],
                },
              ],
            })
          );
        }
        if (url.hostname === 'sts.amazonaws.com') {
          return Promise.resolve(new Response('<GetCallerIdentityResponse/>', { status: 200 }));
        }
        return Promise.resolve(new Response('not found', { status: 404 }));
      };

      await collectProviders(db, NOW, env, stub);
      const events = await db<{ action: string; outcome: string }[]>`
        select action, outcome from events order by action`;
      expect(events.map((e) => e.action)).toEqual([
        'cloud_config_changed',
        'idp_mfa_bypassed',
        'key_created',
      ]);
      const resources =
        await db`select provider, resource_kind, exposure from cloud_resources order by resource_kind`;
      expect(resources).toEqual([
        { provider: 'aws', resource_kind: 'iam_policy', exposure: 'authenticated' },
        { provider: 'aws', resource_kind: 'security_group', exposure: 'public' },
        { provider: 'aws', resource_kind: 'storage_bucket', exposure: 'public' },
      ]);
      const checks = await db`select check_id, status from posture_checks order by check_id`;
      expect(checks).toEqual([
        { check_id: 'cspm.aws.ec2_sg_open_admin_port', status: 'fail' },
        { check_id: 'cspm.aws.iam_root_mfa', status: 'fail' },
        { check_id: 'cspm.aws.s3_public_access_block', status: 'fail' },
      ]);

      const feed = configuredFeeds(env).find(
        (f) => f.provider === 'aws' && f.configured
      ) as RemoteFeed;
      expect(await checkAwsHealth(feed, NOW, stub)).toEqual({ ok: true, provider: 'aws' });
    }));

  it('collects GCP Audit Logs, IAM, GCS, and Compute firewalls using RS256 service-account JWT exchange', () =>
    withRuntimeTestDb(async (db) => {
      const saPath = join(tempDir, 'gcp-sa.json');
      await writeFile(
        saPath,
        JSON.stringify({
          client_email: 'panoptes@acme-prod.iam.gserviceaccount.com',
          private_key: rsaPrivateKeyPem,
        }),
        { mode: 0o600 }
      );
      const env = {
        PANOPTES_PROVIDER_GCP_PROJECTS: 'Prod=acme-prod-123',
        PANOPTES_PROVIDER_GCP_SA_FILE: saPath,
      };
      let tokenExchanged = false;
      const stub: typeof fetch = (input) => {
        const url = urlOf(input);
        if (url.hostname === 'oauth2.googleapis.com') {
          tokenExchanged = true;
          return Promise.resolve(Response.json({ access_token: 'ya29.fixture-gcp-access-token' }));
        }
        if (url.hostname === 'logging.googleapis.com') {
          return Promise.resolve(
            Response.json({
              entries: [
                {
                  insertId: 'gcp-log-1',
                  timestamp: OBSERVED.toISOString(),
                  protoPayload: {
                    methodName: 'SetIamPolicy',
                    resourceName: 'projects/acme-prod-123',
                    authenticationInfo: { principalEmail: 'ops@example.com' },
                  },
                },
              ],
            })
          );
        }
        if (url.hostname === 'cloudresourcemanager.googleapis.com') {
          if (url.pathname.endsWith(':getIamPolicy')) {
            return Promise.resolve(
              Response.json({
                bindings: [{ role: 'roles/viewer', members: ['allUsers'] }],
              })
            );
          }
          return Promise.resolve(Response.json({ projectId: 'acme-prod-123' }));
        }
        if (url.hostname === 'storage.googleapis.com') {
          return Promise.resolve(
            Response.json({
              items: [
                {
                  name: 'acme-gcs-public',
                  location: 'US',
                  iamConfiguration: {
                    publicAccessPrevention: 'inherited',
                    uniformBucketLevelAccess: { enabled: false },
                  },
                },
              ],
            })
          );
        }
        if (url.hostname === 'compute.googleapis.com') {
          return Promise.resolve(
            Response.json({
              items: [
                {
                  name: 'allow-ssh',
                  direction: 'INGRESS',
                  sourceRanges: ['0.0.0.0/0'],
                  allowed: [{ IPProtocol: 'tcp', ports: ['22'] }],
                },
              ],
            })
          );
        }
        return Promise.resolve(new Response('not found', { status: 404 }));
      };

      await collectProviders(db, NOW, env, stub);
      expect(tokenExchanged).toBe(true);
      const events = await db`select action from events`;
      expect(events).toEqual([{ action: 'iam_policy_changed' }]);
      const checks = await db`select check_id, status from posture_checks order by check_id`;
      expect(checks).toEqual([
        { check_id: 'cspm.gcp.compute_firewall_admin_ports', status: 'fail' },
        { check_id: 'cspm.gcp.gcs_public_access_prevention', status: 'fail' },
        { check_id: 'cspm.gcp.iam_no_public_bindings', status: 'fail' },
      ]);
      const feed = configuredFeeds(env).find(
        (f) => f.provider === 'gcp' && f.configured
      ) as RemoteFeed;
      expect(await checkGcpHealth(feed, NOW, stub)).toEqual({ ok: true, provider: 'gcp' });
    }));

  it('collects Azure Entra ID audits, sign-ins, privileged roles, and ARM NSG posture', () =>
    withRuntimeTestDb(async (db) => {
      const tenant = '11111111-1111-4111-8111-111111111111';
      const sub = '22222222-2222-4222-8222-222222222222';
      const env = {
        PANOPTES_PROVIDER_AZURE_TENANTS: `Corp=${tenant}:${sub}`,
        PANOPTES_PROVIDER_AZURE_CLIENT_ID: '33333333-3333-4333-8333-333333333333',
        PANOPTES_PROVIDER_AZURE_CLIENT_SECRET: 'azure-fixture-client-secret-value',
      };
      const stub: typeof fetch = (input) => {
        const url = urlOf(input);
        if (url.hostname === 'login.microsoftonline.com') {
          return Promise.resolve(Response.json({ access_token: 'eyJ-azure-fixture-token' }));
        }
        if (url.pathname === '/v1.0/auditLogs/directoryAudits') {
          return Promise.resolve(
            Response.json({
              value: [
                {
                  id: 'entra-audit-1',
                  activityDateTime: OBSERVED.toISOString(),
                  activityDisplayName: 'Add member to role',
                  result: 'success',
                  initiatedBy: { user: { id: 'usr-1', ipAddress: '198.51.100.10' } },
                  targetResources: [{ id: 'role-1', type: 'Role' }],
                },
              ],
            })
          );
        }
        if (url.pathname === '/v1.0/auditLogs/signIns') {
          return Promise.resolve(
            Response.json({
              value: [
                {
                  id: 'signin-1',
                  createdDateTime: OBSERVED.toISOString(),
                  userId: 'usr-2',
                  ipAddress: '198.51.100.20',
                  conditionalAccessStatus: 'failure',
                  status: { errorCode: 50126 },
                },
              ],
            })
          );
        }
        if (url.pathname === '/v1.0/roleManagement/directory/roleAssignments') {
          return Promise.resolve(Response.json({ value: [{ id: 'ra-1', principalId: 'usr-1' }] }));
        }
        if (url.pathname === '/v1.0/organization') {
          return Promise.resolve(Response.json({ value: [{ id: tenant }] }));
        }
        if (url.hostname === 'management.azure.com') {
          return Promise.resolve(
            Response.json({
              value: [
                {
                  id: `/subscriptions/${sub}/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg1`,
                  name: 'nsg1',
                  location: 'eastus',
                  properties: {
                    securityRules: [
                      {
                        properties: {
                          access: 'Allow',
                          direction: 'Inbound',
                          sourceAddressPrefix: '*',
                          destinationPortRange: '3389',
                        },
                      },
                    ],
                  },
                },
              ],
            })
          );
        }
        return Promise.resolve(new Response('not found', { status: 404 }));
      };

      await collectProviders(db, NOW, env, stub);
      const events = await db<{ action: string }[]>`select action from events order by action`;
      expect(events.map((e) => e.action)).toEqual(['role_change', 'sign_in_failed']);
      const checks = await db`select check_id, status from posture_checks order by check_id`;
      expect(checks).toEqual([
        { check_id: 'cspm.azure.entra_privileged_roles_bounded', status: 'pass' },
        { check_id: 'cspm.azure.nsg_open_admin_port', status: 'fail' },
      ]);
      const feed = configuredFeeds(env).find(
        (f) => f.provider === 'azure' && f.configured
      ) as RemoteFeed;
      expect(await checkAzureHealth(feed, NOW, stub)).toEqual({ ok: true, provider: 'azure' });
    }));

  it('collects GitLab, Vercel, Okta, Auth0, Google Workspace, Sentry, and Datadog cleanly', () =>
    withRuntimeTestDb(async (db) => {
      const env = {
        PANOPTES_PROVIDER_GITLAB_PROJECTS: 'Core=acme/api-service',
        PANOPTES_PROVIDER_GITLAB_TOKEN: 'glpat-fixture-token-123',
        PANOPTES_PROVIDER_GITLAB_GROUP: 'acme',
        PANOPTES_PROVIDER_VERCEL_PROJECTS: 'Site=prj_acme_site',
        PANOPTES_PROVIDER_VERCEL_TOKEN: 'vercel-fixture-token-123',
        PANOPTES_PROVIDER_OKTA_ORG: 'Idp=acme.okta.com',
        PANOPTES_PROVIDER_OKTA_TOKEN: 'okta-fixture-token-123',
        PANOPTES_PROVIDER_AUTH0_DOMAIN: 'Auth=acme.us.auth0.com',
        PANOPTES_PROVIDER_AUTH0_TOKEN: 'auth0-fixture-token-123',
        PANOPTES_PROVIDER_GOOGLE_WORKSPACE_CUSTOMER: 'Gws=my_customer',
        PANOPTES_PROVIDER_GOOGLE_WORKSPACE_TOKEN: 'gws-fixture-token-123',
        PANOPTES_PROVIDER_SENTRY_ORG: 'Obs=acme-org',
        PANOPTES_PROVIDER_SENTRY_TOKEN: 'sentry-fixture-token-123',
        PANOPTES_PROVIDER_DATADOG_SITE: 'Siem=datadoghq.com',
        PANOPTES_PROVIDER_DATADOG_API_KEY: 'dd-api-fixture-123',
        PANOPTES_PROVIDER_DATADOG_APP_KEY: 'dd-app-fixture-123',
      };

      const stub: typeof fetch = (input) => {
        const url = urlOf(input);
        const host = url.hostname;
        const path = url.pathname;
        if (host === 'gitlab.com') {
          if (path === '/api/v4/projects/acme%2Fapi-service') {
            return Promise.resolve(
              Response.json({ id: 42, path_with_namespace: 'acme/api-service' })
            );
          }
          if (path.endsWith('/deployments')) {
            return Promise.resolve(
              Response.json([
                {
                  id: 701,
                  sha: COMMIT_SHA,
                  status: 'success',
                  created_at: OBSERVED.toISOString(),
                  environment: { name: 'production' },
                  user: { id: 7 },
                },
              ])
            );
          }
          if (path.endsWith('/merge_requests')) {
            return Promise.resolve(
              Response.json([
                { iid: 12, state: 'merged', updated_at: OBSERVED.toISOString(), author: { id: 8 } },
              ])
            );
          }
          if (path === '/api/graphql') {
            return Promise.resolve(
              Response.json({
                data: {
                  project: {
                    vulnerabilities: {
                      nodes: [
                        {
                          id: 'gid://gitlab/Vulnerability/1',
                          severity: 'HIGH',
                          state: 'DETECTED',
                          detectedAt: OBSERVED.toISOString(),
                        },
                      ],
                    },
                  },
                },
              })
            );
          }
          if (path.endsWith('/audit_events')) {
            return Promise.resolve(
              Response.json([
                {
                  id: 901,
                  author_id: 7,
                  entity_type: 'Group',
                  entity_id: 1,
                  created_at: OBSERVED.toISOString(),
                  details: { add: 'maintainer' },
                },
              ])
            );
          }
        }
        if (host === 'api.vercel.com') {
          if (path === '/v9/projects/prj_acme_site') {
            return Promise.resolve(Response.json({ id: 'prj_acme_site', name: 'acme-site' }));
          }
          if (path === '/v6/deployments') {
            return Promise.resolve(
              Response.json({
                deployments: [
                  {
                    uid: 'dpl_1',
                    readyState: 'READY',
                    target: 'production',
                    created: OBSERVED.getTime(),
                    ready: OBSERVED.getTime(),
                    meta: { githubCommitSha: COMMIT_SHA },
                  },
                ],
              })
            );
          }
          if (path.endsWith('/domains')) {
            return Promise.resolve(
              Response.json({ domains: [{ name: 'app.example.com', verified: false }] })
            );
          }
          if (path === '/v3/events') {
            return Promise.resolve(
              Response.json({
                events: [
                  {
                    id: 'vev-1',
                    type: 'env-variable-update',
                    created: OBSERVED.getTime(),
                    userId: 'u1',
                  },
                ],
              })
            );
          }
        }
        if (host === 'acme.okta.com') {
          if (path === '/api/v1/logs') {
            return Promise.resolve(
              Response.json([
                {
                  uuid: 'okta-1',
                  published: OBSERVED.toISOString(),
                  eventType: 'user.session.start',
                  outcome: { result: 'FAILURE' },
                  actor: { id: 'okta-u1' },
                  client: { ipAddress: '198.51.100.55' },
                },
              ])
            );
          }
          if (path === '/api/v1/policies') {
            return Promise.resolve(
              Response.json([{ id: 'pol-1', status: 'INACTIVE', type: 'MFA_ENROLL' }])
            );
          }
          if (path === '/api/v1/users') {
            return Promise.resolve(Response.json([{ id: 'okta-admin-1', status: 'ACTIVE' }]));
          }
          if (path.endsWith('/roles')) {
            return Promise.resolve(
              Response.json([{ id: 'r1', type: 'SUPER_ADMIN', status: 'ACTIVE' }])
            );
          }
        }
        if (host === 'acme.us.auth0.com') {
          if (path === '/api/v2/logs') {
            return Promise.resolve(
              Response.json([
                {
                  log_id: 'a0-1',
                  date: OBSERVED.toISOString(),
                  type: 'f',
                  user_id: 'auth0|1',
                  ip: '198.51.100.77',
                },
              ])
            );
          }
          if (path === '/api/v2/guardian/factors') {
            return Promise.resolve(Response.json([{ name: 'otp', enabled: false }]));
          }
          if (path === '/api/v2/connections') {
            return Promise.resolve(
              Response.json([
                {
                  id: 'con-1',
                  name: 'db',
                  strategy: 'auth0',
                  options: { brute_force_protection: false },
                },
              ])
            );
          }
        }
        if (host === 'admin.googleapis.com') {
          const app = path.split('/').at(-1);
          if (app === 'login') {
            return Promise.resolve(
              Response.json({
                items: [
                  {
                    id: { time: OBSERVED.toISOString(), uniqueQualifier: 'gws-l1' },
                    actor: { profileId: 'p1' },
                    ipAddress: '198.51.100.88',
                    events: [{ name: 'login_failure' }],
                  },
                ],
              })
            );
          }
          if (app === 'drive') {
            return Promise.resolve(
              Response.json({
                items: [
                  {
                    id: { time: OBSERVED.toISOString(), uniqueQualifier: 'gws-d1' },
                    actor: { profileId: 'p1' },
                    events: [
                      {
                        name: 'change_document_visibility',
                        parameters: [{ name: 'visibility', value: 'people_with_link' }],
                      },
                    ],
                  },
                ],
              })
            );
          }
          return Promise.resolve(Response.json({ items: [] }));
        }
        if (host === 'sentry.io') {
          if (path === '/api/0/organizations/acme-org/') {
            return Promise.resolve(Response.json({ slug: 'acme-org' }));
          }
          if (path.endsWith('/issues/')) {
            return Promise.resolve(
              Response.json([
                {
                  id: 'sen-1',
                  level: 'error',
                  count: '42',
                  lastSeen: OBSERVED.toISOString(),
                  project: { slug: 'web' },
                },
              ])
            );
          }
          if (path.endsWith('/releases/')) {
            return Promise.resolve(
              Response.json([
                {
                  version: 'v2.4.0',
                  dateCreated: OBSERVED.toISOString(),
                  lastDeploy: { environment: 'production', dateFinished: OBSERVED.toISOString() },
                },
              ])
            );
          }
          if (path.endsWith('/audit-logs/')) {
            return Promise.resolve(
              Response.json({
                rows: [
                  {
                    id: 10,
                    event: 'org.token.create',
                    dateCreated: OBSERVED.toISOString(),
                    actor: { id: 'su1' },
                  },
                ],
              })
            );
          }
        }
        if (host === 'api.datadoghq.com') {
          if (path === '/api/v1/validate') return Promise.resolve(Response.json({ valid: true }));
          if (path === '/api/v2/security_monitoring/signals/search') {
            return Promise.resolve(
              Response.json({
                data: [
                  {
                    id: 'dd-sig-1',
                    attributes: {
                      timestamp: OBSERVED.toISOString(),
                      severity: 'high',
                      workflow: { rule: { id: 'rule-cred-stuffing' } },
                    },
                  },
                ],
              })
            );
          }
          if (path === '/api/v2/audit/events/search') {
            return Promise.resolve(
              Response.json({
                data: [
                  {
                    id: 'dd-aud-1',
                    attributes: {
                      timestamp: OBSERVED.toISOString(),
                      attributes: {
                        evt: { name: 'api_key.created', outcome: 'success' },
                        usr: { id: 'dd-u1' },
                        asset: { type: 'api_key', id: 'key-99' },
                      },
                    },
                  },
                ],
              })
            );
          }
        }
        return Promise.resolve(new Response('not found', { status: 404 }));
      };

      // MAX_TARGETS_PER_TICK is 5, so run two ticks to poll all 7 configured feeds cleanly.
      await collectProviders(db, NOW, env, stub);
      await collectProviders(db, NOW, env, stub);

      const okFeeds = await db<
        { provider: string; last_inserted: number; last_error: string | null }[]
      >`
        select provider, last_inserted, last_error
        from provider_feeds
        where configured
        order by provider`;
      expect(okFeeds.map((f) => f.provider)).toEqual([
        'auth0',
        'datadog',
        'gitlab',
        'google_workspace',
        'okta',
        'sentry',
        'vercel',
      ]);
      expect(okFeeds.every((f) => f.last_error === null && f.last_inserted > 0)).toBe(true);

      // GitLab and Vercel production deploys enqueue post-deploy drift.hosted checks.
      const driftJobs = await db`select dedupe_key from scan_jobs where kind = 'drift.hosted'`;
      expect(driftJobs.length).toBeGreaterThanOrEqual(1);

      // Health checks succeed for all 7 providers.
      const feeds = configuredFeeds(env).filter(
        (f): f is RemoteFeed => f.configured && 'credential' in f
      );
      const byProvider = new Map(feeds.map((f) => [f.provider, f] as const));
      expect(await checkGitLabHealth(byProvider.get('gitlab')!, NOW, stub)).toEqual({
        ok: true,
        provider: 'gitlab',
      });
      expect(await checkVercelHealth(byProvider.get('vercel')!, NOW, stub)).toEqual({
        ok: true,
        provider: 'vercel',
      });
      expect(await checkOktaHealth(byProvider.get('okta')!, NOW, stub)).toEqual({
        ok: true,
        provider: 'okta',
      });
      expect(await checkAuth0Health(byProvider.get('auth0')!, NOW, stub)).toEqual({
        ok: true,
        provider: 'auth0',
      });
      expect(
        await checkGoogleWorkspaceHealth(byProvider.get('google_workspace')!, NOW, stub)
      ).toEqual({
        ok: true,
        provider: 'google_workspace',
      });
      expect(await checkSentryHealth(byProvider.get('sentry')!, NOW, stub)).toEqual({
        ok: true,
        provider: 'sentry',
      });
      expect(await checkDatadogHealth(byProvider.get('datadog')!, NOW, stub)).toEqual({
        ok: true,
        provider: 'datadog',
      });
    }));

  it('paginates Auth0 logs, preserves sanitized user_agent, classifies signup/reset/revocation/leak events, advances bursts, and fails closed on single-ms window_full', async () => {
    const feed: RemoteFeed = {
      provider: 'auth0',
      source: 'provider-auth0-0123456789abcdef',
      label: 'Acme Auth0',
      configured: true,
      resource: 'acme.us.auth0.com',
      credential: 'synthetic-auth0-token-1234567890',
    };
    const seenPages: string[] = [];
    const pagedFetcher: typeof fetch = (input) => {
      const u = urlOf(input);
      if (u.pathname === '/api/v2/logs') {
        const page = u.searchParams.get('page') ?? '0';
        seenPages.push(page);
        if (page === '0') {
          return Promise.resolve(
            Response.json(
              Array.from({ length: 100 }, (_, i) => ({
                log_id: `p0-${i}`,
                date: OBSERVED.toISOString(),
                type:
                  i === 0
                    ? 'ss'
                    : i === 1
                      ? 'pwd_leak'
                      : i === 2
                        ? 'scpr'
                        : i === 3
                          ? 'scpr'
                          : i === 4
                            ? 'srrt'
                            : 'fcoa',
                // Include client_id on scpr rows so target precedence keeps distinct user targets.
                client_id: 'oauth-app-1',
                ...(i === 2
                  ? { user_name: '  Alice@Example.Test  ' }
                  : i === 3
                    ? { user_name: 'alice@example.test' }
                    : { user_name: `user-${i}@example.test` }),
                ip: '198.51.100.10',
                user_agent: i === 0 ? 'SyntheticUA/2.0\0 ' : 'SyntheticUA/2.0',
              }))
            )
          );
        }
        return Promise.resolve(
          Response.json([
            {
              log_id: 'p1-0',
              date: OBSERVED.toISOString(),
              type: 'limit_sul',
              ip: '198.51.100.11',
              user_agent: '   ',
            },
          ])
        );
      }
      if (u.pathname === '/api/v2/guardian/factors') return Promise.resolve(Response.json([]));
      if (u.pathname === '/api/v2/connections') return Promise.resolve(Response.json([]));
      return Promise.resolve(new Response(null, { status: 404 }));
    };

    const result = await collectAuth0(
      feed,
      NOW,
      null,
      new Date(NOW.getTime() - 3600_000),
      pagedFetcher,
      undefined,
      fakeClock()
    );
    expect(seenPages).toEqual(['0', '1']);
    expect(result.events).toHaveLength(101);
    for (const ev of result.events) {
      expect(() => eventInputSchema.parse(ev)).not.toThrow();
    }
    expect(result.events[0]).toMatchObject({
      action: 'account_created',
      outcome: 'success',
      user_agent: 'SyntheticUA/2.0',
      target: { kind: 'user' },
    });
    expect(result.events[1]).toMatchObject({ action: 'sign_in_failed', outcome: 'denied' });
    expect(result.events[2]).toMatchObject({
      action: 'password_reset_requested',
      outcome: 'success',
      target: { kind: 'user' },
    });
    // Trimmed case-folded user_name variants hash to the exact same user target even with client_id set.
    expect(result.events[2]?.target?.id).toBe(result.events[3]?.target?.id);
    expect(result.events[2]?.target?.id).not.toBe(result.events[0]?.target?.id);
    expect(result.events[4]).toMatchObject({
      action: 'session_revoked',
      outcome: 'success',
    });
    expect(result.events[100]).toMatchObject({ action: 'rate_limit_counted', outcome: 'denied' });
    expect(result.events[100]?.user_agent).toBeUndefined();

    // Multi-timestamp burst across all 10 pages advances safely to lastMs - 1 ms without deadlocking,
    // and still replays the ten minutes before the checkpoint.
    const cursor = new Date(NOW.getTime() - 30 * 60_000);
    const seenFromQueries: string[] = [];
    const burstFetcher: typeof fetch = (input) => {
      const u = urlOf(input);
      if (u.pathname === '/api/v2/logs') {
        const q = u.searchParams.get('q') ?? '';
        const page = Number(u.searchParams.get('page') ?? '0');
        if (page === 0) seenFromQueries.push(q);
        const startsAtCursor = q.includes(`date:[${cursor.toISOString()}`);
        const baseMs = startsAtCursor ? cursor.getTime() + 1_000 : cursor.getTime() - 9 * 60_000;
        return Promise.resolve(
          Response.json(
            Array.from({ length: 100 }, (_, i) => ({
              log_id: `${startsAtCursor ? 'retry' : 'overlap'}-${page}-${i}`,
              date: new Date(baseMs + (page * 100 + i) * 500).toISOString(),
              type: 'fcoa',
              ip: '198.51.100.12',
              user_agent: 'SyntheticBurst/1.0',
            }))
          )
        );
      }
      return Promise.resolve(Response.json([]));
    };
    const burstResult = await collectAuth0(
      feed,
      NOW,
      cursor,
      new Date(NOW.getTime() - 7200_000),
      burstFetcher,
      undefined,
      fakeClock()
    );
    expect(seenFromQueries).toHaveLength(2);
    expect(burstResult.through.getTime()).toBeGreaterThan(cursor.getTime());
    expect(burstResult.events).toHaveLength(999 + 1_000);
    for (const ev of burstResult.events) {
      expect(() => eventInputSchema.parse(ev)).not.toThrow();
    }

    // Overflowing all 10 pages at a single unadvanceable timestamp fails closed with window_full.
    const fullFetcher: typeof fetch = (input) => {
      const u = urlOf(input);
      if (u.pathname === '/api/v2/logs') {
        const page = u.searchParams.get('page') ?? '0';
        return Promise.resolve(
          Response.json(
            Array.from({ length: 100 }, (_, i) => ({
              log_id: `full-${page}-${i}`,
              date: OBSERVED.toISOString(),
              type: 'fcoa',
              ip: '198.51.100.12',
              user_agent: 'SyntheticBurst/1.0',
            }))
          )
        );
      }
      return Promise.resolve(Response.json([]));
    };
    await expect(
      collectAuth0(
        feed,
        NOW,
        null,
        new Date(NOW.getTime() - 3600_000),
        fullFetcher,
        undefined,
        fakeClock()
      )
    ).rejects.toThrow('window_full');
  });
});

describe('Auth0 log reads that stop early', () => {
  const feed: RemoteFeed = {
    provider: 'auth0',
    source: 'provider-auth0-0123456789abcdef',
    label: 'Acme Auth0',
    configured: true,
    resource: 'acme.us.auth0.com',
    credential: 'synthetic-auth0-token-1234567890',
  };
  const cursor = new Date(NOW.getTime() - 30 * 60_000);
  const createdAt = new Date(NOW.getTime() - 7200_000);
  const fullPage = (fromMs: number, page: number) =>
    Response.json(
      Array.from({ length: 100 }, (_, i) => ({
        log_id: `log-${fromMs}-${page}-${i}`,
        date: new Date(fromMs + (page * 100 + i) * 100).toISOString(),
        type: 'fp',
        user_name: 'alice@example.test',
        ip: '198.51.100.12',
        user_agent: 'SyntheticBurst/1.0',
      }))
    );
  const stops: [string, () => Promise<Response>, string][] = [
    [
      'a 429',
      () => Promise.resolve(new Response(null, { status: 429, headers: { 'retry-after': '600' } })),
      'rate_limited',
    ],
    [
      'the time limit',
      () => Promise.reject(new DOMException('The operation timed out.', 'TimeoutError')),
      'unreachable',
    ],
  ];

  it.each(stops)('keeps the full pages read before %s', async (_name, stop) => {
    const pages: string[] = [];
    const result = await collectAuth0(
      feed,
      NOW,
      cursor,
      createdAt,
      (input) => {
        const u = urlOf(input);
        const page = Number(u.searchParams.get('page') ?? '0');
        pages.push(`${u.pathname}#${page}`);
        return page < 3 ? Promise.resolve(fullPage(cursor.getTime() + 1_000, page)) : stop();
      },
      undefined,
      fakeClock()
    );
    // The row at the boundary millisecond is left for the next poll, and no posture check follows.
    const lastMs = cursor.getTime() + 1_000 + 299 * 100;
    expect(result.through.getTime()).toBe(lastMs - 1);
    expect(result.events).toHaveLength(299);
    expect(pages).toEqual([0, 1, 2, 3].map((page) => `/api/v2/logs#${page}`));
  });

  const shortPage = (atMs: number, id: string) =>
    Response.json([
      { log_id: id, date: new Date(atMs).toISOString(), type: 'fp', ip: '198.51.100.12' },
    ]);
  const isReplay = (u: URL) => u.searchParams.get('sort') === 'date:-1';

  const unavailable = () => Promise.resolve(new Response(null, { status: 503 }));

  it.each([...stops, ['a 503', unavailable, 'http_error'] as const])(
    'keeps new entries and repeats the replay when it is stopped by %s',
    async (_name, stop, kind) => {
      for (const [minutesBehind, readable, repeated] of [
        [7, 0, true],
        [29, 2, true],
        // A tenant that never answers in full must not hold the checkpoint for good.
        [30, 2, false],
      ] as const) {
        const from = new Date(NOW.getTime() - minutesBehind * 60_000);
        const asked: string[] = [];
        const result = await collectAuth0(
          feed,
          NOW,
          from,
          createdAt,
          (input) => {
            const u = urlOf(input);
            const page = Number(u.searchParams.get('page') ?? '0');
            asked.push(isReplay(u) ? `replay#${page}` : `${u.pathname}#${page}`);
            if (!isReplay(u)) return Promise.resolve(shortPage(from.getTime() + 1_000, 'new'));
            return page < readable
              ? Promise.resolve(fullPage(from.getTime() - 9 * 60_000, page))
              : stop();
          },
          undefined,
          fakeClock()
        );
        expect(result.through).toEqual(repeated ? from : new Date(NOW.getTime() - 2 * 60_000));
        expect(result.events).toHaveLength(1 + readable * 100);
        expect(result.retryAfterMs).toBe(kind === 'rate_limited' ? 600_000 : undefined);
        // The settings are not read in a poll that the tenant has cut short.
        expect(asked).toEqual([
          '/api/v2/logs#0',
          ...Array.from({ length: readable + 1 }, (_, page) => `replay#${page}`),
        ]);
      }
    }
  );

  it('shows a refused poll as rate limited, waits as asked and then reads the skipped replay', () =>
    withRuntimeTestDb(async (db) => {
      const env = {
        PANOPTES_PROVIDER_AUTH0_DOMAIN: 'Auth=acme.us.auth0.com',
        PANOPTES_PROVIDER_AUTH0_TOKEN: 'synthetic-auth0-token-1234567890',
      };
      const minute = (n: number) => new Date(NOW.getTime() + n * 60_000);
      let readable = [minute(-20)];
      const poll = async (at: number, retryAfter?: string) => {
        await collectProviders(db, minute(at), env, (input) => {
          const u = urlOf(input);
          if (retryAfter !== undefined && isReplay(u))
            return Promise.resolve(
              new Response(null, { status: 429, headers: { 'retry-after': retryAfter } })
            );
          const [from = 0, to = 0] = [
            ...(u.searchParams.get('q') ?? '').matchAll(/\d{4}-[^ \]]+Z/g),
          ].map((match) => Date.parse(match[0]));
          return Promise.resolve(
            Response.json(
              u.pathname === '/api/v2/logs'
                ? readable
                    .filter((date) => date.getTime() >= from && date.getTime() <= to)
                    .map((date) => ({
                      log_id: `log-${date.toISOString()}`,
                      date: date.toISOString(),
                      type: 'fp',
                    }))
                : []
            )
          );
        });
        const [state] = await db`
          select last_error, last_ok_at, collected_through, next_attempt_at,
                 (select count(*)::int from events where source = provider_feeds.source) as stored
          from provider_feeds where provider = 'auth0'`;
        return state;
      };

      expect(await poll(0)).toMatchObject({ stored: 1, last_error: null });
      readable = [...readable, minute(1)];
      const held = { stored: 2, last_error: 'rate_limited', collected_through: minute(-2) };
      // Never sooner than five minutes after a refusal, also when the checkpoint falls behind.
      expect(await poll(5, '5')).toEqual({
        ...held,
        last_ok_at: minute(5),
        next_attempt_at: minute(10),
      });
      expect(await poll(10, '5')).toMatchObject({ ...held, next_attempt_at: minute(15) });
      expect(await poll(15, '3600')).toMatchObject({ ...held, next_attempt_at: minute(75) });
      // This entry was written before the first checkpoint and became readable after it.
      readable = [...readable, minute(-8)];
      expect(await poll(74)).toMatchObject(held);
      expect(await poll(75)).toEqual({
        stored: 3,
        last_error: null,
        last_ok_at: minute(75),
        collected_through: minute(73),
        next_attempt_at: minute(80),
      });
    }));

  it('reads late entries and settings when a poll cannot hold all new entries', async () => {
    const asked: string[] = [];
    const result = await collectAuth0(
      feed,
      NOW,
      cursor,
      createdAt,
      (input) => {
        const u = urlOf(input);
        asked.push(isReplay(u) ? 'replay' : u.pathname);
        if (u.pathname === '/api/v2/guardian/factors')
          return Promise.resolve(Response.json([{ name: 'otp', enabled: false }]));
        if (u.pathname !== '/api/v2/logs') return Promise.resolve(Response.json([]));
        return Promise.resolve(
          isReplay(u)
            ? shortPage(cursor.getTime() - 60_000, 'late')
            : fullPage(cursor.getTime() + 1_000, Number(u.searchParams.get('page') ?? '0'))
        );
      },
      undefined,
      fakeClock()
    );
    expect(asked.slice(10)).toEqual(['replay', '/api/v2/guardian/factors', '/api/v2/connections']);
    expect(result.through.getTime()).toBe(cursor.getTime() + 1_000 + 999 * 100 - 1);
    expect(result.events).toHaveLength(999 + 1 + 1);
    expect(result.events.at(-1)?.action).toBe('idp_mfa_bypassed');
  });

  it('gives the settings a turn before the logs of a tenant that allows few requests', async () => {
    const day = Array.from({ length: 288 }, (_, i) => new Date(NOW.getTime() + i * 5 * 60_000));
    const read = async (at: Date, minutesBehind: number, allowed: number) => {
      const asked: string[] = [];
      const from = new Date(at.getTime() - minutesBehind * 60_000);
      const result = collectAuth0(
        feed,
        at,
        from,
        createdAt,
        (input) => {
          const u = urlOf(input);
          asked.push(u.pathname.split('/').at(-1)!);
          if (asked.length > allowed) return stops[0]![1]();
          return Promise.resolve(
            u.pathname === '/api/v2/logs'
              ? shortPage(from.getTime() + 1_000, 'new')
              : Response.json([])
          );
        },
        undefined,
        fakeClock()
      );
      return { asked, failed: await result.then(() => false).catch(() => true) };
    };
    // Whatever the time between two polls, some poll of the day starts with the settings. The
    // checkpoint is two minutes older than that time.
    for (const every of [1, 3, 12]) {
      const polls = await Promise.all(
        day.filter((_, i) => i % every === 0).map((at) => read(at, every * 5 + 2, 3))
      );
      const first = polls.filter(({ asked }) => asked[0] === 'factors');
      expect(first.length).toBeGreaterThan(0);
      expect(first.length).toBeLessThan(polls.length / 5);
      for (const { asked } of first)
        expect(asked).toEqual(['factors', 'connections', 'logs', 'logs']);
      expect(polls.every(({ failed }) => !failed)).toBe(true);
    }
    // A tenant that allows a single request still gets its logs read once the checkpoint is old.
    const slow = await Promise.all(day.map((at) => read(at, 66, 1)));
    expect(slow.every(({ asked, failed }) => asked[0] === 'logs' && !failed)).toBe(true);
  });

  describe('in a poll that starts with the settings', () => {
    const slot = 5 * 60_000;
    const at = new Date(Math.ceil(NOW.getTime() / (13 * slot)) * 13 * slot);
    const from = new Date(at.getTime() - 7 * 60_000);
    const weak = {
      factors: [{ name: 'otp', enabled: false }],
      connections: [
        {
          id: 'con_1',
          name: 'Users',
          strategy: 'auth0',
          options: { brute_force_protection: false },
        },
      ],
    };
    const poll = async (answer: (path: string) => Promise<Response> | undefined) => {
      const asked: string[] = [];
      const result = collectAuth0(
        feed,
        at,
        from,
        createdAt,
        (input) => {
          const path = urlOf(input).pathname.split('/').at(-1)!;
          asked.push(path);
          return (
            answer(path) ??
            Promise.resolve(
              path === 'logs'
                ? shortPage(from.getTime() + 1_000, 'new')
                : Response.json(weak[path as keyof typeof weak])
            )
          );
        },
        undefined,
        fakeClock()
      );
      return { asked, result: await result.catch((error: unknown) => error) };
    };
    const refuse = stops[0]![1];

    it.each([
      ['connections', ['factors', 'connections'], ['idp_mfa_bypassed']],
      ['logs', ['factors', 'connections', 'logs'], ['idp_mfa_bypassed', 'iam_policy_changed']],
    ])('keeps the settings it read when %s are refused', async (refused, requests, actions) => {
      const { asked, result } = await poll((path) => (path === refused ? refuse() : undefined));
      expect(asked).toEqual(requests);
      expect(result).toMatchObject({
        through: from,
        retryAfterMs: 600_000,
        events: actions.map((action) => ({ action })),
      });
    });

    it('fails when the first request is refused, and asks for nothing else', async () => {
      const { asked, result } = await poll(refuse);
      expect(asked).toEqual(['factors']);
      expect(result).toMatchObject({ kind: 'rate_limited', retryMs: 600_000 });
    });

    it('still reads the logs when the settings do not answer in their share of the time', async () => {
      const timeout = vi
        .spyOn(AbortSignal, 'timeout')
        .mockImplementation((ms) =>
          ms < 20_000 ? AbortSignal.abort() : new AbortController().signal
        );
      try {
        const { asked, result } = await poll(() => undefined);
        expect(asked).toEqual(['logs', 'logs']);
        expect(result).toMatchObject({ through: new Date(at.getTime() - 2 * 60_000) });
      } finally {
        timeout.mockRestore();
      }
    });
  });

  it('moves on when the replay is refused and a poll cannot hold all new entries', async () => {
    const result = await collectAuth0(
      feed,
      NOW,
      new Date(NOW.getTime() - 7 * 60_000),
      createdAt,
      (input) => {
        const u = urlOf(input);
        const page = Number(u.searchParams.get('page') ?? '0');
        return isReplay(u)
          ? stops[0]![1]()
          : Promise.resolve(fullPage(NOW.getTime() - 7 * 60_000 + 1_000, page));
      },
      undefined,
      fakeClock()
    );
    expect(result.through.getTime()).toBe(NOW.getTime() - 7 * 60_000 + 1_000 + 999 * 100 - 1);
    expect(result.retryAfterMs).toBe(600_000);
  });

  it('never moves the checkpoint past the range it asked for', async () => {
    const result = await collectAuth0(
      feed,
      NOW,
      cursor,
      createdAt,
      (input) => {
        const page = Number(urlOf(input).searchParams.get('page') ?? '0');
        return page === 0
          ? Promise.resolve(fullPage(NOW.getTime() - 2 * 60_000 - 5_000, 0))
          : stops[0]![1]();
      },
      undefined,
      fakeClock()
    );
    expect(result.through).toEqual(new Date(NOW.getTime() - 2 * 60_000));
  });

  it('still reports a broken row in the replay', async () => {
    await expect(
      collectAuth0(
        feed,
        NOW,
        cursor,
        createdAt,
        (input) =>
          Promise.resolve(
            isReplay(urlOf(input))
              ? Response.json([{ log_id: 'broken', date: 'yesterday', type: 'fp' }])
              : shortPage(cursor.getTime() + 1_000, 'new')
          ),
        undefined,
        fakeClock()
      )
    ).rejects.toMatchObject({ kind: 'malformed' });
  });

  it.each(['/api/v2/guardian/factors', '/api/v2/connections'])(
    'keeps the log pages when %s is rate limited',
    async (limited) => {
      const asked: string[] = [];
      const result = await collectAuth0(
        feed,
        NOW,
        cursor,
        createdAt,
        (input) => {
          const u = urlOf(input);
          asked.push(u.pathname);
          if (u.pathname === limited)
            return Promise.resolve(
              new Response(null, { status: 429, headers: { 'retry-after': '600' } })
            );
          return Promise.resolve(
            u.pathname === '/api/v2/logs'
              ? shortPage(cursor.getTime() + 1_000, 'new')
              : Response.json([])
          );
        },
        undefined,
        fakeClock()
      );
      expect(result.events).toHaveLength(1);
      expect(result.through).toEqual(new Date(NOW.getTime() - 2 * 60_000));
      expect(result.retryAfterMs).toBe(600_000);
      // The tenant is not asked again in a poll that it has refused.
      expect(asked.at(-1)).toBe(limited);
    }
  );

  it('stores an entry once when it is in both the new entries and the replay', async () => {
    const result = await collectAuth0(
      feed,
      NOW,
      cursor,
      createdAt,
      (input) =>
        Promise.resolve(
          urlOf(input).pathname === '/api/v2/logs'
            ? shortPage(cursor.getTime(), 'at-the-cursor')
            : Response.json([])
        ),
      undefined,
      fakeClock()
    );
    expect(result.events).toHaveLength(1);
  });

  it.each(stops)('reports %s when nothing new was read', async (_name, stop, kind) => {
    let requests = 0;
    await expect(
      collectAuth0(
        feed,
        NOW,
        cursor,
        createdAt,
        () => {
          requests += 1;
          return stop();
        },
        undefined,
        fakeClock()
      )
    ).rejects.toMatchObject({ kind, retryMs: kind === 'rate_limited' ? 600_000 : 0 });
    expect(requests).toBe(1);
  });

  it.each([
    [50, 500],
    [900, 900],
  ])(
    'spaces 22 requests that take %i ms each within the 20 second limit',
    async (latency, spacing) => {
      const clock = fakeClock();
      const startedAt: number[] = [];
      const result = await collectAuth0(
        feed,
        NOW,
        cursor,
        createdAt,
        (input) => {
          startedAt.push(clock.now());
          clock.advance(latency);
          const u = urlOf(input);
          if (u.pathname !== '/api/v2/logs') return Promise.resolve(Response.json([]));
          const page = Number(u.searchParams.get('page') ?? '0');
          if (isReplay(u)) return Promise.resolve(fullPage(cursor.getTime() - 9 * 60_000, page));
          return Promise.resolve(
            page < 9
              ? fullPage(cursor.getTime() + 1_000, page)
              : shortPage(cursor.getTime() + 600_000, 'last')
          );
        },
        undefined,
        clock
      );
      expect(result.events).toHaveLength(901 + 1_000);
      expect(startedAt).toHaveLength(22);
      expect(startedAt.slice(1).map((at, i) => at - startedAt[i]!)).toEqual(
        Array.from({ length: 21 }, () => spacing)
      );
      expect(clock.now() - startedAt[0]!).toBeLessThan(20_000);
    }
  );

  // Entries a second, milliseconds a page takes, and pages the tenant allows in one poll.
  it.each([
    [0.9, 4_000, 22],
    [1.6, 50, 22],
    [2, 2_100, 22],
    [1, 50, 5],
  ])(
    'keeps up with %d entries a second at %i ms a page and %i pages a poll',
    async (perSecond, latency, allowed) => {
      const start = NOW.getTime();
      const step = Math.round(1000 / perSecond);
      const stored = new Set<string>();
      let at = start;
      let through = new Date(start - 30 * 60_000);
      const first = through.getTime();
      while (at < start + 4 * 3600_000) {
        const clock = fakeClock();
        let asked = 0;
        const result = await collectAuth0(
          feed,
          new Date(at),
          through,
          createdAt,
          (input) => {
            asked += 1;
            if (asked > allowed)
              return Promise.resolve(
                new Response(null, { status: 429, headers: { 'retry-after': '60' } })
              );
            clock.advance(latency);
            if (clock.now() > 20_000) return stops[1]![1]();
            const u = urlOf(input);
            if (u.pathname !== '/api/v2/logs') return Promise.resolve(Response.json([]));
            const [from = 0, to = 0] = [
              ...(u.searchParams.get('q') ?? '').matchAll(/\d{4}-[^ \]]+Z/g),
            ].map((match) => Date.parse(match[0]));
            const page = Number(u.searchParams.get('page') ?? '0');
            const low = Math.ceil(from / step);
            const high = Math.floor(to / step);
            const rows: object[] = [];
            for (let i = page * 100; i < page * 100 + 100 && low + i <= high; i += 1) {
              const n = isReplay(u) ? high - i : low + i;
              rows.push({ log_id: `log-${n}`, date: new Date(n * step).toISOString(), type: 'fp' });
            }
            return Promise.resolve(Response.json(rows));
          },
          undefined,
          clock
        );
        for (const event of result.events) stored.add(event.event_id ?? '');
        through = result.through;
        const normal = at - through.getTime() > 10 * 60_000 ? 60_000 : 5 * 60_000;
        at += Math.max(normal, result.retryAfterMs ?? 0);
      }
      expect(at - through.getTime()).toBeLessThan(15 * 60_000);
      // Nothing between the first checkpoint and the last one is missing.
      expect(stored.size).toBeGreaterThanOrEqual(
        Math.floor(through.getTime() / step) - Math.ceil(first / step)
      );
    }
  );

  it('reads past an unusable user_name or user_agent and still refuses a broken row', async () => {
    const row = (id: string, extra: Record<string, unknown>) => ({
      log_id: id,
      date: OBSERVED.toISOString(),
      type: 'fp',
      client_id: 'oauth-app-1',
      ip: '198.51.100.12',
      ...extra,
    });
    const read = (rows: unknown[]) =>
      collectAuth0(
        feed,
        NOW,
        null,
        createdAt,
        (input) =>
          Promise.resolve(Response.json(urlOf(input).pathname === '/api/v2/logs' ? rows : [])),
        undefined,
        fakeClock()
      );
    const result = await read([
      row('null-fields', { user_name: null, user_agent: null }),
      row('wrong-types', { user_name: 42, user_agent: { name: 'SyntheticUA/2.0' } }),
      row('usable', { user_name: 'alice@example.test', user_agent: 'SyntheticUA/2.0' }),
    ]);
    expect(result.events.map((event) => [event.target?.kind, event.user_agent])).toEqual([
      ['api_key', undefined],
      ['api_key', undefined],
      ['user', 'SyntheticUA/2.0'],
    ]);
    for (const broken of [{ log_id: null }, { date: 'yesterday' }, { type: 7 }])
      await expect(read([row('broken', broken)])).rejects.toMatchObject({ kind: 'malformed' });
  });
});
