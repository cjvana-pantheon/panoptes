// The worker binds each enabled feed to an explicit scope or a restricted credential.
// The worker never borrows a login from other features. Nothing in the API can set
// the host or pathname of a request, or supply a credential.
import { createHash } from 'node:crypto';
import { isAbsolute } from 'node:path';
import type { ProviderName } from '@panoptes/core';
import { validateHttpsOrigin } from './read.js';

export type Environment = Readonly<Record<string, string | undefined>>;

interface Target {
  provider: ProviderName;
  label: string;
  source: string;
}
type RemoteProvider = Exclude<ProviderName, 'dependabot'>;
type Scope = Target & { configured: true; resource: string };
type Access =
  | {
      provider: RemoteProvider;
      credential: string;
      /** Optional validated fixed HTTPS origin for tenant/self-hosted providers. */
      origin?: string;
      /** Non-secret or file-path provider options parsed from worker env. */
      options?: Readonly<Record<string, string>>;
    }
  | { provider: 'netlify' | 'dependabot'; local: true };
export type EnabledFeed = Scope & Access;
export type LocalFeed = Extract<EnabledFeed, { local: true }>;
export type RemoteFeed = Extract<EnabledFeed, { credential: string }>;
export type Feed = EnabledFeed | (Target & { configured: false; error: 'invalid_setting' | null });

const REPOSITORY = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/;
const GITLAB_PROJECT = /^[a-z0-9][a-z0-9._-]{0,63}(?:\/[a-z0-9][a-z0-9._-]{0,100})+$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const AWS_ACCOUNT_REGION = /^[0-9]{12}:[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const GCP_PROJECT = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const AZURE_TENANT =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?::[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})?$/;
const VERCEL_PROJECT = /^[a-z0-9][a-z0-9._-]{1,100}$/;
const OKTA_ORG = /^[a-z0-9][a-z0-9-]{0,62}\.(?:okta\.com|oktapreview\.com|okta-emea\.com)$/;
const AUTH0_DOMAIN = /^[a-z0-9][a-z0-9-]{0,62}\.(?:(?:us|eu|au|jp|uk)\.)?auth0\.com$/;
const GWORKSPACE_CUSTOMER = /^(?:my_customer|c[a-z0-9]{6,16})$/;
const SENTRY_ORG = /^[a-z0-9][a-z0-9_-]{0,62}(?:\/[a-z0-9][a-z0-9_-]{0,62})?$/;
const DATADOG_SITE =
  /^(?:datadoghq\.com|us3\.datadoghq\.com|us5\.datadoghq\.com|datadoghq\.eu|ap1\.datadoghq\.com|ddog-gov\.com)$/;

const RESOURCE: Partial<Record<Exclude<ProviderName, 'stripe'>, RegExp>> = {
  github: REPOSITORY,
  dependabot: REPOSITORY,
  netlify: UUID,
  supabase: /^[a-z0-9]{20}$/,
  cloudflare: /^[a-f0-9]{32}$/,
  aws: AWS_ACCOUNT_REGION,
  gcp: GCP_PROJECT,
  azure: AZURE_TENANT,
  gitlab: GITLAB_PROJECT,
  vercel: VERCEL_PROJECT,
  okta: OKTA_ORG,
  auth0: AUTH0_DOMAIN,
  google_workspace: GWORKSPACE_CUSTOMER,
  sentry: SENTRY_ORG,
  datadog: DATADOG_SITE,
};

const LABEL = /^[A-Za-z][A-Za-z0-9._-]{0,47}$/;
const TOKEN_VALUE = /^[!-~]{1,4096}$/;
export const MAX_TARGETS = 60;
const MAX_PER_PROVIDER = 10;
const MAX_GCP_PROJECTS = 500;
const GCP_INVENTORY_MINUTES = { least: 15, most: 1440, usual: '60' };

export function digest(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function placeholder(provider: ProviderName, invalid: boolean): Feed {
  return {
    provider,
    source: 'provider-' + provider,
    label: provider,
    configured: false,
    error: invalid ? 'invalid_setting' : null,
  };
}

function isAbsoluteFilePath(value: string | undefined): value is string {
  return Boolean(value && !value.includes('\0') && isAbsolute(value) && value.length <= 512);
}

function targets(
  provider: Exclude<RemoteProvider, 'stripe'>,
  names: string | undefined,
  credential: string | undefined,
  extra?: { origin?: string; options?: Readonly<Record<string, string>> }
): Feed[] {
  if (!names && !credential) return [placeholder(provider, false)];
  if (!names || !credential || !TOKEN_VALUE.test(credential)) return [placeholder(provider, true)];
  return scopesFor(
    {
      provider,
      credential,
      ...(extra?.origin ? { origin: extra.origin } : {}),
      ...(extra?.options ? { options: extra.options } : {}),
    },
    names
  );
}

function scopesFor(access: Access, names: string, maxItems = MAX_PER_PROVIDER): Feed[] {
  const maxLength = Math.max(2048, maxItems * 100);
  const { provider } = access;
  const credential = 'credential' in access ? access.credential : undefined;
  const invalid = () => [placeholder(provider, true)];
  if (provider === 'stripe' || names.length > maxLength) return invalid();
  const pattern = RESOURCE[provider];
  if (!pattern) return invalid();
  const entries = names.split(',');
  const limit = provider === 'cloudflare' ? 1 : maxItems;
  if (entries.length > limit) return invalid();
  const feeds: EnabledFeed[] = [];
  const labels = new Set<string>();
  const scopes = new Set<string>();
  for (const raw of entries) {
    const fields = raw.trim().split('=');
    const resource = fields.at(-1)?.toLowerCase();
    const alias = fields.length === 2 ? fields[0] : undefined;
    if (
      !resource ||
      !pattern.test(resource) ||
      resource.includes('..') ||
      resource.endsWith('/.') ||
      fields.length > 2 ||
      (alias !== undefined && (!LABEL.test(alias) || alias === credential)) ||
      resource === credential?.toLowerCase() ||
      scopes.has(resource)
    )
      return invalid();
    const suffix = digest(resource).slice(0, 16);
    const label = alias ?? suffix.slice(0, 8);
    if (labels.has(label.toLowerCase())) return invalid();
    labels.add(label.toLowerCase());
    scopes.add(resource);
    feeds.push({
      ...access,
      resource,
      label,
      source: 'provider-' + provider + '-' + suffix,
      configured: true,
    });
  }
  return feeds;
}

function stripe(credential: string | undefined, scope: string | undefined): Feed {
  if (!credential) return placeholder('stripe', Boolean(scope));
  if (scope && (!LABEL.test(scope) || scope === credential)) return placeholder('stripe', true);
  const mode = /^rk_(test|live)_[a-zA-Z0-9]{8,300}$/.exec(credential)?.[1];
  if (!mode) return placeholder('stripe', true);
  // A stable local label keeps the checkpoint across key rotations while
  // allowing a new account in the same mode to start a separate timeline.
  const identity = scope ? mode + ':' + scope.toLowerCase() : mode;
  return {
    provider: 'stripe',
    label: scope ? scope + ' (' + mode + ')' : mode,
    resource: mode,
    source: 'provider-stripe-' + digest(identity).slice(0, 16),
    configured: true,
    credential,
  };
}

function netlifyTargets(env: Environment): Feed[] {
  const local = env.PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES;
  const sites = env.PANOPTES_PROVIDER_NETLIFY_SITES;
  const token = env.PANOPTES_PROVIDER_NETLIFY_TOKEN;
  if (!local) return targets('netlify', sites, token);
  if (sites || token) return [placeholder('netlify', true)];
  return scopesFor({ provider: 'netlify', local: true }, local);
}

function anyDefined(values: readonly (string | undefined)[]): boolean {
  return values.some((value) => value !== undefined && value !== '');
}

function awsTargets(env: Environment): Feed[] {
  const accounts = env.PANOPTES_PROVIDER_AWS_ACCOUNTS;
  const credsFile = env.PANOPTES_PROVIDER_AWS_CREDS_FILE;
  const accessKeyId = env.PANOPTES_PROVIDER_AWS_ACCESS_KEY_ID;
  const secretAccessKey = env.PANOPTES_PROVIDER_AWS_SECRET_ACCESS_KEY;
  const sessionToken = env.PANOPTES_PROVIDER_AWS_SESSION_TOKEN;
  const s3Buckets = env.PANOPTES_PROVIDER_AWS_S3_BUCKETS;
  if (!anyDefined([accounts, credsFile, accessKeyId, secretAccessKey, sessionToken, s3Buckets])) {
    return [];
  }
  if (!accounts) return [placeholder('aws', true)];
  const options: Record<string, string> = {};
  if (s3Buckets) options.s3Buckets = s3Buckets;
  if (credsFile) {
    if (!isAbsoluteFilePath(credsFile)) return [placeholder('aws', true)];
    options.credsFile = credsFile;
    return scopesFor({ provider: 'aws', credential: 'file-credentials', options }, accounts);
  }
  if (
    !accessKeyId ||
    !secretAccessKey ||
    !/^[A-Z0-9]{16,128}$/.test(accessKeyId) ||
    !TOKEN_VALUE.test(secretAccessKey) ||
    (sessionToken !== undefined && sessionToken !== '' && !TOKEN_VALUE.test(sessionToken))
  ) {
    return [placeholder('aws', true)];
  }
  options.accessKeyId = accessKeyId;
  if (sessionToken) options.sessionToken = sessionToken;
  return scopesFor({ provider: 'aws', credential: secretAccessKey, options }, accounts);
}

function gcpTargets(env: Environment): Feed[] {
  const projects = env.PANOPTES_PROVIDER_GCP_PROJECTS;
  const saFile = env.PANOPTES_PROVIDER_GCP_SA_FILE;
  const token = env.PANOPTES_PROVIDER_GCP_TOKEN;
  if (!anyDefined([projects, saFile, token])) return [];
  if (!projects) return [placeholder('gcp', true)];
  const inventoryMinutes =
    env.PANOPTES_PROVIDER_GCP_INVENTORY_MINUTES || GCP_INVENTORY_MINUTES.usual;
  if (
    !/^[0-9]{1,4}$/.test(inventoryMinutes) ||
    Number(inventoryMinutes) < GCP_INVENTORY_MINUTES.least ||
    Number(inventoryMinutes) > GCP_INVENTORY_MINUTES.most
  ) {
    return [placeholder('gcp', true)];
  }
  if (saFile) {
    if (!isAbsoluteFilePath(saFile)) return [placeholder('gcp', true)];
    return scopesFor(
      { provider: 'gcp', credential: 'sa-file', options: { saFile, inventoryMinutes } },
      projects,
      MAX_GCP_PROJECTS
    );
  }
  if (!token || !TOKEN_VALUE.test(token)) return [placeholder('gcp', true)];
  return scopesFor(
    { provider: 'gcp', credential: token, options: { inventoryMinutes } },
    projects,
    MAX_GCP_PROJECTS
  );
}

function azureTargets(env: Environment): Feed[] {
  const tenants = env.PANOPTES_PROVIDER_AZURE_TENANTS;
  const credsFile = env.PANOPTES_PROVIDER_AZURE_CREDS_FILE;
  const token = env.PANOPTES_PROVIDER_AZURE_TOKEN;
  const clientId = env.PANOPTES_PROVIDER_AZURE_CLIENT_ID;
  const clientSecret = env.PANOPTES_PROVIDER_AZURE_CLIENT_SECRET;
  if (!anyDefined([tenants, credsFile, token, clientId, clientSecret])) return [];
  if (!tenants) return [placeholder('azure', true)];
  if (credsFile) {
    if (!isAbsoluteFilePath(credsFile)) return [placeholder('azure', true)];
    return scopesFor(
      { provider: 'azure', credential: 'creds-file', options: { credsFile } },
      tenants
    );
  }
  if (clientId || clientSecret) {
    if (
      !clientId ||
      !UUID.test(clientId.toLowerCase()) ||
      !clientSecret ||
      !TOKEN_VALUE.test(clientSecret)
    ) {
      return [placeholder('azure', true)];
    }
    return scopesFor(
      {
        provider: 'azure',
        credential: clientSecret,
        options: { clientId: clientId.toLowerCase() },
      },
      tenants
    );
  }
  if (!token || !TOKEN_VALUE.test(token)) return [placeholder('azure', true)];
  return scopesFor({ provider: 'azure', credential: token }, tenants);
}

function gitlabTargets(env: Environment): Feed[] {
  const projects = env.PANOPTES_PROVIDER_GITLAB_PROJECTS;
  const token = env.PANOPTES_PROVIDER_GITLAB_TOKEN;
  const rawOrigin = env.PANOPTES_PROVIDER_GITLAB_ORIGIN;
  const group = env.PANOPTES_PROVIDER_GITLAB_GROUP;
  if (!anyDefined([projects, token, rawOrigin, group])) return [];
  if (!projects || !token || !TOKEN_VALUE.test(token)) return [placeholder('gitlab', true)];
  const origin = rawOrigin ? validateHttpsOrigin(rawOrigin) : 'https://gitlab.com';
  if (origin === null) return [placeholder('gitlab', true)];
  const options: Record<string, string> = {};
  if (group) {
    if (!/^[A-Za-z0-9._/-]{1,120}$/.test(group) || group.includes('..')) {
      return [placeholder('gitlab', true)];
    }
    options.group = group;
  }
  return scopesFor(
    {
      provider: 'gitlab',
      credential: token,
      origin,
      ...(Object.keys(options).length > 0 ? { options } : {}),
    },
    projects
  );
}

function vercelTargets(env: Environment): Feed[] {
  const projects = env.PANOPTES_PROVIDER_VERCEL_PROJECTS;
  const token = env.PANOPTES_PROVIDER_VERCEL_TOKEN;
  const teamId = env.PANOPTES_PROVIDER_VERCEL_TEAM_ID;
  if (!anyDefined([projects, token, teamId])) return [];
  if (!projects || !token || !TOKEN_VALUE.test(token)) return [placeholder('vercel', true)];
  const options: Record<string, string> = {};
  if (teamId) {
    if (!/^[A-Za-z0-9_-]{4,80}$/.test(teamId)) return [placeholder('vercel', true)];
    options.teamId = teamId;
  }
  return scopesFor(
    {
      provider: 'vercel',
      credential: token,
      origin: 'https://api.vercel.com',
      ...(Object.keys(options).length > 0 ? { options } : {}),
    },
    projects
  );
}

function oktaTargets(env: Environment): Feed[] {
  const org = env.PANOPTES_PROVIDER_OKTA_ORG;
  const token = env.PANOPTES_PROVIDER_OKTA_TOKEN;
  if (!anyDefined([org, token])) return [];
  if (!org || !token || !TOKEN_VALUE.test(token)) return [placeholder('okta', true)];
  const feeds = scopesFor({ provider: 'okta', credential: token }, org, 1);
  return feeds.map((feed) =>
    feed.configured && 'credential' in feed ? { ...feed, origin: `https://${feed.resource}` } : feed
  );
}

function auth0Targets(env: Environment): Feed[] {
  const domain = env.PANOPTES_PROVIDER_AUTH0_DOMAIN;
  const token = env.PANOPTES_PROVIDER_AUTH0_TOKEN;
  if (!anyDefined([domain, token])) return [];
  if (!domain || !token || !TOKEN_VALUE.test(token)) return [placeholder('auth0', true)];
  const feeds = scopesFor({ provider: 'auth0', credential: token }, domain, 1);
  return feeds.map((feed) =>
    feed.configured && 'credential' in feed ? { ...feed, origin: `https://${feed.resource}` } : feed
  );
}

function googleWorkspaceTargets(env: Environment): Feed[] {
  const customer =
    env.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_CUSTOMER ?? env.PANOPTES_PROVIDER_GWORKSPACE_CUSTOMER;
  const saFile =
    env.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SA_FILE ?? env.PANOPTES_PROVIDER_GWORKSPACE_SA_FILE;
  const token = env.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_TOKEN;
  const subject = env.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SUBJECT;
  if (!anyDefined([customer, saFile, token, subject])) return [];
  if (!customer) return [placeholder('google_workspace', true)];
  const options: Record<string, string> = {};
  if (subject) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(subject) || subject.length > 254) {
      return [placeholder('google_workspace', true)];
    }
    options.subject = subject;
  }
  if (saFile) {
    if (!isAbsoluteFilePath(saFile)) return [placeholder('google_workspace', true)];
    options.saFile = saFile;
    return scopesFor({ provider: 'google_workspace', credential: 'sa-file', options }, customer, 1);
  }
  if (!token || !TOKEN_VALUE.test(token)) return [placeholder('google_workspace', true)];
  return scopesFor(
    {
      provider: 'google_workspace',
      credential: token,
      ...(Object.keys(options).length > 0 ? { options } : {}),
    },
    customer,
    1
  );
}

function sentryTargets(env: Environment): Feed[] {
  const org = env.PANOPTES_PROVIDER_SENTRY_ORG;
  const token = env.PANOPTES_PROVIDER_SENTRY_TOKEN;
  const rawOrigin = env.PANOPTES_PROVIDER_SENTRY_ORIGIN;
  if (!anyDefined([org, token, rawOrigin])) return [];
  if (!org || !token || !TOKEN_VALUE.test(token)) return [placeholder('sentry', true)];
  const origin = rawOrigin ? validateHttpsOrigin(rawOrigin) : 'https://sentry.io';
  if (origin === null) return [placeholder('sentry', true)];
  return scopesFor({ provider: 'sentry', credential: token, origin }, org);
}

function datadogTargets(env: Environment): Feed[] {
  const site = env.PANOPTES_PROVIDER_DATADOG_SITE;
  const apiKey = env.PANOPTES_PROVIDER_DATADOG_API_KEY;
  const appKey = env.PANOPTES_PROVIDER_DATADOG_APP_KEY;
  if (!anyDefined([site, apiKey, appKey])) return [];
  if (!site || !apiKey || !appKey || !TOKEN_VALUE.test(apiKey) || !TOKEN_VALUE.test(appKey)) {
    return [placeholder('datadog', true)];
  }
  const feeds = scopesFor(
    { provider: 'datadog', credential: apiKey, options: { appKey } },
    site,
    1
  );
  return feeds.map((feed) =>
    feed.configured && 'credential' in feed
      ? { ...feed, origin: `https://api.${feed.resource}` }
      : feed
  );
}

export function configuredFeeds(env: Environment): Feed[] {
  const repositories = env.PANOPTES_PROVIDER_DEPENDABOT_REPOS;
  const feeds = [
    ...targets(
      'supabase',
      env.PANOPTES_PROVIDER_SUPABASE_REFS,
      env.PANOPTES_PROVIDER_SUPABASE_TOKEN
    ),
    ...targets('github', env.PANOPTES_PROVIDER_GITHUB_REPOS, env.PANOPTES_PROVIDER_GITHUB_TOKEN),
    ...netlifyTargets(env),
    ...(repositories ? scopesFor({ provider: 'dependabot', local: true }, repositories) : []),
    ...targets(
      'cloudflare',
      env.PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT,
      env.PANOPTES_PROVIDER_CLOUDFLARE_TOKEN
    ),
    stripe(env.PANOPTES_PROVIDER_STRIPE_KEY, env.PANOPTES_PROVIDER_STRIPE_SCOPE),
    ...awsTargets(env),
    ...gcpTargets(env),
    ...azureTargets(env),
    ...gitlabTargets(env),
    ...vercelTargets(env),
    ...oktaTargets(env),
    ...auth0Targets(env),
    ...googleWorkspaceTargets(env),
    ...sentryTargets(env),
    ...datadogTargets(env),
  ];
  // GCP projects are polled from a share of their own, so a long list takes no more of this limit
  // than a full list of any other provider.
  const configured = feeds.filter((f) => f.configured);
  const projects = configured.filter((f) => f.provider === 'gcp').length;
  const counted = configured.length - Math.max(0, projects - MAX_PER_PROVIDER);
  if (counted > MAX_TARGETS) {
    return [...new Set(feeds.map((f) => f.provider))].map((p) =>
      placeholder(
        p,
        feeds.some((f) => f.provider === p && (f.configured || f.error !== null))
      )
    );
  }
  return feeds;
}
