// Client-side validation helpers mirroring backend Zod schemas in @panoptes/capabilities.
// Browser-safe (zero Node.js built-ins) so every screen validates operator input immediately
// without sending guaranteed HTTP 400 invalid_input requests.
import {
  IDENTIFIER_PATTERN,
  type AlertSinkKind,
  type ListValueType,
  isRepoName,
  reportInput,
} from '@panoptes/core';

export { IDENTIFIER_PATTERN, isRepoName };

export const SOURCE_PATTERN = /^[a-z0-9][a-z0-9._-]{0,99}$/;
export const BRANCH_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/;
export const COMMIT_SHA_PATTERN = /^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/;
export const JIRA_PROJECT_KEY_PATTERN = /^[A-Z][A-Z0-9_]{1,15}$/;
export const SLACK_WEBHOOK_SHAPE =
  /^https:\/\/hooks\.slack\.com\/services\/[A-Z0-9]{6,32}\/[A-Z0-9]{6,32}\/[A-Za-z0-9]{16,64}$/;
export const DISCORD_WEBHOOK_SHAPE =
  /^https:\/\/discord\.com\/api\/(?:v10\/)?webhooks\/[1-9][0-9]{15,19}\/[A-Za-z0-9_.-]{16,256}$/;
export const PAGERDUTY_KEY_SHAPE = /^[A-Za-z0-9_-]{16,128}$/;

const DOMAIN_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const LOCAL_DOMAIN_SUFFIXES = [
  'localhost',
  'local',
  'internal',
  'home.arpa',
  'test',
  'invalid',
  'example',
] as const;

const EMAIL_DOMAIN_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IDENTITY_ENTRY_PATTERN = /^(user|organisation|api_key|share_link):\S+$/;

/** True when `raw` matches the backend activity event `source` identifier pattern. */
export function isValidSource(raw: string): boolean {
  return SOURCE_PATTERN.test(raw.trim());
}

/** True when `raw` matches backend `IDENTIFIER_PATTERN` (1..300 safe ASCII identifier chars). */
export function isValidIdentifier(raw: string): boolean {
  return IDENTIFIER_PATTERN.test(raw.trim());
}

/** True when `raw` is a valid IPv4 literal (strict dotted-decimal, no leading zeros). */
export function isIpv4Address(raw: string): boolean {
  const parts = raw.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255);
}

/** True when `raw` is a valid IPv6 literal (standard compressed/full form, optional embedded IPv4). */
export function isIpv6Address(raw: string): boolean {
  if (raw.length < 2 || raw.length > 45 || raw.includes('%') || !raw.includes(':')) return false;
  if (raw.includes(':::')) return false;
  const halves = raw.split('::');
  if (halves.length > 2) return false;

  const parseGroups = (segment: string, allowIpv4Tail: boolean): number | null => {
    if (segment === '') return 0;
    const parts = segment.split(':');
    let count = 0;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i] ?? '';
      if (allowIpv4Tail && i === parts.length - 1 && part.includes('.')) {
        if (!isIpv4Address(part)) return null;
        count += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(part)) {
        count += 1;
      } else {
        return null;
      }
    }
    return count;
  };

  if (halves.length === 1) {
    return parseGroups(halves[0] ?? '', true) === 8;
  }
  const left = parseGroups(halves[0] ?? '', false);
  const right = parseGroups(halves[1] ?? '', true);
  if (left === null || right === null) return false;
  return left + right < 8;
}

/** Browser-safe mirror of `packages/capabilities/src/detect/net.ts` `isAddressOrBlock`. */
export function isAddressOrBlock(raw: string): boolean {
  const value = raw.trim();
  if (!value || value.length > 49 || value.includes('%')) return false;
  const [host = '', prefix, ...extra] = value.split('/');
  if (extra.length > 0) return false;
  const ipv4 = isIpv4Address(host);
  const ipv6 = !ipv4 && isIpv6Address(host);
  if (!ipv4 && !ipv6) return false;
  if (prefix === undefined) return true;
  if (!/^(0|[1-9][0-9]{0,2})$/.test(prefix)) return false;
  return Number(prefix) <= (ipv4 ? 32 : 128);
}

/** Strips an optional http(s):// scheme, path, query, fragment, port, and trailing dot from user input. */
export function normalizeDomainInput(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return '';
  if (/^https?:\/\//.test(trimmed)) {
    try {
      const url = new URL(trimmed);
      return url.hostname.toLowerCase().replace(/\.$/, '');
    } catch {
      return trimmed;
    }
  }
  const withoutPath = trimmed.split(/[/?#]/)[0] ?? trimmed;
  return withoutPath.replace(/\.$/, '');
}

/** Browser-safe mirror of `packages/capabilities/src/domains.ts` `isCheckableDomain`. */
export function isValidDomainName(name: string): boolean {
  if (name.length === 0 || name.length > 253) return false;
  const labels = name.split('.');
  if (labels.length < 2 || !labels.every((part) => DOMAIN_LABEL.test(part))) return false;
  if (!/^[a-z]{2,63}$/.test(labels.at(-1) ?? '')) return false;
  return !LOCAL_DOMAIN_SUFFIXES.some((suffix) => name === suffix || name.endsWith(`.${suffix}`));
}

/** True when `raw` is a public HTTPS URL (mirroring alert-sinks and hosted-drift SSRF checks). */
export function isValidPublicHttpsUrl(raw: string, requireOriginOnly = false): boolean {
  const trimmed = raw.trim();
  if (
    trimmed.length < 10 ||
    trimmed.length > 2048 ||
    trimmed.includes('\0') ||
    trimmed.includes('#')
  ) {
    return false;
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return false;
  }
  if (
    url.protocol !== 'https:' ||
    (url.port !== '' && url.port !== '443') ||
    url.username !== '' ||
    url.password !== '' ||
    url.hash !== ''
  ) {
    return false;
  }
  if (requireOriginOnly && url.pathname !== '/' && url.pathname !== '') return false;
  if (requireOriginOnly && url.search !== '') return false;
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (
    bare === '' ||
    isIpv4Address(bare) ||
    isIpv6Address(bare) ||
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan') ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.home.arpa')
  ) {
    return false;
  }
  return true;
}

/** Browser-safe mirror of `packages/capabilities/src/repos.ts` `branchSchema`. */
export function isValidBranchName(raw: string): boolean {
  const branch = raw.trim();
  return (
    BRANCH_PATTERN.test(branch) &&
    !branch.includes('..') &&
    !branch.includes('//') &&
    !branch.endsWith('/') &&
    !branch.endsWith('.') &&
    !branch.endsWith('.lock') &&
    reportInput.shape.branch.safeParse(branch).success
  );
}

/** True when `raw` is a valid 40-char SHA-1 or 64-char SHA-256 hex commit hash. */
export function isValidCommitSha(raw: string): boolean {
  return COMMIT_SHA_PATTERN.test(raw.trim());
}

/** Validates a reference list entry value against the list's `value_type`. Returns error message or null. */
export function validateListEntryValue(valueType: ListValueType, raw: string): string | null {
  const value = raw.trim();
  if (!value) return 'Enter a value.';
  if (value.length > 300) return 'Keep the entry value under 300 characters.';
  switch (valueType) {
    case 'address':
      return isAddressOrBlock(value)
        ? null
        : 'Enter a valid IPv4/IPv6 address or CIDR block (for example 198.51.100.0/24).';
    case 'country':
      return /^[a-z]{2}$/i.test(value)
        ? null
        : 'Enter a two-letter ISO country code (for example US or GB).';
    case 'asn':
      return /^\d{1,10}$/.test(value) && Number(value) <= 4294967295
        ? null
        : 'Enter a whole autonomous system number from 0 to 4294967295.';
    case 'identity':
      return IDENTITY_ENTRY_PATTERN.test(value)
        ? null
        : 'Use user:, organisation:, api_key:, or share_link: followed by an identifier with no spaces.';
    case 'email_domain':
      return EMAIL_DOMAIN_PATTERN.test(value)
        ? null
        : 'Enter a domain name without @ or spaces (for example example.com).';
    case 'user_agent':
    case 'string':
      return null;
  }
}

/** Validates alert sink form fields mirroring `packages/capabilities/src/alert-sinks.ts`. */
export function validateAlertSinkForm(input: {
  kind: AlertSinkKind;
  name: string;
  editing: boolean;
  enabled: boolean;
  credentialStored: boolean;
  secret: string;
  targetValue: string;
  jiraProjectKey: string;
  topics: readonly string[];
}): string | null {
  const name = input.name.trim();
  const secret = input.secret.trim();
  const target = input.targetValue.trim();

  if (!name) return 'Enter a name for this alert sink.';
  if (input.topics.length === 0) return 'Select at least one alert topic before saving.';

  if (input.kind === 'linear' && !target) {
    return 'Enter the Linear Team ID.';
  }
  if (input.kind === 'jira') {
    if (!target || !isValidPublicHttpsUrl(target, true)) {
      return 'Enter a public HTTPS Jira site origin without a path or query (for example https://acme.atlassian.net).';
    }
    if (!JIRA_PROJECT_KEY_PATTERN.test(input.jiraProjectKey.trim().toUpperCase())) {
      return 'Enter a valid Jira project key (2 to 16 uppercase letters, digits, or underscores, e.g. SEC).';
    }
  }
  if (input.kind === 'webhook') {
    if (!target || !isValidPublicHttpsUrl(target, false)) {
      return 'Enter a public HTTPS webhook URL (localhost, private IPs, and plain HTTP are blocked).';
    }
  }

  if (!input.editing && !secret) {
    return 'Enter the required credential or signing secret so Panoptes can seal it with AES-256-GCM.';
  }
  if (!secret && input.enabled && !input.credentialStored) {
    return 'No credential is stored for this sink. Enter it, or clear Enable delivery for this sink.';
  }
  if (secret) {
    if (input.kind === 'slack' && !SLACK_WEBHOOK_SHAPE.test(secret)) {
      return 'Enter a valid Slack incoming webhook URL starting with https://hooks.slack.com/services/...';
    }
    if (input.kind === 'discord' && !DISCORD_WEBHOOK_SHAPE.test(secret)) {
      return 'Enter a valid Discord webhook URL starting with https://discord.com/api/webhooks/...';
    }
    if (input.kind === 'pagerduty' && !PAGERDUTY_KEY_SHAPE.test(secret)) {
      return 'Enter a valid PagerDuty Events v2 routing key (16 to 128 letters, digits, _ or -).';
    }
    if (
      (input.kind === 'linear' || input.kind === 'jira') &&
      (secret.length < 8 || secret.length > 1024)
    ) {
      return 'API token must be 8 to 1024 characters.';
    }
    if (input.kind === 'webhook' && (secret.length < 16 || secret.length > 512)) {
      return 'Webhook HMAC signing secret must be 16 to 512 characters.';
    }
  }
  return null;
}
