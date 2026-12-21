import type { McpOnboardingInfo, Token } from '../api.js';

export const TOKEN_EXPIRY_WARNING_DAYS = 14;
const MS_PER_DAY = 86_400_000;

export type TokenExpiryStatus = 'revoked' | 'expired' | 'expiring_soon' | 'active';

export interface TokenExpiryAssessment {
  state: 'Revoked' | 'Expired' | 'Active';
  status: TokenExpiryStatus;
  daysRemaining: number | null;
}

export interface TokenExpirySummary {
  expiredCount: number;
  expiringSoonCount: number;
  earliestDays: number | null;
}

export interface McpTopologyExample {
  id: 'public' | 'local' | 'vpn' | 'kubernetes' | 'ssh';
  title: string;
  badge: string;
  endpoint: string;
  command?: string;
  note: string;
}

export function classifyTokenExpiry(
  token: Pick<Token, 'revoked_at' | 'expires_at'>,
  nowMs: number
): TokenExpiryAssessment {
  if (token.revoked_at !== null) {
    return { state: 'Revoked', status: 'revoked', daysRemaining: null };
  }
  const remainingMs = new Date(token.expires_at).getTime() - nowMs;
  if (!Number.isFinite(remainingMs) || remainingMs <= 0) {
    return { state: 'Expired', status: 'expired', daysRemaining: 0 };
  }
  const daysRemaining = Math.max(1, Math.ceil(remainingMs / MS_PER_DAY));
  if (remainingMs <= TOKEN_EXPIRY_WARNING_DAYS * MS_PER_DAY) {
    return { state: 'Active', status: 'expiring_soon', daysRemaining };
  }
  return { state: 'Active', status: 'active', daysRemaining };
}

export function summarizeTokenExpiry(
  tokens: readonly Pick<Token, 'revoked_at' | 'expires_at'>[],
  nowMs: number
): TokenExpirySummary {
  let expiredCount = 0;
  let expiringSoonCount = 0;
  let earliestDays: number | null = null;

  for (const token of tokens) {
    const assessment = classifyTokenExpiry(token, nowMs);
    if (assessment.status === 'expired') {
      expiredCount += 1;
    } else if (assessment.status === 'expiring_soon' && assessment.daysRemaining !== null) {
      expiringSoonCount += 1;
      earliestDays =
        earliestDays === null
          ? assessment.daysRemaining
          : Math.min(earliestDays, assessment.daysRemaining);
    }
  }

  return { expiredCount, expiringSoonCount, earliestDays };
}

export function buildMcpTopologyExamples(info: McpOnboardingInfo): McpTopologyExample[] {
  if (!info.mcp_available) return [];
  const path = info.mcp_path;
  const examples: McpTopologyExample[] = [];

  if (info.public_mcp_enabled) {
    examples.push({
      id: 'public',
      title: 'Public HTTPS proxied MCP',
      badge: 'Opt-in bearer',
      endpoint: `${info.public_url}${path}`,
      note:
        'Connect directly over HTTPS using a Bearer token with zero browser cookies. ' +
        'Protected by Host allowlist, Cookie rejection, Origin validation, and Bearer token auth.',
    });
  }

  if (info.private_client_port === null) return examples;
  const port = info.private_client_port;
  const loopbackUrl = `http://127.0.0.1:${port}${path}`;

  examples.push(
    {
      id: 'local',
      title: 'Local / loopback direct',
      badge: 'Same host',
      endpoint: loopbackUrl,
      note: info.separate_client_listener
        ? `Connect directly on the host running Panoptes using dedicated private listener port ${port}.`
        : `Connect directly on the host running Panoptes using active listener port ${port}.`,
    },
    {
      id: 'vpn',
      title: 'Private network / Tailscale / VPN',
      badge: 'No SSH',
      endpoint: `http://<tailscale-ip>:${port}${path}`,
      note:
        'Reach Panoptes over a private Tailnet or WireGuard/VPN route without an SSH tunnel. ' +
        'For separated clientsOnly listeners that require a loopback Host and local/container peer, ' +
        'forward locally on the host or terminate over a private sidecar on the same pod or host network.',
    },
    {
      id: 'kubernetes',
      title: 'Kubernetes in-cluster Service',
      badge: 'No SSH',
      endpoint: `http://panoptes-api.<namespace>.svc.cluster.local:${port}${path}`,
      note:
        `In-cluster agents call the ClusterIP Service on port ${port} with no SSH required ` +
        '(or <fullname>-mcp when service.mcp.enabled and api.mcpPort.enabled are set in the Helm chart).',
    },
    {
      id: 'ssh',
      title: 'SSH local port-forward',
      badge: 'Optional fallback',
      endpoint: loopbackUrl,
      command: `ssh -N -o ExitOnForwardFailure=yes -o ForwardAgent=no -L 127.0.0.1:${port}:127.0.0.1:${port} <desk-host>`,
      note: `Optional when direct private network or in-cluster routing is unavailable. Match port ${port} on both ends.`,
    }
  );
  return examples;
}

export function buildMcpSmokeTestCommand(info: McpOnboardingInfo): string {
  if (!info.mcp_available) return '';
  const url =
    info.private_client_port !== null
      ? `http://127.0.0.1:${info.private_client_port}${info.mcp_path}`
      : info.public_mcp_enabled
        ? `${info.public_url}${info.mcp_path}`
        : null;
  if (url === null) return '';
  const protocol = info.protocol_version;
  return [
    '# Read-only MCP smoke test (initialize + tools/list, zero writes)',
    '# Load PANOPTES_MCP_TOKEN from your secret store first (read scope recommended)',
    `MCP_URL="${url}"`,
    '',
    'curl -fsS -X POST "$MCP_URL" \\',
    '  -H "Authorization: Bearer $PANOPTES_MCP_TOKEN" \\',
    '  -H "Content-Type: application/json" \\',
    '  -H "Accept: application/json, text/event-stream" \\',
    `  -H "MCP-Protocol-Version: ${protocol}" \\`,
    `  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"${protocol}","capabilities":{},"clientInfo":{"name":"panoptes-smoke","version":"1.0.0"}}}'`,
    '',
    'curl -fsS -X POST "$MCP_URL" \\',
    '  -H "Authorization: Bearer $PANOPTES_MCP_TOKEN" \\',
    '  -H "Content-Type: application/json" \\',
    '  -H "Accept: application/json, text/event-stream" \\',
    `  -H "MCP-Protocol-Version: ${protocol}" \\`,
    '  -d \'{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\'',
  ].join('\n');
}

export const SECRET_STORE_RECIPES: readonly {
  readonly id: string;
  readonly label: string;
  readonly command: string;
}[] = [
  {
    id: 'keychain',
    label: 'macOS Keychain',
    command:
      'security add-generic-password -U -a "$USER" -s panoptes-mcp-token -w\n' +
      'export PANOPTES_MCP_TOKEN="$(security find-generic-password -a "$USER" -s panoptes-mcp-token -w)"',
  },
  {
    id: 'secret-tool',
    label: 'Linux Secret Service (secret-tool)',
    command:
      'secret-tool store --label="Panoptes MCP token" service panoptes account mcp\n' +
      'export PANOPTES_MCP_TOKEN="$(secret-tool lookup service panoptes account mcp)"',
  },
  {
    id: 'onepassword',
    label: '1Password CLI (op)',
    command: 'export PANOPTES_MCP_TOKEN="$(op read \'op://Security/Panoptes MCP/token\')"',
  },
  {
    id: 'env-file',
    label: 'Restricted env file (chmod 600)',
    command:
      'install -m 600 /dev/null ~/.config/panoptes/mcp.env\n' +
      '# Write PANOPTES_MCP_TOKEN=... inside ~/.config/panoptes/mcp.env, never in agent JSON configs',
  },
] as const;
