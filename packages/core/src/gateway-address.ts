// Which addresses an AI gateway may have. The server applies these rules to every address, and the
// models screen applies them to say which setting is missing before it sends a save.

/** What an operator allowed beyond a gateway on loopback. */
export interface GatewayAddressPolicy {
  /** Permit explicit RFC1918 / ULA / internal cluster hosts (admin opt-in). Default false. */
  readonly allowPrivateHost?: boolean;
  /** Permit plain HTTP on allowlisted private LAN/cluster hosts. Default false (HTTPS required). */
  readonly allowInsecurePrivateHttp?: boolean;
  /** Permit explicit public HTTPS endpoints without a host allowlist. Default false. */
  readonly allowRemoteHttps?: boolean;
  /** Exact lowercase hostnames explicitly allowed for this gateway. */
  readonly allowedHosts?: readonly string[];
}

export const GATEWAY_ADDRESS_PROBLEMS = [
  'not_an_address',
  'blocked_address',
  'host_not_listed',
  'private_network',
  'plain_http',
  'plain_http_private',
] as const;
export type GatewayAddressProblem = (typeof GATEWAY_ADDRESS_PROBLEMS)[number];

export type GatewayHostKind = 'loopback' | 'private' | 'public' | 'blocked';

/** Whether a host name, not an IP address, belongs to a local network or a cluster. */
export function isInternalHostName(host: string): boolean {
  return !host.includes('.') || /\.(?:local|internal|lan|svc)$/.test(host);
}

export function isGatewayHostListed(host: string, policy: GatewayAddressPolicy): boolean {
  return (policy.allowedHosts ?? []).some((entry) => entry.trim().toLowerCase() === host);
}

/** Why calls may not go to this host, or null when they may. */
export function gatewayAddressProblem(
  target: { readonly host: string; readonly kind: GatewayHostKind; readonly https: boolean },
  policy: GatewayAddressPolicy
): GatewayAddressProblem | null {
  const { host, kind, https } = target;
  if (kind === 'blocked') return 'blocked_address';
  const listed = isGatewayHostListed(host, policy);
  if (!listed && (policy.allowedHosts ?? []).length > 0) return 'host_not_listed';
  if (kind === 'loopback') return null;
  if (kind === 'private') {
    if (policy.allowPrivateHost !== true) return 'private_network';
    return https || policy.allowInsecurePrivateHttp === true ? null : 'plain_http_private';
  }
  if (!https) return 'plain_http';
  return listed || policy.allowRemoteHttps === true ? null : 'host_not_listed';
}
