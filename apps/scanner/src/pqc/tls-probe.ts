// Live SSRF-guarded TLS 1.3 Post-Quantum Key Exchange Probe (`pqc.tls_probe`).
// Inspects TLS protocol version, cipher suite, negotiated key-exchange group (including hybrid
// post-quantum `X25519MLKEM768` / `0x11ec` and `SecP256r1MLKEM768` / `0x11eb`), and leaf
// certificate algorithm/bits, persisting to `pqc_tls_probes` and filing/closing `pqc_tls:*`
// findings (`source: 'pqc'`).

import { X509Certificate } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import tls from 'node:tls';
import { domainNameSchema, fileFinding } from '@panoptes/capabilities';
import type { PqcTlsVerdict, Severity } from '@panoptes/core';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import {
  type ResolveHost,
  SsrfRefusedError,
  pinnedLookup,
  validateExternalUrl,
} from '../parity/net.js';
import { readPayload } from '../payload.js';
import { assessHndlExposure, type HndlAssetAssessment, type HndlPolicy } from './hndl.js';

export const PQC_TLS_PROBE_TIMEOUT_MS = 10_000;

/** Named TLS key-exchange groups mapped to their IANA TLS Supported Group code points. */
export const TLS_NAMED_GROUP_CODES: ReadonlyMap<string, number> = new Map([
  ['x25519mlkem768', 0x11ec],
  ['secp256r1mlkem768', 0x11eb],
  ['secp384r1mlkem1024', 0x11ed],
  ['x25519kyber768draft00', 0x6399],
  ['x25519kyber768', 0x6399],
  ['mlkem512', 0x0200],
  ['mlkem768', 0x0201],
  ['mlkem1024', 0x0202],
  ['x25519', 0x001d],
  ['x448', 0x001e],
  ['secp256r1', 0x0017],
  ['prime256v1', 0x0017],
  ['p-256', 0x0017],
  ['secp384r1', 0x0018],
  ['p-384', 0x0018],
  ['secp521r1', 0x0019],
  ['p-521', 0x0019],
]);

export const HYBRID_PQC_GROUPS: ReadonlySet<string> = new Set([
  'x25519mlkem768',
  'secp256r1mlkem768',
  'secp384r1mlkem1024',
  'x25519kyber768draft00',
  'x25519kyber768',
  'mlkem768',
  'mlkem1024',
]);

export const PREFERRED_PQC_ECDH_CURVES = 'X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256:P-384';
export const FALLBACK_CLASSICAL_ECDH_CURVES = 'X25519:P-256:P-384';

export interface TlsHandshakeReading {
  hostname: string;
  port: number;
  tlsVersion: string | null;
  cipherSuite: string | null;
  keyExchangeGroup: string | null;
  keyExchangeCode: number | null;
  certSigAlg: string | null;
  certKeyAlg: string | null;
  certKeyBits: number | null;
  error: string | null;
}

export interface TlsPqcIssue {
  ruleId: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
}

export interface TlsPqcEvaluation {
  pqcHybridNegotiated: boolean;
  keyExchangeCode: number | null;
  cnsa2Verdict: PqcTlsVerdict;
  issues: TlsPqcIssue[];
}

export interface TlsProbeResult extends TlsHandshakeReading {
  evaluation: TlsPqcEvaluation;
}

export function lookupKeyExchangeCode(group: string | null): number | null {
  if (group === null) return null;
  const key = group.trim().toLowerCase();
  return TLS_NAMED_GROUP_CODES.get(key) ?? null;
}

export function isHybridPqcGroup(group: string | null, code: number | null): boolean {
  if (group !== null && HYBRID_PQC_GROUPS.has(group.trim().toLowerCase())) return true;
  if (code !== null && [0x11eb, 0x11ec, 0x11ed, 0x6399, 0x0201, 0x0202].includes(code)) return true;
  return false;
}

/** Deterministic CNSA 2.0 / PQC readiness evaluation for a single TLS handshake reading. */
export function evaluateTlsHandshake(reading: TlsHandshakeReading): TlsPqcEvaluation {
  const code = reading.keyExchangeCode ?? lookupKeyExchangeCode(reading.keyExchangeGroup);
  const hybrid = isHybridPqcGroup(reading.keyExchangeGroup, code);

  if (reading.error !== null || reading.tlsVersion === null) {
    return {
      pqcHybridNegotiated: false,
      keyExchangeCode: code,
      cnsa2Verdict: 'error',
      issues: [],
    };
  }

  const issues: TlsPqcIssue[] = [];
  const version = reading.tlsVersion.trim();
  const legacyTls =
    version === 'SSLv3' || version === 'TLSv1' || version === 'TLSv1.0' || version === 'TLSv1.1';
  const weakCipher =
    reading.cipherSuite !== null && /(RC4|3DES|DES-|NULL|EXPORT|MD5)/i.test(reading.cipherSuite);
  const weakSig = reading.certSigAlg !== null && /(sha1|md5)/i.test(reading.certSigAlg);
  const weakRsa =
    reading.certKeyAlg !== null &&
    /rsa/i.test(reading.certKeyAlg) &&
    reading.certKeyBits !== null &&
    reading.certKeyBits < 2048;
  const pqcCert =
    reading.certSigAlg !== null && /(ml-?dsa|slh-?dsa|dilithium)/i.test(reading.certSigAlg);

  if (legacyTls || weakCipher) {
    issues.push({
      ruleId: 'pqc_tls:legacy_protocol',
      severity: 'high',
      title: `Legacy TLS protocol or cipher negotiated on ${reading.hostname}`,
      description: `TLS probe on ${reading.hostname}:${reading.port} negotiated ${version} (${reading.cipherSuite ?? 'unknown cipher'}).`,
      remediation:
        'Disable SSLv3, TLS 1.0, TLS 1.1, and weak ciphers; require TLS 1.3 with AEAD ciphers and hybrid X25519MLKEM768 key exchange.',
    });
  }
  if (weakSig || weakRsa) {
    issues.push({
      ruleId: 'pqc_tls:weak_cert_key',
      severity: 'high',
      title: `Weak TLS certificate key or signature on ${reading.hostname}`,
      description: `Certificate on ${reading.hostname} uses ${reading.certKeyAlg ?? 'unknown'}/${reading.certKeyBits ?? 0}-bit key (${reading.certSigAlg ?? 'unknown signature'}).`,
      remediation:
        'Reissue the TLS certificate with ECDSA P-256/P-384 or RSA >= 3072 bits signed with SHA-256/SHA-384, and track FIPS 204 ML-DSA certificate rollout.',
    });
  }

  let verdict: PqcTlsVerdict;
  if (legacyTls || weakCipher || weakSig || weakRsa) {
    verdict = 'legacy_insecure';
  } else if (version === 'TLSv1.3' && hybrid && pqcCert) {
    verdict = 'compliant';
  } else if (version === 'TLSv1.3' && hybrid) {
    verdict = 'hybrid_ready';
  } else {
    verdict = 'classical_only';
    issues.push({
      ruleId: 'pqc_tls:no_pqc_kex',
      severity: 'info',
      title: `TLS endpoint ${reading.hostname} lacks hybrid post-quantum key exchange`,
      description: `Endpoint negotiated ${version} with classical key exchange (${reading.keyExchangeGroup ?? 'unspecified'}) rather than X25519MLKEM768 (0x11ec).`,
      remediation:
        'Enable TLS 1.3 hybrid post-quantum key exchange (X25519MLKEM768 / 0x11ec) at the edge load balancer or CDN.',
    });
  }

  return {
    pqcHybridNegotiated: hybrid,
    keyExchangeCode: code,
    cnsa2Verdict: verdict,
    issues,
  };
}

/** Evaluates a TLS handshake reading for CNSA 2.0 readiness and Mosca HNDL urgency. */
export function evaluateTlsHandshakeWithHndl(
  reading: TlsHandshakeReading,
  options: { policy?: HndlPolicy; endpointContext?: string; now?: Date } = {}
): { evaluation: TlsPqcEvaluation; hndl: HndlAssetAssessment | null } {
  const evaluation = evaluateTlsHandshake(reading);
  if (evaluation.cnsa2Verdict === 'error') {
    return { evaluation, hndl: null };
  }
  const report = assessHndlExposure({
    tlsProbes: [
      {
        reading,
        evaluation,
        ...(options.endpointContext === undefined
          ? {}
          : { endpointContext: options.endpointContext }),
      },
    ],
    ...(options.policy === undefined ? {} : { policy: options.policy }),
    ...(options.now === undefined ? {} : { now: options.now }),
  });
  return { evaluation, hndl: report.assessments[0] ?? null };
}

function connectTlsOnce(options: {
  hostname: string;
  port: number;
  addresses: readonly LookupAddress[];
  ecdhCurve: string;
  ca?: readonly string[];
  timeoutMs: number;
  signal: AbortSignal;
}): Promise<TlsHandshakeReading> {
  return new Promise((resolve, reject) => {
    if (options.signal.aborted) {
      reject(new Error('probe aborted'));
      return;
    }
    let settled = false;
    const socket = tls.connect({
      host: options.hostname,
      port: options.port,
      servername: options.hostname,
      lookup: pinnedLookup(options.addresses),
      rejectUnauthorized: true,
      ecdhCurve: options.ecdhCurve,
      ...(options.ca === undefined || options.ca.length === 0
        ? {}
        : { ca: [...tls.rootCertificates, ...options.ca] }),
    });

    const cleanup = () => {
      clearTimeout(timer);
      options.signal.removeEventListener('abort', onAbort);
      socket.destroy();
    };
    const finish = (reading: TlsHandshakeReading) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(reading);
    };
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onAbort = () => fail(new Error('probe aborted'));
    options.signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => fail(new Error('tls handshake timed out')), options.timeoutMs);

    socket.once('secureConnect', () => {
      const protocol = socket.getProtocol();
      const cipher = socket.getCipher() as { standardName?: string; name?: string } | undefined;
      const eph = socket.getEphemeralKeyInfo() as
        { type?: string; name?: string; size?: number } | Record<string, never> | null;
      const peer = socket.getPeerCertificate(true);
      let certKeyAlg: string | null = null;
      let certKeyBits: number | null = peer.bits ?? null;
      let certSigAlg: string | null = null;
      if (peer.raw !== undefined && peer.raw.length > 0) {
        try {
          const x509 = new X509Certificate(peer.raw);
          const pub = x509.publicKey;
          certKeyAlg = pub.asymmetricKeyType?.toUpperCase() ?? null;
          const details = pub.asymmetricKeyDetails;
          if (details?.modulusLength !== undefined) certKeyBits = details.modulusLength;
          else if (details?.namedCurve !== undefined && certKeyAlg !== null) {
            certKeyAlg = `${certKeyAlg}-${details.namedCurve}`;
          }
          // Extract signature algorithm OID label when present in text representation.
          const sigMatch = /Signature Algorithm:\s*([A-Za-z0-9_-]+)/i.exec(x509.toString());
          certSigAlg = sigMatch?.[1] ?? null;
        } catch {
          // Best-effort certificate inspection.
        }
      }
      if (certKeyAlg === null && peer.asn1Curve !== undefined) {
        certKeyAlg = `EC-${peer.asn1Curve}`;
      }
      const group =
        eph !== null && 'name' in eph && typeof eph.name === 'string' && eph.name !== ''
          ? eph.name
          : eph !== null && 'type' in eph && typeof eph.type === 'string'
            ? eph.type
            : null;
      finish({
        hostname: options.hostname,
        port: options.port,
        tlsVersion: protocol ?? null,
        cipherSuite: cipher?.standardName ?? cipher?.name ?? null,
        keyExchangeGroup: group,
        keyExchangeCode: lookupKeyExchangeCode(group),
        certSigAlg,
        certKeyAlg,
        certKeyBits,
        error: null,
      });
    });

    socket.once('error', (err: Error) => fail(err));
  });
}

export interface ProbeTlsOptions {
  allowlist: readonly string[];
  port?: number;
  ca?: readonly string[];
  allowPrivateAddresses?: boolean;
  timeoutMs?: number;
  resolve?: ResolveHost;
  signal: AbortSignal;
}

/**
 * Probes `hostname` over pinned HTTPS/TLS inspecting protocol, cipher, hybrid PQC key exchange,
 * and certificate properties. Refuses unallowlisted or private-IP targets via `validateExternalUrl`.
 */
export async function probeTlsEndpoint(
  hostname: string,
  options: ProbeTlsOptions
): Promise<TlsHandshakeReading> {
  const port = options.port ?? 443;
  const timeoutMs = options.timeoutMs ?? PQC_TLS_PROBE_TIMEOUT_MS;
  let addresses: readonly LookupAddress[];

  if (options.allowPrivateAddresses === true) {
    addresses = [{ address: '127.0.0.1', family: 4 }];
  } else {
    if (port !== 443) {
      throw new SsrfRefusedError('non_standard_port', 'only standard HTTPS port 443 is permitted');
    }
    const validated = await validateExternalUrl(
      `https://${hostname}/`,
      options.allowlist,
      options.resolve
    );
    addresses = validated.addresses;
  }

  try {
    return await connectTlsOnce({
      hostname,
      port,
      addresses,
      ecdhCurve: PREFERRED_PQC_ECDH_CURVES,
      ...(options.ca === undefined ? {} : { ca: options.ca }),
      timeoutMs,
      signal: options.signal,
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    // OpenSSL builds without X25519MLKEM768 curve name reject ecdhCurve before connecting: retry classical.
    if (/curve|ecdh|ERR_CRYPTO|ERR_TLS/i.test(msg)) {
      try {
        return await connectTlsOnce({
          hostname,
          port,
          addresses,
          ecdhCurve: FALLBACK_CLASSICAL_ECDH_CURVES,
          ...(options.ca === undefined ? {} : { ca: options.ca }),
          timeoutMs,
          signal: options.signal,
        });
      } catch (fallbackError) {
        return {
          hostname,
          port,
          tlsVersion: null,
          cipherSuite: null,
          keyExchangeGroup: null,
          keyExchangeCode: null,
          certSigAlg: null,
          certKeyAlg: null,
          certKeyBits: null,
          error: cutText(
            fallbackError instanceof Error ? fallbackError.message : 'tls probe failed',
            500
          ),
        };
      }
    }
    return {
      hostname,
      port,
      tlsVersion: null,
      cipherSuite: null,
      keyExchangeGroup: null,
      keyExchangeCode: null,
      certSigAlg: null,
      certKeyAlg: null,
      certKeyBits: null,
      error: cutText(msg, 500),
    };
  }
}

const payloadSchema = z.object({
  domain: domainNameSchema,
  port: z.number().int().min(1).max(65535).optional(),
});

export interface PqcTlsProbeConfig {
  enabled: boolean;
  allowlist: readonly string[];
  resolve?: ResolveHost;
  ca?: readonly string[];
  allowPrivateAddresses?: boolean;
  timeoutMs?: number;
  probe?: (hostname: string, signal: AbortSignal) => Promise<TlsHandshakeReading>;
  now?: () => Date;
}

/** `pqc.tls_probe` job handler: probes allowlisted domain, persists `pqc_tls_probes` and `pqc` findings. */
export function pqcTlsProbe(config: PqcTlsProbeConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    if (!config.enabled) {
      return { not_run: 1, findings_created: 0, findings_closed: 0 };
    }
    const { domain: hostname, port } = readPayload(job.payload.text, payloadSchema);
    const domainRows = await ctx.db<{ id: string }[]>`
      select id from domains where name = ${hostname}`;
    const domainId = domainRows[0]?.id ?? null;

    let reading: TlsHandshakeReading;
    try {
      if (config.probe !== undefined) {
        reading = await config.probe(hostname, ctx.signal);
      } else {
        reading = await probeTlsEndpoint(hostname, {
          allowlist: config.allowlist,
          ...(port === undefined ? {} : { port }),
          ...(config.ca === undefined ? {} : { ca: config.ca }),
          ...(config.allowPrivateAddresses === undefined
            ? {}
            : { allowPrivateAddresses: config.allowPrivateAddresses }),
          ...(config.timeoutMs === undefined ? {} : { timeoutMs: config.timeoutMs }),
          ...(config.resolve === undefined ? {} : { resolve: config.resolve }),
          signal: ctx.signal,
        });
      }
    } catch (error) {
      if (error instanceof SsrfRefusedError) {
        return { not_run: 1, findings_created: 0, findings_closed: 0 };
      }
      throw error;
    }

    const evaluation = evaluateTlsHandshake(reading);
    const at = now();
    const hndlAssessment =
      evaluation.cnsa2Verdict === 'error'
        ? null
        : (assessHndlExposure({ tlsProbes: [{ reading, evaluation }], now: at }).assessments[0] ??
          null);
    const assetKey = `domain:${hostname}`;
    let findingsCreated = 0;
    let findingsClosed = 0;

    await ctx.db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:pqc.tls_probe:${hostname}`}::text, 0))`;
      await tx`
        insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
        values ('domain', ${assetKey}, ${hostname}, ${at}, ${at})
        on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null`;

      await tx`
        insert into pqc_tls_probes
          (domain_id, hostname, port, tls_version, cipher_suite, key_exchange_group,
           key_exchange_code, pqc_hybrid_negotiated, cert_sig_alg, cert_key_alg,
           cert_key_bits, cnsa2_verdict, error, probed_at)
        values
          (${domainId}, ${cutText(hostname, 255)}, ${reading.port},
           ${reading.tlsVersion === null ? null : cutText(reading.tlsVersion, 32)},
           ${reading.cipherSuite === null ? null : cutText(reading.cipherSuite, 120)},
           ${reading.keyExchangeGroup === null ? null : cutText(reading.keyExchangeGroup, 64)},
           ${evaluation.keyExchangeCode},
           ${evaluation.pqcHybridNegotiated},
           ${reading.certSigAlg === null ? null : cutText(reading.certSigAlg, 80)},
           ${reading.certKeyAlg === null ? null : cutText(reading.certKeyAlg, 80)},
           ${reading.certKeyBits},
           ${evaluation.cnsa2Verdict},
           ${reading.error === null ? null : cutText(reading.error, 1_000)},
           ${at})`;

      if (evaluation.cnsa2Verdict !== 'error') {
        const reported = new Set<string>();
        for (const issue of evaluation.issues) {
          const filed = await fileFinding(
            tx,
            at,
            {
              source: 'pqc',
              rule_id: issue.ruleId,
              asset_key: assetKey,
              title: cutText(issue.title, 500),
              severity: issue.severity,
              anchor: hostname,
              location: { domain: hostname, port: reading.port },
              evidence: {
                engine: 'panoptes_pqc_tls',
                tls_version: reading.tlsVersion,
                cipher_suite: reading.cipherSuite,
                key_exchange_group: reading.keyExchangeGroup,
                key_exchange_code: evaluation.keyExchangeCode,
                pqc_hybrid_negotiated: evaluation.pqcHybridNegotiated,
                cnsa2_verdict: evaluation.cnsa2Verdict,
                ...(hndlAssessment === null
                  ? {}
                  : {
                      hndl_tier: hndlAssessment.tier,
                      hndl_urgency_score: hndlAssessment.urgencyScore,
                      hndl_mosca_margin_years: hndlAssessment.mosca.moscaMarginYears,
                      hndl_data_classification: hndlAssessment.dataClassification,
                    }),
              },
              description: cutText(issue.description, 10_000),
              remediation: cutText(issue.remediation, 10_000),
            },
            true
          );
          reported.add(filed.filed.id);
          if (filed.filed.created) findingsCreated += 1;
        }

        const open = await tx<{ id: string }[]>`
          select f.id from findings f join assets a on a.id = f.asset_id
          where a.key = ${assetKey} and f.source = 'pqc'
            and f.rule_id like 'pqc_tls:%'
            and f.status in ('open', 'awaiting_promotion')`;
        for (const row of open) {
          if (reported.has(row.id)) continue;
          if (
            await closeFinding(
              tx,
              row.id,
              at,
              'Closed as fixed by the scanner: the live PQC TLS probe passed this check.'
            )
          ) {
            findingsClosed += 1;
          }
        }
      }
    });

    return {
      probed: 1,
      hybrid_negotiated: evaluation.pqcHybridNegotiated ? 1 : 0,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
    };
  };
}
