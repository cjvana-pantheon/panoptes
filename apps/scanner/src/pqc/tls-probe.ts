// Live SSRF-guarded TLS 1.3 Post-Quantum Key Exchange Probe (`pqc.tls_probe`).
// Inspects TLS protocol version, cipher suite, negotiated key-exchange group (including hybrid
// post-quantum `X25519MLKEM768` / `0x11ec` and `SecP256r1MLKEM768` / `0x11eb`), and leaf
// certificate algorithm/bits, persisting to `pqc_tls_probes` and filing/closing `pqc_tls:*`
// findings (`source: 'pqc'`).

import { X509Certificate } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import tls from 'node:tls';
import { PQC_TLS_PROBE, domainNameSchema, fileFinding } from '@panoptes/capabilities';
import type { PqcTlsVerdict, Severity } from '@panoptes/core';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { recordScanEngineRun, safeEngineErrorReason } from '../engine-health.js';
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

export const PREFERRED_PQC_ECDH_CURVES =
  'X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:P-256:P-384';
export const STEPDOWN_PQC_ECDH_CURVES = 'X25519MLKEM768:X25519:P-256:P-384';
export const FALLBACK_CLASSICAL_ECDH_CURVES = 'X25519:P-256:P-384';

/** Standard X.509 signatureAlgorithm OIDs mapped to canonical algorithm names. */
export const X509_SIGNATURE_ALGORITHM_OIDS: ReadonlyMap<string, string> = new Map([
  // RSA PKCS#1 v1.5 and RSASSA-PSS
  ['1.2.840.113549.1.1.4', 'md5WithRSAEncryption'],
  ['1.2.840.113549.1.1.5', 'sha1WithRSAEncryption'],
  ['1.2.840.113549.1.1.10', 'rsassaPss'],
  ['1.2.840.113549.1.1.11', 'sha256WithRSAEncryption'],
  ['1.2.840.113549.1.1.12', 'sha384WithRSAEncryption'],
  ['1.2.840.113549.1.1.13', 'sha512WithRSAEncryption'],
  ['1.2.840.113549.1.1.14', 'sha224WithRSAEncryption'],
  // ECDSA
  ['1.2.840.10045.4.1', 'ecdsa-with-SHA1'],
  ['1.2.840.10045.4.3.1', 'ecdsa-with-SHA224'],
  ['1.2.840.10045.4.3.2', 'ecdsa-with-SHA256'],
  ['1.2.840.10045.4.3.3', 'ecdsa-with-SHA384'],
  ['1.2.840.10045.4.3.4', 'ecdsa-with-SHA512'],
  // EdDSA
  ['1.3.101.112', 'Ed25519'],
  ['1.3.101.113', 'Ed448'],
  // DSA
  ['1.2.840.10040.4.3', 'dsa-with-sha1'],
  ['2.16.840.1.101.3.4.3.2', 'dsa-with-sha256'],
  // NIST FIPS 204 ML-DSA
  ['2.16.840.1.101.3.4.3.17', 'ML-DSA-44'],
  ['2.16.840.1.101.3.4.3.18', 'ML-DSA-65'],
  ['2.16.840.1.101.3.4.3.19', 'ML-DSA-87'],
  // NIST FIPS 205 SLH-DSA
  ['2.16.840.1.101.3.4.3.20', 'SLH-DSA-SHA2-128s'],
  ['2.16.840.1.101.3.4.3.21', 'SLH-DSA-SHA2-128f'],
  ['2.16.840.1.101.3.4.3.22', 'SLH-DSA-SHA2-192s'],
  ['2.16.840.1.101.3.4.3.23', 'SLH-DSA-SHA2-192f'],
  ['2.16.840.1.101.3.4.3.24', 'SLH-DSA-SHA2-256s'],
  ['2.16.840.1.101.3.4.3.25', 'SLH-DSA-SHA2-256f'],
  ['2.16.840.1.101.3.4.3.26', 'SLH-DSA-SHAKE-128s'],
  ['2.16.840.1.101.3.4.3.27', 'SLH-DSA-SHAKE-128f'],
  ['2.16.840.1.101.3.4.3.28', 'SLH-DSA-SHAKE-192s'],
  ['2.16.840.1.101.3.4.3.29', 'SLH-DSA-SHAKE-192f'],
  ['2.16.840.1.101.3.4.3.30', 'SLH-DSA-SHAKE-256s'],
  ['2.16.840.1.101.3.4.3.31', 'SLH-DSA-SHAKE-256f'],
  // HashML-DSA (FIPS 204 pre-hash)
  ['2.16.840.1.101.3.4.3.32', 'HashML-DSA-44-with-SHA512'],
  ['2.16.840.1.101.3.4.3.33', 'HashML-DSA-65-with-SHA512'],
  ['2.16.840.1.101.3.4.3.34', 'HashML-DSA-87-with-SHA512'],
  // Stateful hash-based signatures: HSS-LMS (RFC 8708) and XMSS / XMSS-MT (RFC 8391 / RFC 9802)
  ['1.2.840.113549.1.9.16.3.17', 'HSS-LMS'],
  ['1.3.6.1.5.5.7.6.34', 'XMSS'],
  ['1.3.6.1.5.5.7.6.35', 'XMSS-MT'],
  ['0.4.0.127.0.15.1.1.13.0', 'XMSS'],
  ['0.4.0.127.0.15.1.1.14.0', 'XMSS-MT'],
]);

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a;
}

interface DerTlv {
  tag: number;
  contentStart: number;
  contentEnd: number;
  nextOffset: number;
}

function readDerTlv(buf: Uint8Array, offset: number, limit: number): DerTlv | null {
  if (offset < 0 || offset + 2 > limit) return null;
  const tag = buf[offset];
  const lenByte = buf[offset + 1];
  if (tag === undefined || lenByte === undefined) return null;

  let contentStart: number;
  let length: number;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
    contentStart = offset + 2;
  } else {
    const numBytes = lenByte & 0x7f;
    // Reject indefinite length (0) and absurdly wide length fields (> 4 bytes).
    if (numBytes === 0 || numBytes > 4 || offset + 2 + numBytes > limit) return null;
    const firstLen = buf[offset + 2];
    // DER forbids non-minimal leading zero bytes in long-form length.
    if (firstLen === undefined || firstLen === 0) return null;
    length = 0;
    for (let i = 0; i < numBytes; i += 1) {
      const b = buf[offset + 2 + i];
      if (b === undefined) return null;
      length = length * 256 + b;
    }
    if (length < 0x80) return null;
    contentStart = offset + 2 + numBytes;
  }

  const contentEnd = contentStart + length;
  if (contentEnd > limit) return null;
  return { tag, contentStart, contentEnd, nextOffset: contentEnd };
}

function decodeDerOid(buf: Uint8Array, start: number, end: number): string | null {
  if (start >= end || end > buf.length) return null;

  const readBase128 = (pos: number): { value: bigint; next: number } | null => {
    let value = 0n;
    let i = pos;
    let bytesRead = 0;
    while (i < end) {
      const byte = buf[i];
      if (byte === undefined) return null;
      // DER forbids leading 0x80 padding in base-128 subidentifiers.
      if (bytesRead === 0 && byte === 0x80) return null;
      bytesRead += 1;
      if (bytesRead > 16) return null;
      value = (value << 7n) | BigInt(byte & 0x7f);
      i += 1;
      if ((byte & 0x80) === 0) {
        return { value, next: i };
      }
    }
    // Truncated continuation byte at end of OID.
    return null;
  };

  const first = readBase128(start);
  if (first === null) return null;

  const arcs: string[] = [];
  if (first.value < 40n) {
    arcs.push('0', first.value.toString());
  } else if (first.value < 80n) {
    arcs.push('1', (first.value - 40n).toString());
  } else {
    arcs.push('2', (first.value - 80n).toString());
  }

  let cursor = first.next;
  while (cursor < end) {
    if (arcs.length >= 64) return null;
    const nextArc = readBase128(cursor);
    if (nextArc === null) return null;
    arcs.push(nextArc.value.toString());
    cursor = nextArc.next;
  }

  return arcs.join('.');
}

/**
 * Extracts the dotted `signatureAlgorithm` OID from a DER-encoded X.509 Certificate
 * (`Certificate` SEQUENCE -> `tbsCertificate` SEQUENCE -> `signatureAlgorithm` SEQUENCE -> OID).
 */
export function parseX509SignatureAlgorithmOidDer(der: Uint8Array): string | null {
  const cert = readDerTlv(der, 0, der.length);
  if (cert === null || cert.tag !== 0x30) return null;

  const tbs = readDerTlv(der, cert.contentStart, cert.contentEnd);
  if (tbs === null || tbs.tag !== 0x30) return null;

  const sigAlg = readDerTlv(der, tbs.nextOffset, cert.contentEnd);
  if (sigAlg === null || sigAlg.tag !== 0x30) return null;

  const oidTlv = readDerTlv(der, sigAlg.contentStart, sigAlg.contentEnd);
  if (oidTlv === null || oidTlv.tag !== 0x06) return null;

  return decodeDerOid(der, oidTlv.contentStart, oidTlv.contentEnd);
}

/**
 * Extracts and maps the X.509 `signatureAlgorithm` name from a DER-encoded certificate,
 * returning the canonical name for known OIDs or the dotted OID string when unrecognized.
 */
export function parseX509SignatureAlgorithmDer(der: Uint8Array): string | null {
  const oid = parseX509SignatureAlgorithmOidDer(der);
  if (oid === null) return null;
  return X509_SIGNATURE_ALGORITHM_OIDS.get(oid) ?? oid;
}

/**
 * Extracts the signature algorithm from an `X509Certificate`, checking native Node 24+
 * `signatureAlgorithmOid` / `signatureAlgorithm` properties and falling back to DER OID parsing.
 */
export function extractCertSignatureAlgorithm(
  x509: X509Certificate,
  rawDer?: Uint8Array
): string | null {
  const nativeOid =
    typeof x509.signatureAlgorithmOid === 'string' ? x509.signatureAlgorithmOid.trim() : '';
  if (nativeOid !== '') {
    const mapped = X509_SIGNATURE_ALGORITHM_OIDS.get(nativeOid);
    if (mapped !== undefined) return mapped;
  }
  const nativeAlg =
    typeof x509.signatureAlgorithm === 'string' ? x509.signatureAlgorithm.trim() : '';
  if (nativeAlg !== '' && nativeAlg.toUpperCase() !== 'UNDEFINED') {
    return nativeAlg;
  }
  const fromDer = parseX509SignatureAlgorithmDer(rawDer ?? x509.raw);
  if (fromDer !== null) return fromDer;
  return nativeOid !== '' ? nativeOid : null;
}

function isLocalEcdhCurveError(error: unknown): boolean {
  const code =
    typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string'
      ? error.code
      : '';
  const msg = error instanceof Error ? error.message : String(error);
  if (/^ERR_(?:CRYPTO|TLS)_.*(?:CURVE|ECDH)/i.test(code)) {
    return true;
  }
  if (/^ERR_(?:CRYPTO|TLS)_/i.test(code) && /curve|ecdh|group/i.test(msg)) {
    return true;
  }
  return /set\s+ecdh\s+curve|ecdh\s*curve|unknown\s+curve|invalid\s+curve|unsupported\s+curve|invalid\s+ecdh/i.test(
    msg
  );
}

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
    reading.certSigAlg !== null &&
    /(ml-?dsa|slh-?dsa|dilithium|sphincs|\b(?:hss-)?lms\b|\bxmss(?:-mt)?\b)/i.test(
      reading.certSigAlg
    );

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
          certSigAlg = extractCertSignatureAlgorithm(x509, peer.raw);
        } catch {
          // Best-effort certificate inspection: still parse DER signatureAlgorithm OID directly.
          certSigAlg = parseX509SignatureAlgorithmDer(peer.raw);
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
  pqcCurveCandidates?: readonly string[];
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
  let targetHostname = hostname.trim().toLowerCase().replace(/\.$/, '');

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
    targetHostname = validated.url.hostname.toLowerCase().replace(/\.$/, '');
  }

  const curveCandidates = options.pqcCurveCandidates ?? [
    PREFERRED_PQC_ECDH_CURVES,
    STEPDOWN_PQC_ECDH_CURVES,
  ];
  for (const ecdhCurve of curveCandidates) {
    try {
      return await connectTlsOnce({
        hostname: targetHostname,
        port,
        addresses,
        ecdhCurve,
        ...(options.ca === undefined ? {} : { ca: options.ca }),
        timeoutMs,
        signal: options.signal,
      });
    } catch (error) {
      // OpenSSL builds without newer ML-KEM group names reject ecdhCurve locally before connecting:
      // step down to narrower PQC curve lists, and if local OpenSSL cannot offer ML-KEM at all,
      // report honestly rather than emitting a false-positive `pqc_tls:no_pqc_kex`.
      if (isLocalEcdhCurveError(error)) {
        continue;
      }
      const msg = error instanceof Error ? error.message : String(error);
      return {
        hostname: targetHostname,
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

  return {
    hostname: targetHostname,
    port,
    tlsVersion: null,
    cipherSuite: null,
    keyExchangeGroup: null,
    keyExchangeCode: null,
    certSigAlg: null,
    certKeyAlg: null,
    certKeyBits: null,
    error: 'local_openssl_lacks_pqc',
  };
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
  policy?: HndlPolicy;
  suppressEphemeral?: boolean;
  probe?: (hostname: string, signal: AbortSignal) => Promise<TlsHandshakeReading>;
  now?: () => Date;
}

/** `pqc.tls_probe` job handler: probes allowlisted domain, persists `pqc_tls_probes` and `pqc` findings. */
export function pqcTlsProbe(config: PqcTlsProbeConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const startedAt = now();
    if (!config.enabled) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: PQC_TLS_PROBE,
        repoId: null,
        repoName: null,
        branch: null,
        engine: 'pqc',
        outcome: 'not_run',
        findingsCount: 0,
        failureReason: 'disabled',
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      });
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
        await recordScanEngineRun(ctx.db, {
          jobId: job.id,
          jobKind: PQC_TLS_PROBE,
          repoId: null,
          repoName: hostname,
          branch: null,
          engine: 'pqc',
          outcome: 'not_run',
          findingsCount: 0,
          failureReason: error.code,
          partialCoverage: false,
          startedAt,
          finishedAt: now(),
        });
        return { not_run: 1, findings_created: 0, findings_closed: 0 };
      }
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: PQC_TLS_PROBE,
        repoId: null,
        repoName: hostname,
        branch: null,
        engine: 'pqc',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'pqc_tls_probe_failed'),
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      }).catch(() => undefined);
      throw error;
    }

    const evaluation = evaluateTlsHandshake(reading);
    const at = now();
    const hndlAssessment =
      evaluation.cnsa2Verdict === 'error'
        ? null
        : (assessHndlExposure({
            tlsProbes: [{ reading, evaluation }],
            ...(config.policy === undefined ? {} : { policy: config.policy }),
            now: at,
          }).assessments[0] ?? null);
    const suppressEphemeral = config.suppressEphemeral ?? true;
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
          if (
            suppressEphemeral &&
            issue.ruleId === 'pqc_tls:no_pqc_kex' &&
            hndlAssessment?.tier === 'ephemeral_low_risk'
          ) {
            continue;
          }
          const effectiveSeverity =
            hndlAssessment === null
              ? issue.severity
              : maxSeverity(issue.severity, hndlAssessment.severity);
          const filed = await fileFinding(
            tx,
            at,
            {
              source: 'pqc',
              rule_id: issue.ruleId,
              asset_key: assetKey,
              title: cutText(issue.title, 500),
              severity: effectiveSeverity,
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
                      hndl_classification: hndlAssessment.dataClassification,
                      hndl_data_classification: hndlAssessment.dataClassification,
                      hndl_evidence_basis: hndlAssessment.evidenceBasis,
                      hndl_shelf_life_years: hndlAssessment.mosca.shelfLifeYears,
                      ...(hndlAssessment.policyOverrideApplied === null
                        ? {}
                        : {
                            hndl_policy_override: cutText(
                              hndlAssessment.policyOverrideApplied,
                              240
                            ),
                          }),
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
            and f.status in ('open', 'awaiting_promotion', 'triaged')`;
        for (const row of open) {
          if (reported.has(row.id)) continue;
          if (
            await closeFinding(
              tx,
              row.id,
              at,
              'Closed as fixed by the scanner: the live PQC TLS probe passed this check.',
              {
                includeTriaged: true,
                closureEvidence: {
                  engine: 'pqc',
                  branches_verified: [],
                  commits: {},
                  job_id: job.id,
                  verified_at: at.toISOString(),
                  mode: 'auto_all_watched_branches',
                },
              }
            )
          ) {
            findingsClosed += 1;
          }
        }
      }

      const probeFailed = evaluation.cnsa2Verdict === 'error';
      await recordScanEngineRun(tx, {
        jobId: job.id,
        jobKind: PQC_TLS_PROBE,
        repoId: null,
        repoName: hostname,
        branch: null,
        engine: 'pqc',
        outcome: probeFailed ? 'failed' : 'ok',
        findingsCount: probeFailed ? 0 : evaluation.issues.length,
        failureReason: probeFailed
          ? safeEngineErrorReason(reading.error, 'pqc_tls_probe_failed')
          : null,
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      });
    });

    const probeFailed = evaluation.cnsa2Verdict === 'error';
    return {
      probed: 1,
      hybrid_negotiated: evaluation.pqcHybridNegotiated ? 1 : 0,
      findings_created: findingsCreated,
      findings_closed: findingsClosed,
      partial_coverage: probeFailed,
      failed_engines: probeFailed ? ['pqc'] : [],
      engine_outcomes: { pqc: probeFailed ? 'failed' : 'ok' },
    };
  };
}
