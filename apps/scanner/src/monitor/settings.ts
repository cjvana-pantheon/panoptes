// The collector's settings: PANOPTES_MONITOR_DATABASE_URL, the direct connection string of the
// monitored database for a login that is a member of security_monitor_reader only, the optional
// PANOPTES_MONITOR_SOURCE_NAME (staging or production) naming the events' source, and optional
// custom views via PANOPTES_MONITOR_EXTRA_VIEWS / PANOPTES_MONITOR_CONFIG_PATH.
// The URL is never logged, stored, returned or sent anywhere but to the database it names; a
// setting that cannot be used is reported by a fixed class, never by its text.
//
// TLS: a host other than this machine must use it. By default (and with sslmode=verify-full) the
// server's certificate is checked against Supabase's certificate authority, which the image ships
// at PANOPTES_MONITOR_CA_FILE (/opt/desk/certs/supabase-ca.crt by default), and its name against the
// host: an untrusted certificate and a wrong host name are refused, each with its own class. An
// authority file that cannot be read is refused (ca_missing); PANOPTES_MONITOR_CA_FILE=system checks
// against the system's authorities instead. sslmode=require falls back to encryption without the
// check: Sources then warns, and every collection records it. disable, allow and prefer are refused
// for any host but this machine. No other URL parameter is accepted, so the URL cannot carry
// options that change the session.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  EMPTY_MONITOR_CONFIG,
  MONITOR_SOURCE_LABELS,
  type ExtraMonitorView,
  type MonitorConfig,
  type MonitorSourceLabel,
  type SourceErrorClass,
  type SourceTls,
  extraMonitorViewSchema,
  monitorConfigSchema,
  monitorSourceName,
} from '@panoptes/core';
import { z } from 'zod';
import { type CatalogTie, catalogTie } from './catalog.js';

/** Where the image keeps Supabase's certificate authority. */
export const DEFAULT_CA_FILE = '/opt/desk/certs/supabase-ca.crt';

export interface SourceConnection {
  host: string;
  port: number;
  database: string;
  username: string;
  password: string;
  ssl: false | 'require' | 'verify-full';
  /** The authorities a verify-full connection trusts (PEM), or null for the system's own. */
  ca: string | null;
}

export type MonitorSettings =
  | { configured: false; label: MonitorSourceLabel | null; source: string }
  | {
      configured: true;
      label: MonitorSourceLabel | null;
      source: string;
      error: SourceErrorClass;
    }
  | {
      configured: true;
      label: MonitorSourceLabel | null;
      source: string;
      connection: SourceConnection;
    };

/** How a connection checks the server: verify-full, require (not checked), none (this machine). */
export function tlsOf(connection: SourceConnection): SourceTls {
  return connection.ssl === false ? 'none' : connection.ssl;
}

function isLoopback(host: string): boolean {
  return host === 'localhost' || host === '::1' || /^127(\.[0-9]{1,3}){3}$/.test(host);
}

function labelOf(value: string | undefined): MonitorSourceLabel | null | undefined {
  if (value === undefined || value === '') return null;
  return (MONITOR_SOURCE_LABELS as readonly string[]).includes(value)
    ? (value as MonitorSourceLabel)
    : undefined;
}

/** Reads a certificate authority file; undefined when it cannot be read or holds no certificate. */
function readCaFile(file: string): string | undefined {
  try {
    const text = readFileSync(file, 'utf8');
    return text.includes('-----BEGIN CERTIFICATE-----') ? text : undefined;
  } catch {
    return undefined;
  }
}

function parseMonitorUrl(
  raw: string | undefined,
  rawLabel: MonitorSourceLabel | null | undefined,
  caSetting: string | undefined,
  readCa: (file: string) => string | undefined
): MonitorSettings {
  const label = rawLabel ?? null;
  const source = monitorSourceName(label);
  if (raw === undefined || raw === '') return { configured: false, label, source };
  const refuse = (error: SourceErrorClass): MonitorSettings => ({
    configured: true,
    label,
    source,
    error,
  });
  if (rawLabel === undefined) return refuse('invalid_setting');
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return refuse('invalid_setting');
  }
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    return refuse('invalid_setting');
  }
  const host = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname;
  let username: string;
  let password: string;
  let database: string;
  try {
    username = decodeURIComponent(url.username);
    password = decodeURIComponent(url.password);
    database = decodeURIComponent(url.pathname.replace(/^\//, '')) || 'postgres';
  } catch {
    return refuse('invalid_setting');
  }
  const port = url.port === '' ? 5432 : Number(url.port);
  if (host === '' || username === '' || !Number.isInteger(port) || port < 1 || port > 65_535) {
    return refuse('invalid_setting');
  }
  const params = [...url.searchParams.keys()];
  if (params.some((name) => name !== 'sslmode')) return refuse('invalid_setting');
  const mode = url.searchParams.get('sslmode');
  const loopback = isLoopback(host);
  let ssl: SourceConnection['ssl'];
  if (mode === 'verify-full') ssl = 'verify-full';
  else if (mode === 'require') ssl = 'require';
  else if (mode === null || mode === 'disable' || mode === 'allow' || mode === 'prefer') {
    if (!loopback && mode !== null) return refuse('tls_required');
    ssl = loopback ? false : 'verify-full';
  } else return refuse('invalid_setting');
  let ca: string | null = null;
  if (ssl === 'verify-full') {
    const setting = caSetting?.trim() ?? '';
    const file = setting === '' ? DEFAULT_CA_FILE : setting;
    if (file !== 'system') {
      const text = readCa(file);
      if (text === undefined) return refuse('ca_missing');
      ca = text;
    }
  }
  return {
    configured: true,
    label,
    source,
    connection: {
      host,
      port,
      database,
      username,
      password,
      ssl,
      ca,
    },
  };
}

/**
 * The legacy single-source settings from `env` (PANOPTES_MONITOR_DATABASE_URL plus
 * PANOPTES_MONITOR_SOURCE_NAME or PANOPTES_MONITOR_SOURCE). Never throws and never returns
 * the URL's text in an error. `readCa` reads the authority file (tests pass their own).
 */
export function readMonitorSettings(
  env: Readonly<Record<string, string | undefined>>,
  readCa: (file: string) => string | undefined = readCaFile
): MonitorSettings {
  const sourceNameRaw =
    env.PANOPTES_MONITOR_SOURCE_NAME !== undefined && env.PANOPTES_MONITOR_SOURCE_NAME !== ''
      ? env.PANOPTES_MONITOR_SOURCE_NAME
      : env.PANOPTES_MONITOR_SOURCE;
  return parseMonitorUrl(
    env.PANOPTES_MONITOR_DATABASE_URL,
    labelOf(sourceNameRaw),
    env.PANOPTES_MONITOR_CA_FILE,
    readCa
  );
}

/**
 * Reads all configured PostgreSQL monitor collector sources from `env`:
 * - `PANOPTES_MONITOR_STAGING_DATABASE_URL` (`monitor-staging`, optionally tied to `<repo>@staging`)
 * - `PANOPTES_MONITOR_PRODUCTION_DATABASE_URL` (`monitor-production`, optionally tied to `<repo>@main`)
 * - single-source `PANOPTES_MONITOR_DATABASE_URL` (plus `PANOPTES_MONITOR_SOURCE_NAME` / `PANOPTES_MONITOR_SOURCE`)
 *   when not shadowed by an explicit environment-specific URL of the same source name.
 */
export function readMonitorSources(
  env: Readonly<Record<string, string | undefined>>,
  readCa: (file: string) => string | undefined = readCaFile
): MonitorSettings[] {
  const sources: MonitorSettings[] = [];
  const seen = new Set<string>();
  const add = (entry: MonitorSettings) => {
    if (!entry.configured || seen.has(entry.source)) return;
    seen.add(entry.source);
    sources.push(entry);
  };

  if (
    env.PANOPTES_MONITOR_STAGING_DATABASE_URL !== undefined &&
    env.PANOPTES_MONITOR_STAGING_DATABASE_URL !== ''
  ) {
    add(
      parseMonitorUrl(
        env.PANOPTES_MONITOR_STAGING_DATABASE_URL,
        'staging',
        env.PANOPTES_MONITOR_STAGING_CA_FILE ?? env.PANOPTES_MONITOR_CA_FILE,
        readCa
      )
    );
  }
  if (
    env.PANOPTES_MONITOR_PRODUCTION_DATABASE_URL !== undefined &&
    env.PANOPTES_MONITOR_PRODUCTION_DATABASE_URL !== ''
  ) {
    add(
      parseMonitorUrl(
        env.PANOPTES_MONITOR_PRODUCTION_DATABASE_URL,
        'production',
        env.PANOPTES_MONITOR_PRODUCTION_CA_FILE ?? env.PANOPTES_MONITOR_CA_FILE,
        readCa
      )
    );
  }
  if (env.PANOPTES_MONITOR_DATABASE_URL !== undefined && env.PANOPTES_MONITOR_DATABASE_URL !== '') {
    add(readMonitorSettings(env, readCa));
  }
  return sources;
}

/** Resolves the tied `repo@branch` catalog target for each configured monitor source. */
export function catalogTiesForSources(
  env: Readonly<Record<string, string | undefined>>,
  sources: readonly MonitorSettings[]
): ReadonlyMap<string, CatalogTie | null> {
  const hasExplicitStaging =
    env.PANOPTES_MONITOR_STAGING_DATABASE_URL !== undefined &&
    env.PANOPTES_MONITOR_STAGING_DATABASE_URL !== '';
  const hasExplicitProduction =
    env.PANOPTES_MONITOR_PRODUCTION_DATABASE_URL !== undefined &&
    env.PANOPTES_MONITOR_PRODUCTION_DATABASE_URL !== '';
  const ties = new Map<string, CatalogTie | null>();
  for (const src of sources) {
    const branchOverride =
      src.label === 'staging'
        ? env.PANOPTES_MONITOR_STAGING_CATALOG_BRANCH
        : src.label === 'production'
          ? env.PANOPTES_MONITOR_PRODUCTION_CATALOG_BRANCH
          : undefined;
    let effectiveEnv: Readonly<Record<string, string | undefined>> = env;
    if (branchOverride !== undefined && branchOverride.trim() !== '') {
      effectiveEnv = { ...env, PANOPTES_MONITOR_CATALOG_BRANCH: branchOverride };
    } else if (
      (src.label === 'staging' && hasExplicitStaging) ||
      (src.label === 'production' && hasExplicitProduction)
    ) {
      // Do not leak legacy single-source PANOPTES_MONITOR_CATALOG_BRANCH onto explicit
      // per-environment sources (preventing staging's legacy branch from overriding production).
      effectiveEnv = { ...env, PANOPTES_MONITOR_CATALOG_BRANCH: undefined };
    }
    ties.set(src.source, catalogTie(effectiveEnv, src.label));
  }
  return ties;
}

function readConfigText(file: string): string {
  return readFileSync(file, 'utf8');
}

/**
 * Reads optional custom security_monitor view definitions from `PANOPTES_MONITOR_CONFIG_PATH`
 * (JSON file matching `monitorConfigSchema`) and/or `PANOPTES_MONITOR_EXTRA_VIEWS` (JSON array of
 * `extraMonitorViewSchema`). Throws a fixed error message on malformed config without quoting input.
 */
export function readMonitorConfig(
  env: Readonly<Record<string, string | undefined>>,
  readText: (file: string) => string = readConfigText
): MonitorConfig {
  const configPath = env.PANOPTES_MONITOR_CONFIG_PATH?.trim() ?? '';
  const extraRaw = env.PANOPTES_MONITOR_EXTRA_VIEWS?.trim() ?? '';
  if (configPath === '' && extraRaw === '') return EMPTY_MONITOR_CONFIG;

  const extraViews: ExtraMonitorView[] = [];
  const extraBaseTables: string[] = [];

  if (configPath !== '') {
    if (!path.isAbsolute(configPath) || configPath.includes('\0')) {
      throw new Error('PANOPTES_MONITOR_CONFIG_PATH must be an absolute path');
    }
    let raw: unknown;
    try {
      raw = JSON.parse(readText(configPath));
    } catch {
      throw new Error('PANOPTES_MONITOR_CONFIG_PATH must be a readable JSON monitor config file');
    }
    const parsed = monitorConfigSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error('PANOPTES_MONITOR_CONFIG_PATH does not match the monitor config schema');
    }
    extraViews.push(...parsed.data.extra_views);
    extraBaseTables.push(...parsed.data.extra_base_tables);
  }

  if (extraRaw !== '') {
    let raw: unknown;
    try {
      raw = JSON.parse(extraRaw);
    } catch {
      throw new Error('PANOPTES_MONITOR_EXTRA_VIEWS must be valid JSON');
    }
    const parsed = z.array(extraMonitorViewSchema).max(64).safeParse(raw);
    if (!parsed.success) {
      throw new Error('PANOPTES_MONITOR_EXTRA_VIEWS does not match the extra monitor view schema');
    }
    extraViews.push(...parsed.data);
  }

  const merged = monitorConfigSchema.safeParse({
    extra_views: extraViews,
    extra_base_tables: [...new Set(extraBaseTables)],
  });
  if (!merged.success) {
    throw new Error('Monitor extra view configuration contains duplicate or invalid views');
  }
  return merged.data;
}
