export const DEMO_ADMIN_EMAIL: string;
export const DEMO_ADMIN_NAME: string;
export const DEMO_ORG_NAME: string;
export const DEMO_DOMAIN: string;
export const DEFAULT_PUBLIC_URL: string;

export interface DemoSeedConfig {
  databaseUrl: string;
  publicUrl: string;
}

export interface DemoSeedResult {
  adminEmail: string;
  adminId: string;
  signinUrl: string;
  signinExpiresAt: string;
  seeded: {
    repos: number;
    assets: number;
    services: number;
    findings: number;
    cases: number;
    chains: number;
    ctemRiskScores: number;
    cloudAccounts: number;
    postureChecks: number;
    pqcCryptoAssets: number;
    pqcTlsProbes: number;
    complianceMappings: number;
    pentestEngagements: number;
    pentestRetests: number;
    providerFeeds: number;
  };
}

export function demoUuid(key: string): string;
export function resolveDemoSeedConfig(
  env?: Readonly<Record<string, string | undefined>>,
  rootDir?: string
): DemoSeedConfig;
export function seedDemoDatabase(options: {
  databaseUrl: string;
  publicUrl?: string;
  now?: () => Date;
}): Promise<DemoSeedResult>;
