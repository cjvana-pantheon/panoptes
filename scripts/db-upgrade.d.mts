export declare const SOURCE_IMAGE: string;
export declare const UPGRADE_NEEDED: string;
export declare const UPGRADE_CHECK: string;
export declare class UpgradeError extends Error {}
export declare function parseArgs(argv: string[]): {
  action?: string;
  composeDir?: string | undefined;
  help?: boolean;
  error?: boolean;
};
export declare function readDatabaseService(config: unknown): {
  image: string;
  type: string;
  source: string;
};
