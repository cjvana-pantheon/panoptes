export const REPOSITORY_URL: string;
export const VENDOR_DIR: string;
export const MANIFEST_NAME: string;
export const VENDORED_FILES: readonly string[];

export interface VendoredFileEntry {
  sha256: string;
  bytes: number;
}

export interface VendoredSkillManifest {
  repository: string;
  commit: string;
  shortCommit: string;
  license: string;
  copyright: string;
  skillVersion: string;
  files: Record<string, VendoredFileEntry>;
}

export function verifyVendoredSkill(vendorDir?: string): VendoredSkillManifest;
export function updateVendoredSkill(options: {
  sourceDir: string;
  commit: string;
  vendorDir?: string;
}): VendoredSkillManifest;
