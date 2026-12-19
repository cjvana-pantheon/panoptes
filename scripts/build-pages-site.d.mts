export interface PortalGuideSpec {
  source: string;
  output: string;
  title: string;
  section: string;
  summary: string;
}

export const PORTAL_GUIDES: readonly PortalGuideSpec[];

export function escapeHtml(value: unknown): string;
export function sanitizeHtml(html: string): string;
export function buildPagesSite(options?: {
  rootDir?: string;
  distDir?: string;
  outDir?: string;
  autoBuildBrand?: boolean;
}): {
  outDir: string;
  pages: string[];
};
