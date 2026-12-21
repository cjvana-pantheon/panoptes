export interface PortalGuideSpec {
  source: string;
  output: string;
  title: string;
  section: string;
  group: string;
  summary: string;
}

export interface SearchIndexItem {
  id: string;
  kind: 'guide' | 'section' | 'endpoint';
  title: string;
  subtitle?: string;
  section: string;
  href: string;
  snippet: string;
  keywords: string;
  method?: string;
  scope?: string | null;
  mcp_name?: string | null;
}

export interface PortalSearchIndex {
  version: 1;
  count: number;
  items: SearchIndexItem[];
}

export const PORTAL_GUIDES: readonly PortalGuideSpec[];

export function escapeHtml(value: unknown): string;
export function sanitizeHtml(html: string): string;
export function buildSearchIndex(
  renderedGuides: ReadonlyArray<{ guide: PortalGuideSpec; htmlWithIds: string }>,
  openApiDoc: Record<string, unknown> | null | undefined
): PortalSearchIndex;
export function buildPagesSite(options?: {
  rootDir?: string;
  distDir?: string;
  outDir?: string;
  autoBuildBrand?: boolean;
  autoBuildOpenApi?: boolean;
}): {
  outDir: string;
  pages: string[];
  searchIndexEntries: number;
  openApiEndpoints: number;
};
