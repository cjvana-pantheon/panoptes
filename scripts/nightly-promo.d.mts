export const PROMOTION_MARKER: string;
type PromotionAction =
  'created' | 'updated' | 'skipped_up_to_date' | 'skipped_moved_on' | 'dry_run' | 'manual_required';

export function isPrCreationForbiddenError(status: number, json: unknown, text?: string): boolean;
export function buildManualPromotionCommand(options: {
  repo: string;
  base?: string;
  head?: string;
  title: string;
  label?: string;
  bodyOut?: string;
}): string;
export function formatPromotionStepSummary(result: {
  action: PromotionAction;
  commit?: string;
  body: string;
  manualCommand?: string;
}): string;
export function formatScannerVersionsTable(versions: unknown): string;
export function buildPromotionPrTitle(dateStamp: string): string;
export function buildPromotionPrBody(options: {
  base?: string;
  head?: string;
  commit?: string;
  commits?: readonly { sha: string; message: string }[];
  behindBy?: number;
  versions?: unknown;
  buttonmash?: unknown;
  deskDigest?: string;
  scannerDigest?: string;
  runUrl?: string;
  dateStamp?: string;
}): string;
export function reconcilePromotionPr(options: {
  repo: string;
  token: string;
  base?: string;
  head?: string;
  commit?: string;
  label?: string;
  versions?: unknown;
  buttonmash?: unknown;
  deskDigest?: string;
  scannerDigest?: string;
  runUrl?: string;
  bodyOut?: string;
  dateStamp?: string;
  dryRun?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<{
  action: PromotionAction;
  commit?: string;
  reason?: string;
  number?: number;
  url?: string;
  aheadBy?: number;
  behindBy?: number;
  title: string;
  body: string;
  bodyOut?: string;
  manualCommand?: string;
}>;
