// End of life for the runtimes a repository names. intel.refresh reads the release cycles of
// Node.js, Deno, Rust, Python and PostgreSQL from endoflife.date and caches them in eol_cycles.
// intel.match maps each runtime item to a product and cycle and files one finding per cycle on
// the repository: high once ended, medium within 60 days. Findings whose cycle is gone or no
// longer ending are closed through closeFinding.

import { fileFinding, repositoryAsset } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { SafeRedirectError, fetchWithSafeRedirects } from '../net.js';
import { FeedFailed, type Fetch, readJsonWithin } from './feeds.js';

export const DEFAULT_EOL_URL = 'https://endoflife.date/api/v1/products';
export const EOL_PRODUCTS = ['nodejs', 'deno', 'rust', 'python', 'postgresql'] as const;
export type EolProduct = (typeof EOL_PRODUCTS)[number];
export const EOL_WARN_DAYS = 60;
const EOL_MAX_BYTES = 2 * 1024 * 1024;
const EOL_TIMEOUT_MS = 30_000;
const DAY_MS = 86_400_000;

const LABELS: Record<EolProduct, string> = {
  nodejs: 'Node.js',
  deno: 'Deno',
  rust: 'Rust',
  python: 'Python',
  postgresql: 'PostgreSQL',
};

const CYCLE = /^[0-9]{1,4}(\.[0-9]{1,4})?$/;
const LATEST = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,59}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

export interface EolCycle {
  cycle: string;
  eol: Date | null;
  releaseDate: Date | null;
  latest: string | null;
}

const answerSchema = z.object({
  result: z.object({ releases: z.array(z.unknown()).max(1_000) }),
});

const releaseSchema = z.object({
  name: z.string().regex(CYCLE),
  releaseDate: z.string().regex(DATE).nullable().optional(),
  eolFrom: z.string().regex(DATE).nullable(),
  latest: z.object({ name: z.string() }).nullable().optional(),
});

function day(text: string | null | undefined): Date | null {
  if (text === null || text === undefined) return null;
  const parsed = new Date(`${text}T00:00:00.000Z`);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== text) {
    return null;
  }
  return parsed;
}

export function parseEolProduct(answer: unknown): { cycles: EolCycle[]; skipped: number } {
  const parsed = answerSchema.parse(answer);
  const cycles: EolCycle[] = [];
  let skipped = 0;
  for (const raw of parsed.result.releases) {
    const release = releaseSchema.safeParse(raw);
    if (!release.success) {
      skipped += 1;
      continue;
    }
    const latest = release.data.latest?.name;
    cycles.push({
      cycle: release.data.name,
      eol: day(release.data.eolFrom),
      releaseDate: day(release.data.releaseDate),
      latest: latest !== undefined && LATEST.test(latest) ? latest : null,
    });
  }
  return { cycles, skipped };
}

export async function refreshEol(
  db: Sql,
  fetcher: Fetch,
  baseUrl: string,
  signal: AbortSignal,
  now: Date
): Promise<{ eol_cycles: number; eol_failed: number; eol_skipped: number }> {
  const counts = { eol_cycles: 0, eol_failed: 0, eol_skipped: 0 };
  for (const product of EOL_PRODUCTS) {
    let read: { cycles: EolCycle[]; skipped: number };
    try {
      const response = await fetchWithSafeRedirects(
        (target, reqInit) => fetcher(target, reqInit),
        `${baseUrl.replace(/\/+$/, '')}/${product}`,
        {
          headers: { accept: 'application/json' },
          signal: AbortSignal.any([signal, AbortSignal.timeout(EOL_TIMEOUT_MS)]),
        },
        { maxRedirects: 3 }
      );
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw new FeedFailed(`endoflife.date answered ${response.status}`, response.status);
      }
      read = parseEolProduct(await readJsonWithin(response, EOL_MAX_BYTES, 'endoflife.date'));
    } catch (error) {
      if (signal.aborted) throw error;
      if (error instanceof SafeRedirectError) {
        counts.eol_failed += 1;
        continue;
      }
      counts.eol_failed += 1;
      continue;
    }
    counts.eol_skipped += read.skipped;
    if (read.cycles.length === 0) {
      counts.eol_failed += 1;
      continue;
    }
    const rows = read.cycles.map((cycle) => ({
      cycle: cycle.cycle,
      eol: cycle.eol?.toISOString().slice(0, 10) ?? null,
      release: cycle.releaseDate?.toISOString().slice(0, 10) ?? null,
      latest: cycle.latest,
    }));
    await db.begin(async (tx) => {
      await tx`delete from eol_cycles where product = ${product}`;
      await tx`
        insert into eol_cycles (product, cycle, eol, release_date, latest, updated_at)
        select ${product}, x.cycle, x.eol::date, x.release::date, x.latest, ${now}
        from jsonb_to_recordset(${tx.json(rows)}::jsonb)
          as x(cycle text, eol text, release text, latest text)
        on conflict (product, cycle) do nothing`;
    });
    counts.eol_cycles += rows.length;
  }
  return counts;
}

export function runtimeOf(item: {
  ecosystem: string;
  kind: string;
  package: string;
  version: string;
}): { product: EolProduct; cycle: string } | undefined {
  let product: EolProduct | undefined;
  if (item.ecosystem === 'runtime' && item.kind === 'runtime') {
    product = item.package === 'node' ? 'nodejs' : item.package === 'rust' ? 'rust' : undefined;
  } else if (item.ecosystem === 'docker' && item.kind === 'image') {
    const image = item.package.replace(/^(docker\.io\/)?(library\/)?/, '');
    product =
      image === 'node'
        ? 'nodejs'
        : image === 'postgres' || image === 'supabase/postgres'
          ? 'postgresql'
          : image === 'python'
            ? 'python'
            : image === 'denoland/deno'
              ? 'deno'
              : undefined;
  }
  if (product === undefined) return undefined;
  const numbers = /^v?([0-9]+(?:\.[0-9]+)*)(?:$|[^0-9.])/.exec(item.version)?.[1];
  if (numbers === undefined) return undefined;
  const parts = numbers.split('.');
  const major = parts[0] ?? '';
  const minor = parts[1];
  let cycle: string | undefined;
  if (product === 'nodejs') cycle = major;
  else if (product === 'postgresql')
    cycle = Number(major) >= 10 ? major : minor === undefined ? undefined : `${major}.${minor}`;
  else cycle = minor === undefined ? undefined : `${major}.${minor}`;
  return cycle === undefined || !CYCLE.test(cycle) ? undefined : { product, cycle };
}

export function judgeEol(cycle: { eol: Date | null }, now: Date): 'high' | 'medium' | null {
  if (cycle.eol === null) return null;
  const left = (cycle.eol.getTime() - now.getTime()) / DAY_MS;
  if (left <= 0) return 'high';
  if (left <= EOL_WARN_DAYS) return 'medium';
  return null;
}

const cachedSchema = z.object({
  product: z.string(),
  cycle: z.string(),
  eol: z.date().nullable(),
  latest: z.string().nullable(),
});

export async function fileEolFindings(
  db: Sql,
  repo: { id: string; name: string },
  rows: readonly {
    branch: string;
    ecosystem: string;
    kind: string;
    package: string;
    version: string;
    source_path: string;
  }[],
  now: Date,
  closeMissing = true
): Promise<{ eol_findings: number; eol_unknown_cycle: number; eol_closed: number }> {
  const cached = (await db`select product, cycle, eol, latest from eol_cycles`).map((row) =>
    cachedSchema.parse(row)
  );
  const counts = { eol_findings: 0, eol_unknown_cycle: 0, eol_closed: 0 };
  if (cached.length === 0) return counts;
  const byKey = new Map(cached.map((row) => [`${row.product}@${row.cycle}`, row]));
  const assetKey = `repo:${repo.name}`;
  await db.begin(async (tx) => {
    await repositoryAsset(tx, repo.name, now);
    const filed = new Set<string>();
    const unknown = new Set<string>();
    for (const row of rows) {
      const runtime = runtimeOf(row);
      if (runtime === undefined) continue;
      const key = `${runtime.product}@${runtime.cycle}`;
      const cycle = byKey.get(key);
      if (cycle === undefined) {
        unknown.add(key);
        continue;
      }
      const severity = judgeEol(cycle, now);
      if (severity === null) continue;
      const label = `${LABELS[runtime.product]} ${runtime.cycle}`;
      const end = cycle.eol?.toISOString().slice(0, 10) ?? '';
      const result = await fileFinding(
        tx,
        now,
        {
          source: 'scanner',
          rule_id: `eol:${runtime.product}`,
          asset_key: assetKey,
          title: cutText(
            severity === 'high'
              ? `${label} has reached its end of life`
              : `${label} reaches its end of life on ${end}`,
            500
          ),
          severity,
          anchor: key,
          location: { path: cutText(row.source_path, 1_000), branch: row.branch },
          evidence: {
            product: runtime.product,
            cycle: runtime.cycle,
            eol: end,
            ...(cycle.latest === null ? {} : { latest: cycle.latest }),
            source: 'endoflife.date',
          },
          description: cutText(
            `${label} (named in ${cutText(row.source_path, 500)}) ` +
              (severity === 'high'
                ? `stopped receiving security fixes on ${end}.`
                : `stops receiving security fixes on ${end}.`),
            10_000
          ),
          remediation: cutText(
            `Move to a ${LABELS[runtime.product]} release cycle that is still supported.`,
            10_000
          ),
          ref: row.branch,
        },
        true
      );
      if (!filed.has(key)) {
        filed.add(key);
        if (result.filed.created) counts.eol_findings += 1;
      }
    }
    counts.eol_unknown_cycle = unknown.size;
    if (closeMissing) {
      const open = await tx<{ id: string; anchor: string | null }[]>`
        select f.id, (f.evidence ->> 'product') || '@' || (f.evidence ->> 'cycle') as anchor
        from findings f join assets a on a.id = f.asset_id
        where a.key = ${assetKey} and f.source = 'scanner' and f.rule_id like 'eol:%'
          and f.status in ('open', 'awaiting_promotion')
          and not exists (select 1 from intake_entries e where e.finding_id = f.id)`;
      for (const finding of open) {
        if (finding.anchor !== null && filed.has(finding.anchor)) continue;
        if (
          await closeFinding(
            tx,
            finding.id,
            now,
            'Closed as fixed by the platform: no watched branch names this ending runtime any more.'
          )
        ) {
          counts.eol_closed += 1;
        }
      }
    }
  });
  return counts;
}
