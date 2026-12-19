/** Operator tool for existing files. Local validation is the default, including in CI. */
import { constants, open } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import {
  PanoptesError,
  SCANNER_CHANNEL_KEPT,
  isScannerChannel,
  readReportContainer,
} from '@panoptes/core';
import {
  REPORT_BYTES,
  inspectDocument,
  reportInput,
} from '../packages/capabilities/src/intake-document.js';

const help = `Import one existing CI report

  pnpm report --file FILE --repo OWNER/REPO --branch BRANCH --commit SHA
              [--workspace FOLDER] [--channel NAME] [--dry-run | --apply]
              [--allow-empty] [--allow-skipped] [--port PORT] [--json]

  --file          UTF-8 Issues v1, OpenGrep JSON, SARIF 2.1.0 or CycloneDX JSON, up to 448 KiB
  --repo          Repository identifier, e.g. demo/shop
  --workspace     Folder in this monorepo, defaults to .
  --branch        Source branch
  --commit        Full 40 or 64 character source hash
  --channel       Optional series label for comparing repeated reports
  --dry-run       Validate and summarize locally, the default
  --apply         Confirm with the local API and save using CI_REPORT_TOKEN
  --allow-empty   Permit saving a receipt without entries
  --allow-skipped Permit saving a report with skipped results
  --port          Local API port for apply, defaults to 58080
  --json          Print a machine-readable summary
  --help, -h      Show usage

Only --apply contacts the API. Only 127.0.0.1 is used. Never pass credentials as arguments.`;

class ReportError extends Error {}

function options(args: string[]) {
  try {
    const parsed = parseArgs({
      args: args[0] === '--' ? args.slice(1) : args,
      strict: true,
      allowPositionals: false,
      tokens: true,
      options: {
        file: { type: 'string' },
        repo: { type: 'string' },
        workspace: { type: 'string' },
        branch: { type: 'string' },
        commit: { type: 'string' },
        channel: { type: 'string' },
        port: { type: 'string' },
        'dry-run': { type: 'boolean' },
        apply: { type: 'boolean' },
        'allow-empty': { type: 'boolean' },
        'allow-skipped': { type: 'boolean' },
        json: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    });
    const seen = new Set<string>();
    for (const arg of parsed.tokens) {
      if (arg.kind !== 'option') continue;
      if (seen.has(arg.name)) throw new ReportError('Repeated option.');
      seen.add(arg.name);
    }
    return parsed.values;
  } catch {
    throw new ReportError('Use each supported option once. Run pnpm report --help for usage.');
  }
}

async function readReport(path: string): Promise<string> {
  try {
    const handle = await open(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
    );
    try {
      const info = await handle.stat();
      if (!info.isFile()) throw new ReportError('Choose a regular report file.');
      if (info.size > REPORT_BYTES) throw new ReportError('The file exceeds 448 KiB.');
      const bytes = Buffer.alloc(REPORT_BYTES + 1);
      let length = 0;
      while (length < bytes.length) {
        const part = await handle.read(bytes, length, bytes.length - length, length);
        if (part.bytesRead === 0) break;
        length += part.bytesRead;
      }
      if (length === 0) throw new ReportError('The file is empty.');
      if (length > REPORT_BYTES) throw new ReportError('The file exceeds 448 KiB.');
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (error instanceof ReportError) throw error;
    throw new ReportError('Cannot read that file. Choose a regular UTF-8 JSON file.');
  }
}

async function request(
  port: string,
  token: string,
  method: 'preview' | 'apply',
  body: unknown
): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch('http://127.0.0.1:' + port + '/api/v1/capabilities/intake.' + method, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30_000),
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  } catch {
    throw new ReportError(
      method === 'apply'
        ? 'Confirmation was interrupted. Check history or retry the same file and source.'
        : 'Could not reach the local API. Check its port and try again.'
    );
  }
  if (response.status === 401 || response.status === 403)
    throw new ReportError('A local token with run access is required.');
  if (response.status === 409)
    throw new ReportError(
      'Import conflict. Review the source and active repository, then try again.'
    );
  if (!response.ok)
    throw new ReportError('Local API returned HTTP ' + response.status + ' for ' + method + '.');
  try {
    return await response.json();
  } catch {
    throw new ReportError(
      'The local API returned an unreadable response. Check history before retrying.'
    );
  }
}

async function execute(args: string[]) {
  const flags = options(args);
  if (flags.help) {
    console.log(help);
    return;
  }
  if (flags.apply && flags['dry-run']) throw new ReportError('Choose either --dry-run or --apply.');
  if (
    !flags.apply &&
    (flags['allow-empty'] || flags['allow-skipped'] || flags.port !== undefined)
  ) {
    throw new ReportError('Port and confirmation options are available only with --apply.');
  }
  if (!flags.file || !flags.repo || !flags.branch || !flags.commit) {
    throw new ReportError('Required options are --file, --repo, --branch and --commit.');
  }
  const port = flags.port ?? '58080';
  if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535)
    throw new ReportError('Use a port from 1 to 65535.');
  const document = await readReport(flags.file);
  const checked = reportInput.safeParse({
    repository: flags.repo,
    workspace: flags.workspace ?? '.',
    branch: flags.branch,
    commit_sha: flags.commit,
    channel: flags.channel,
    report: document,
  });
  if (!checked.success) {
    // A fixed sentence of the desk's own, so it is safe to show: it quotes nothing typed.
    if (checked.error.issues[0]?.message === SCANNER_CHANNEL_KEPT)
      throw new ReportError(SCANNER_CHANNEL_KEPT);
    const field = checked.error.issues[0]?.path[0];
    throw new ReportError(
      'Invalid ' + String(field ?? 'input') + '. Check the source fields and file size.'
    );
  }
  const input = checked.data;
  const container = readReportContainer(input.report);
  if ('error' in container) throw new ReportError(container.error);
  if (container.format === 'opengrep') input.report = JSON.stringify(container.data);
  const { format, channel, count, skipped, duplicates, digest } = inspectDocument(input).summary;
  // With no --channel a file is filed under its own tool name. The API refuses the scanner's
  // name with a plain invalid input, so say here which name it is and what to add.
  if (isScannerChannel(channel.text))
    throw new ReportError(
      'The channel name scanner is kept for the desk scanner. This file names its tool scanner. Add --channel with another name.'
    );
  let state = 'dry-run';
  let receipt: string | undefined;
  if (flags.apply) {
    if (!count && !flags['allow-empty'])
      throw new ReportError('No entries. Review the file before choosing --allow-empty.');
    if (skipped && !flags['allow-skipped'])
      throw new ReportError(
        'Some results were skipped. Review the file before choosing --allow-skipped.'
      );
    const token = process.env.CI_REPORT_TOKEN;
    if (!token)
      throw new ReportError('Provide CI_REPORT_TOKEN through the protected job environment.');
    const match = z.object({
      digest: z.literal(digest),
      format: z.literal(format),
      count: z.literal(count),
      skipped: z.literal(skipped),
      duplicates: z.literal(duplicates),
    });
    const preview = z
      .object({ result: match })
      .safeParse(await request(port, token, 'preview', input));
    if (!preview.success)
      throw new ReportError(
        'Server preview differs from local results. Nothing was submitted for import.'
      );
    const saved = z
      .object({ result: match.extend({ id: z.guid(), reused: z.boolean() }) })
      .safeParse(await request(port, token, 'apply', { ...input, digest }));
    if (!saved.success)
      throw new ReportError(
        'Unexpected import reply. Check history or retry the same file and source.'
      );
    receipt = saved.data.result.id;
    state = saved.data.result.reused ? 'reused' : 'imported';
  }
  if (flags.json)
    console.log(JSON.stringify({ state, format, count, duplicates, skipped, digest, receipt }));
  else {
    console.log(
      state +
        ' / ' +
        format +
        ' / ' +
        count +
        ' entries / ' +
        duplicates +
        ' duplicates / ' +
        skipped +
        ' skipped'
    );
    if (receipt) console.log('Receipt ' + receipt);
    else console.log('Local preview only. Review the counts before using --apply.');
  }
}

try {
  await execute(process.argv.slice(2));
} catch (error) {
  // Never echo an exception from JSON, fetch, the file system or argument parser.
  const message =
    error instanceof ReportError || error instanceof PanoptesError
      ? error.message
      : 'The report could not be processed.';
  console.error('Report import failed. ' + message);
  process.exitCode = 1;
}
