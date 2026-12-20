import { posthogUsage } from '@panoptes/analytics/posthog';
import { ensureDetectionRows, registry } from '@panoptes/capabilities';
import { createDb } from '@panoptes/db';
import { formatDiagnostic } from './error-tag.js';
import { readConfig, startServer, type RunningServer } from './server.js';

async function run() {
  const { databaseUrl, ...options } = readConfig(process.env);
  const db = createDb(databaseUrl);
  const usage = posthogUsage(process.env, {
    operations: registry.map((capability) => capability.name),
  });
  let service: RunningServer | undefined;
  let closing = false;

  async function shutdown(failed: boolean) {
    if (failed) process.exitCode = 1;
    if (closing) return;
    closing = true;
    usage?.close();
    const forced = setTimeout(() => process.exit(1), 16_000);
    forced.unref();
    try {
      await service?.stop(10_000);
      await db.end({ timeout: 4 });
    } catch {
      process.exitCode = 1;
    } finally {
      clearTimeout(forced);
    }
  }
  const fatal = (error?: unknown) => {
    const detail = error === undefined ? '' : ` (${formatDiagnostic(error)})`;
    process.stderr.write(
      `Service interrupted${detail}. Check application configuration and database availability.\n`
    );
    void shutdown(true);
  };
  process.once('uncaughtException', fatal);
  process.once('unhandledRejection', fatal);
  try {
    await ensureDetectionRows(db);
    service = await startServer({ ...options, db, usage });
    process.stdout.write('Security desk is ready.\n');
    process.once('SIGTERM', () => void shutdown(false));
    process.once('SIGINT', () => void shutdown(false));
  } catch (error) {
    fatal(error);
  }
}

void run().catch((error: unknown) => {
  process.stderr.write(
    `Could not start the API (${formatDiagnostic(error)}). Check the local configuration.\n`
  );
  process.exitCode = 1;
});
