// Only the dedicated migration process receives the database owner's configuration.
import { formatDiagnostic } from './error-tag.js';
import { applyMigrations } from './migrate-runner.js';

void applyMigrations(process.env).catch((error: unknown) => {
  process.stderr.write(`Migration failed (${formatDiagnostic(error)}).\n`);
  process.exitCode = 1;
});
