// Only the dedicated migration process receives the database owner's configuration.
import { createDb, prepareDatabase } from '@panoptes/db';

async function apply() {
  const owner = process.env.DATABASE_URL;
  const runtimePassword = process.env.PANOPTES_APP_DB_PASSWORD;
  const scannerPassword = process.env.PANOPTES_SCANNER_DB_PASSWORD || undefined;
  if (!owner || !runtimePassword) throw new Error('Missing database setup.');
  const connection = createDb(owner);
  try {
    const files = await prepareDatabase(connection, runtimePassword, scannerPassword);
    process.stdout.write('Database ready. Applied ' + files.length + ' migrations.\n');
  } finally {
    await connection.end({ timeout: 5 });
  }
}

void apply().catch(() => {
  process.stderr.write(
    'Migration failed. Check database settings, role permissions and migration history.\n'
  );
  process.exitCode = 1;
});
