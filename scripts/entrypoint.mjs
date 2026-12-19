import { realpathSync } from 'node:fs';

// Node 24.0 and 24.1 do not expose import.meta.main. On those releases argv
// can still name a link while the imported module has its canonical path.
export function isCommand(meta) {
  if (typeof meta.main === 'boolean') return meta.main;
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === meta.filename;
  } catch {
    return false;
  }
}
