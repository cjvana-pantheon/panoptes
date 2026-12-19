// Only the workstation's public comparison data crosses the browser. Capture it
// before initializing analytics and discard it immediately after confirmation.
let pending: { fingerprint: string; prefix: string; port: number } | null = null;

export function captureComputer(pathname: string, hash: string): void {
  pending = null;
  if (pathname !== '/investigations') return;
  const match = /^#connect=([a-f0-9]{64})\.([A-Za-z0-9]{8})\.(\d{4,5})$/.exec(hash);
  if (!match?.[1] || !match[2] || !match[3]) return;
  const port = Number(match[3]);
  if (port >= 1024 && port <= 65535) pending = { fingerprint: match[1], prefix: match[2], port };
}
export function pendingComputer() {
  return pending;
}
export function forgetComputer() {
  pending = null;
}
