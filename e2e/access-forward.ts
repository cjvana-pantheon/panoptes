import { request, type IncomingMessage } from 'node:http';
import { buffer } from 'node:stream/consumers';
import type { Route } from '@playwright/test';

// Keep a real HTTPS browser origin for Secure cookies and Origin checks. Only
// this disposable fixture talks to the API, always on its loopback port.
export async function forward(
  route: Route,
  port: number,
  identity: string,
  beforeReply?: (status: number) => Promise<void>
) {
  const browser = route.request();
  const url = new URL(browser.url());
  const original = await browser.allHeaders();
  const headers: Record<string, string> = {
    host: url.host,
    connection: 'close',
    'cf-access-jwt-assertion': identity,
  };
  for (const name of ['origin', 'cookie', 'content-type', 'accept']) {
    const value = original[name];
    if (value) headers[name] = value;
  }
  const response = await new Promise<IncomingMessage>((resolve, reject) => {
    request(
      {
        hostname: '127.0.0.1',
        port,
        path: url.pathname + url.search,
        method: browser.method(),
        headers,
        signal: AbortSignal.timeout(15_000),
      },
      resolve
    )
      .on('error', reject)
      .end(browser.postDataBuffer() ?? undefined);
  });
  const reply: Record<string, string> = {};
  for (const [name, value] of Object.entries(response.headers)) {
    if (value && !['connection', 'transfer-encoding', 'content-length'].includes(name))
      reply[name] = Array.isArray(value) ? value.join('\n') : value;
  }
  const body = await buffer(response);
  await beforeReply?.(response.statusCode ?? 502);
  await route.fulfill({
    status: response.statusCode ?? 502,
    headers: reply,
    body,
  });
}
