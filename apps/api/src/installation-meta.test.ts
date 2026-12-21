import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { siteResponse } from './static.js';

describe('siteResponse installation identity meta tags', () => {
  it('injects sanitized instance name and public origin meta tags without leaking credentials or paths', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'panoptes-static-'));
    try {
      await writeFile(
        join(dir, 'index.html'),
        '<!doctype html><html><head><title>Panoptes</title></head><body>ok</body></html>',
        'utf8'
      );

      const res = await siteResponse(dir, '/rundown', false, undefined, {
        instanceName: 'Northwind "Staging"\nDesk',
        publicOrigin: 'https://staging.northwind.example.com/secret/path?token=never-leak',
      });
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toContain(
        '<meta name="panoptes-instance-name" content="Northwind &quot;Staging&quot; Desk">'
      );
      expect(html).toContain(
        '<meta name="panoptes-public-origin" content="https://staging.northwind.example.com">'
      );
      expect(html).not.toContain('never-leak');
      expect(html).not.toContain('/secret/path');

      // Credentialed origin must be rejected entirely
      const credRes = await siteResponse(dir, '/', false, undefined, {
        instanceName: 'Acme Desk',
        publicOrigin: 'https://user:pass@desk.example.com',
      });
      const credHtml = await credRes.text();
      expect(credHtml).toContain('<meta name="panoptes-instance-name" content="Acme Desk">');
      expect(credHtml).not.toContain('panoptes-public-origin');
      expect(credHtml).not.toContain('pass');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('serves minimal index.html without <head> when no access gateway is active, and fails closed when gateway meta is required', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'panoptes-static-min-'));
    try {
      await writeFile(join(dir, 'index.html'), '<title>Minimal desk</title>', 'utf8');

      const res = await siteResponse(dir, '/response/123', false, undefined, {
        instanceName: 'Northwind Desk',
        publicOrigin: 'https://desk.example.com',
      });
      expect(res.status).toBe(200);
      expect(await res.text()).toBe('<title>Minimal desk</title>');

      await expect(
        siteResponse(dir, '/response/123', true, undefined, {
          instanceName: 'Northwind Desk',
          publicOrigin: 'https://desk.example.com',
        })
      ).rejects.toThrow('Site resource unavailable.');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
