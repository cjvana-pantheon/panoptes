import { PanoptesError } from '@panoptes/core';
import { Hono } from 'hono';
import { expect, it } from 'vitest';
import { jsonObject, publicError, requireJson } from './request.js';

function reader() {
  const app = new Hono();
  app.onError((error, c) => c.json(publicError(error), 400));
  app.post('/', async (c) => {
    requireJson(c);
    return c.json(await jsonObject(c, 64));
  });
  return app;
}

it('accepts one bounded UTF-8 object, including a normal JSON content type with parameters', async () => {
  const app = reader();
  const send = async (body: string, type = 'application/json; charset=utf-8') =>
    app.request('/', {
      method: 'POST',
      headers: { 'content-type': type },
      body,
    });
  const good = await send('{"sample":true}');
  expect(good.status).toBe(200);
  expect(await good.json()).toEqual({ sample: true });
  for (const value of ['', 'null', '[]', '{"incomplete":', '{"sample":"' + 'x'.repeat(65) + '"}']) {
    const answer = await send(value);
    expect(answer.status).toBe(400);
    expect(await answer.json()).toMatchObject({ code: 'invalid_input' });
  }
  expect((await send('{}', 'text/plain')).status).toBe(400);
  const invalid = await app.request('/', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: new Uint8Array([255]),
  });
  expect(invalid.status).toBe(400);
});

it('maps failures to fixed text without exposing internal or supplied content', () => {
  const privateMarker = 'synthetic content excluded from errors';
  expect(publicError(new Error(privateMarker))).toEqual({
    code: 'internal',
    message: 'The request could not be completed.',
  });
  const failure = publicError(
    new PanoptesError('invalid_input', privateMarker, [{ message: privateMarker }])
  );
  expect(failure.code).toBe('invalid_input');
  expect(JSON.stringify(failure)).not.toContain(privateMarker);
});
