import { describe, expect, it } from 'vitest';
import { PanoptesError, ERROR_CODES, ERROR_STATUS } from './errors.js';

describe('portable errors', () => {
  it('preserves code, message, status and optional structured details', () => {
    expect([...ERROR_CODES].sort()).toEqual(Object.keys(ERROR_STATUS).sort());
    for (const code of ERROR_CODES) {
      const error = new PanoptesError(code, 'Example message');
      expect(error).toBeInstanceOf(Error);
      expect(error).toMatchObject({
        name: 'PanoptesError',
        code,
        message: 'Example message',
        status: ERROR_STATUS[code],
      });
      expect(Object.hasOwn(error, 'details')).toBe(false);
    }
    expect(new PanoptesError('conflict', 'Changed', { version: 2 })).toMatchObject({
      status: 409,
      details: { version: 2 },
    });
  });
});
