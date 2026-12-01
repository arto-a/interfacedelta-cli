import { beforeEach, describe, expect, it, vi } from 'vitest';
import { resolve4, resolve6 } from 'node:dns/promises';
import { systemResolver, validateAndResolve } from './outbound-policy';

vi.mock('node:dns/promises', () => ({ resolve4: vi.fn(), resolve6: vi.fn() }));
const v4 = vi.mocked(resolve4);
const v6 = vi.mocked(resolve6);
beforeEach(() => vi.resetAllMocks());

describe('dual-stack DNS resilience', () => {
  it.each(['ESERVFAIL', 'ETIMEOUT', 'ECONNREFUSED', 'ENOTFOUND', 'ENODATA'])(
    'uses the working family when the other fails with %s',
    async (code) => {
      const error = Object.assign(new Error('DNS failed'), { code });
      v4.mockResolvedValue(['93.184.216.34'] as never);
      v6.mockRejectedValue(error);
      await expect(systemResolver('example.com')).resolves.toEqual([
        { address: '93.184.216.34', family: 4 },
      ]);
      v4.mockRejectedValue(error);
      v6.mockResolvedValue(['2606:4700::1111'] as never);
      await expect(systemResolver('example.com')).resolves.toEqual([
        { address: '2606:4700::1111', family: 6 },
      ]);
    },
  );
  it('fails when both families fail or return no addresses', async () => {
    v4.mockRejectedValue(new Error('v4 failed'));
    v6.mockRejectedValue(new Error('v6 failed'));
    await expect(systemResolver('example.com')).rejects.toThrow('v4 failed');
    v6.mockResolvedValue([]);
    await expect(systemResolver('example.com')).rejects.toThrow('v4 failed');
    v4.mockRejectedValue(
      Object.assign(new Error('No A record'), { code: 'ENODATA' }),
    );
    v6.mockRejectedValue(
      Object.assign(new Error('No AAAA record'), { code: 'ENODATA' }),
    );
    await expect(
      validateAndResolve(new URL('https://example.com'), systemResolver),
    ).rejects.toMatchObject({ code: 'DNS_EMPTY' });
    v4.mockResolvedValue([]);
    v6.mockResolvedValue([]);
    await expect(
      validateAndResolve(new URL('https://example.com'), systemResolver),
    ).rejects.toMatchObject({ code: 'DNS_EMPTY' });
  });
  it('keeps every successful answer subject to private-address rejection', async () => {
    v4.mockResolvedValue(['93.184.216.34'] as never);
    v6.mockResolvedValue(['::1'] as never);
    await expect(
      validateAndResolve(new URL('https://example.com'), systemResolver),
    ).rejects.toMatchObject({ code: 'NON_PUBLIC_ADDRESS' });
    v4.mockResolvedValue(['127.0.0.1'] as never);
    v6.mockRejectedValue(
      Object.assign(new Error('DNS failed'), { code: 'ETIMEOUT' }),
    );
    await expect(
      validateAndResolve(new URL('https://example.com'), systemResolver),
    ).rejects.toMatchObject({ code: 'NON_PUBLIC_ADDRESS' });
  });
});
