import { assertAllAddressesPublic } from '@interfacedelta/common/outbound-policy';
import { lookup } from 'node:dns/promises';
import type { LookupAddress } from 'node:dns';
import https from 'node:https';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';

/** Explicit injection for offline tests; production always uses pinned HTTPS. */
export type CitationNetwork = {
  lookup: (hostname: string) => Promise<LookupAddress[]>;
  request: (
    url: URL,
    address: LookupAddress,
    init: { headers: Record<string, string>; signal: AbortSignal },
  ) => Promise<Response>;
};

export function publicCitationAddress(address: string): boolean {
  // The common policy uses ipaddr.js 2.2.0 range() === 'unicast',
  // including IPv4-mapped addresses, reserved ranges and transition mechanisms.
  const family = isIP(address);
  if (!family) return false;
  try {
    assertAllAddressesPublic([{ address, family: family as 4 | 6 }]);
    if (family === 6) {
      const host = new URL(`https://[${address}]/`).hostname;
      // ipaddr.js 2.2.0 leaves local-use NAT64 and deprecated site-local
      // in unicast. Also refuse legacy IPv4-compatible addresses and zones.
      if (
        /^\[(?:64:ff9b:1:|fe[c-f]|::(?!ffff:))/.test(host) ||
        address.includes('%')
      )
        return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function metadataCitationHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return [
    'localhost',
    'localhost.localdomain',
    'metadata',
    'metadata.google.internal',
    'metadata.goog',
    'metadata.azure.internal',
    'metadata.tencentyun.com',
    'instance-data',
    'instance-data.ec2.internal',
  ].some((name) => host === name || host.endsWith(`.${name}`));
}

/** No pooled sockets or second DNS lookup; TLS/Host still use the original URL. */
export const pinnedCitationRequest: CitationNetwork['request'] = (
  url,
  address,
  init,
) =>
  new Promise((resolve, reject) => {
    const request = https.request(
      url,
      {
        method: 'GET',
        headers: init.headers,
        signal: init.signal,
        agent: false,
        family: address.family,
        lookup: (_hostname, _options, callback) =>
          callback(null, address.address, address.family),
      },
      (response) => {
        try {
          const headers = new Headers();
          for (const [name, value] of Object.entries(response.headers)) {
            if (value !== undefined)
              headers.set(
                name,
                Array.isArray(value) ? value.join(', ') : value,
              );
          }
          const status = response.statusCode ?? 502;
          const noBody = [204, 205, 304].includes(status);
          if (noBody) response.destroy();
          resolve(
            new Response(
              noBody
                ? null
                : (Readable.toWeb(response, {
                    strategy: {
                      highWaterMark: 64 * 1024,
                      size: (chunk: Uint8Array) => chunk.byteLength,
                    },
                  }) as ReadableStream<Uint8Array>),
              { status, headers },
            ),
          );
        } catch (error) {
          response.destroy();
          reject(error);
        }
      },
    );
    request.on('error', reject);
    request.end();
  });

export const citationNetwork: CitationNetwork = {
  lookup: (hostname) => lookup(hostname, { all: true, verbatim: true }),
  request: pinnedCitationRequest,
};
