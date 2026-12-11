/**
 * Find which child of an xpub produces a given Bitcoin address. Useful when
 * a deposit address shows up and you want to know if the watch-only wallet
 * owns it, and at which path.
 */

import { addressMatchesPublicKey, type BitcoinNetwork, type MatchedAddressType } from '../btc/index.js';
import { InputError } from '../errors/input.js';
import { bytesToHex } from '../utils/bytes.js';
import { assertIntInRange, derivePublicChild, parseXpub } from './watch.js';

/** Default and hard cap for how many indexes are tried per chain. */
export const DEFAULT_FIND_LIMIT = 100;
export const MAX_FIND_LIMIT = 1000;

export type FindBtcAddressOptions = {
  xpub: string;
  address: string;
  /**
   * `0` or `1` scans one chain under an account xpub, `'both'` scans external
   * then change. Omit when the xpub is already a chain node.
   */
  chain?: 0 | 1 | 'both';
  /** First index to try (inclusive). Defaults to 0. */
  start?: number;
  /** How many indexes to try per chain. Defaults to `DEFAULT_FIND_LIMIT`. */
  limit?: number;
};

export type FindBtcAddressResult = {
  found: boolean;
  /** How many keys were compared before stopping. */
  scanned: number;
  network?: BitcoinNetwork;
  type?: MatchedAddressType;
  chain?: number;
  index?: number;
  path?: string;
  publicKey?: string;
};

/** Scan an xpub's children for an address; the first hit wins. */
export function findBtcAddress(opts: FindBtcAddressOptions): FindBtcAddressResult {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new InputError('invalid-type', 'find options must be an object', 'xpub');
  }
  if (typeof opts.address !== 'string' || opts.address.trim() === '') {
    throw new InputError('missing-value', 'address is required', 'address');
  }
  const root = parseXpub(opts.xpub);
  const start = opts.start === undefined ? 0 : assertIntInRange(opts.start, 'start', 0, 0x80000000 - 1);
  const limit =
    opts.limit === undefined ? DEFAULT_FIND_LIMIT : assertIntInRange(opts.limit, 'limit', 1, MAX_FIND_LIMIT);
  if (start + limit > 0x80000000) {
    throw new InputError('invalid-range', 'address index must stay below 2^31', 'start');
  }

  let chains: (number | undefined)[];
  if (opts.chain === undefined) chains = [undefined];
  else if (opts.chain === 'both') chains = [0, 1];
  else chains = [assertIntInRange(opts.chain, 'chain', 0, 1)];

  const address = opts.address.trim();
  let scanned = 0;
  for (const chain of chains) {
    const base = chain === undefined ? root : derivePublicChild(root, chain, 'chain');
    for (let i = 0; i < limit; i++) {
      const index = start + i;
      const key = derivePublicChild(base, index, 'index').publicKey!;
      scanned++;
      const hit = addressMatchesPublicKey(address, key);
      if (hit.matches) {
        const found: FindBtcAddressResult = {
          found: true,
          scanned,
          network: hit.network,
          type: hit.type,
          index,
          path: chain === undefined ? `${index}` : `${chain}/${index}`,
          publicKey: bytesToHex(key),
        };
        if (chain !== undefined) found.chain = chain;
        return found;
      }
      if (hit.type === 'p2wsh' || hit.type === 'witness-unknown') {
        // script hashes never come from a single key, so more scanning is pointless
        return { found: false, scanned };
      }
    }
  }
  return { found: false, scanned };
}
