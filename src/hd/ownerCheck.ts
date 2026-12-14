/**
 * Check a list of Bitcoin addresses against an xpub and say which ones the
 * watch-only wallet owns. Handy when a batch of deposit or withdrawal
 * addresses has to be matched to one account before funds move.
 */

import { publicKeyToP2wpkh } from '../btc/index.js';
import { InputError } from '../errors/input.js';
import { findBtcAddress, MAX_FIND_LIMIT, type FindBtcAddressOptions } from './findBtc.js';
import { parseXpub } from './watch.js';

/** Most addresses one ownership check will look at. */
export const MAX_OWNED_CHECK = 500;

export type OwnedCheckOptions = Omit<FindBtcAddressOptions, 'address'> & {
  addresses: readonly string[];
};

export type OwnedCheckEntry = {
  address: string;
  /** `owned`: the xpub produces it. `foreign`: it does not, within the scanned range. `invalid`: the address itself is bad. */
  status: 'owned' | 'foreign' | 'invalid';
  chain?: number;
  index?: number;
  path?: string;
  type?: string;
  reason?: string;
};

export type OwnedCheckResult = {
  owned: number;
  foreign: number;
  invalid: number;
  entries: OwnedCheckEntry[];
};

/** Run findBtcAddress for every address and count the outcomes. */
export function checkOwnedAddresses(opts: OwnedCheckOptions): OwnedCheckResult {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new InputError('invalid-type', 'ownership check options must be an object', 'xpub');
  }
  if (!Array.isArray(opts.addresses)) {
    throw new InputError('invalid-type', 'addresses must be a list', 'addresses');
  }
  if (opts.addresses.length === 0) {
    throw new InputError('missing-value', 'at least one address is required', 'addresses');
  }
  if (opts.addresses.length > MAX_OWNED_CHECK) {
    throw new InputError('invalid-range', `at most ${MAX_OWNED_CHECK} addresses can be checked at once`, 'addresses');
  }
  // Check the xpub, chain, start and limit once, using an address the xpub
  // itself produces, so a bad option is reported even when every address is bad.
  const root = parseXpub(opts.xpub);
  const probeChain = opts.chain === 'both' ? 0 : opts.chain;
  findBtcAddress({
    xpub: root.publicExtendedKey,
    address: publicKeyToP2wpkh(root.publicKey!),
    chain: probeChain,
    start: opts.start,
    limit: opts.limit,
  });

  const entries: OwnedCheckEntry[] = [];
  for (const raw of opts.addresses) {
    if (typeof raw !== 'string') {
      throw new InputError('invalid-type', 'every address must be a string', 'addresses');
    }
    const address = raw.trim();
    const shown = /^(bc|tb)1/i.test(address) ? address.toLowerCase() : address;
    try {
      const hit = findBtcAddress({
        xpub: opts.xpub,
        address,
        chain: opts.chain,
        start: opts.start,
        limit: opts.limit,
      });
      if (hit.found) {
        const entry: OwnedCheckEntry = { address: shown, status: 'owned', index: hit.index, path: hit.path, type: hit.type };
        if (hit.chain !== undefined) entry.chain = hit.chain;
        entries.push(entry);
      } else {
        entries.push({ address: shown, status: 'foreign' });
      }
    } catch (err) {
      if (!(err instanceof InputError)) throw err;
      entries.push({ address: shown, status: 'invalid', reason: err.message });
    }
  }
  return {
    owned: entries.filter((e) => e.status === 'owned').length,
    foreign: entries.filter((e) => e.status === 'foreign').length,
    invalid: entries.filter((e) => e.status === 'invalid').length,
    entries,
  };
}
