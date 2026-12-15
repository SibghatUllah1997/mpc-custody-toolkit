/**
 * Watch-only Bitcoin address listing from an xpub. Same derivation as the
 * Ethereum lister, but each child key is turned into a P2PKH, wrapped segwit,
 * native segwit or taproot address. No private key is ever loaded.
 */

import {
  publicKeyToP2pkh,
  publicKeyToP2shP2wpkh,
  publicKeyToP2tr,
  publicKeyToP2wpkh,
  type BitcoinNetwork,
} from '../btc/index.js';
import { InputError } from '../errors/input.js';
import { bytesToHex } from '../utils/bytes.js';
import { decodeExtendedPublicKey } from './slip132.js';
import {
  DEFAULT_WATCH_COUNT,
  MAX_WATCH_COUNT,
  assertIntInRange,
  derivePublicChild,
  parseXpub,
} from './watch.js';

/** Address forms an xpub can be turned into (BIP-44, 49, 84 and 86 accounts). */
export const BTC_WATCH_KINDS = ['p2pkh', 'p2sh-p2wpkh', 'p2wpkh', 'p2tr'] as const;
export type BtcWatchKind = (typeof BTC_WATCH_KINDS)[number];

const HARDENED = 0x80000000;

export type BtcWatchAddress = {
  index: number;
  /** Relative path from the xpub, e.g. `0/5` or `5`. */
  path: string;
  /** 33-byte compressed public key, lowercase hex. */
  publicKey: string;
  address: string;
};

export type BtcWatchListOptions = {
  xpub: string;
  /**
   * Address form. Optional when the key is a SLIP-132 ypub/zpub (or the
   * testnet upub/vpub forms) that already names one.
   */
  kind?: BtcWatchKind;
  network?: BitcoinNetwork;
  start?: number;
  count?: number;
  /** `0` external, `1` change. Omit when the xpub is already a chain node. */
  chain?: number;
};

export type BtcWatchAddressList = {
  kind: BtcWatchKind;
  network: BitcoinNetwork;
  start: number;
  count: number;
  chain?: number;
  addresses: BtcWatchAddress[];
};

export function isBtcWatchKind(value: unknown): value is BtcWatchKind {
  return typeof value === 'string' && (BTC_WATCH_KINDS as readonly string[]).includes(value);
}

/** Encode one compressed public key as the requested Bitcoin address form. */
export function btcAddressForKind(publicKey: Uint8Array | string, kind: BtcWatchKind, network: BitcoinNetwork): string {
  switch (kind) {
    case 'p2pkh':
      return publicKeyToP2pkh(publicKey, network);
    case 'p2sh-p2wpkh':
      return publicKeyToP2shP2wpkh(publicKey, network);
    case 'p2wpkh':
      return publicKeyToP2wpkh(publicKey, network);
    case 'p2tr':
      return publicKeyToP2tr(publicKey, network);
  }
}

function resolveWatchKind(
  requested: unknown,
  implied: BtcWatchKind | undefined,
  prefix: string
): BtcWatchKind {
  if (requested === undefined) {
    if (!implied) {
      throw new InputError('missing-value', `kind must be one of ${BTC_WATCH_KINDS.join(', ')}`, 'kind');
    }
    return implied;
  }
  if (!isBtcWatchKind(requested)) {
    throw new InputError('invalid-type', `kind must be one of ${BTC_WATCH_KINDS.join(', ')}`, 'kind');
  }
  if (implied && requested !== implied) {
    throw new InputError('mismatch', `${prefix} keys imply ${implied}, not ${requested}`, 'kind');
  }
  return requested;
}

function resolveWatchNetwork(
  requested: unknown,
  prefix: string,
  implied: BitcoinNetwork,
  locksNetwork: boolean
): BitcoinNetwork {
  if (requested === undefined) return implied;
  if (requested !== 'mainnet' && requested !== 'testnet') {
    throw new InputError('invalid-type', 'network must be mainnet or testnet', 'network');
  }
  if (locksNetwork && requested !== implied) {
    throw new InputError('mismatch', `${prefix} keys are for ${implied}, not ${requested}`, 'network');
  }
  return requested;
}

/**
 * List Bitcoin addresses under an xpub. Account xpubs pass `chain` (0 or 1);
 * chain xpubs omit it and index directly. A ypub or zpub can omit `kind`.
 */
export function listBtcWatchAddresses(opts: BtcWatchListOptions): BtcWatchAddressList {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new InputError('invalid-type', 'watch list options must be an object', 'xpub');
  }
  const decoded = decodeExtendedPublicKey(opts.xpub);
  if (decoded.scriptHash) {
    throw new InputError(
      'invalid-type',
      `${decoded.prefix} keys are for script-hash accounts, not single-key addresses`,
      'xpub'
    );
  }
  const kind = resolveWatchKind(opts.kind, decoded.kind, decoded.prefix);
  const network = resolveWatchNetwork(
    opts.network,
    decoded.prefix,
    decoded.network,
    decoded.kind !== undefined
  );
  const root = parseXpub(opts.xpub);
  const start = opts.start === undefined ? 0 : assertIntInRange(opts.start, 'start', 0, HARDENED - 1);
  const count =
    opts.count === undefined ? DEFAULT_WATCH_COUNT : assertIntInRange(opts.count, 'count', 1, MAX_WATCH_COUNT);
  if (start + count > HARDENED) {
    throw new InputError('invalid-range', 'address index must stay below 2^31', 'start');
  }

  let chain: number | undefined;
  let base = root;
  if (opts.chain !== undefined) {
    chain = assertIntInRange(opts.chain, 'chain', 0, 1);
    base = derivePublicChild(root, chain, 'chain');
  }

  const addresses: BtcWatchAddress[] = [];
  for (let i = 0; i < count; i++) {
    const index = start + i;
    const key = derivePublicChild(base, index, 'index').publicKey!;
    addresses.push({
      index,
      path: chain === undefined ? `${index}` : `${chain}/${index}`,
      publicKey: bytesToHex(key),
      address: btcAddressForKind(key, kind, network),
    });
  }

  const out: BtcWatchAddressList = { kind, network, start, count, addresses };
  if (chain !== undefined) out.chain = chain;
  return out;
}
