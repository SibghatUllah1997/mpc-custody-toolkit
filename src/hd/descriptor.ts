/**
 * BIP-380 output descriptors for a watch-only Bitcoin account. The descriptor
 * names the script type explicitly (`pkh`, `wpkh`, `sh(wpkh)`, `tr`) and uses
 * a BIP-32 xpub, so a SLIP-132 ypub or zpub is rewritten before it is
 * written. A 8-character checksum is appended after `#`.
 */

import type { BitcoinNetwork } from '../btc/address.js';
import { InputError } from '../errors/input.js';
import { BTC_WATCH_KINDS, isBtcWatchKind, type BtcWatchKind } from './watchBtc.js';
import { decodeExtendedPublicKey } from './slip132.js';

/**
 * Character set the checksum is computed over, in the three groups of the
 * BIP-380 spec (the last group is 31 characters and ends with a space).
 */
export const DESCRIPTOR_INPUT_CHARSET =
  "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";

/** Bech32 alphabet used for the 8-character checksum itself. */
export const DESCRIPTOR_CHECKSUM_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

const GENERATOR: readonly bigint[] = [
  0xf5dee51989n,
  0xa9fdca3312n,
  0x1bab10e32dn,
  0x3706b1677an,
  0x644d626ffdn,
];

export type OutputDescriptorOptions = {
  xpub: string;
  /** Optional when the key is a ypub/zpub (or upub/vpub) that already names one. */
  kind?: BtcWatchKind;
  /** `0` external, `1` change. Omit for `xpub/*` (a chain node). */
  chain?: number;
};

export type OutputDescriptor = {
  /** Script expression plus `#` and the 8-character checksum. */
  descriptor: string;
  /** Script expression without the checksum. */
  script: string;
  kind: BtcWatchKind;
  network: BitcoinNetwork;
  chain?: number;
  /** BIP-32 xpub written inside the descriptor (never a ypub/zpub). */
  xpub: string;
};

function polymod(symbols: readonly number[]): bigint {
  let chk = 1n;
  for (const value of symbols) {
    const top = chk >> 35n;
    chk = ((chk & 0x7ffffffffn) << 5n) ^ BigInt(value);
    for (let i = 0; i < 5; i++) {
      if ((top >> BigInt(i)) & 1n) chk ^= GENERATOR[i]!;
    }
  }
  return chk;
}

function expand(text: string): number[] {
  const groups: number[] = [];
  const symbols: number[] = [];
  for (const ch of text) {
    const v = DESCRIPTOR_INPUT_CHARSET.indexOf(ch);
    if (v < 0) {
      throw new InputError('invalid-type', 'descriptor contains a character outside the BIP-380 set', 'descriptor');
    }
    symbols.push(v & 31);
    groups.push(v >> 5);
    if (groups.length === 3) {
      symbols.push(groups[0]! * 9 + groups[1]! * 3 + groups[2]!);
      groups.length = 0;
    }
  }
  if (groups.length === 1) symbols.push(groups[0]!);
  else if (groups.length === 2) symbols.push(groups[0]! * 3 + groups[1]!);
  return symbols;
}

/** 8-character BIP-380 checksum of a script expression (no `#` suffix). */
export function descriptorChecksum(script: string): string {
  if (typeof script !== 'string' || script === '') {
    throw new InputError('missing-value', 'descriptor script is required', 'descriptor');
  }
  const symbols = expand(script).concat([0, 0, 0, 0, 0, 0, 0, 0]);
  const checksum = polymod(symbols) ^ 1n;
  let out = '';
  for (let i = 0; i < 8; i++) {
    out += DESCRIPTOR_CHECKSUM_CHARSET[Number((checksum >> BigInt(5 * (7 - i))) & 31n)];
  }
  return out;
}

/** Append `#` and the checksum to a script expression. */
export function withDescriptorChecksum(script: string): string {
  return `${script}#${descriptorChecksum(script)}`;
}

/**
 * True when `text` is `SCRIPT#CHECKSUM` and the checksum matches. A script
 * with no `#` is not treated as valid here; callers that allow a missing
 * checksum should test for `#` themselves.
 */
export function checkDescriptorChecksum(text: string): boolean {
  if (typeof text !== 'string' || text.length < 10) return false;
  if (text[text.length - 9] !== '#') return false;
  const sum = text.slice(-8);
  for (const ch of sum) {
    if (!DESCRIPTOR_CHECKSUM_CHARSET.includes(ch)) return false;
  }
  const script = text.slice(0, -9);
  try {
    const symbols = expand(script).concat([...sum].map((ch) => DESCRIPTOR_CHECKSUM_CHARSET.indexOf(ch)));
    return polymod(symbols) === 1n;
  } catch {
    return false;
  }
}

function wrapKey(xpub: string, chain: number | undefined): string {
  if (chain === undefined) return `${xpub}/*`;
  return `${xpub}/${chain}/*`;
}

function wrapScript(kind: BtcWatchKind, key: string): string {
  switch (kind) {
    case 'p2pkh':
      return `pkh(${key})`;
    case 'p2sh-p2wpkh':
      return `sh(wpkh(${key}))`;
    case 'p2wpkh':
      return `wpkh(${key})`;
    case 'p2tr':
      return `tr(${key})`;
  }
}

/**
 * Encode a BIP-380 output descriptor for one script type under an xpub.
 * A ypub or zpub can omit `kind`; the descriptor always contains a BIP-32 xpub.
 */
export function encodeOutputDescriptor(opts: OutputDescriptorOptions): OutputDescriptor {
  if (!opts || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new InputError('invalid-type', 'descriptor options must be an object', 'xpub');
  }
  const decoded = decodeExtendedPublicKey(opts.xpub);
  if (decoded.scriptHash) {
    throw new InputError(
      'invalid-type',
      `${decoded.prefix} keys are for script-hash accounts, not single-key descriptors`,
      'xpub'
    );
  }
  let kind: BtcWatchKind;
  if (opts.kind === undefined) {
    if (!decoded.kind) {
      throw new InputError('missing-value', `kind must be one of ${BTC_WATCH_KINDS.join(', ')}`, 'kind');
    }
    kind = decoded.kind;
  } else if (!isBtcWatchKind(opts.kind)) {
    throw new InputError('invalid-type', `kind must be one of ${BTC_WATCH_KINDS.join(', ')}`, 'kind');
  } else if (decoded.kind && opts.kind !== decoded.kind) {
    throw new InputError('mismatch', `${decoded.prefix} keys imply ${decoded.kind}, not ${opts.kind}`, 'kind');
  } else {
    kind = opts.kind;
  }
  let chain: number | undefined;
  if (opts.chain !== undefined) {
    if (typeof opts.chain !== 'number' || !Number.isInteger(opts.chain) || (opts.chain !== 0 && opts.chain !== 1)) {
      throw new InputError('invalid-range', 'chain must be 0 or 1', 'chain');
    }
    chain = opts.chain;
  }
  const script = wrapScript(kind, wrapKey(decoded.xpub, chain));
  const out: OutputDescriptor = {
    descriptor: withDescriptorChecksum(script),
    script,
    kind,
    network: decoded.network,
    xpub: decoded.xpub,
  };
  if (chain !== undefined) out.chain = chain;
  return out;
}
