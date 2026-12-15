/**
 * SLIP-132 version bytes for extended public keys. Wallets often export a
 * BIP-49 or BIP-84 account as ypub/zpub (and the testnet upub/vpub forms)
 * instead of a plain BIP-32 xpub. The key material is the same; only the
 * first four bytes change. This module names the prefix, rewrites it to a
 * BIP-32 xpub for `@scure/bip32`, and says which script type it implies.
 */

import { sha256 } from '@noble/hashes/sha256';
import { createBase58check } from '@scure/base';
import type { BitcoinNetwork } from '../btc/address.js';
import { InputError } from '../errors/input.js';

const base58check = createBase58check(sha256);

/** Serialized BIP-32 extended key length (version + depth + fp + index + chain + key). */
export const EXTENDED_KEY_BYTES = 78;

/** Byte offset of the 33-byte key payload inside an extended key. */
const KEY_OFFSET = 45;

/** Single-key script types a SLIP-132 public prefix can name. */
export type Slip132Kind = 'p2pkh' | 'p2sh-p2wpkh' | 'p2wpkh';

export type Slip132PrefixInfo = {
  /** Base58 leading letters, e.g. `zpub`. */
  prefix: string;
  version: number;
  network: BitcoinNetwork;
  /** True for xprv/yprv/zprv and the testnet private forms. */
  private: boolean;
  /**
   * Address form the prefix is meant to be used with. Absent for xpub/tpub
   * (several script types share those version bytes) and for script-hash
   * prefixes (Ypub/Zpub) that do not name a single-key address.
   */
  kind?: Slip132Kind;
  /** True when the prefix is for a multisig / script-hash account. */
  scriptHash?: boolean;
};

/**
 * Public and private SLIP-132 version bytes, including BIP-32 xpub/xprv and
 * the testnet tpub/tprv pair. Looked up by the 4-byte version field.
 */
export const SLIP132_VERSIONS: readonly Slip132PrefixInfo[] = Object.freeze([
  { prefix: 'xpub', version: 0x0488b21e, network: 'mainnet', private: false },
  { prefix: 'xprv', version: 0x0488ade4, network: 'mainnet', private: true },
  { prefix: 'ypub', version: 0x049d7cb2, network: 'mainnet', private: false, kind: 'p2sh-p2wpkh' },
  { prefix: 'yprv', version: 0x049d7878, network: 'mainnet', private: true, kind: 'p2sh-p2wpkh' },
  { prefix: 'Ypub', version: 0x0295b43f, network: 'mainnet', private: false, scriptHash: true },
  { prefix: 'Yprv', version: 0x0295b005, network: 'mainnet', private: true, scriptHash: true },
  { prefix: 'zpub', version: 0x04b24746, network: 'mainnet', private: false, kind: 'p2wpkh' },
  { prefix: 'zprv', version: 0x04b2430c, network: 'mainnet', private: true, kind: 'p2wpkh' },
  { prefix: 'Zpub', version: 0x02aa7ed3, network: 'mainnet', private: false, scriptHash: true },
  { prefix: 'Zprv', version: 0x02aa7a99, network: 'mainnet', private: true, scriptHash: true },
  { prefix: 'tpub', version: 0x043587cf, network: 'testnet', private: false },
  { prefix: 'tprv', version: 0x04358394, network: 'testnet', private: true },
  { prefix: 'upub', version: 0x044a5262, network: 'testnet', private: false, kind: 'p2sh-p2wpkh' },
  { prefix: 'uprv', version: 0x044a4e28, network: 'testnet', private: true, kind: 'p2sh-p2wpkh' },
  { prefix: 'Upub', version: 0x024289ef, network: 'testnet', private: false, scriptHash: true },
  { prefix: 'Uprv', version: 0x024285b9, network: 'testnet', private: true, scriptHash: true },
  { prefix: 'vpub', version: 0x045f1cf6, network: 'testnet', private: false, kind: 'p2wpkh' },
  { prefix: 'vprv', version: 0x045f18bc, network: 'testnet', private: true, kind: 'p2wpkh' },
  { prefix: 'Vpub', version: 0x02575483, network: 'testnet', private: false, scriptHash: true },
  { prefix: 'Vprv', version: 0x02575048, network: 'testnet', private: true, scriptHash: true },
]);

const BY_VERSION = new Map(SLIP132_VERSIONS.map((row) => [row.version, row]));
const BY_PREFIX = new Map(SLIP132_VERSIONS.map((row) => [row.prefix, row]));

/** BIP-32 mainnet public version; `@scure/bip32` parses this as an xpub. */
export const XPUB_VERSION = 0x0488b21e;

export type DecodedExtendedPublicKey = {
  prefix: string;
  network: BitcoinNetwork;
  kind?: Slip132Kind;
  scriptHash: boolean;
  /** Same node re-encoded with BIP-32 xpub version bytes. */
  xpub: string;
};

function readUint32(bytes: Uint8Array, offset = 0): number {
  return ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0;
}

function setUint32(bytes: Uint8Array, offset: number, value: number): void {
  bytes[offset] = (value >>> 24) & 0xff;
  bytes[offset + 1] = (value >>> 16) & 0xff;
  bytes[offset + 2] = (value >>> 8) & 0xff;
  bytes[offset + 3] = value & 0xff;
}

function decodePayload(text: string, field: string): Uint8Array {
  let payload: Uint8Array;
  try {
    payload = base58check.decode(text);
  } catch {
    throw new InputError('invalid-type', 'extended key is not valid base58check', field);
  }
  if (payload.length !== EXTENDED_KEY_BYTES) {
    throw new InputError(
      'invalid-length',
      `extended key must decode to ${EXTENDED_KEY_BYTES} bytes`,
      field
    );
  }
  return payload;
}

function lookupVersion(version: number, field: string): Slip132PrefixInfo {
  const info = BY_VERSION.get(version);
  if (!info) {
    throw new InputError('invalid-type', 'extended key has an unknown version prefix', field);
  }
  return info;
}

/**
 * Rewrite the version bytes of a decoded extended key and re-encode it.
 * The depth, fingerprint, index, chain code and key payload stay as they are.
 */
export function recodeExtendedKey(key: string, version: number, field = 'xpub'): string {
  if (typeof key !== 'string' || key.trim() === '') {
    throw new InputError('missing-value', 'extended key is required', field);
  }
  if (!Number.isInteger(version) || version < 0 || version > 0xffffffff) {
    throw new InputError('invalid-range', 'extended key version must be a 32-bit integer', 'version');
  }
  const payload = decodePayload(key.trim(), field);
  const copy = new Uint8Array(payload);
  setUint32(copy, 0, version);
  return base58check.encode(copy);
}

/**
 * Decode a BIP-32 or SLIP-132 extended public key. Private prefixes (xprv,
 * yprv, zprv, and the testnet forms) are refused. The returned `xpub` is the
 * same node with BIP-32 mainnet public version bytes, which `@scure/bip32`
 * can load.
 */
export function decodeExtendedPublicKey(key: string, field = 'xpub'): DecodedExtendedPublicKey {
  if (typeof key !== 'string' || key.trim() === '') {
    throw new InputError('missing-value', 'xpub is required', field);
  }
  const trimmed = key.trim();
  const payload = decodePayload(trimmed, field);
  const info = lookupVersion(readUint32(payload), field);
  if (info.private) {
    throw new InputError('invalid-type', 'watch-only listing accepts xpub keys only', field);
  }
  const keyByte = payload[KEY_OFFSET];
  if (keyByte !== 0x02 && keyByte !== 0x03) {
    throw new InputError('invalid-type', 'extended public key payload must start with 02 or 03', field);
  }
  const xpub = recodeExtendedKey(trimmed, XPUB_VERSION, field);
  const out: DecodedExtendedPublicKey = {
    prefix: info.prefix,
    network: info.network,
    scriptHash: info.scriptHash === true,
    xpub,
  };
  if (info.kind) out.kind = info.kind;
  return out;
}

/**
 * Recode a public extended key to a SLIP-132 (or BIP-32) prefix. The source
 * may already be an xpub, ypub, zpub, or a testnet form; only the version
 * bytes change.
 */
export function encodeSlip132(key: string, prefix: string, field = 'xpub'): string {
  if (typeof prefix !== 'string' || prefix === '') {
    throw new InputError('missing-value', 'SLIP-132 prefix is required', 'prefix');
  }
  const info = BY_PREFIX.get(prefix);
  if (!info || info.private) {
    throw new InputError(
      'invalid-type',
      'prefix must be a public SLIP-132 form (xpub, ypub, zpub, tpub, upub, vpub, …)',
      'prefix'
    );
  }
  const decoded = decodeExtendedPublicKey(key, field);
  return recodeExtendedKey(decoded.xpub, info.version, field);
}

/** Look up a public SLIP-132 prefix by its leading letters. */
export function slip132PrefixInfo(prefix: string): Slip132PrefixInfo | undefined {
  if (typeof prefix !== 'string') return undefined;
  const info = BY_PREFIX.get(prefix);
  if (!info || info.private) return undefined;
  return info;
}
