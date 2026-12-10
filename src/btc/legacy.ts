import { sha256 } from '@noble/hashes/sha256';
import { createBase58check } from '@scure/base';
import { InputError } from '../errors/input.js';
import { compressedPublicKey, hash160, type BitcoinNetwork } from './address.js';

/** Script types the old base58check addresses can name. */
export type LegacyAddressType = 'p2pkh' | 'p2sh';

export type DecodedLegacyAddress = {
  network: BitcoinNetwork;
  type: LegacyAddressType;
  /** The 20-byte hash behind the address, as lowercase hex. */
  program: string;
};

/** Length of the HASH160 that P2PKH and P2SH addresses carry. */
export const LEGACY_HASH_BYTES = 20;

/** Base58check version bytes for each network and script type. */
export const LEGACY_VERSION_BYTE: Readonly<Record<BitcoinNetwork, Readonly<Record<LegacyAddressType, number>>>> =
  Object.freeze({
    mainnet: Object.freeze({ p2pkh: 0x00, p2sh: 0x05 }),
    testnet: Object.freeze({ p2pkh: 0x6f, p2sh: 0xc4 }),
  });

const base58check = createBase58check(sha256);

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function encodeLegacy(type: LegacyAddressType, hash: Uint8Array, network: BitcoinNetwork): string {
  if (!(hash instanceof Uint8Array)) {
    throw new InputError('invalid-type', 'address hash must be bytes', 'hash');
  }
  if (hash.length !== LEGACY_HASH_BYTES) {
    throw new InputError('invalid-length', `address hash must be ${LEGACY_HASH_BYTES} bytes`, 'hash');
  }
  const version = LEGACY_VERSION_BYTE[network]?.[type];
  if (version === undefined) {
    throw new InputError('invalid-range', `unsupported Bitcoin network: ${String(network)}`, 'network');
  }
  const payload = new Uint8Array(1 + LEGACY_HASH_BYTES);
  payload[0] = version;
  payload.set(hash, 1);
  return base58check.encode(payload);
}

/** Encode a 20-byte public key hash as a P2PKH address (`1...` on mainnet, `m`/`n` on testnet). */
export function encodeP2pkh(hash: Uint8Array, network: BitcoinNetwork = 'mainnet'): string {
  return encodeLegacy('p2pkh', hash, network);
}

/** Encode a 20-byte script hash as a P2SH address (`3...` on mainnet, `2...` on testnet). */
export function encodeP2sh(hash: Uint8Array, network: BitcoinNetwork = 'mainnet'): string {
  return encodeLegacy('p2sh', hash, network);
}

/**
 * Legacy P2PKH address of a compressed secp256k1 public key: HASH160 of the
 * compressed key, then base58check with the network's version byte.
 */
export function publicKeyToP2pkh(publicKey: string | Uint8Array, network: BitcoinNetwork = 'mainnet'): string {
  return encodeP2pkh(hash160(compressedPublicKey(publicKey)), network);
}

/**
 * Decode and validate a legacy base58check address. The checksum is checked
 * by `@scure/base`; the version byte decides the network and script type.
 */
export function decodeLegacyAddress(address: string): DecodedLegacyAddress {
  if (typeof address !== 'string') {
    throw new InputError('invalid-type', 'address must be a string', 'address');
  }
  const text = address.trim();
  if (text.length === 0) {
    throw new InputError('invalid-length', 'address must not be empty', 'address');
  }
  let payload: Uint8Array;
  try {
    payload = base58check.decode(text);
  } catch {
    throw new InputError('invalid-range', 'address is not valid base58check (bad character or checksum)', 'address');
  }
  if (payload.length !== 1 + LEGACY_HASH_BYTES) {
    throw new InputError('invalid-length', 'legacy address must carry a version byte and a 20-byte hash', 'address');
  }
  const version = payload[0];
  for (const network of Object.keys(LEGACY_VERSION_BYTE) as BitcoinNetwork[]) {
    for (const type of ['p2pkh', 'p2sh'] as const) {
      if (LEGACY_VERSION_BYTE[network][type] === version) {
        return { network, type, program: toHex(payload.subarray(1)) };
      }
    }
  }
  throw new InputError('invalid-range', `unsupported address version byte: ${version}`, 'address');
}

/**
 * Wrapped segwit (P2SH-P2WPKH, BIP-49) address of a compressed public key.
 * The redeem script is `0x00 0x14 <HASH160(pubkey)>` and the address is the
 * base58check of the HASH160 of that script.
 */
export function publicKeyToP2shP2wpkh(
  publicKey: string | Uint8Array,
  network: BitcoinNetwork = 'mainnet'
): string {
  const redeemScript = new Uint8Array(2 + LEGACY_HASH_BYTES);
  redeemScript[0] = 0x00;
  redeemScript[1] = LEGACY_HASH_BYTES;
  redeemScript.set(hash160(compressedPublicKey(publicKey)), 2);
  return encodeP2sh(hash160(redeemScript), network);
}
