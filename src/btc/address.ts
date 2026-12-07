import { secp256k1 } from '@noble/curves/secp256k1';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { sha256 } from '@noble/hashes/sha256';
import { bech32 } from '@scure/base';
import { PUBLIC_KEY_COMPRESSED_BYTES } from '../crypto/ecdsa.js';
import { InputError } from '../errors/input.js';
import { hexToBytes } from '../utils/bytes.js';

/** HASH160 (RIPEMD-160 of SHA-256) length used by P2WPKH witness programs. */
export const P2WPKH_PROGRAM_BYTES = 20;
/** Witness version 0, as used by P2WPKH and P2WSH. */
export const P2WPKH_WITNESS_VERSION = 0;

/** Bitcoin networks this encoder can name. */
export type BitcoinNetwork = 'mainnet' | 'testnet';

/** Bech32 human-readable parts for the supported networks. */
export const BITCOIN_HRP: Readonly<Record<BitcoinNetwork, 'bc' | 'tb'>> = Object.freeze({
  mainnet: 'bc',
  testnet: 'tb',
});

export function compressedPublicKey(value: string | Uint8Array, field = 'publicKey'): Uint8Array {
  const bytes = value instanceof Uint8Array ? value : hexToBytes(value, PUBLIC_KEY_COMPRESSED_BYTES);
  if (bytes.length !== PUBLIC_KEY_COMPRESSED_BYTES) {
    throw new InputError(
      'invalid-length',
      `${field} must be a compressed secp256k1 point (${PUBLIC_KEY_COMPRESSED_BYTES} bytes)`,
      field
    );
  }
  if (!secp256k1.utils.isValidPublicKey(bytes, true)) {
    throw new InputError('invalid-range', `${field} must be a compressed secp256k1 point`, field);
  }
  return bytes;
}

/**
 * HASH160: RIPEMD-160(SHA-256(data)). Used as the P2WPKH witness program.
 * Hashing stays on `@noble/hashes`.
 */
export function hash160(data: Uint8Array): Uint8Array {
  return ripemd160(sha256(data));
}

/**
 * Encode a 20-byte witness program as a version-0 P2WPKH bech32 address
 * (`bc1q...` on mainnet, `tb1q...` on testnet). Encoding uses `@scure/base`.
 */
export function encodeP2wpkh(program: Uint8Array, network: BitcoinNetwork = 'mainnet'): string {
  if (!(program instanceof Uint8Array)) {
    throw new InputError('invalid-type', 'witness program must be bytes', 'program');
  }
  if (program.length !== P2WPKH_PROGRAM_BYTES) {
    throw new InputError(
      'invalid-length',
      `P2WPKH witness program must be ${P2WPKH_PROGRAM_BYTES} bytes`,
      'program'
    );
  }
  const hrp = BITCOIN_HRP[network];
  if (!hrp) {
    throw new InputError('invalid-range', `unsupported Bitcoin network: ${String(network)}`, 'network');
  }
  const words = [P2WPKH_WITNESS_VERSION, ...bech32.toWords(program)];
  return bech32.encode(hrp, words);
}

/**
 * Native segwit (P2WPKH) address of a compressed secp256k1 public key:
 * HASH160 of the compressed key, then bech32 witness version 0.
 */
export function publicKeyToP2wpkh(
  publicKey: string | Uint8Array,
  network: BitcoinNetwork = 'mainnet'
): string {
  const compressed = compressedPublicKey(publicKey);
  return encodeP2wpkh(hash160(compressed), network);
}
