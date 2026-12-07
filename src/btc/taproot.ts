import { secp256k1, schnorr } from '@noble/curves/secp256k1';
import { bech32m } from '@scure/base';
import { bytesToNumberBE } from '@noble/curves/abstract/utils';
import { InputError } from '../errors/input.js';
import { BITCOIN_HRP, compressedPublicKey, type BitcoinNetwork } from './address.js';

/** Length of an x-only public key and of a taproot witness program. */
export const P2TR_PROGRAM_BYTES = 32;
/** Witness version 1, as used by taproot outputs. */
export const P2TR_WITNESS_VERSION = 1;

/**
 * BIP-341 output key for a key-path-only taproot output (no script tree):
 * the x-only coordinate of `P + H_TapTweak(x(P)) * G`, where `P` is the
 * internal key lifted to an even Y. Point math and the tagged hash come from
 * `@noble/curves`.
 */
export function taprootOutputKey(publicKey: string | Uint8Array): Uint8Array {
  const compressed = compressedPublicKey(publicKey);
  const internal = compressed.slice(1);
  const point = secp256k1.ProjectivePoint.fromHex(compressed);
  const lifted = point.hasEvenY() ? point : point.negate();
  const tweak = bytesToNumberBE(schnorr.utils.taggedHash('TapTweak', internal));
  if (tweak === 0n || tweak >= secp256k1.CURVE.n) {
    throw new InputError('invalid-range', 'taproot tweak is outside the curve order', 'publicKey');
  }
  const output = lifted.add(secp256k1.ProjectivePoint.BASE.multiply(tweak));
  return output.toRawBytes(true).slice(1);
}

/**
 * Encode a 32-byte witness program as a version-1 P2TR bech32m address
 * (`bc1p...` on mainnet, `tb1p...` on testnet). Encoding uses `@scure/base`.
 */
export function encodeP2tr(program: Uint8Array, network: BitcoinNetwork = 'mainnet'): string {
  if (!(program instanceof Uint8Array)) {
    throw new InputError('invalid-type', 'witness program must be bytes', 'program');
  }
  if (program.length !== P2TR_PROGRAM_BYTES) {
    throw new InputError(
      'invalid-length',
      `P2TR witness program must be ${P2TR_PROGRAM_BYTES} bytes`,
      'program'
    );
  }
  const hrp = BITCOIN_HRP[network];
  if (!hrp) {
    throw new InputError('invalid-range', `unsupported Bitcoin network: ${String(network)}`, 'network');
  }
  return bech32m.encode(hrp, [P2TR_WITNESS_VERSION, ...bech32m.toWords(program)]);
}

/**
 * Taproot (P2TR) address of a compressed secp256k1 public key used as a
 * key-path-only internal key, as in BIP-86 wallets.
 */
export function publicKeyToP2tr(
  publicKey: string | Uint8Array,
  network: BitcoinNetwork = 'mainnet'
): string {
  return encodeP2tr(taprootOutputKey(publicKey), network);
}
