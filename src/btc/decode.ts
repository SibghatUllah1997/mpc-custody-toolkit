import { bech32, bech32m } from '@scure/base';
import { InputError } from '../errors/input.js';
import { BITCOIN_HRP, type BitcoinNetwork } from './address.js';

/** Script types a segwit address can name. Unknown future versions are reported as `witness-unknown`. */
export type SegwitAddressType = 'p2wpkh' | 'p2wsh' | 'p2tr' | 'witness-unknown';

export type DecodedSegwitAddress = {
  network: BitcoinNetwork;
  /** Witness version, 0 to 16. */
  version: number;
  /** Witness program as lowercase hex. */
  program: string;
  type: SegwitAddressType;
};

const MIN_PROGRAM_BYTES = 2;
const MAX_PROGRAM_BYTES = 40;

function classify(version: number, length: number): SegwitAddressType {
  if (version === 0 && length === 20) return 'p2wpkh';
  if (version === 0 && length === 32) return 'p2wsh';
  if (version === 1 && length === 32) return 'p2tr';
  return 'witness-unknown';
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Decode and validate a native segwit address (BIP-173 / BIP-350).
 *
 * Version 0 must use bech32 and later versions must use bech32m, mixed case is
 * rejected, and the program length has to fit the rules for its version. The
 * checksums are checked by `@scure/base`.
 */
export function decodeSegwitAddress(address: string): DecodedSegwitAddress {
  if (typeof address !== 'string') {
    throw new InputError('invalid-type', 'address must be a string', 'address');
  }
  const text = address.trim();
  if (text.length === 0) {
    throw new InputError('invalid-length', 'address must not be empty', 'address');
  }
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) {
    throw new InputError('invalid-range', 'address must not mix upper and lower case', 'address');
  }
  const lower = text.toLowerCase() as `${string}1${string}`;
  const hrp = lower.slice(0, lower.lastIndexOf('1'));
  const network = (Object.keys(BITCOIN_HRP) as BitcoinNetwork[]).find((n) => BITCOIN_HRP[n] === hrp);
  if (!network) {
    throw new InputError('invalid-range', `unsupported address prefix: ${hrp || '(none)'}`, 'address');
  }

  const asBech32 = bech32.decodeUnsafe(lower);
  const asBech32m = asBech32 ? undefined : bech32m.decodeUnsafe(lower);
  const decoded = asBech32 ?? asBech32m;
  if (!decoded) {
    throw new InputError('invalid-range', 'address has an invalid bech32 checksum', 'address');
  }
  const [version, ...rest] = decoded.words;
  if (version === undefined || version > 16) {
    throw new InputError('invalid-range', 'witness version must be between 0 and 16', 'address');
  }
  if (version === 0 && !asBech32) {
    throw new InputError('invalid-range', 'witness version 0 must use bech32, not bech32m', 'address');
  }
  if (version !== 0 && !asBech32m) {
    throw new InputError('invalid-range', 'witness version 1 and above must use bech32m', 'address');
  }
  let program: Uint8Array;
  try {
    program = Uint8Array.from(bech32.fromWords(rest));
  } catch {
    throw new InputError('invalid-range', 'address has invalid witness program padding', 'address');
  }
  if (program.length < MIN_PROGRAM_BYTES || program.length > MAX_PROGRAM_BYTES) {
    throw new InputError(
      'invalid-length',
      `witness program must be ${MIN_PROGRAM_BYTES} to ${MAX_PROGRAM_BYTES} bytes`,
      'address'
    );
  }
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new InputError('invalid-length', 'version 0 witness program must be 20 or 32 bytes', 'address');
  }
  return { network, version, program: toHex(program), type: classify(version, program.length) };
}
