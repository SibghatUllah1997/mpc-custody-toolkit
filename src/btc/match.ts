import { compressedPublicKey, hash160, type BitcoinNetwork } from './address.js';
import { decodeSegwitAddress } from './decode.js';
import { decodeLegacyAddress, publicKeyToP2shP2wpkh } from './legacy.js';
import { taprootOutputKey } from './taproot.js';

/** What a match check can say about an address. */
export type MatchedAddressType = 'p2pkh' | 'p2sh-p2wpkh' | 'p2sh' | 'p2wpkh' | 'p2wsh' | 'p2tr' | 'witness-unknown';

export type AddressKeyMatch = {
  /** True when the address is one this key produces. */
  matches: boolean;
  network: BitcoinNetwork;
  /** The form the key matched as, or the address's own type when it did not match. */
  type: MatchedAddressType;
  /** Short explanation, set only when `matches` is false. */
  reason?: string;
};

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

const DIFFERENT_KEY = 'address does not belong to this public key';

/**
 * Check whether a Bitcoin address belongs to a compressed public key. The
 * address is decoded (checksums are checked), then compared with what the key
 * would produce for that script type: P2PKH and P2WPKH use HASH160 of the key,
 * P2TR uses the BIP-86 output key, and P2SH is tried as wrapped P2WPKH. P2WSH
 * and other script hashes cannot be derived from a key alone, so they never match.
 */
export function addressMatchesPublicKey(address: string, publicKey: string | Uint8Array): AddressKeyMatch {
  const key = compressedPublicKey(publicKey);
  if (/^(bc|tb)1/i.test(String(address).trim())) {
    const decoded = decodeSegwitAddress(address);
    const { network, type } = decoded;
    if (type === 'p2wpkh') {
      const ok = decoded.program === toHex(hash160(key));
      return ok ? { matches: true, network, type } : { matches: false, network, type, reason: DIFFERENT_KEY };
    }
    if (type === 'p2tr') {
      const ok = decoded.program === toHex(taprootOutputKey(key));
      return ok ? { matches: true, network, type } : { matches: false, network, type, reason: DIFFERENT_KEY };
    }
    return { matches: false, network, type, reason: 'a script-hash or unknown witness program cannot be derived from a key' };
  }
  const decoded = decodeLegacyAddress(address);
  const { network } = decoded;
  if (decoded.type === 'p2pkh') {
    const ok = decoded.program === toHex(hash160(key));
    return ok ? { matches: true, network, type: 'p2pkh' } : { matches: false, network, type: 'p2pkh', reason: DIFFERENT_KEY };
  }
  const wrapped = decodeLegacyAddress(publicKeyToP2shP2wpkh(key, network));
  if (wrapped.program === decoded.program) return { matches: true, network, type: 'p2sh-p2wpkh' };
  return {
    matches: false,
    network,
    type: 'p2sh',
    reason: 'not the wrapped segwit address of this key (other redeem scripts cannot be checked)',
  };
}
