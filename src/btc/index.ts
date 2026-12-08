export {
  BITCOIN_HRP,
  P2WPKH_PROGRAM_BYTES,
  P2WPKH_WITNESS_VERSION,
  encodeP2wpkh,
  hash160,
  publicKeyToP2wpkh,
  type BitcoinNetwork,
} from './address.js';
export {
  P2TR_PROGRAM_BYTES,
  P2TR_WITNESS_VERSION,
  encodeP2tr,
  publicKeyToP2tr,
  taprootOutputKey,
} from './taproot.js';
export {
  decodeSegwitAddress,
  type DecodedSegwitAddress,
  type SegwitAddressType,
} from './decode.js';
