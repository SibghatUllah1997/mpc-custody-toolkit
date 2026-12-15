export type { DeriveOptions, DerivedKey, MnemonicWords } from './types.js';
export { DEFAULT_PATH, parsePath } from './path.js';
export {
  deriveFromMnemonic,
  deriveFromSeed,
  derivedKeyToHex,
  generateMnemonic,
  isValidMnemonic,
  mnemonicToSeed,
  normalizeMnemonic,
} from './mnemonic.js';
export type { WatchAddress, WatchAddressList, WatchListOptions } from './watch.js';
export {
  DEFAULT_WATCH_COUNT,
  MAX_WATCH_COUNT,
  listWatchAddresses,
  parseXpub,
} from './watch.js';
export type { BtcWatchAddress, BtcWatchAddressList, BtcWatchKind, BtcWatchListOptions } from './watchBtc.js';
export { BTC_WATCH_KINDS, btcAddressForKind, isBtcWatchKind, listBtcWatchAddresses } from './watchBtc.js';
export type { FindBtcAddressOptions, FindBtcAddressResult } from './findBtc.js';
export { DEFAULT_FIND_LIMIT, MAX_FIND_LIMIT, findBtcAddress } from './findBtc.js';
export type { OwnedCheckOptions, OwnedCheckEntry, OwnedCheckResult } from './ownerCheck.js';
export { MAX_OWNED_CHECK, checkOwnedAddresses } from './ownerCheck.js';
export type { DecodedExtendedPublicKey, Slip132Kind, Slip132PrefixInfo } from './slip132.js';
export {
  EXTENDED_KEY_BYTES,
  SLIP132_VERSIONS,
  XPUB_VERSION,
  decodeExtendedPublicKey,
  encodeSlip132,
  recodeExtendedKey,
  slip132PrefixInfo,
} from './slip132.js';
export type { OutputDescriptor, OutputDescriptorOptions } from './descriptor.js';
export {
  DESCRIPTOR_CHECKSUM_CHARSET,
  DESCRIPTOR_INPUT_CHARSET,
  checkDescriptorChecksum,
  descriptorChecksum,
  encodeOutputDescriptor,
  withDescriptorChecksum,
} from './descriptor.js';
