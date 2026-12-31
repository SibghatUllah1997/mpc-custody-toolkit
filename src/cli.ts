#!/usr/bin/env node
// Note: import modules directly with .js extensions so the emitted CLI works under Node ESM.
import * as Secp256k1 from './crypto/secp256k1.js';
import * as Shamir from './sss/shamir.js';
import {
  decodeFeldmanCommitment,
  encodeFeldmanCommitment,
  publicKeyFromCommitment,
  splitSecretVerifiable,
  verifyShare,
} from './sss/feldman.js';
import {
  deriveFromMnemonic,
  derivedKeyToHex,
  generateMnemonic,
  listWatchAddresses,
  listBtcWatchAddresses,
  findBtcAddress,
  checkOwnedAddresses,
  type OwnedCheckOptions,
  type OwnedCheckResult,
  isBtcWatchKind,
  BTC_WATCH_KINDS,
  decodeExtendedPublicKey,
  encodeOutputDescriptor,
  type BtcWatchAddressList,
  type OutputDescriptor,
  type OutputDescriptorOptions,
  type BtcWatchKind,
  type BtcWatchListOptions,
  type FindBtcAddressOptions,
  type FindBtcAddressResult,
  type MnemonicWords,
  type WatchAddressList,
  type WatchListOptions,
} from './hd/index.js';
import { bytesToHex, hexToBytes, normalizeHex } from './utils/bytes.js';
import { ShareEncoding, type DecodedShareBackup, type ShareSetInfo } from './encoding/share.js';
import {
  combineFromShareBackupNdjson,
  exportShareBackupNdjson,
  importShareBackupNdjson,
  sharesFromBackupStream,
} from './encoding/stream.js';
import { encryptString, decryptToString, isEncryptedEnvelope } from './encoding/encrypted.js';
import { resolveExportPassphrase, type PassphrasePrompt } from './encoding/passphrase.js';
import {
  dryRunRecoveryFromFiles,
  dryRunRecoveryFromNdjson,
  rotateShareFiles,
  type RotateFilesOptions,
} from './recovery/index.js';
import {
  setupThresholdKey,
  signWithShares,
} from './threshold/demo.js';
import {
  hashPersonalMessageSource,
  hashTypedDataParts,
  publicKeyToAddress,
  type TypedData,
} from './eip/index.js';
import {
  addressMatchesPublicKey,
  decodeSegwitAddress,
  publicKeyToP2pkh,
  publicKeyToP2tr,
  publicKeyToP2wpkh,
  type AddressKeyMatch,
  type BitcoinNetwork,
  decodeLegacyAddress,
  type DecodedLegacyAddress,
  type DecodedSegwitAddress,
} from './btc/index.js';
import {
  describeDigestSigning,
  describePersonalSigning,
  describeSigningRequest,
  describeTypedDataSigning,
} from './prompt/signing.js';
import type { Transaction } from './tx/types.js';
import {
  appendSpentRequest,
  assertPolicySnapshotBinding,
  createSignRequest,
  decodeSignRequest,
  decodeSignResponse,
  describeAirgapRequest,
  encodeSignRequest,
  encodeSignResponse,
  findSpentRequest,
  readSpentLog,
  signAirgapRequest,
  verifyAirgapResponse,
  type AirgapClock,
  type AirgapVerifyReport,
} from './airgap/index.js';
import { assertNotExpired, deadlineFromTtl, formatUtcTimestamp, parseDuration } from './time/index.js';
import {
  addReceipt,
  decodeApprovalItem,
  decodeApprovalQueue,
  dropExpiredReceipts,
  encodeApprovalItem,
  encodeApprovalQueue,
  inspectApprovalItem,
  issueReceipt,
  type ApprovalItem,
  type ApprovalItemDraft,
  type QueueStatus,
} from './queue/index.js';
import {
  addPolicyReplaceReceipt,
  appendSpendEvent,
  buildPolicyReplaceRequest,
  decodePolicyReplaceRequest,
  decodePolicySnapshot,
  diffPolicies,
  encodePolicyReplaceRequest,
  encodePolicySnapshot,
  evaluateSpendLimits,
  formatPolicyDiff,
  formatWindowHeadroom,
  freezePolicy,
  inspectPolicyReplace,
  issuePolicyReplaceReceipt,
  readSpendLog,
  policyApprovers,
  replacePolicy,
  reserveSpend,
  signPolicySnapshot,
  spendActivityFromLog,
  windowHeadroom,
  type Policy,
  type PolicyDecision,
  type PolicyDiff,
  type PolicyReplaceRequest,
  type PolicyReplaceStatus,
  type PolicySnapshot,
  type SpendRequest,
  type WindowHeadroom,
} from './policy/index.js';
import { InputError } from './errors/input.js';
import { withFileLock } from './utils/logfile.js';
import { replaceFile } from './utils/replacefile.js';
import { formatCliValue } from './ux/format.js';
import { renderCliError } from './ux/errors.js';
import { optionalFlagInt, optionalFlagString, parsePathList, requireFlagString } from './ux/flags.js';
import { wantsJson } from './ux/output.js';
import { wantsColor, type ColorMode } from './ux/color.js';
import { parseLogLevel } from './log/levels.js';
import { createLogger, type Logger } from './log/logger.js';
import { readFile, stat, writeFile } from 'fs/promises';
import { resolve } from 'path';
import { formatBenchTable, runShamirBench, type ShamirBenchOptions } from './bench/index.js';
import {
  CURRENT_RELEASE_TOPICS,
  assertTagMatchesVersion,
  checkReleaseReady,
  extractReleaseNotes,
  VERSION,
  type ReleaseReadyReport,
} from './release/index.js';
import {
  assertFoundationRoundtrip,
  publicFoundationReport,
  type FoundationRoundtripInput,
} from './foundation/index.js';
import {
  appendAuditEvent,
  readAuditLog,
  type AuditDraft,
  type AuditKind,
  type AuditOutcome,
} from './audit/index.js';
import { runDoctor, type DoctorReport, type DoctorTargets } from './doctor/index.js';

type ParsedArgs = {
  _: string[]; // positionals
  [key: string]: string | number | boolean | string[] | undefined;
};

// Export minimal helpers so tests can exercise file I/O logic without spawning a process.
export async function exportShareFile(
  share: { x: number; y: Uint8Array },
  outPath: string,
  opts?: { password?: string; set?: ShareSetInfo }
): Promise<void> {
  const json = ShareEncoding.encodeShare(share, opts?.set);
  const toWrite = opts?.password ? await encryptString(json, opts.password) : json;
  await writeFile(outPath, toWrite, { encoding: 'utf8', flag: 'w' });
}

export async function importShareBackupFile(
  path: string,
  opts?: { password?: string }
): Promise<DecodedShareBackup> {
  const raw = await readFile(path, { encoding: 'utf8' });
  const json = isEncryptedEnvelope(raw)
    ? await decryptToString(raw, opts?.password ?? '')
    : raw;
  return ShareEncoding.decodeShareBackup(json);
}

export async function importShareFile(
  path: string,
  opts?: { password?: string }
): Promise<{ x: number; y: Uint8Array }> {
  return (await importShareBackupFile(path, opts)).share;
}

export async function loadShareFiles(
  files: string[],
  opts?: { password?: string; minCount?: number }
): Promise<Shamir.Share[]> {
  const minCount = opts?.minCount ?? 2;
  if (!Array.isArray(files) || files.length < minCount) {
    throw new Error(`need at least ${minCount} files`);
  }
  const shares: Shamir.Share[] = [];
  const backups: DecodedShareBackup[] = [];
  const originByX = new Map<number, string>();
  for (const f of files) {
    const backup = await importShareBackupFile(f, { password: opts?.password });
    const s = backup.share;
    const prev = originByX.get(s.x);
    if (prev !== undefined) {
      throw new Error(`duplicate share x=${s.x} in ${prev} and ${f}`);
    }
    originByX.set(s.x, f);
    backups.push(backup);
    shares.push({ x: s.x, y: s.y });
  }
  ShareEncoding.assertCompatibleShareSet(backups);
  return shares;
}

export async function combineFromFiles(
  files: string[],
  opts?: { password?: string }
): Promise<Uint8Array> {
  const shares = await loadShareFiles(files, { password: opts?.password, minCount: 2 });
  return Shamir.combineShares(shares);
}

export async function exportSharesNdjson(
  shares: Shamir.Share[],
  outPath: string,
  opts?: { set?: ShareSetInfo }
): Promise<void> {
  await exportShareBackupNdjson(
    outPath,
    shares.map((share) => ({ share, set: opts?.set }))
  );
}

export async function importSharesNdjson(path: string): Promise<DecodedShareBackup[]> {
  return importShareBackupNdjson(path);
}

export async function loadSharesFromNdjson(
  path: string,
  opts?: { minCount?: number }
): Promise<Shamir.Share[]> {
  const backups = await importShareBackupNdjson(path);
  const minCount = opts?.minCount ?? 2;
  if (backups.length < minCount) {
    throw new Error(`need at least ${minCount} share records`);
  }
  return sharesFromBackupStream(backups);
}

export async function combineFromNdjson(path: string): Promise<Uint8Array> {
  return combineFromShareBackupNdjson(path);
}

export function parseShareJson(raw: string, opts?: { minCount?: number }): Shamir.Share[] {
  const minCount = opts?.minCount ?? 2;
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new InputError('invalid-json', 'Invalid JSON for --shares', 'shares');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new InputError('invalid-json', 'Invalid JSON for --shares', 'shares');
  }
  if (!Array.isArray(parsed) || parsed.length < minCount) {
    throw new InputError(
      'too-few',
      `--shares must be a JSON array of at least ${minCount} shares`,
      'shares'
    );
  }
  const seen = new Set<number>();
  return parsed.map((item, i) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new InputError('invalid-type', `--shares[${i}] must be an object`, `shares[${i}]`);
    }
    const rec = item as { x?: unknown; y?: unknown };
    if (!Number.isInteger(rec.x) || (rec.x as number) <= 0) {
      throw new InputError('invalid-integer', `--shares[${i}].x must be a positive integer`, `shares[${i}].x`);
    }
    const x = rec.x as number;
    if (x > Shamir.MAX_TOTAL_SHARES) {
      throw new InputError(
        'invalid-range',
        `--shares[${i}].x must be an integer in 1..${Shamir.MAX_TOTAL_SHARES}`,
        `shares[${i}].x`
      );
    }
    if (seen.has(x)) {
      throw new InputError('duplicate', `--shares: duplicate share x=${x}`, 'shares');
    }
    seen.add(x);
    if (typeof rec.y !== 'string') {
      throw new InputError('invalid-type', `--shares[${i}].y must be a hex string`, `shares[${i}].y`);
    }
    try {
      return { x, y: hexToBytes(rec.y, 32) };
    } catch (err) {
      if (err instanceof InputError) {
        throw new InputError(err.code, `--shares[${i}].y: ${err.message}`, `shares[${i}].y`);
      }
      throw err;
    }
  });
}

export function runThresholdSetup(opts?: { threshold?: number; total?: number }): {
  publicKey: string;
  threshold: number;
  total: number;
  shares: Array<{ x: number; y: string }>;
} {
  const threshold = opts?.threshold ?? 2;
  const total = opts?.total ?? 3;
  validateSplitArgs(threshold, total);
  const setup = setupThresholdKey({ threshold, total });
  return {
    publicKey: bytesToHex(setup.publicKey),
    threshold: setup.threshold,
    total: setup.total,
    shares: setup.shares.map((s) => ({ x: s.x, y: bytesToHex(s.y) })),
  };
}

export function parseTransactionJson(raw: string): Transaction {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new InputError('invalid-json', 'Invalid JSON for --tx', 'tx');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new InputError('invalid-json', 'Invalid JSON for --tx', 'tx');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new InputError('invalid-type', '--tx must be a JSON object', 'tx');
  }
  const rec = parsed as { from?: unknown; to?: unknown; value?: unknown; data?: unknown };
  if (typeof rec.from !== 'string' || typeof rec.to !== 'string' || typeof rec.value !== 'string') {
    throw new InputError('invalid-type', '--tx must include from, to, and value strings', 'tx');
  }
  return {
    from: rec.from,
    to: rec.to,
    value: rec.value,
    data: typeof rec.data === 'string' ? rec.data : '',
  };
}

export function parseTypedDataJson(raw: string): TypedData {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new InputError('invalid-json', 'Invalid JSON for --typed', 'typed');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new InputError('invalid-json', 'Invalid JSON for --typed', 'typed');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new InputError('invalid-type', '--typed must be a JSON object', 'typed');
  }
  return parsed as TypedData;
}

export function runHashMessage(input: { text?: string; hex?: string }): {
  kind: 'eip-191';
  bytes: number;
  digest: string;
} {
  if (input.text !== undefined && input.hex !== undefined) {
    throw new InputError('invalid-type', 'hash-message accepts --text or --hex, not both', 'text');
  }
  if (input.text !== undefined) {
    const digest = hashPersonalMessageSource({ text: input.text });
    return { kind: 'eip-191', bytes: new TextEncoder().encode(input.text).length, digest: bytesToHex(digest) };
  }
  if (input.hex !== undefined) {
    const digest = hashPersonalMessageSource({ hex: input.hex });
    return { kind: 'eip-191', bytes: hexToBytes(input.hex).length, digest: bytesToHex(digest) };
  }
  throw new InputError('missing-value', 'hash-message requires --text <string> or --hex <hex>', 'text');
}

export function runHashTyped(typedData: TypedData): {
  kind: 'eip-712';
  primaryType: string;
  domainSeparator: string;
  structHash: string;
  digest: string;
} {
  const parts = hashTypedDataParts(typedData);
  return {
    kind: 'eip-712',
    primaryType: typedData.primaryType,
    domainSeparator: bytesToHex(parts.domainSeparator),
    structHash: bytesToHex(parts.structHash),
    digest: bytesToHex(parts.digest),
  };
}

export type KeygenResult = {
  privateKey: string;
  publicKey: string;
  mnemonic?: string;
  path?: string;
  xpub?: string;
  masterFingerprint?: string;
};

/** Drop one trailing newline so a passphrase file saved by an editor still matches. */
export function readSecretLine(raw: string): string {
  return raw.replace(/\r?\n$/, '');
}

/**
 * keygen: a random key by default, or a BIP-39/BIP-32 key when a mnemonic is
 * generated (`newMnemonic`) or supplied. Mnemonics are read from files by the
 * CLI, never from argv, so they do not land in shell history.
 */
export function runKeygen(opts: {
  newMnemonic?: boolean;
  words?: number;
  mnemonic?: string;
  passphrase?: string;
  path?: string;
} = {}): KeygenResult {
  const hdRequested = opts.newMnemonic || opts.mnemonic !== undefined;
  if (!hdRequested) {
    if (opts.words !== undefined || opts.path !== undefined || opts.passphrase !== undefined) {
      throw new InputError(
        'missing-value',
        '--words, --path, and --passphrase-file need --new-mnemonic or --mnemonic-file',
        'mnemonic'
      );
    }
    const { privateKey, publicKey } = Secp256k1.generateKeyPair();
    return { privateKey: bytesToHex(privateKey), publicKey: bytesToHex(publicKey) };
  }
  if (opts.newMnemonic && opts.mnemonic !== undefined) {
    throw new InputError('invalid-type', 'use either --new-mnemonic or --mnemonic-file, not both', 'mnemonic');
  }
  if (opts.words !== undefined && !opts.newMnemonic) {
    throw new InputError('invalid-type', '--words only applies with --new-mnemonic', 'words');
  }
  if (opts.words !== undefined && opts.words !== 12 && opts.words !== 24) {
    throw new InputError('invalid-range', '--words must be 12 or 24', 'words');
  }
  const mnemonic = opts.newMnemonic
    ? generateMnemonic((opts.words ?? 24) as MnemonicWords)
    : (opts.mnemonic as string);
  const key = deriveFromMnemonic({ mnemonic, passphrase: opts.passphrase, path: opts.path });
  const hex = derivedKeyToHex(key);
  key.privateKey.fill(0);
  return {
    privateKey: hex.privateKey,
    publicKey: hex.publicKey,
    ...(opts.newMnemonic ? { mnemonic } : {}),
    path: hex.path,
    xpub: hex.xpub,
    masterFingerprint: hex.masterFingerprint,
  };
}

export function runSigningPrompt(input: {
  tx?: Transaction;
  asset?: string;
  digestHex?: string;
  usedShareXs?: number[];
  publicKeyHex?: string;
  text?: string;
  hex?: string;
  typedData?: TypedData;
}): { title: string; text: string; digestHex: string } {
  if (input.typedData) {
    const prompt = describeTypedDataSigning({ typedData: input.typedData });
    return { title: prompt.title, text: prompt.text, digestHex: prompt.digestHex };
  }
  if (input.text !== undefined) {
    const prompt = describePersonalSigning({ text: input.text });
    return { title: prompt.title, text: prompt.text, digestHex: prompt.digestHex };
  }
  if (input.hex !== undefined) {
    const prompt = describePersonalSigning({ hex: input.hex });
    return { title: prompt.title, text: prompt.text, digestHex: prompt.digestHex };
  }
  if (input.digestHex) {
    const prompt = describeDigestSigning({
      digestHex: input.digestHex,
      usedShareXs: input.usedShareXs,
      publicKeyHex: input.publicKeyHex,
    });
    return { title: prompt.title, text: prompt.text, digestHex: prompt.digestHex };
  }
  if (!input.tx) {
    throw new Error(
      'prompt requires --tx <json>, --from/--to/--value, --digest <hex>, --text, --hex, or --typed <json>'
    );
  }
  const prompt = describeSigningRequest({
    tx: input.tx,
    asset: input.asset,
    publicKeyHex: input.publicKeyHex,
  });
  return { title: prompt.title, text: prompt.text, digestHex: prompt.digestHex };
}

export type AddressCommandOptions = {
  /** `ethereum` (default) keeps `address` as EIP-55; `bitcoin` uses P2WPKH; `taproot` uses P2TR; `legacy` uses P2PKH. */
  chain?: 'ethereum' | 'bitcoin' | 'taproot' | 'legacy';
  /** Bitcoin network for the P2WPKH and P2TR addresses. Defaults to mainnet. */
  network?: BitcoinNetwork;
};

export type AddressCommandResult = {
  publicKey: string;
  address: string;
  bitcoin: string;
  taproot: string;
  legacy: string;
  network: BitcoinNetwork;
};

function parseBitcoinNetwork(raw: string | undefined): BitcoinNetwork {
  if (raw === undefined || raw === 'mainnet') return 'mainnet';
  if (raw === 'testnet') return 'testnet';
  throw new InputError('invalid-range', '--network must be mainnet or testnet', 'network');
}

function parseAddressChain(raw: string | undefined): 'ethereum' | 'bitcoin' | 'taproot' | 'legacy' {
  if (raw === undefined || raw === 'ethereum' || raw === 'eth') return 'ethereum';
  if (raw === 'bitcoin' || raw === 'btc') return 'bitcoin';
  if (raw === 'taproot' || raw === 'p2tr') return 'taproot';
  if (raw === 'legacy' || raw === 'p2pkh') return 'legacy';
  throw new InputError('invalid-range', '--chain must be ethereum, bitcoin, taproot, or legacy', 'chain');
}

export function runAddress(publicKeyHex: string, opts: AddressCommandOptions = {}): AddressCommandResult {
  const network = opts.network ?? 'mainnet';
  const eth = publicKeyToAddress(publicKeyHex);
  const bitcoin = publicKeyToP2wpkh(publicKeyHex, network);
  const taproot = publicKeyToP2tr(publicKeyHex, network);
  const legacy = publicKeyToP2pkh(publicKeyHex, network);
  const byChain = { ethereum: eth, bitcoin, taproot, legacy };
  const address = byChain[opts.chain ?? 'ethereum'];
  return { publicKey: normalizeHex(publicKeyHex), address, bitcoin, taproot, legacy, network };
}

export type AddressInfoResult =
  | (DecodedSegwitAddress & {
      /** The address in lowercase, as it is normally written. */
      address: string;
    })
  | (DecodedLegacyAddress & {
      /** The address as given, without surrounding whitespace (base58 is case sensitive). */
      address: string;
    });

/**
 * Check a Bitcoin address and say which script and network it is for. Segwit
 * addresses (`bc1`/`tb1`) are decoded as bech32 or bech32m; anything else is
 * read as a legacy base58check P2PKH or P2SH address.
 */
export function runAddressInfo(address: string): AddressInfoResult {
  if (typeof address === 'string' && /^(bc|tb)1/i.test(address.trim())) {
    const decoded = decodeSegwitAddress(address);
    return { address: address.trim().toLowerCase(), ...decoded };
  }
  const decoded = decodeLegacyAddress(address);
  return { address: address.trim(), ...decoded };
}

export type AddressMatchResult = AddressKeyMatch & {
  /** The address as given, trimmed (segwit addresses are lowercased). */
  address: string;
  publicKey: string;
};

/**
 * Check that an address is one a compressed public key produces, so an
 * approver can confirm a payout address belongs to the expected signer key.
 */
export function runAddressMatch(address: string, publicKeyHex: string): AddressMatchResult {
  const result = addressMatchesPublicKey(address, publicKeyHex);
  const text = address.trim();
  return {
    address: /^(bc|tb)1/i.test(text) ? text.toLowerCase() : text,
    publicKey: normalizeHex(publicKeyHex),
    ...result,
  };
}

/** Watch-only listing: xpub in, EIP-55 addresses out, no secret. */
export function runAddresses(opts: WatchListOptions): WatchAddressList {
  return listWatchAddresses(opts);
}

/** Read `--kind` for the Bitcoin watch commands. */
export function parseBtcWatchKind(raw: string | undefined): BtcWatchKind {
  if (raw === undefined) {
    throw new InputError('missing-value', `--kind is required (${BTC_WATCH_KINDS.join(', ')})`, 'kind');
  }
  if (!isBtcWatchKind(raw)) {
    throw new InputError('invalid-type', `--kind must be one of ${BTC_WATCH_KINDS.join(', ')}`, 'kind');
  }
  return raw;
}

/** Read `--chain` for address-find: 0, 1 or both. */
export function parseFindChain(raw: number | string | undefined): 0 | 1 | 'both' | undefined {
  if (raw === undefined) return undefined;
  if (raw === 'both') return 'both';
  if (raw === 0 || raw === '0') return 0;
  if (raw === 1 || raw === '1') return 1;
  throw new InputError('invalid-range', '--chain must be 0, 1 or both', 'chain');
}

/** Watch-only Bitcoin listing: xpub in, addresses of one script type out. */
export function runBtcAddresses(opts: BtcWatchListOptions): BtcWatchAddressList {
  return listBtcWatchAddresses(opts);
}

/** Look for an address among an xpub's children; the result says where it was found, if at all. */
export function runAddressFind(opts: FindBtcAddressOptions): FindBtcAddressResult & { address: string } {
  const result = findBtcAddress(opts);
  const text = opts.address.trim();
  return { address: /^(bc|tb)1/i.test(text) ? text.toLowerCase() : text, ...result };
}

/** Split a comma or whitespace separated list of addresses, dropping blanks. */
export function parseAddressList(raw: string): string[] {
  if (typeof raw !== 'string') {
    throw new InputError('invalid-type', '--addresses must be a comma-separated list', 'addresses');
  }
  const items = raw.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
  if (items.length === 0) {
    throw new InputError('missing-value', '--addresses needs at least one address', 'addresses');
  }
  return items;
}

/** Check several addresses against an xpub in one go. */
export function runOwnedCheck(opts: OwnedCheckOptions): OwnedCheckResult {
  return checkOwnedAddresses(opts);
}

/** BIP-380 output descriptor for one script type under an xpub. */
export function runDescriptor(opts: OutputDescriptorOptions): OutputDescriptor {
  return encodeOutputDescriptor(opts);
}

export function parseShareIndexList(raw: string | undefined): number[] | undefined {
  if (raw === undefined || raw === '') return undefined;
  if (typeof raw !== 'string') {
    throw new InputError('invalid-type', '--share-x must be a comma-separated list of positive integers', 'share-x');
  }
  const parts = raw.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length === 0) {
    throw new InputError('too-few', '--share-x must be a comma-separated list of positive integers', 'share-x');
  }
  const seen = new Set<number>();
  const xs: number[] = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p)) {
      throw new InputError('invalid-integer', '--share-x must be a comma-separated list of positive integers', 'share-x');
    }
    const n = Number(p);
    if (!Number.isInteger(n) || n <= 0) {
      throw new InputError('invalid-integer', '--share-x must be a comma-separated list of positive integers', 'share-x');
    }
    if (n > Shamir.MAX_TOTAL_SHARES) {
      throw new InputError(
        'invalid-range',
        `--share-x values must be integers in 1..${Shamir.MAX_TOTAL_SHARES}`,
        'share-x'
      );
    }
    if (seen.has(n)) {
      throw new InputError('duplicate', `--share-x: duplicate index ${n}`, 'share-x');
    }
    seen.add(n);
    xs.push(n);
  }
  return xs;
}

export function runThresholdSign(input: {
  shares: Shamir.Share[];
  digestHex: string;
  publicKeyHex?: string;
}): {
  signature: string;
  publicKey: string;
  digest: string;
  usedShareXs: number[];
} {
  if (!input.digestHex) {
    throw new InputError('missing-value', '--digest <hex> is required', 'digest');
  }
  const digest = hexToBytes(input.digestHex, 32);
  const expected = input.publicKeyHex ? hexToBytes(input.publicKeyHex, 33) : undefined;
  const result = signWithShares(input.shares, digest, expected);
  return {
    signature: bytesToHex(result.signature),
    publicKey: bytesToHex(result.publicKey),
    digest: bytesToHex(result.digest),
    usedShareXs: result.usedShareXs,
  };
}

/** Optional `--set-id <hex16> --threshold <t> --total <n>` for export-share. */
/**
 * When `--password` is set, require a matching `--confirm-password` (or a TTY
 * prompt) and reject a weak passphrase before encrypting a share backup.
 */
export function parseRecoverDryRunArgs(args: ParsedArgs): {
  files?: string[];
  stream?: string;
  password?: string;
} {
  const filesArg = optionalFlagString(args, 'files');
  const streamArg = optionalFlagString(args, 'stream');
  const password = optionalFlagString(args, 'password');
  if (streamArg && filesArg) {
    throw new InputError(
      'invalid-type',
      'recover-dry-run accepts --files or --stream, not both',
      'files'
    );
  }
  if (streamArg) return { stream: streamArg, password };
  if (filesArg) {
    return { files: parsePathList(filesArg, { minCount: 2, flag: 'files' }), password };
  }
  throw new InputError(
    'missing-value',
    'recover-dry-run requires --files <paths> or --stream <ndjson>',
    'files'
  );
}

export type RotateArgs = { files: string[] } & RotateFilesOptions;

/**
 * Flags for `rotate-shares`. The new set needs its own --threshold/--total
 * and --out-dir; a new password is confirmed and strength-checked like
 * export-share. `--new-password` without confirmation prompts on a TTY.
 */
export async function parseRotateArgs(
  args: ParsedArgs,
  prompt?: PassphrasePrompt
): Promise<RotateArgs> {
  const files = parsePathList(
    requireFlagString(args, 'files', { message: "rotate-shares requires --files 'a.json,b.json'" }),
    { minCount: 2, flag: 'files' }
  );
  const outDir = requireFlagString(args, 'out-dir', { message: '--out-dir <dir> is required' });
  const threshold = optionalFlagInt(args, 'threshold', ['t']);
  const total = optionalFlagInt(args, 'total', ['n']);
  if (threshold === undefined || total === undefined) {
    throw new InputError('missing-value', 'rotate-shares requires --threshold and --total for the new set', 'threshold');
  }
  validateSplitArgs(threshold, total);
  const newPasswordArg = optionalFlagString(args, 'new-password');
  const newPassword =
    newPasswordArg === undefined
      ? undefined
      : await resolveExportPassphrase({
          password: newPasswordArg,
          confirmation: optionalFlagString(args, 'confirm-new-password'),
          prompt,
        });
  const out: RotateArgs = { files, outDir, threshold, total };
  const password = optionalFlagString(args, 'password');
  if (password !== undefined) out.password = password;
  if (newPassword !== undefined) out.newPassword = newPassword;
  const pubkey = optionalFlagString(args, 'pubkey');
  if (pubkey !== undefined) out.expectedPublicKey = pubkey;
  if (args['allow-plaintext'] === true) out.allowPlaintext = true;
  if (args['keep-old'] === true) out.keepOld = true;
  return out;
}

export async function resolveExportPasswordFromArgs(
  args: ParsedArgs,
  prompt?: PassphrasePrompt
): Promise<string | undefined> {
  const password = optionalFlagString(args, 'password');
  if (password === undefined) return undefined;
  const confirmation = optionalFlagString(args, 'confirm-password');
  return resolveExportPassphrase({ password, confirmation, prompt });
}

export function parseShareSetArgs(args: ParsedArgs): ShareSetInfo | undefined {
  const id = optionalFlagString(args, 'set-id');
  if (id === undefined) return undefined;
  if (!/^[0-9a-fA-F]{16}$/.test(id)) {
    throw new InputError('invalid-hex', '--set-id must be 16 hex chars', 'set-id');
  }
  const threshold = optionalFlagInt(args, 'threshold', ['t']);
  const total = optionalFlagInt(args, 'total', ['n']);
  if (threshold === undefined || total === undefined) {
    throw new InputError('missing-value', '--set-id requires --threshold and --total', 'set-id');
  }
  validateSplitArgs(threshold, total);
  return { id: id.toLowerCase(), threshold, total };
}

export function parseBenchArgs(args: ParsedArgs): ShamirBenchOptions {
  return {
    iterations: optionalFlagInt(args, 'iterations', ['i']),
    warmup: optionalFlagInt(args, 'warmup'),
    threshold: optionalFlagInt(args, 'threshold', ['t']),
    total: optionalFlagInt(args, 'total', ['n']),
  };
}

export function runBench(opts?: ShamirBenchOptions) {
  return runShamirBench(opts);
}

export function runCheck(opts?: FoundationRoundtripInput) {
  return publicFoundationReport(assertFoundationRoundtrip(opts));
}

export function parseCheckArgs(args: ParsedArgs): FoundationRoundtripInput {
  return {
    threshold: optionalFlagInt(args, 'threshold', ['t']),
    total: optionalFlagInt(args, 'total', ['n']),
  };
}

function parseCommaList(raw: string | undefined, flag: string): string[] | undefined {
  if (raw === undefined) return undefined;
  const items = raw.split(',').map((s) => s.trim()).filter(Boolean);
  if (items.length === 0) {
    throw new InputError('too-few', `--${flag} must be a comma-separated list`, flag);
  }
  return items;
}

export type AuditAppendArgs = AuditDraft & { file: string };

/**
 * Flags for `audit-append`. `--file` is the JSONL log; kind and outcome
 * are required. A deny must list `--codes`.
 */
export function parseAuditAppendArgs(args: ParsedArgs): AuditAppendArgs {
  const file = requireFlagString(args, 'file', { message: 'audit-append requires --file <path>' });
  const kindRaw = requireFlagString(args, 'kind', { message: 'audit-append requires --kind policy-decision|pre-sign' });
  if (kindRaw !== 'policy-decision' && kindRaw !== 'pre-sign') {
    throw new InputError('invalid-type', '--kind must be policy-decision or pre-sign', 'kind');
  }
  const outcomeRaw = requireFlagString(args, 'outcome', { message: 'audit-append requires --outcome allow|deny' });
  if (outcomeRaw !== 'allow' && outcomeRaw !== 'deny') {
    throw new InputError('invalid-type', '--outcome must be allow or deny', 'outcome');
  }
  const kind = kindRaw as AuditKind;
  const outcome = outcomeRaw as AuditOutcome;
  const codes = parseCommaList(optionalFlagString(args, 'codes'), 'codes') ?? [];
  if (outcome === 'deny' && codes.length === 0) {
    throw new InputError('missing-value', 'audit-append --outcome deny requires --codes', 'codes');
  }
  const draft: AuditAppendArgs = { file, kind, outcome, codes };
  const policyId = optionalFlagString(args, 'policy', ['policy-id', 'policyId']);
  if (policyId !== undefined) draft.policyId = policyId;
  const asset = optionalFlagString(args, 'asset');
  if (asset !== undefined) draft.asset = asset;
  const value = optionalFlagString(args, 'value');
  if (value !== undefined) draft.value = value;
  const to = optionalFlagString(args, 'to');
  if (to !== undefined) draft.to = to;
  const approvals = parseCommaList(optionalFlagString(args, 'approvals'), 'approvals');
  if (approvals !== undefined) draft.approvals = approvals;
  return draft;
}

export function parseAuditReadArgs(args: ParsedArgs): { file: string } {
  return { file: requireFlagString(args, 'file', { message: 'audit-read requires --file <path>' }) };
}

export async function runAuditAppend(parsed: AuditAppendArgs) {
  const { file, ...draft } = parsed;
  return appendAuditEvent(file, draft);
}

export async function runAuditRead(file: string) {
  const events = await readAuditLog(file);
  return { count: events.length, events };
}

export type SpendRecordArgs = { file: string; asset: string; value: string; at?: string };

export function parseSpendRecordArgs(args: ParsedArgs): SpendRecordArgs {
  const parsed: SpendRecordArgs = {
    file: requireFlagString(args, 'file', { message: 'spend-record requires --file <path>' }),
    asset: requireFlagString(args, 'asset', { message: 'spend-record requires --asset <ticker>' }),
    value: requireFlagString(args, 'value', { message: 'spend-record requires --value <n>' }),
  };
  const at = optionalFlagString(args, 'at');
  if (at !== undefined) parsed.at = at;
  return parsed;
}

export function parseSpendCheckArgs(args: ParsedArgs): {
  policy: string;
  asset: string;
  value: string;
  file?: string;
  to?: string;
} {
  const parsed: { policy: string; asset: string; value: string; file?: string; to?: string } = {
    policy: requireFlagString(args, 'policy', { message: 'spend-check requires --policy <file>' }),
    asset: requireFlagString(args, 'asset', { message: 'spend-check requires --asset <ticker>' }),
    value: requireFlagString(args, 'value', { message: 'spend-check requires --value <n>' }),
  };
  const file = optionalFlagString(args, 'file');
  if (file !== undefined) parsed.file = file;
  const to = optionalFlagString(args, 'to');
  if (to !== undefined) parsed.to = to;
  return parsed;
}

export async function runSpendRecord(parsed: SpendRecordArgs, clock?: { now?: Date }) {
  const at = parsed.at ?? formatUtcTimestamp(clock?.now ?? new Date());
  return appendSpendEvent(parsed.file, { asset: parsed.asset, value: parsed.value, at });
}

export async function runSpendCheck(
  parsed: { policy: string; asset: string; value: string; file?: string; to?: string },
  clock?: { now?: Date }
) {
  const policy = loadPolicyJson(await readFile(parsed.policy, 'utf8'));
  const now = clock?.now ?? new Date();
  const records = parsed.file !== undefined ? await readSpendLog(parsed.file) : [];
  // Without a log the window cannot be checked, and the policy says so.
  const spend = parsed.file !== undefined ? spendActivityFromLog(records, now) : undefined;
  const request = { asset: parsed.asset, value: parsed.value, to: parsed.to };
  const decision = evaluateSpendLimits(policy, request, spend);
  return {
    allowed: decision.allowed,
    reasons: decision.reasons,
    matchedLimit: decision.matchedLimit,
    history: records.length,
  };
}

export type SpendReserveArgs = { policy: string; file: string; asset: string; value: string; to?: string };

export function parseSpendReserveArgs(args: ParsedArgs): SpendReserveArgs {
  const parsed: SpendReserveArgs = {
    policy: requireFlagString(args, 'policy', { message: 'spend-reserve requires --policy <file>' }),
    file: requireFlagString(args, 'file', { message: 'spend-reserve requires --file <path>' }),
    asset: requireFlagString(args, 'asset', { message: 'spend-reserve requires --asset <ticker>' }),
    value: requireFlagString(args, 'value', { message: 'spend-reserve requires --value <n>' }),
  };
  const to = optionalFlagString(args, 'to');
  if (to !== undefined) parsed.to = to;
  return parsed;
}

/** `spend-check` and `spend-record` in one step: a refused spend is not recorded. */
export async function runSpendReserve(parsed: SpendReserveArgs, clock?: { now?: Date }) {
  const policy = loadPolicyJson(await readFile(parsed.policy, 'utf8'));
  const request = { asset: parsed.asset, value: parsed.value, to: parsed.to };
  const { decision, history, record } = await reserveSpend(parsed.file, policy, request, { now: clock?.now });
  return {
    allowed: decision.allowed,
    reasons: decision.reasons,
    matchedLimit: decision.matchedLimit,
    history,
    record,
  };
}

export type SpendStatusArgs = { policy: string; file?: string; asset?: string };

export function parseSpendStatusArgs(args: ParsedArgs): SpendStatusArgs {
  const parsed: SpendStatusArgs = {
    policy: requireFlagString(args, 'policy', { message: 'spend-status requires --policy <file>' }),
  };
  const file = optionalFlagString(args, 'file');
  if (file !== undefined) parsed.file = file;
  const asset = optionalFlagString(args, 'asset');
  if (asset !== undefined) parsed.asset = asset;
  return parsed;
}

export async function runSpendStatus(
  parsed: SpendStatusArgs,
  clock?: { now?: Date }
): Promise<{ history: number; windows: WindowHeadroom[] }> {
  const policy = loadPolicyJson(await readFile(parsed.policy, 'utf8'));
  const records = parsed.file !== undefined ? await readSpendLog(parsed.file) : [];
  const spend = spendActivityFromLog(records, clock?.now ?? new Date());
  const windows = windowHeadroom(policy, spend).filter(
    (row) => parsed.asset === undefined || row.asset === parsed.asset
  );
  return { history: records.length, windows };
}

export function parseDoctorArgs(args: ParsedArgs): DoctorTargets {
  const sharesArg = optionalFlagString(args, 'shares');
  const audit = optionalFlagString(args, 'audit');
  const spent = optionalFlagString(args, 'spent-log', ['spent']);
  const queue = optionalFlagString(args, 'queue');
  const password = optionalFlagString(args, 'password');
  return {
    shares: sharesArg !== undefined ? parsePathList(sharesArg, { minCount: 1, flag: 'shares' }) : undefined,
    audit,
    spent,
    queue,
    password,
  };
}

export async function runDoctorCommand(targets: DoctorTargets): Promise<DoctorReport> {
  return runDoctor(targets);
}

export type AirgapRequestArgs = {
  out: string;
  publicKeyHex: string;
  tx?: Transaction;
  digestHex?: string;
  asset?: string;
  note?: string;
  ttl?: string;
  expiresAt?: string;
  policySnapshot?: string;
  policyDigest?: string;
};

export function parseAirgapRequestArgs(args: ParsedArgs): AirgapRequestArgs {
  const out = requireFlagString(args, 'out', { message: 'airgap-request requires --out <file>' });
  const publicKeyHex = requireFlagString(args, 'pubkey', {
    aliases: ['public-key', 'publicKey'],
    message: 'airgap-request requires --pubkey <hex> (the key that must sign)',
  });
  const txArg = optionalFlagString(args, 'tx');
  const digestHex = optionalFlagString(args, 'digest');
  let tx: Transaction | undefined;
  if (txArg) {
    tx = parseTransactionJson(txArg);
  } else if (args['from'] !== undefined || args['to'] !== undefined || args['value'] !== undefined) {
    const from = optionalFlagString(args, 'from');
    const to = optionalFlagString(args, 'to');
    const value = optionalFlagString(args, 'value');
    if (!from || !to || !value) {
      throw new InputError('missing-value', 'airgap-request needs --from, --to, and --value together', 'tx');
    }
    tx = { from, to, value, data: optionalFlagString(args, 'data') ?? '' };
  }
  if ((tx === undefined) === (digestHex === undefined)) {
    throw new InputError('missing-value', 'airgap-request needs exactly one of --tx, --from/--to/--value, or --digest', 'tx');
  }
  const ttl = optionalFlagString(args, 'ttl');
  const expiresAt = optionalFlagString(args, 'expires', ['expires-at', 'expiresAt']);
  if (ttl !== undefined && expiresAt !== undefined) {
    throw new InputError('invalid-type', 'pass only one of --ttl or --expires', 'ttl');
  }
  const policySnapshot = optionalFlagString(args, 'policy-snapshot', ['policySnapshot']);
  const policyDigest = optionalFlagString(args, 'policy-digest', ['policyDigest']);
  if (policySnapshot !== undefined && policyDigest !== undefined) {
    throw new InputError('invalid-type', 'pass only one of --policy-snapshot or --policy-digest', 'policy-digest');
  }
  return {
    out,
    publicKeyHex,
    tx,
    digestHex,
    asset: optionalFlagString(args, 'asset'),
    note: optionalFlagString(args, 'note'),
    ttl,
    expiresAt,
    policySnapshot,
    policyDigest,
  };
}

/** Online side: write an unsigned request file. Never overwrites an existing file. */
export async function runAirgapRequest(opts: AirgapRequestArgs, clock?: AirgapClock) {
  const { out, ttl, expiresAt: expiresFlag, policySnapshot, policyDigest: policyDigestFlag, ...input } = opts;
  const now = clock?.now ?? new Date();
  let expiresAt = expiresFlag;
  if (ttl !== undefined) expiresAt = deadlineFromTtl(ttl, now);
  if (expiresAt !== undefined) assertNotExpired(expiresAt, now);
  let policyDigest = policyDigestFlag;
  if (policySnapshot !== undefined) {
    const snapshot = decodePolicySnapshot(await readFile(policySnapshot, 'utf8'), { now });
    policyDigest = snapshot.digest;
  }
  const request = createSignRequest({ ...input, expiresAt, policyDigest });
  await writeFile(out, encodeSignRequest(request) + '\n', { encoding: 'utf8', flag: 'wx' });
  return {
    ok: true,
    path: out,
    id: request.id,
    kind: request.kind,
    digest: request.digest,
    publicKey: request.publicKey,
    expiresAt: request.expiresAt,
    policyDigest: request.policyDigest,
  };
}

export type AirgapSignArgs = {
  request: string;
  keyFile: string;
  out: string;
  yes: boolean;
  spentLog?: string;
  policySnapshot?: string;
  policyPubkey?: string;
  /** Spend log that the snapshot's rolling windows are checked against. */
  ledger?: string;
};

export function parseAirgapSignArgs(args: ParsedArgs): AirgapSignArgs {
  for (const name of ['key', 'private-key', 'privateKey', 'secret']) {
    if (args[name] !== undefined) {
      throw new InputError(
        'invalid-type',
        'private keys are not accepted on the command line; use --key-file <path>',
        name
      );
    }
  }
  const parsed: AirgapSignArgs = {
    request: requireFlagString(args, 'request', { message: 'airgap-sign requires --request <file>' }),
    keyFile: requireFlagString(args, 'key-file', { message: 'airgap-sign requires --key-file <path>' }),
    out: requireFlagString(args, 'out', { message: 'airgap-sign requires --out <file>' }),
    yes: args['yes'] === true,
  };
  const spentLog = optionalFlagString(args, 'spent-log', ['spentLog']);
  if (spentLog !== undefined) parsed.spentLog = spentLog;
  const policySnapshot = optionalFlagString(args, 'policy-snapshot', ['policySnapshot']);
  const policyPubkey = optionalFlagString(args, 'policy-pubkey', ['policyPubkey']);
  if ((policySnapshot === undefined) !== (policyPubkey === undefined)) {
    throw new InputError(
      'missing-value',
      'airgap-sign needs both --policy-snapshot and --policy-pubkey, or neither',
      'policy-snapshot'
    );
  }
  if (policySnapshot !== undefined) parsed.policySnapshot = policySnapshot;
  if (policyPubkey !== undefined) parsed.policyPubkey = policyPubkey;
  const ledger = optionalFlagString(args, 'ledger');
  if (ledger !== undefined) {
    if (policySnapshot === undefined) {
      throw new InputError('missing-value', 'airgap-sign --ledger needs --policy-snapshot and --policy-pubkey', 'ledger');
    }
    if (spentLog !== undefined && resolve(ledger) === resolve(spentLog)) {
      throw new InputError('duplicate', '--ledger (amounts) and --spent-log (request ids) must be two files', 'ledger');
    }
    parsed.ledger = ledger;
  }
  return parsed;
}

function assertSnapshotAllows(decision: PolicyDecision): void {
  if (decision.allowed) return;
  const first = decision.reasons[0];
  throw new InputError('mismatch', first?.message ?? 'policy snapshot does not allow this transfer', 'policy-snapshot');
}

/** Refuse before anything is recorded; writing with `wx` would only fail after. */
async function assertNoFile(path: string): Promise<void> {
  try {
    await stat(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw err;
  }
  throw new InputError('duplicate', `${path} already exists and will not be overwritten`, 'out');
}

/**
 * Offline side: show what is being signed, get a yes, then write the
 * response file. Without a terminal to ask on, `--yes` is required.
 */
export async function runAirgapSign(
  opts: AirgapSignArgs,
  io?: { confirm?: PassphrasePrompt; show?: (text: string) => void; now?: Date }
) {
  const request = decodeSignRequest(await readFile(opts.request, 'utf8'));
  await assertNoFile(opts.out);
  const now = io?.now ?? new Date();
  if (request.expiresAt !== undefined) assertNotExpired(request.expiresAt, now);
  let snapshot: PolicySnapshot | undefined;
  let spend: SpendRequest | undefined;
  let windowLine: string | undefined;
  if (opts.policySnapshot !== undefined && opts.policyPubkey !== undefined) {
    snapshot = decodePolicySnapshot(await readFile(opts.policySnapshot, 'utf8'), {
      publicKey: opts.policyPubkey,
      now,
    });
    if (request.kind === 'transaction' && request.tx) {
      if (request.asset === undefined) {
        throw new InputError(
          'missing-value',
          'airgap-sign --policy-snapshot needs the request to name an asset',
          'asset'
        );
      }
      spend = { asset: request.asset, value: request.tx.value, to: request.tx.to };
      const activity =
        opts.ledger === undefined ? undefined : spendActivityFromLog(await readSpendLog(opts.ledger), now);
      assertSnapshotAllows(evaluateSpendLimits(snapshot.policy, spend, activity));
      const row = activity && windowHeadroom(snapshot.policy, activity).find((r) => r.asset === request.asset);
      if (row) windowLine = `${row.used} of ${row.maxWindowValue} already used in ${row.windowSeconds}s`;
    } else if (opts.ledger !== undefined) {
      throw new InputError('invalid-type', 'a digest request has no amount to check against --ledger', 'ledger');
    }
  }
  assertPolicySnapshotBinding(request, snapshot?.digest);
  if (opts.spentLog) {
    const spent = await readSpentLog(opts.spentLog);
    if (findSpentRequest(spent, request.id)) {
      throw new InputError('duplicate', `request ${request.id} was already signed`, 'spent-log');
    }
  }
  const prompt = describeAirgapRequest(request);
  const shown = [prompt.text];
  if (snapshot !== undefined) shown.push(`  Policy       ${snapshot.policy.id} (${snapshot.policy.name})`);
  if (windowLine !== undefined) shown.push(`  Window       ${windowLine}`);
  (io?.show ?? ((t: string) => console.error(t)))(shown.join('\n'));
  if (!opts.yes) {
    if (!io?.confirm) {
      throw new InputError('missing-value', 'airgap-sign needs --yes when it cannot ask on a terminal', 'yes');
    }
    const answer = (await io.confirm('Sign this request? [y/N] ')).trim().toLowerCase();
    if (answer !== 'y' && answer !== 'yes') {
      throw new InputError('mismatch', 'signing cancelled', 'yes');
    }
  }
  // The prompt may have been open for a while: read the clock again, so an
  // expired request is refused and the spend is logged when it happened.
  const signedAt = io?.now ?? new Date();
  const privateKey = hexToBytes(readSecretLine(await readFile(opts.keyFile, 'utf8')).trim(), 32);
  try {
    const response = signAirgapRequest(request, privateKey, { now: signedAt, policyDigest: snapshot?.digest });
    // The signature leaves this function only after both logs are written.
    const reserve = async () => {
      if (opts.ledger === undefined || snapshot === undefined || spend === undefined) return;
      const { decision } = await reserveSpend(opts.ledger, snapshot.policy, spend, { now: signedAt });
      assertSnapshotAllows(decision);
    };
    if (opts.spentLog) {
      await appendSpentRequest(
        opts.spentLog,
        {
          id: request.id,
          digest: request.digest,
          publicKey: request.publicKey,
          signedAt: formatUtcTimestamp(signedAt),
        },
        { before: reserve }
      );
    } else {
      await reserve();
    }
    await writeFile(opts.out, encodeSignResponse(response) + '\n', { encoding: 'utf8', flag: 'wx' });
    return { ok: true, path: opts.out, requestId: response.requestId, digest: response.digest, signature: response.signature };
  } finally {
    privateKey.fill(0);
  }
}

/** Online side: check a response file against the request that was sent out. */
export async function runAirgapVerify(
  opts: { request: string; response: string },
  clock?: AirgapClock
): Promise<AirgapVerifyReport> {
  const request = decodeSignRequest(await readFile(opts.request, 'utf8'));
  const response = decodeSignResponse(await readFile(opts.response, 'utf8'));
  return verifyAirgapResponse(request, response, clock);
}

export function parseApproverList(raw: string): Array<{ id: string; publicKey: string }> {
  const items = raw.split(',').map((s) => s.trim()).filter(Boolean);
  if (items.length === 0) {
    throw new InputError('too-few', '--approvers must be a comma-separated list of id:pubkey pairs', 'approvers');
  }
  return items.map((entry, i) => {
    const colon = entry.indexOf(':');
    if (colon <= 0 || colon === entry.length - 1) {
      throw new InputError('invalid-type', `--approvers[${i}] must be id:pubkey`, 'approvers');
    }
    return { id: entry.slice(0, colon).trim(), publicKey: entry.slice(colon + 1).trim() };
  });
}

function parseQueueTx(args: ParsedArgs, command: string): { tx?: Transaction; digest?: string } {
  const txArg = optionalFlagString(args, 'tx');
  const digest = optionalFlagString(args, 'digest');
  let tx: Transaction | undefined;
  if (txArg) {
    tx = parseTransactionJson(txArg);
  } else if (args['from'] !== undefined || args['to'] !== undefined || args['value'] !== undefined) {
    const from = optionalFlagString(args, 'from');
    const to = optionalFlagString(args, 'to');
    const value = optionalFlagString(args, 'value');
    if (!from || !to || !value) {
      throw new InputError('missing-value', `${command} needs --from, --to, and --value together`, 'tx');
    }
    tx = { from, to, value, data: optionalFlagString(args, 'data') ?? '' };
  }
  if ((tx === undefined) === (digest === undefined)) {
    throw new InputError(
      'missing-value',
      `${command} needs exactly one of --tx, --from/--to/--value, or --digest`,
      'tx'
    );
  }
  return digest !== undefined ? { digest } : { tx };
}

export type QueueCreateArgs = ApprovalItemDraft & { file: string; ttl?: string; delay?: string };

export function parseQueueCreateArgs(args: ParsedArgs): QueueCreateArgs {
  const file = requireFlagString(args, 'file', { message: 'queue-create requires --file <path>' });
  const threshold = optionalFlagInt(args, 'threshold', ['t']);
  if (threshold === undefined) {
    throw new InputError('missing-value', 'queue-create requires --threshold <k>', 'threshold');
  }
  const approvers = parseApproverList(
    requireFlagString(args, 'approvers', { message: 'queue-create requires --approvers id:pubkey,...' })
  );
  const payload = parseQueueTx(args, 'queue-create');
  const draft: QueueCreateArgs = { file, threshold, approvers };
  if (payload.tx !== undefined) draft.tx = payload.tx;
  if (payload.digest !== undefined) draft.digest = payload.digest;
  const id = optionalFlagString(args, 'id');
  if (id !== undefined) draft.id = id;
  const ttl = optionalFlagString(args, 'ttl');
  const expiresAt = optionalFlagString(args, 'expires', ['expires-at', 'expiresAt']);
  if (ttl !== undefined && expiresAt !== undefined) {
    throw new InputError('invalid-type', 'pass only one of --ttl or --expires', 'ttl');
  }
  if (ttl !== undefined) draft.ttl = ttl;
  if (expiresAt !== undefined) draft.expiresAt = expiresAt;
  const delay = optionalFlagString(args, 'delay');
  if (delay !== undefined) draft.delay = delay;
  return draft;
}

export type QueueReceiptArgs = { file: string; signer: string; keyFile: string; id?: string };

export function parseQueueReceiptArgs(args: ParsedArgs): QueueReceiptArgs {
  for (const name of ['key', 'private-key', 'privateKey', 'secret']) {
    if (args[name] !== undefined) {
      throw new InputError(
        'invalid-type',
        'private keys are not accepted on the command line; use --key-file <path>',
        name
      );
    }
  }
  const parsed: QueueReceiptArgs = {
    file: requireFlagString(args, 'file', { message: 'queue-receipt requires --file <path>' }),
    signer: requireFlagString(args, 'signer', { message: 'queue-receipt requires --signer <id>' }),
    keyFile: requireFlagString(args, 'key-file', { message: 'queue-receipt requires --key-file <path>' }),
  };
  const id = optionalFlagString(args, 'id');
  if (id !== undefined) parsed.id = id;
  return parsed;
}

export function parseQueueStatusArgs(args: ParsedArgs): { file: string; id?: string } {
  const file = requireFlagString(args, 'file', { message: 'queue-status requires --file <path>' });
  const id = optionalFlagString(args, 'id');
  return id !== undefined ? { file, id } : { file };
}

export async function loadApprovalQueueFile(path: string): Promise<ApprovalItem[]> {
  try {
    const json = await readFile(path, { encoding: 'utf8' });
    return decodeApprovalQueue(json).items;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw err;
  }
}

export async function writeApprovalQueueFile(path: string, items: ApprovalItem[]): Promise<void> {
  await replaceFile(path, encodeApprovalQueue(items));
}

function pickQueueItem(items: ApprovalItem[], id: string | undefined, command: string): ApprovalItem {
  if (items.length === 0) {
    throw new InputError('too-few', `${command}: queue file has no items`, 'file');
  }
  if (id !== undefined) {
    const found = items.find((item) => item.data.id === id);
    if (!found) {
      throw new InputError('missing-value', `${command}: no item with id ${id}`, 'id');
    }
    return found;
  }
  if (items.length !== 1) {
    throw new InputError('missing-value', `${command} requires --id when the queue holds more than one item`, 'id');
  }
  return items[0];
}

export async function runQueueCreate(
  parsed: QueueCreateArgs,
  clock?: { now?: Date }
): Promise<ApprovalItem> {
  const { file, ttl, delay, ...draft } = parsed;
  const now = clock?.now ?? new Date();
  let expiresAt = draft.expiresAt;
  if (ttl !== undefined) expiresAt = deadlineFromTtl(ttl, now);
  if (expiresAt !== undefined) assertNotExpired(expiresAt, now);
  let delaySeconds = draft.delaySeconds;
  if (delay !== undefined) {
    const ms = parseDuration(delay, 'delay');
    if (ms % 1000 !== 0) {
      throw new InputError('invalid-range', '--delay must be a whole number of seconds', 'delay');
    }
    delaySeconds = ms / 1000;
  }
  const item = decodeApprovalItem(encodeApprovalItem({ ...draft, expiresAt, delaySeconds }));
  return withFileLock(file, async () => {
    const items = await loadApprovalQueueFile(file);
    if (items.some((existing) => existing.data.id === item.data.id)) {
      throw new InputError('duplicate', `queue already has item ${item.data.id}`, 'id');
    }
    await writeApprovalQueueFile(file, [...items, item]);
    return item;
  });
}

/** Take receipts off expired items. Returns the list and whether it changed. */
function pruneExpiredReceipts(items: ApprovalItem[], now: Date): { items: ApprovalItem[]; changed: boolean } {
  const pruned = items.map((item) => dropExpiredReceipts(item, now));
  const changed = pruned.some((item, i) => item.data.receipts.length !== items[i].data.receipts.length);
  return { items: pruned, changed };
}

export async function runQueueReceipt(
  parsed: QueueReceiptArgs,
  clock?: { now?: Date }
): Promise<ApprovalItem> {
  const now = clock?.now ?? new Date();
  const privateKey = hexToBytes(readSecretLine(await readFile(parsed.keyFile, 'utf8')).trim(), 32);
  try {
    return await withFileLock(parsed.file, async () => {
      const { items, changed } = pruneExpiredReceipts(await loadApprovalQueueFile(parsed.file), now);
      if (changed) await writeApprovalQueueFile(parsed.file, items);
      const current = pickQueueItem(items, parsed.id, 'queue-receipt');
      const next = addReceipt(current, issueReceipt(current, parsed.signer, privateKey, now), now);
      const updated = items.map((item) => (item.data.id === next.data.id ? next : item));
      await writeApprovalQueueFile(parsed.file, updated);
      return next;
    });
  } finally {
    privateKey.fill(0);
  }
}

export async function runQueueStatus(
  parsed: { file: string; id?: string },
  clock?: { now?: Date }
): Promise<{
  count: number;
  items: QueueStatus[];
}> {
  const now = clock?.now ?? new Date();
  let { items, changed } = pruneExpiredReceipts(await loadApprovalQueueFile(parsed.file), now);
  if (changed) {
    // Read it again under the lock: an approver may have written since.
    items = await withFileLock(parsed.file, async () => {
      const fresh = pruneExpiredReceipts(await loadApprovalQueueFile(parsed.file), now);
      if (fresh.changed) await writeApprovalQueueFile(parsed.file, fresh.items);
      return fresh.items;
    });
  }
  const selected = parsed.id !== undefined ? [pickQueueItem(items, parsed.id, 'queue-status')] : items;
  return { count: selected.length, items: selected.map((item) => inspectApprovalItem(item, now)) };
}

export type PolicyExportArgs = {
  policy: string;
  keyFile: string;
  out: string;
  ttl?: string;
  expiresAt?: string;
};

export function parsePolicyExportArgs(args: ParsedArgs): PolicyExportArgs {
  for (const name of ['key', 'private-key', 'privateKey', 'secret']) {
    if (args[name] !== undefined) {
      throw new InputError(
        'invalid-type',
        'private keys are not accepted on the command line; use --key-file <path>',
        name
      );
    }
  }
  const parsed: PolicyExportArgs = {
    policy: requireFlagString(args, 'policy', { message: 'policy-export requires --policy <file>' }),
    keyFile: requireFlagString(args, 'key-file', { message: 'policy-export requires --key-file <path>' }),
    out: requireFlagString(args, 'out', { message: 'policy-export requires --out <file>' }),
  };
  const ttl = optionalFlagString(args, 'ttl');
  const expiresAt = optionalFlagString(args, 'expires', ['expires-at', 'expiresAt']);
  if (ttl !== undefined && expiresAt !== undefined) {
    throw new InputError('invalid-type', 'pass only one of --ttl or --expires', 'ttl');
  }
  if (ttl !== undefined) parsed.ttl = ttl;
  if (expiresAt !== undefined) parsed.expiresAt = expiresAt;
  return parsed;
}

export function parsePolicyVerifyArgs(args: ParsedArgs): { snapshot: string; pubkey: string } {
  return {
    snapshot: requireFlagString(args, 'snapshot', { message: 'policy-verify requires --snapshot <file>' }),
    pubkey: requireFlagString(args, 'pubkey', { message: 'policy-verify requires --pubkey <hex>' }),
  };
}

function loadPolicyJson(raw: string): Policy {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new InputError('invalid-json', 'Invalid JSON for --policy', 'policy');
  }
  try {
    return freezePolicy(parsed as Policy);
  } catch (err) {
    const message = err instanceof Error && err.message ? err.message : 'policy is invalid';
    throw new InputError('invalid-type', message, 'policy');
  }
}

export async function runPolicyExport(
  parsed: PolicyExportArgs,
  clock?: { now?: Date }
): Promise<PolicySnapshot> {
  const now = clock?.now ?? new Date();
  const policy = loadPolicyJson(await readFile(parsed.policy, 'utf8'));
  let expiresAt = parsed.expiresAt;
  if (parsed.ttl !== undefined) expiresAt = deadlineFromTtl(parsed.ttl, now);
  if (expiresAt !== undefined) assertNotExpired(expiresAt, now);
  const privateKey = hexToBytes(readSecretLine(await readFile(parsed.keyFile, 'utf8')).trim(), 32);
  try {
    const snapshot = signPolicySnapshot({ policy, privateKey, now, expiresAt });
    await writeFile(parsed.out, encodePolicySnapshot(snapshot) + '\n', { encoding: 'utf8', flag: 'wx' });
    return snapshot;
  } finally {
    privateKey.fill(0);
  }
}

export async function runPolicyVerify(
  parsed: { snapshot: string; pubkey: string },
  clock?: { now?: Date }
): Promise<{ ok: true; policyId: string; publicKey: string; createdAt: string; expiresAt?: string }> {
  const snapshot = decodePolicySnapshot(await readFile(parsed.snapshot, 'utf8'), {
    publicKey: parsed.pubkey,
    now: clock?.now ?? new Date(),
  });
  return {
    ok: true,
    policyId: snapshot.policy.id,
    publicKey: snapshot.publicKey,
    createdAt: snapshot.createdAt,
    expiresAt: snapshot.expiresAt,
  };
}

export type PolicyReplaceRequestArgs = {
  current: string;
  next: string;
  /** Subset of the current policy's signers; all signers with a key when omitted. */
  approvers?: string;
  out: string;
  threshold?: number;
  ttl?: string;
  expiresAt?: string;
};

export function parsePolicyReplaceRequestArgs(args: ParsedArgs): PolicyReplaceRequestArgs {
  const parsed: PolicyReplaceRequestArgs = {
    current: requireFlagString(args, 'current', { message: 'policy-replace-request requires --current <file>' }),
    next: requireFlagString(args, 'next', { message: 'policy-replace-request requires --next <file>' }),
    out: requireFlagString(args, 'out', { message: 'policy-replace-request requires --out <file>' }),
  };
  const approvers = optionalFlagString(args, 'approvers');
  if (approvers !== undefined) parsed.approvers = approvers;
  const threshold = optionalFlagInt(args, 'threshold', ['t']);
  if (threshold !== undefined) parsed.threshold = threshold;
  const ttl = optionalFlagString(args, 'ttl');
  const expiresAt = optionalFlagString(args, 'expires', ['expires-at', 'expiresAt']);
  if (ttl !== undefined && expiresAt !== undefined) {
    throw new InputError('invalid-type', 'pass only one of --ttl or --expires', 'ttl');
  }
  if (ttl !== undefined) parsed.ttl = ttl;
  if (expiresAt !== undefined) parsed.expiresAt = expiresAt;
  return parsed;
}

export type PolicyReplaceReceiptArgs = {
  request: string;
  signer: string;
  keyFile: string;
};

export function parsePolicyReplaceReceiptArgs(args: ParsedArgs): PolicyReplaceReceiptArgs {
  for (const name of ['key', 'private-key', 'privateKey', 'secret']) {
    if (args[name] !== undefined) {
      throw new InputError(
        'invalid-type',
        'private keys are not accepted on the command line; use --key-file <path>',
        name
      );
    }
  }
  return {
    request: requireFlagString(args, 'request', { message: 'policy-replace-receipt requires --request <file>' }),
    signer: requireFlagString(args, 'signer', { message: 'policy-replace-receipt requires --signer <id>' }),
    keyFile: requireFlagString(args, 'key-file', { message: 'policy-replace-receipt requires --key-file <path>' }),
  };
}

export type PolicyReplaceArgs = {
  current: string;
  next: string;
  request: string;
  out?: string;
};

export function parsePolicyReplaceArgs(args: ParsedArgs): PolicyReplaceArgs {
  const parsed: PolicyReplaceArgs = {
    current: requireFlagString(args, 'current', { message: 'policy-replace requires --current <file>' }),
    next: requireFlagString(args, 'next', { message: 'policy-replace requires --next <file>' }),
    request: requireFlagString(args, 'request', { message: 'policy-replace requires --request <file>' }),
  };
  const out = optionalFlagString(args, 'out');
  if (out !== undefined) parsed.out = out;
  return parsed;
}

export async function runPolicyReplaceRequest(
  parsed: PolicyReplaceRequestArgs,
  clock?: { now?: Date }
): Promise<PolicyReplaceRequest> {
  const now = clock?.now ?? new Date();
  const current = loadPolicyJson(await readFile(parsed.current, 'utf8'));
  const next = loadPolicyJson(await readFile(parsed.next, 'utf8'));
  const approvers = parsed.approvers !== undefined ? parseApproverList(parsed.approvers) : policyApprovers(current);
  if (approvers.length === 0) {
    throw new InputError(
      'missing-value',
      'current policy lists no signer public keys; add publicKey to its signers first',
      'current'
    );
  }
  const threshold = parsed.threshold ?? current.threshold;
  let expiresAt = parsed.expiresAt;
  if (parsed.ttl !== undefined) expiresAt = deadlineFromTtl(parsed.ttl, now);
  if (expiresAt !== undefined) assertNotExpired(expiresAt, now);
  const request = buildPolicyReplaceRequest({
    current,
    next,
    approvers,
    threshold,
    expiresAt,
    createdAt: formatUtcTimestamp(now),
  });
  await writeFile(parsed.out, encodePolicyReplaceRequest(request) + '\n', { encoding: 'utf8', flag: 'wx' });
  return request;
}

export type PolicyDiffArgs = {
  current: string;
  next: string;
};

export function parsePolicyDiffArgs(args: ParsedArgs): PolicyDiffArgs {
  return {
    current: requireFlagString(args, 'current', { message: 'policy-diff requires --current <file>' }),
    next: requireFlagString(args, 'next', { message: 'policy-diff requires --next <file>' }),
  };
}

export async function runPolicyDiff(parsed: PolicyDiffArgs): Promise<PolicyDiff> {
  const current = loadPolicyJson(await readFile(parsed.current, 'utf8'));
  const next = loadPolicyJson(await readFile(parsed.next, 'utf8'));
  return diffPolicies(current, next);
}

export async function runPolicyReplaceReceipt(
  parsed: PolicyReplaceReceiptArgs,
  clock?: { now?: Date }
): Promise<{ request: PolicyReplaceRequest; status: PolicyReplaceStatus }> {
  const now = clock?.now ?? new Date();
  const privateKey = hexToBytes(readSecretLine(await readFile(parsed.keyFile, 'utf8')).trim(), 32);
  try {
    return await withFileLock(parsed.request, async () => {
      const request = decodePolicyReplaceRequest(await readFile(parsed.request, 'utf8'));
      const receipt = issuePolicyReplaceReceipt(request, parsed.signer, privateKey, now);
      const next = addPolicyReplaceReceipt(request, receipt, now);
      await replaceFile(parsed.request, encodePolicyReplaceRequest(next) + '\n');
      return { request: next, status: inspectPolicyReplace(next, now) };
    });
  } finally {
    privateKey.fill(0);
  }
}

export async function runPolicyReplace(
  parsed: PolicyReplaceArgs,
  clock?: { now?: Date }
): Promise<{ ok: true; path: string; policyId: string; receiptCount: number; threshold: number }> {
  const now = clock?.now ?? new Date();
  const next = loadPolicyJson(await readFile(parsed.next, 'utf8'));
  const request = decodePolicyReplaceRequest(await readFile(parsed.request, 'utf8'));
  const dest = parsed.out ?? parsed.current;
  // Two approved edits of the same policy: the second one must see the first.
  const replaced = await withFileLock(parsed.current, async () => {
    const current = loadPolicyJson(await readFile(parsed.current, 'utf8'));
    const checked = replacePolicy(current, next, request, now);
    await replaceFile(dest, JSON.stringify(checked, null, 2) + '\n');
    return checked;
  });
  const status = inspectPolicyReplace(request, now);
  return {
    ok: true,
    path: dest,
    policyId: replaced.id,
    receiptCount: status.receiptCount,
    threshold: status.threshold,
  };
}

export type SplitArgs = {
  threshold: number;
  total: number;
  secret?: string;
  commitments?: string;
};

export function parseSplitArgs(args: ParsedArgs): SplitArgs {
  const threshold = optionalFlagInt(args, 'threshold', ['t']) ?? 2;
  const total = optionalFlagInt(args, 'total', ['n']) ?? threshold;
  validateSplitArgs(threshold, total);
  const parsed: SplitArgs = { threshold, total };
  const secret = optionalFlagString(args, 'secret');
  if (secret !== undefined) parsed.secret = secret;
  const commitments = optionalFlagString(args, 'commitments');
  if (commitments !== undefined) parsed.commitments = commitments;
  return parsed;
}

export async function runSplit(parsed: SplitArgs): Promise<
  | Array<{ x: number; y: string }>
  | { shares: Array<{ x: number; y: string }>; publicKey: string; commitments: string }
> {
  let secretHex = parsed.secret;
  if (!secretHex) {
    secretHex = bytesToHex(Secp256k1.generatePrivateKey());
  } else {
    normalizeHex(secretHex);
  }
  if (parsed.commitments !== undefined) {
    const { shares, commitment } = splitSecretVerifiable(secretHex, parsed.threshold, parsed.total);
    await writeFile(parsed.commitments, encodeFeldmanCommitment(commitment) + '\n', {
      encoding: 'utf8',
      flag: 'wx',
    });
    return {
      shares: shares.map((s) => ({ x: s.x, y: bytesToHex(s.y) })),
      publicKey: publicKeyFromCommitment(commitment),
      commitments: parsed.commitments,
    };
  }
  const shares = Shamir.splitSecret(secretHex, parsed.threshold, parsed.total);
  return shares.map((s) => ({ x: s.x, y: bytesToHex(s.y) }));
}

export type VerifyShareArgs = {
  commitments: string;
  file?: string;
  x?: number;
  y?: string;
};

export function parseVerifyShareArgs(args: ParsedArgs): VerifyShareArgs {
  const commitments = requireFlagString(args, 'commitments', {
    message: 'verify-share requires --commitments <file>',
  });
  const file = optionalFlagString(args, 'file');
  const x = optionalFlagInt(args, 'x');
  const y = optionalFlagString(args, 'y');
  if (file !== undefined && (x !== undefined || y !== undefined)) {
    throw new InputError('invalid-type', 'verify-share accepts --file or --x/--y, not both', 'file');
  }
  if (file !== undefined) {
    return { commitments, file };
  }
  if (x === undefined || y === undefined) {
    throw new InputError(
      'missing-value',
      'verify-share requires --file <share.json> or --x <n> --y <hex>',
      'file'
    );
  }
  return { commitments, x, y };
}

export async function runVerifyShare(
  parsed: VerifyShareArgs
): Promise<{ ok: true; x: number; publicKey: string }> {
  const commitment = decodeFeldmanCommitment(await readFile(parsed.commitments, 'utf8'));
  const share =
    parsed.file !== undefined
      ? await importShareFile(parsed.file)
      : { x: parsed.x!, y: hexToBytes(parsed.y!, 32) };
  verifyShare(share, commitment);
  return { ok: true, x: share.x, publicKey: publicKeyFromCommitment(commitment) };
}

export function validateSplitArgs(threshold: number, total: number): void {
  if (!Number.isInteger(threshold) || threshold < Shamir.MIN_THRESHOLD) {
    throw new InputError('invalid-integer', '--threshold must be an integer >= 2', 'threshold');
  }
  if (!Number.isInteger(total) || total < threshold) {
    throw new InputError('invalid-range', '--total must be an integer >= --threshold', 'total');
  }
  if (total > Shamir.MAX_TOTAL_SHARES) {
    throw new InputError(
      'invalid-range',
      `--total must be an integer <= ${Shamir.MAX_TOTAL_SHARES}`,
      'total'
    );
  }
}

export function parseArgs(argv: string[]): ParsedArgs {
  const out: ParsedArgs = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        out[key] = true;
      } else {
        out[key] = next;
        i++;
      }
    } else if (arg.startsWith('-')) {
      const key = arg.slice(1);
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        out[key] = true;
      } else {
        out[key] = next;
        i++;
      }
    } else {
      out._.push(arg);
    }
  }
  return out;
}

export function cliColorMode(args: ParsedArgs): ColorMode {
  if (args['no-color'] === true || args['color'] === 'never' || args['color'] === false) return 'never';
  if (args['color'] === 'always' || args['color'] === true) return 'always';
  return 'auto';
}

export function emitCliResult(value: unknown, args: ParsedArgs): string {
  return formatCliValue(value, {
    json: wantsJson(args),
    color: wantsColor({ mode: cliColorMode(args) }) && !wantsJson(args),
  });
}

export function loggerFromArgs(args: ParsedArgs, sink?: (line: string) => void): Logger {
  const raw = args['log-level'] ?? args['logLevel'] ?? args['log'];
  if (raw === true) {
    throw new InputError('missing-value', '--log-level requires a value', 'log-level');
  }
  const level = typeof raw === 'string' ? parseLogLevel(raw) : undefined;
  return createLogger({ level, sink });
}

/**
 * Notes for one release. With `--tag`, the tag must equal `v<package version>`
 * so a mismatched tag fails before anything is published.
 */
export async function releaseNotesFromArgs(args: ParsedArgs): Promise<string> {
  const file = optionalFlagString(args, 'file') ?? 'docs/RELEASE_NOTES.md';
  const tag = optionalFlagString(args, 'tag');
  if (tag !== undefined) assertTagMatchesVersion(tag, VERSION);
  const markdown = await readFile(file, 'utf8');
  return extractReleaseNotes(markdown, VERSION);
}

/** Readiness report for the current package version. */
export async function releaseCheckFromArgs(args: ParsedArgs): Promise<ReleaseReadyReport> {
  const file = optionalFlagString(args, 'file') ?? 'docs/RELEASE_NOTES.md';
  const tag = optionalFlagString(args, 'tag');
  const markdown = await readFile(file, 'utf8');
  return checkReleaseReady({ markdown, version: VERSION, tag, topics: CURRENT_RELEASE_TOPICS });
}

function ttyPrompt(): PassphrasePrompt | undefined {
  if (!process.stdin.isTTY) return undefined;
  return async (question) => {
    const { createInterface } = await import('node:readline');
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    try {
      return await new Promise<string>((resolve) => rl.question(question, resolve));
    } finally {
      rl.close();
    }
  };
}

function printUsage(): void {
  console.error('Usage:');
  console.error('  mpc-toolkit keygen [--json]');
  console.error('  mpc-toolkit keygen --new-mnemonic [--words 12|24] [--path m/44\'/60\'/0\'/0/0] [--json]');
  console.error('  mpc-toolkit keygen --mnemonic-file <path> [--passphrase-file <path>] [--path <bip32>] [--json]');
  console.error("  mpc-toolkit split --secret <hex|0x...> --threshold <t> --total <n> [--commitments <file.json>] [--json]");
  console.error('  mpc-toolkit verify-share --commitments <file.json> (--file <share.json> | --x <n> --y <hex>) [--json]');
  console.error("  mpc-toolkit combine --shares '[{\"x\":1,\"y\":\"<hex>\"}, ...]' [--json]");
  console.error('  mpc-toolkit export-share --x <n> --y <hex|0x...> --out <file> [--set-id <hex16> --threshold <t> --total <n>] [--password <pwd> --confirm-password <pwd>] [--json]');
  console.error('  mpc-toolkit import-share --file <file> [--password <pwd>] [--json]');
  console.error("  mpc-toolkit combine --files 'a.json,b.json' [--password <pwd>] [--json]");
  console.error("  mpc-toolkit recover-dry-run --files 'a.json,b.json' [--password <pwd>] [--json]");
  console.error('  mpc-toolkit recover-dry-run --stream <file.ndjson> [--json]');
  console.error("  mpc-toolkit rotate-shares --files 'a.json,b.json' --threshold <t> --total <n> --out-dir <dir> [--password <old>] [--new-password <pwd> --confirm-new-password <pwd>] [--pubkey <hex>] [--keep-old] [--json]");
  console.error('  mpc-toolkit export-shares --shares \'<json>\' --out <file.ndjson> [--set-id <hex16> --threshold <t> --total <n>] [--json]');
  console.error('  mpc-toolkit import-shares --file <file.ndjson> [--json]');
  console.error('  mpc-toolkit combine --stream <file.ndjson> [--json]');
  console.error('  mpc-toolkit threshold-setup [--threshold <t>] [--total <n>] [--json]');
  console.error("  mpc-toolkit threshold-sign --shares '[{\"x\":1,\"y\":\"<hex>\"}, ...]' --digest <hex> [--pubkey <hex>] [--json]");
  console.error("  mpc-toolkit threshold-sign --files 'a.json,b.json' --digest <hex> [--pubkey <hex>] [--password <pwd>] [--json]");
  console.error('  mpc-toolkit threshold-sign --stream <file.ndjson> --digest <hex> [--pubkey <hex>] [--json]');
  console.error('  mpc-toolkit prompt --tx \'<json>\' [--asset <ticker>] [--json]');
  console.error('  mpc-toolkit prompt --from <hex> --to <hex> --value <n> [--data <hex>] [--asset <ticker>] [--json]');
  console.error('  mpc-toolkit prompt --digest <hex> [--share-x 1,2] [--pubkey <hex>] [--json]');
  console.error('  mpc-toolkit prompt --text <message> [--json]');
  console.error('  mpc-toolkit prompt --hex <hex> [--json]');
  console.error('  mpc-toolkit prompt --typed \'<json>\' [--json]');
  console.error('  mpc-toolkit hash-message --text <message> [--json]');
  console.error('  mpc-toolkit hash-message --hex <hex> [--json]');
  console.error('  mpc-toolkit hash-typed --typed \'<json>\' [--json]');
  console.error('  mpc-toolkit address --pubkey <hex> [--chain ethereum|bitcoin|taproot|legacy] [--network mainnet|testnet] [--json]');
  console.error('  mpc-toolkit address-info --address <bc1...|tb1...|1...|3...> [--json]');
  console.error('  mpc-toolkit address-match --address <addr> --pubkey <hex> [--json]');
  console.error('  mpc-toolkit addresses --xpub <xpub> [--start 0] [--count 20] [--chain 0|1] [--json]');
  console.error('  mpc-toolkit btc-addresses --xpub <xpub|zpub|ypub> [--kind p2pkh|p2sh-p2wpkh|p2wpkh|p2tr] [--network mainnet|testnet] [--start 0] [--count 20] [--chain 0|1] [--json]');
  console.error('  mpc-toolkit address-find --xpub <xpub> --address <addr> [--chain 0|1|both] [--start 0] [--limit 100] [--json]');
  console.error('  mpc-toolkit address-owned --xpub <xpub> --addresses <a,b,...> [--chain 0|1|both] [--start 0] [--limit 100] [--json]');
  console.error('  mpc-toolkit descriptor --xpub <xpub|zpub|ypub> [--kind p2pkh|p2sh-p2wpkh|p2wpkh|p2tr] [--chain 0|1] [--json]');
  console.error("  mpc-toolkit airgap-request --pubkey <hex> (--tx '<json>' | --from <hex> --to <hex> --value <n> [--data <hex>] | --digest <hex>) --out <file> [--asset <ticker>] [--note <text>] [--ttl 1h | --expires <utc>] [--policy-snapshot <file> | --policy-digest <hex>] [--json]");
  console.error('  mpc-toolkit airgap-sign --request <file> --key-file <path> --out <file> [--spent-log <file.jsonl>] [--policy-snapshot <file> --policy-pubkey <hex> [--ledger <spends.jsonl>]] [--yes] [--json]');
  console.error('  mpc-toolkit airgap-verify --request <file> --response <file> [--json]');
  console.error("  mpc-toolkit queue-create --file <queue.json> --threshold <k> --approvers id:pubkey,... (--tx '<json>' | --from <hex> --to <hex> --value <n> | --digest <hex>) [--ttl 1h | --expires <utc>] [--delay 15m] [--json]");
  console.error('  mpc-toolkit queue-receipt --file <queue.json> --signer <id> --key-file <path> [--id <hex>] [--json]');
  console.error('  mpc-toolkit queue-status --file <queue.json> [--id <hex>] [--json]');
  console.error('  mpc-toolkit spend-status --policy <policy.json> [--file <spends.jsonl>] [--asset <ticker>] [--json]');
  console.error('  mpc-toolkit policy-export --policy <policy.json> --key-file <path> --out <snapshot.json> [--ttl 1h | --expires <utc>] [--json]');
  console.error('  mpc-toolkit policy-verify --snapshot <snapshot.json> --pubkey <hex> [--json]');
  console.error('  mpc-toolkit policy-diff --current <policy.json> --next <policy.json> [--json]');
  console.error('  mpc-toolkit policy-replace-request --current <policy.json> --next <policy.json> [--approvers id:pubkey,...] --out <request.json> [--threshold <k>] [--ttl 1h | --expires <utc>] [--json]');
  console.error('  mpc-toolkit policy-replace-receipt --request <request.json> --signer <id> --key-file <path> [--json]');
  console.error('  mpc-toolkit policy-replace --current <policy.json> --next <policy.json> --request <request.json> [--out <policy.json>] [--json]');
  console.error('  mpc-toolkit bench [--iterations <n>] [--threshold <t>] [--total <n>] [--warmup <n>] [--json]');
  console.error('  mpc-toolkit check [--threshold <t>] [--total <n>] [--json]');
  console.error('  mpc-toolkit version [--json]');
  console.error('  mpc-toolkit release-notes [--tag v<version>] [--file docs/RELEASE_NOTES.md]');
  console.error('  mpc-toolkit release-check [--tag v<version>] [--file docs/RELEASE_NOTES.md] [--json]');
  console.error('  mpc-toolkit audit-append --file <log.jsonl> --kind policy-decision|pre-sign --outcome allow|deny [--policy <id>] [--asset <ticker>] [--value <n>] [--to <hex>] [--approvals a,b] [--codes code,code] [--json]');
  console.error('  mpc-toolkit audit-read --file <log.jsonl> [--json]');
  console.error('  mpc-toolkit spend-record --file <spends.jsonl> --asset <ticker> --value <n> [--at <utc>] [--json]');
  console.error('  mpc-toolkit spend-check --policy <policy.json> --asset <ticker> --value <n> [--file <spends.jsonl>] [--to <hex>] [--json]');
  console.error('  mpc-toolkit spend-reserve --policy <policy.json> --file <spends.jsonl> --asset <ticker> --value <n> [--to <hex>] [--json]');
  console.error('  mpc-toolkit doctor [--shares a.json,b.json] [--audit log.jsonl] [--spent-log spent.jsonl] [--queue queue.json] [--password <pwd>] [--json]');
  console.error('');
  console.error('Global flags: --json  --no-color  --log-level <error|warn|info|debug>  --help  --version');
}

async function main() {
  const argv = process.argv.slice(2);
  const args = parseArgs(argv);
  const log = loggerFromArgs(args);
  const [cmd] = args._;
  if (cmd) log.debug(`command ${cmd}`);

  if (cmd === 'version' || (!cmd && args['version'] === true)) {
    console.log(wantsJson(args) ? emitCliResult({ version: VERSION }, args) : VERSION);
    return;
  }

  if (cmd === 'release-notes') {
    process.stdout.write(await releaseNotesFromArgs(args));
    return;
  }

  if (cmd === 'release-check') {
    const report = await releaseCheckFromArgs(args);
    if (report.ok) log.info(`release ${report.tag} ready`);
    else log.error(`release ${report.tag} not ready: ${report.codes.join(', ')}`);
    console.log(emitCliResult(report, args));
    if (!report.ok) process.exitCode = 1;
    return;
  }

  if (!cmd || cmd === 'help' || args['help'] || args['h']) {
    printUsage();
    process.exit(cmd ? 0 : 1);
    return;
  }

  if (cmd === 'keygen') {
    if (typeof args['mnemonic'] !== 'undefined') {
      throw new InputError(
        'invalid-type',
        'mnemonics are not accepted on the command line; use --mnemonic-file <path>',
        'mnemonic'
      );
    }
    const mnemonicFile = optionalFlagString(args, 'mnemonic-file');
    const passphraseFile = optionalFlagString(args, 'passphrase-file');
    const out = runKeygen({
      newMnemonic: args['new-mnemonic'] === true,
      words: optionalFlagInt(args, 'words'),
      mnemonic: mnemonicFile !== undefined ? await readFile(mnemonicFile, 'utf8') : undefined,
      passphrase: passphraseFile !== undefined ? readSecretLine(await readFile(passphraseFile, 'utf8')) : undefined,
      path: optionalFlagString(args, 'path'),
    });
    if (out.mnemonic) log.warn('write the mnemonic down offline; anyone with it can rebuild this key');
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'split') {
    const parsed = parseSplitArgs(args);
    const out = await runSplit(parsed);
    if (!Array.isArray(out)) log.info(`wrote Feldman commitments to ${out.commitments}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'verify-share') {
    const parsed = parseVerifyShareArgs(args);
    const out = await runVerifyShare(parsed);
    log.info(`share x=${out.x} matches commitments for ${out.publicKey}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'recover-dry-run') {
    const parsed = parseRecoverDryRunArgs(args);
    const report = parsed.stream
      ? await dryRunRecoveryFromNdjson(parsed.stream)
      : await dryRunRecoveryFromFiles(parsed.files!, { password: parsed.password });
    log.info(`recovery dry-run ok for ${report.shareCount} shares`);
    console.log(emitCliResult(report, args));
    return;
  }

  if (cmd === 'rotate-shares') {
    const parsed = await parseRotateArgs(args, ttyPrompt());
    const { files, ...opts } = parsed;
    const report = await rotateShareFiles(files, opts);
    log.info(`rotated ${files.length} shares into set ${report.newSetId}; retired ${report.retired.length}`);
    console.log(emitCliResult(report, args));
    return;
  }

  if (cmd === 'combine') {
    const filesArg = optionalFlagString(args, 'files');
    const sharesArg = optionalFlagString(args, 'shares');
    const streamArg = optionalFlagString(args, 'stream');
    const password = optionalFlagString(args, 'password');
    if (streamArg) {
      const secret = await combineFromNdjson(streamArg);
      console.log(emitCliResult({ secret: bytesToHex(secret) }, args));
      return;
    } else if (filesArg) {
      const files = parsePathList(filesArg, { minCount: 2, flag: 'files' });
      const secret = await combineFromFiles(files, { password });
      console.log(emitCliResult({ secret: bytesToHex(secret) }, args));
      return;
    } else if (sharesArg) {
      const shares = parseShareJson(sharesArg);
      const secret = Shamir.combineShares(shares);
      console.log(emitCliResult({ secret: bytesToHex(secret) }, args));
      return;
    } else {
      throw new InputError(
        'missing-value',
        'combine requires --shares <json-array>, --files <paths>, or --stream <ndjson>',
        'shares'
      );
    }
  }

  if (cmd === 'threshold-setup') {
    const threshold = optionalFlagInt(args, 'threshold', ['t']) ?? 2;
    const total = optionalFlagInt(args, 'total', ['n']) ?? 3;
    const out = runThresholdSetup({ threshold, total });
    log.info(`issued ${out.total} shares with threshold ${out.threshold}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'threshold-sign') {
    const filesArg = optionalFlagString(args, 'files');
    const sharesArg = optionalFlagString(args, 'shares');
    const streamArg = optionalFlagString(args, 'stream');
    const digestHex = optionalFlagString(args, 'digest');
    const publicKeyHex = optionalFlagString(args, 'pubkey', ['public-key', 'publicKey']);
    const password = optionalFlagString(args, 'password');
    let shares: Shamir.Share[];
    if (streamArg) {
      shares = await loadSharesFromNdjson(streamArg, { minCount: 2 });
    } else if (filesArg) {
      const files = parsePathList(filesArg, { minCount: 2, flag: 'files' });
      shares = await loadShareFiles(files, { password, minCount: 2 });
    } else if (sharesArg) {
      shares = parseShareJson(sharesArg);
    } else {
      throw new InputError(
        'missing-value',
        'threshold-sign requires --shares <json-array>, --files <paths>, or --stream <ndjson>',
        'shares'
      );
    }
    const out = runThresholdSign({ shares, digestHex: digestHex ?? '', publicKeyHex });
    log.info(`signed digest with shares ${out.usedShareXs.join(',')}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'hash-message') {
    const text = optionalFlagString(args, 'text');
    const hex = optionalFlagString(args, 'hex');
    const out = runHashMessage({ text, hex });
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'hash-typed') {
    const typedArg = requireFlagString(args, 'typed', { message: 'hash-typed requires --typed <json>' });
    const out = runHashTyped(parseTypedDataJson(typedArg));
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'address') {
    const publicKeyHex = requireFlagString(args, 'pubkey', {
      aliases: ['public-key', 'publicKey'],
      message: 'address requires --pubkey <hex>',
    });
    const chain = parseAddressChain(optionalFlagString(args, 'chain'));
    const network = parseBitcoinNetwork(optionalFlagString(args, 'network'));
    console.log(emitCliResult(runAddress(publicKeyHex, { chain, network }), args));
    return;
  }

  if (cmd === 'address-info') {
    const address = requireFlagString(args, 'address', { message: 'address-info requires --address <addr>' });
    console.log(emitCliResult(runAddressInfo(address), args));
    return;
  }

  if (cmd === 'address-match') {
    const address = requireFlagString(args, 'address', { message: 'address-match requires --address <addr>' });
    const publicKeyHex = requireFlagString(args, 'pubkey', {
      aliases: ['public-key', 'publicKey'],
      message: 'address-match requires --pubkey <hex>',
    });
    const out = runAddressMatch(address, publicKeyHex);
    console.log(emitCliResult(out, args));
    if (!out.matches) process.exitCode = 1;
    return;
  }

  if (cmd === 'addresses') {
    const xpub = requireFlagString(args, 'xpub', { message: 'addresses requires --xpub <key>' });
    const start = optionalFlagInt(args, 'start');
    const count = optionalFlagInt(args, 'count');
    const chain = optionalFlagInt(args, 'chain');
    console.log(emitCliResult(runAddresses({ xpub, start, count, chain }), args));
    return;
  }

  if (cmd === 'btc-addresses') {
    const xpub = requireFlagString(args, 'xpub', { message: 'btc-addresses requires --xpub <key>' });
    const kindRaw = optionalFlagString(args, 'kind');
    const decoded = decodeExtendedPublicKey(xpub);
    const kind =
      kindRaw !== undefined
        ? parseBtcWatchKind(kindRaw)
        : decoded.kind
          ? undefined
          : parseBtcWatchKind(undefined);
    const network = parseBitcoinNetwork(optionalFlagString(args, 'network'));
    const start = optionalFlagInt(args, 'start');
    const count = optionalFlagInt(args, 'count');
    const chain = optionalFlagInt(args, 'chain');
    console.log(emitCliResult(runBtcAddresses({ xpub, kind, network, start, count, chain }), args));
    return;
  }

  if (cmd === 'descriptor') {
    const xpub = requireFlagString(args, 'xpub', { message: 'descriptor requires --xpub <key>' });
    const kindRaw = optionalFlagString(args, 'kind');
    const decoded = decodeExtendedPublicKey(xpub);
    const kind =
      kindRaw !== undefined
        ? parseBtcWatchKind(kindRaw)
        : decoded.kind
          ? undefined
          : parseBtcWatchKind(undefined);
    const chain = optionalFlagInt(args, 'chain');
    console.log(emitCliResult(runDescriptor({ xpub, kind, chain }), args));
    return;
  }

  if (cmd === 'address-owned') {
    const xpub = requireFlagString(args, 'xpub', { message: 'address-owned requires --xpub <key>' });
    const list = requireFlagString(args, 'addresses', {
      message: 'address-owned requires --addresses <a,b,...>',
    });
    const chainRaw = optionalFlagString(args, 'chain');
    const start = optionalFlagInt(args, 'start');
    const limit = optionalFlagInt(args, 'limit');
    const out = runOwnedCheck({
      xpub,
      addresses: parseAddressList(list),
      chain: parseFindChain(chainRaw),
      start,
      limit,
    });
    console.log(emitCliResult(out, args));
    if (out.foreign > 0 || out.invalid > 0) process.exitCode = 1;
    return;
  }

  if (cmd === 'address-find') {
    const xpub = requireFlagString(args, 'xpub', { message: 'address-find requires --xpub <key>' });
    const address = requireFlagString(args, 'address', { message: 'address-find requires --address <addr>' });
    const chainRaw = optionalFlagString(args, 'chain');
    const start = optionalFlagInt(args, 'start');
    const limit = optionalFlagInt(args, 'limit');
    const out = runAddressFind({ xpub, address, chain: parseFindChain(chainRaw), start, limit });
    console.log(emitCliResult(out, args));
    if (!out.found) process.exitCode = 1;
    return;
  }

  if (cmd === 'prompt') {
    const txArg = optionalFlagString(args, 'tx');
    const digestHex = optionalFlagString(args, 'digest');
    const asset = optionalFlagString(args, 'asset');
    const publicKeyHex = optionalFlagString(args, 'pubkey', ['public-key', 'publicKey']);
    const usedShareXs = parseShareIndexList(optionalFlagString(args, 'share-x'));
    const text = optionalFlagString(args, 'text');
    const hex = optionalFlagString(args, 'hex');
    const typedArg = optionalFlagString(args, 'typed');
    let tx: Transaction | undefined;
    if (txArg) {
      tx = parseTransactionJson(txArg);
    } else if (args['from'] || args['to'] || args['value']) {
      const from = optionalFlagString(args, 'from');
      const to = optionalFlagString(args, 'to');
      const value = optionalFlagString(args, 'value');
      if (!from || !to || !value) {
        throw new InputError(
          'missing-value',
          'prompt requires --from, --to, and --value when not using --tx, --digest, --text, --hex, or --typed',
          'tx'
        );
      }
      tx = {
        from,
        to,
        value,
        data: optionalFlagString(args, 'data') ?? '',
      };
    }
    const typedData = typedArg ? parseTypedDataJson(typedArg) : undefined;
    const out = runSigningPrompt({ tx, asset, digestHex, usedShareXs, publicKeyHex, text, hex, typedData });
    console.log(wantsJson(args) ? JSON.stringify(out, null, 2) : out.text);
    return;
  }

  if (cmd === 'export-share') {
    const x = optionalFlagInt(args, 'x');
    const yHex = optionalFlagString(args, 'y');
    const out = optionalFlagString(args, 'out');
    if (x === undefined || x <= 0) {
      throw new InputError('invalid-integer', '--x must be a positive integer', 'x');
    }
    if (x > Shamir.MAX_TOTAL_SHARES) {
      throw new InputError('invalid-range', `--x must be an integer in 1..${Shamir.MAX_TOTAL_SHARES}`, 'x');
    }
    if (!yHex) {
      throw new InputError('missing-value', '--y <hex> is required', 'y');
    }
    if (!out) {
      throw new InputError('missing-value', '--out <file> is required', 'out');
    }
    const password = await resolveExportPasswordFromArgs(args, ttyPrompt());
    const y = hexToBytes(yHex, 32);
    const set = parseShareSetArgs(args);
    await exportShareFile({ x, y }, out, { password, set });
    console.log(emitCliResult({ ok: true, path: out }, args));
    return;
  }

  if (cmd === 'import-share') {
    const file = requireFlagString(args, 'file', { message: '--file <path> is required' });
    const password = optionalFlagString(args, 'password');
    const share = await importShareFile(file, { password });
    console.log(emitCliResult({ x: share.x, y: bytesToHex(share.y) }, args));
    return;
  }

  if (cmd === 'export-shares') {
    const sharesArg = requireFlagString(args, 'shares', { message: '--shares <json-array> is required' });
    const out = requireFlagString(args, 'out', { message: '--out <file> is required' });
    const shares = parseShareJson(sharesArg, { minCount: 1 });
    const set = parseShareSetArgs(args);
    await exportSharesNdjson(shares, out, { set });
    console.log(emitCliResult({ ok: true, path: out, count: shares.length }, args));
    return;
  }

  if (cmd === 'airgap-request') {
    const out = await runAirgapRequest(parseAirgapRequestArgs(args));
    log.info(`wrote ${out.kind} request ${out.id} to ${out.path}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'airgap-sign') {
    const out = await runAirgapSign(parseAirgapSignArgs(args), { confirm: ttyPrompt() });
    log.info(`signed request ${out.requestId}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'airgap-verify') {
    const report = await runAirgapVerify({
      request: requireFlagString(args, 'request', { message: 'airgap-verify requires --request <file>' }),
      response: requireFlagString(args, 'response', { message: 'airgap-verify requires --response <file>' }),
    });
    if (report.ok) log.info(`signature for request ${report.requestId} verified`);
    else log.error(`signature for request ${report.requestId} rejected: ${report.codes.join(', ')}`);
    console.log(emitCliResult(report, args));
    if (!report.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'queue-create') {
    const parsed = parseQueueCreateArgs(args);
    const item = await runQueueCreate(parsed);
    log.info(`queued approval item ${item.data.id} (${item.data.threshold} receipts needed)`);
    console.log(emitCliResult(item, args));
    return;
  }

  if (cmd === 'queue-receipt') {
    const parsed = parseQueueReceiptArgs(args);
    const item = await runQueueReceipt(parsed);
    const status = inspectApprovalItem(item);
    log.info(`receipt from ${parsed.signer} on ${item.data.id}; ${status.receiptCount}/${status.threshold} ready=${status.ready}`);
    console.log(emitCliResult({ item, status }, args));
    return;
  }

  if (cmd === 'queue-status') {
    const parsed = parseQueueStatusArgs(args);
    const out = await runQueueStatus(parsed);
    log.info(`approval queue ${out.count} items`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'policy-export') {
    const snapshot = await runPolicyExport(parsePolicyExportArgs(args));
    log.info(`wrote policy snapshot ${snapshot.policy.id} to ${args['out']}`);
    console.log(
      emitCliResult(
        {
          ok: true,
          path: args['out'],
          policyId: snapshot.policy.id,
          publicKey: snapshot.publicKey,
          digest: snapshot.digest,
          expiresAt: snapshot.expiresAt,
        },
        args
      )
    );
    return;
  }

  if (cmd === 'policy-verify') {
    const out = await runPolicyVerify(parsePolicyVerifyArgs(args));
    log.info(`policy snapshot ${out.policyId} verified`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'policy-diff') {
    const diff = await runPolicyDiff(parsePolicyDiffArgs(args));
    log.info(diff.same ? 'policies are identical' : `${diff.changes.length} change(s) between policies`);
    console.log(wantsJson(args) ? emitCliResult(diff, args) : formatPolicyDiff(diff));
    return;
  }

  if (cmd === 'policy-replace-request') {
    const parsed = parsePolicyReplaceRequestArgs(args);
    const request = await runPolicyReplaceRequest(parsed);
    const status = inspectPolicyReplace(request);
    const changes = await runPolicyDiff({ current: parsed.current, next: parsed.next });
    log.info(`wrote policy-replace ${request.data.id}; need ${status.needed} receipt(s)`);
    if (changes.idChanged) log.warn(`policy id changes from ${changes.fromId} to ${changes.toId}`);
    console.log(emitCliResult({ ok: true, path: args['out'], request, status, changes }, args));
    return;
  }

  if (cmd === 'policy-replace-receipt') {
    const parsed = parsePolicyReplaceReceiptArgs(args);
    const out = await runPolicyReplaceReceipt(parsed);
    log.info(`receipt from ${parsed.signer} on ${out.request.data.id}; ${out.status.receiptCount}/${out.status.threshold} ready=${out.status.ready}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'policy-replace') {
    const out = await runPolicyReplace(parsePolicyReplaceArgs(args));
    log.info(`replaced policy ${out.policyId} in ${out.path}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'bench') {
    const opts = parseBenchArgs(args);
    const results = runBench(opts);
    log.info(`timed keygen/split/combine for ${results[0]?.iterations ?? 0} iterations`);
    console.log(wantsJson(args) ? emitCliResult({ results }, args) : formatBenchTable(results));
    return;
  }

  if (cmd === 'check') {
    const out = runCheck(parseCheckArgs(args));
    log.info(`foundation roundtrip ${out.ok ? 'ok' : 'failed'} for ${out.threshold}-of-${out.total}`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'audit-append') {
    const parsed = parseAuditAppendArgs(args);
    const event = await runAuditAppend(parsed);
    log.info(`audit ${event.kind} ${event.outcome} seq ${event.seq}`);
    console.log(emitCliResult(event, args));
    return;
  }

  if (cmd === 'audit-read') {
    const parsed = parseAuditReadArgs(args);
    const out = await runAuditRead(parsed.file);
    log.info(`audit log ${out.count} events`);
    console.log(emitCliResult(out, args));
    return;
  }

  if (cmd === 'spend-record') {
    const parsed = parseSpendRecordArgs(args);
    const record = await runSpendRecord(parsed);
    log.info(`spend ${record.asset} ${record.value} at ${record.at}`);
    console.log(emitCliResult(record, args));
    return;
  }

  if (cmd === 'spend-status') {
    const parsed = parseSpendStatusArgs(args);
    const out = await runSpendStatus(parsed);
    log.info(`spend-status ${out.windows.length} window(s), ${out.history} logged spend(s)`);
    const none = parsed.asset;
    if (wantsJson(args)) console.log(emitCliResult(out, args));
    else if (out.windows.length === 0 && none !== undefined) console.log(`no rolling spend window for ${none}`);
    else console.log(formatWindowHeadroom(out.windows));
    return;
  }

  if (cmd === 'spend-check') {
    const parsed = parseSpendCheckArgs(args);
    const out = await runSpendCheck(parsed);
    if (out.allowed) log.info(`spend-check allow ${parsed.asset} ${parsed.value}`);
    else log.error(`spend-check deny ${out.reasons.map((r) => r.code).join(', ')}`);
    console.log(emitCliResult(out, args));
    if (!out.allowed) process.exitCode = 1;
    return;
  }

  if (cmd === 'spend-reserve') {
    const parsed = parseSpendReserveArgs(args);
    const out = await runSpendReserve(parsed);
    if (out.allowed) log.info(`spend-reserve allow ${parsed.asset} ${parsed.value}, recorded in ${parsed.file}`);
    else log.error(`spend-reserve deny ${out.reasons.map((r) => r.code).join(', ')}, nothing recorded`);
    console.log(emitCliResult(out, args));
    if (!out.allowed) process.exitCode = 1;
    return;
  }

  if (cmd === 'doctor') {
    const report = await runDoctorCommand(parseDoctorArgs(args));
    const failed = report.checks.filter((c) => !c.ok).length;
    if (report.ok) log.info(`doctor ${report.checks.length} check(s) ok`);
    else log.error(`doctor ${failed} of ${report.checks.length} check(s) failed`);
    console.log(emitCliResult(report, args));
    if (!report.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'import-shares') {
    const file = requireFlagString(args, 'file', { message: '--file <path> is required' });
    const backups = await importSharesNdjson(file);
    console.log(
      emitCliResult(
        {
          count: backups.length,
          shares: backups.map((b) => ({
            x: b.share.x,
            y: bytesToHex(b.share.y),
            set: b.set,
          })),
        },
        args
      )
    );
    return;
  }

  throw new Error(`unknown command: ${cmd}`);
}

// Execute only when run as a script (not when imported)
// In ESM, import.meta.url equals file URL of current module
if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('/cli.js')) {
  // eslint-disable-next-line no-floating-promises
  main().catch((err) => {
    const argv = process.argv.slice(2);
    const args = parseArgs(argv);
    const json = wantsJson(args);
    const color = !json && wantsColor({ mode: cliColorMode(args) });
    console.error(renderCliError(err, { json, color }));
    process.exit(1);
  });
}

