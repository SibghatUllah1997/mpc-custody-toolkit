/**
 * A k-of-n receipt set that must be collected before a policy file can be
 * replaced. Receipts bind to both the current and the next policy digests,
 * so a leftover receipt cannot authorize a different edit. The approvers and
 * the lowest threshold come from the current policy, not from the request.
 */

import { sha256 } from '@noble/hashes/sha256';
import {
  PUBLIC_KEY_COMPRESSED_BYTES,
  SIGNATURE_COMPACT_BYTES,
  signHash,
  verifyHash,
} from '../crypto/ecdsa.js';
import { getPublicKeyCompressed } from '../crypto/secp256k1.js';
import { parseDocument, upgradeDocument, type SchemaSpec } from '../schema/versioned.js';
import { isExpired, parseUtcTimestamp } from '../time/parse.js';
import { bytesToHex, hexToBytes } from '../utils/bytes.js';
import { stableStringify } from '../utils/json.js';
import { isSignerId, freezePolicy } from './validate.js';
import type { Policy } from './types.js';
import {
  APPROVAL_CHECKSUM_HEX_LENGTH,
  APPROVAL_ID_BYTES,
  APPROVAL_TS_RE,
  type Approver,
  type ApproverReceipt,
} from '../queue/types.js';
import {
  assert,
  computeApprovalChecksumHex,
  isRecord,
  newApprovalId,
  normalizeDigestHex,
  utcTimestamp,
} from '../queue/hash.js';
import { freezeApprovers } from '../queue/item.js';
import { freezeReceipt } from '../queue/receipt.js';
import { checkSignerKey } from './keys.js';

export const POLICY_REPLACE_TYPE = 'policy-replace' as const;
export const POLICY_REPLACE_VERSION = 2 as const;
export const POLICY_REPLACE_DOMAIN = 'mpc-custody-toolkit/policy-replace/v2';
export const POLICY_REPLACE_CHECKSUM_HEX_LENGTH = APPROVAL_CHECKSUM_HEX_LENGTH;

export type PolicyReplaceRequestData = {
  id: string;
  createdAt: string;
  expiresAt?: string;
  threshold: number;
  /** SHA-256 of the canonical current policy. */
  currentDigest: string;
  /** SHA-256 of the canonical proposed policy. */
  nextDigest: string;
  approvers: Approver[];
  receipts: ApproverReceipt[];
};

export type PolicyReplaceRequest = {
  version: typeof POLICY_REPLACE_VERSION;
  type: typeof POLICY_REPLACE_TYPE;
  data: PolicyReplaceRequestData;
  checksum: { algo: 'sha256'; hex: string };
};

export type PolicyReplaceDraft = {
  current: Policy;
  next: Policy;
  approvers: Array<{ id: string; publicKey: string | Uint8Array }>;
  threshold: number;
  id?: string;
  createdAt?: string;
  expiresAt?: string;
};

export type PolicyReplaceStatus = {
  ready: boolean;
  id: string;
  threshold: number;
  receiptCount: number;
  needed: number;
  signerIds: string[];
  expired: boolean;
  currentDigest: string;
  nextDigest: string;
  reasons: Array<{ code: string; message: string }>;
};

const ID_RE = /^[0-9a-f]{16}$/;

/** v1 -> v2: v1 receipts did not sign the deadline or threshold, so they are dropped. */
function migrateReplaceV1(doc: Record<string, unknown>): Record<string, unknown> {
  assert(isRecord(doc.data), 'policy replace request data must be an object');
  const checksum = doc.checksum;
  assert(
    isRecord(checksum) &&
      checksum.algo === 'sha256' &&
      typeof checksum.hex === 'string' &&
      checksum.hex.toLowerCase() === computeApprovalChecksumHex(doc.data),
    'policy replace checksum mismatch'
  );
  const data = { ...doc.data, receipts: [] };
  return { ...doc, data, checksum: { algo: 'sha256', hex: computeApprovalChecksumHex(data) } };
}

export const POLICY_REPLACE_SCHEMA: SchemaSpec = {
  type: POLICY_REPLACE_TYPE,
  label: 'policy replace request',
  minVersion: 1,
  currentVersion: POLICY_REPLACE_VERSION,
  migrations: { 1: migrateReplaceV1 },
};

/**
 * Throws unless every approver is a signer of the current policy with the key
 * that policy lists, and the threshold is not below the policy's own.
 */
function assertPolicyAllows(current: Policy, approvers: readonly Approver[], threshold: number): void {
  for (const approver of approvers) {
    const problem = checkSignerKey(current, approver);
    assert(problem === undefined, `cannot replace policy: ${problem?.message}`);
  }
  assert(
    threshold >= current.threshold,
    `cannot replace policy: threshold ${threshold} is below the current policy's ${current.threshold}`
  );
}

/** SHA-256 of the frozen, canonical policy body. */
export function policyBodyDigest(policy: Policy): string {
  return bytesToHex(sha256(new TextEncoder().encode(stableStringify(freezePolicy(policy)))));
}

/**
 * Domain-separated hash of one receipt. It includes both policy digests, the
 * threshold, and the deadline, so a receipt for one replacement cannot be
 * replayed onto another or kept alive past its deadline.
 */
export function policyReplaceReceiptDigest(input: {
  requestId: string;
  signerId: string;
  /** When the approver signed. */
  createdAt: string;
  expiresAt?: string;
  threshold: number;
  currentDigest: string;
  nextDigest: string;
}): Uint8Array {
  assert(typeof input.requestId === 'string' && input.requestId.length > 0, 'requestId is required');
  assert(typeof input.signerId === 'string' && input.signerId.length > 0, 'signerId is required');
  const payload = {
    domain: POLICY_REPLACE_DOMAIN,
    requestId: input.requestId,
    signerId: input.signerId,
    signedAt: input.createdAt,
    expiresAt: input.expiresAt ?? null,
    threshold: input.threshold,
    currentDigest: normalizeDigestHex(input.currentDigest),
    nextDigest: normalizeDigestHex(input.nextDigest),
  };
  return sha256(new TextEncoder().encode(stableStringify(payload)));
}

function freezeReceipts(receipts: ApproverReceipt[] | undefined): ApproverReceipt[] {
  if (receipts === undefined) return [];
  assert(Array.isArray(receipts), 'receipts must be an array');
  const seen = new Set<string>();
  return receipts.map((r) => {
    const frozen = freezeReceipt(r);
    assert(!seen.has(frozen.signerId), `duplicate receipt from ${frozen.signerId}`);
    seen.add(frozen.signerId);
    return frozen;
  });
}

function normalizeExpiresAt(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  assert(typeof value === 'string' && APPROVAL_TS_RE.test(value), 'expiresAt must be an ISO-8601 UTC timestamp');
  parseUtcTimestamp(value);
  return value;
}

function seal(data: PolicyReplaceRequestData): PolicyReplaceRequest {
  return {
    version: POLICY_REPLACE_VERSION,
    type: POLICY_REPLACE_TYPE,
    data,
    checksum: { algo: 'sha256', hex: computeApprovalChecksumHex(data) },
  };
}

export function computePolicyReplaceChecksumHex(data: unknown): string {
  return computeApprovalChecksumHex(data);
}

export function buildPolicyReplaceRequest(
  draft: PolicyReplaceDraft,
  receipts: ApproverReceipt[] = []
): PolicyReplaceRequest {
  assert(draft && typeof draft === 'object', 'policy replace draft must be an object');
  const current = freezePolicy(draft.current);
  const next = freezePolicy(draft.next);
  const currentDigest = policyBodyDigest(current);
  const nextDigest = policyBodyDigest(next);
  assert(currentDigest !== nextDigest, 'next policy must differ from the current policy');
  const approvers = freezeApprovers(draft.approvers);
  assert(
    Number.isInteger(draft.threshold) && draft.threshold >= 1 && draft.threshold <= approvers.length,
    `threshold must be an integer in 1..${approvers.length}`
  );
  assertPolicyAllows(current, approvers, draft.threshold);
  const id = draft.id ?? newApprovalId();
  const createdAt = draft.createdAt ?? utcTimestamp();
  assert(typeof id === 'string' && ID_RE.test(id), 'id must be 16 lowercase hex chars');
  assert(typeof createdAt === 'string' && APPROVAL_TS_RE.test(createdAt), 'createdAt must be an ISO-8601 UTC timestamp');
  const expiresAt = normalizeExpiresAt(draft.expiresAt);
  if (expiresAt !== undefined) {
    assert(expiresAt >= createdAt, 'expiresAt must not be before createdAt');
  }
  const frozenReceipts = freezeReceipts(receipts);
  const data: PolicyReplaceRequestData = {
    id,
    createdAt,
    threshold: draft.threshold,
    currentDigest,
    nextDigest,
    approvers,
    receipts: frozenReceipts,
  };
  if (expiresAt !== undefined) data.expiresAt = expiresAt;
  return seal(data);
}

export function encodePolicyReplaceRequest(request: PolicyReplaceRequest): string {
  return JSON.stringify(request, null, 2);
}

function parseRequestData(value: unknown): PolicyReplaceRequestData {
  assert(isRecord(value), 'policy replace request data must be an object');
  assert(typeof value.id === 'string' && ID_RE.test(value.id), 'id must be 16 lowercase hex chars');
  assert(
    typeof value.createdAt === 'string' && APPROVAL_TS_RE.test(value.createdAt),
    'createdAt must be an ISO-8601 UTC timestamp'
  );
  assert(Array.isArray(value.approvers), 'approvers must be an array');
  const approvers = freezeApprovers(value.approvers as PolicyReplaceDraft['approvers']);
  assert(
    Number.isInteger(value.threshold) &&
      (value.threshold as number) >= 1 &&
      (value.threshold as number) <= approvers.length,
    `threshold must be an integer in 1..${approvers.length}`
  );
  const data: PolicyReplaceRequestData = {
    id: value.id,
    createdAt: value.createdAt,
    threshold: value.threshold as number,
    currentDigest: normalizeDigestHex(value.currentDigest as string),
    nextDigest: normalizeDigestHex(value.nextDigest as string),
    approvers,
    receipts: freezeReceipts(value.receipts as ApproverReceipt[] | undefined),
  };
  assert(data.currentDigest !== data.nextDigest, 'next policy must differ from the current policy');
  if (value.expiresAt !== undefined) data.expiresAt = normalizeExpiresAt(value.expiresAt as string);
  return data;
}

export function decodePolicyReplaceRequest(json: string): PolicyReplaceRequest {
  const { doc } = upgradeDocument(parseDocument(json), POLICY_REPLACE_SCHEMA);
  const data = parseRequestData(doc.data);
  const checksum = doc.checksum as { algo?: unknown; hex?: unknown } | undefined;
  assert(checksum !== null && typeof checksum === 'object', 'missing policy replace checksum');
  assert(checksum.algo === 'sha256', 'unsupported policy replace checksum algo');
  assert(typeof checksum.hex === 'string', 'checksum.hex must be a string');
  const expected = computeApprovalChecksumHex(data);
  assert(checksum.hex.toLowerCase() === expected, 'policy replace checksum mismatch');
  return seal(data);
}

export function issuePolicyReplaceReceipt(
  request: PolicyReplaceRequest,
  signerId: string,
  privateKey: Uint8Array,
  now?: Date
): ApproverReceipt {
  assert(request && typeof request === 'object' && request.data, 'policy replace request must be an object');
  assert(isSignerId(signerId), `signerId is not a valid signer id: ${String(signerId)}`);
  const clock = now ?? new Date();
  if (request.data.expiresAt !== undefined && isExpired(request.data.expiresAt, clock)) {
    throw new Error(`cannot issue a receipt: policy replace expiresAt ${request.data.expiresAt} has passed`);
  }
  const approver = request.data.approvers.find((a) => a.id === signerId);
  assert(approver !== undefined, `unknown approver: ${signerId}`);
  const publicKey = getPublicKeyCompressed(privateKey);
  assert(bytesToHex(publicKey) === approver.publicKey, `private key does not match approver ${signerId}`);
  const createdAt = utcTimestamp(clock);
  const digest = policyReplaceReceiptDigest({
    requestId: request.data.id,
    signerId,
    createdAt,
    expiresAt: request.data.expiresAt,
    threshold: request.data.threshold,
    currentDigest: request.data.currentDigest,
    nextDigest: request.data.nextDigest,
  });
  const signature = signHash(digest, privateKey);
  return freezeReceipt({
    signerId,
    publicKey: bytesToHex(publicKey),
    signature: bytesToHex(signature),
    createdAt,
  });
}

export function verifyPolicyReplaceReceipt(request: PolicyReplaceRequest, receipt: ApproverReceipt): void {
  const frozen = freezeReceipt(receipt);
  const approver = request.data.approvers.find((a) => a.id === frozen.signerId);
  assert(approver !== undefined, `unknown approver: ${frozen.signerId}`);
  assert(
    frozen.publicKey === approver.publicKey,
    `receipt public key does not match approver ${frozen.signerId}`
  );
  const digest = policyReplaceReceiptDigest({
    requestId: request.data.id,
    signerId: frozen.signerId,
    createdAt: frozen.createdAt,
    expiresAt: request.data.expiresAt,
    threshold: request.data.threshold,
    currentDigest: request.data.currentDigest,
    nextDigest: request.data.nextDigest,
  });
  const ok = verifyHash(
    digest,
    hexToBytes(frozen.signature, SIGNATURE_COMPACT_BYTES),
    hexToBytes(frozen.publicKey, PUBLIC_KEY_COMPRESSED_BYTES)
  );
  assert(ok, `receipt signature does not verify for ${frozen.signerId}`);
}

export function addPolicyReplaceReceipt(
  request: PolicyReplaceRequest,
  receipt: ApproverReceipt,
  now?: Date
): PolicyReplaceRequest {
  const clock = now ?? new Date();
  if (request.data.expiresAt !== undefined && isExpired(request.data.expiresAt, clock)) {
    throw new Error(`cannot add a receipt: policy replace expiresAt ${request.data.expiresAt} has passed`);
  }
  verifyPolicyReplaceReceipt(request, receipt);
  const frozen = freezeReceipt(receipt);
  assert(
    !request.data.receipts.some((r) => r.signerId === frozen.signerId),
    `duplicate receipt from ${frozen.signerId}`
  );
  const data: PolicyReplaceRequestData = {
    ...request.data,
    receipts: [...request.data.receipts, frozen],
  };
  return seal(data);
}

export function inspectPolicyReplace(request: PolicyReplaceRequest, now?: Date): PolicyReplaceStatus {
  const clock = now ?? new Date();
  const expired = request.data.expiresAt !== undefined && isExpired(request.data.expiresAt, clock);
  const signerIds: string[] = [];
  const reasons: Array<{ code: string; message: string }> = [];
  if (expired) {
    reasons.push({
      code: 'expired',
      message: `policy replace expiresAt ${request.data.expiresAt} has passed`,
    });
  } else {
    for (const receipt of request.data.receipts) {
      try {
        verifyPolicyReplaceReceipt(request, receipt);
        signerIds.push(receipt.signerId);
      } catch (err) {
        const message = err instanceof Error && err.message ? err.message : 'receipt is invalid';
        reasons.push({ code: 'invalid-receipt', message });
      }
    }
  }
  const receiptCount = signerIds.length;
  const needed = Math.max(0, request.data.threshold - receiptCount);
  if (!expired && needed > 0) {
    reasons.push({
      code: 'insufficient-receipts',
      message: `need ${needed} more receipt(s) to reach threshold ${request.data.threshold}`,
    });
  }
  return {
    ready: !expired && needed === 0,
    id: request.data.id,
    threshold: request.data.threshold,
    receiptCount,
    needed,
    signerIds,
    expired,
    currentDigest: request.data.currentDigest,
    nextDigest: request.data.nextDigest,
    reasons,
  };
}

/**
 * Return the next policy when the request is ready and both files still
 * match the digests the receipts were issued for, and its approvers are the
 * current policy's signers. Otherwise throw.
 */
export function replacePolicy(
  current: Policy,
  next: Policy,
  request: PolicyReplaceRequest,
  now?: Date
): Policy {
  const frozenCurrent = freezePolicy(current);
  const frozenNext = freezePolicy(next);
  const currentDigest = policyBodyDigest(frozenCurrent);
  const nextDigest = policyBodyDigest(frozenNext);
  assert(
    currentDigest === request.data.currentDigest,
    'current policy does not match the replace request digest'
  );
  assert(nextDigest === request.data.nextDigest, 'next policy does not match the replace request digest');
  assertPolicyAllows(frozenCurrent, request.data.approvers, request.data.threshold);
  const status = inspectPolicyReplace(request, now);
  if (status.expired) {
    throw new Error(`cannot replace policy: request expiresAt ${request.data.expiresAt} has passed`);
  }
  if (!status.ready) {
    throw new Error(
      `cannot replace policy: need ${status.needed} more receipt(s) to reach threshold ${status.threshold}`
    );
  }
  return frozenNext;
}

export { newApprovalId as newPolicyReplaceId };
