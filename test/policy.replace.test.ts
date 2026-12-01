import { describe, expect, it } from 'vitest';
import { generateKeyPair } from '../src/crypto/secp256k1';
import {
  addPolicyReplaceReceipt,
  buildPolicyReplaceRequest,
  decodePolicyReplaceRequest,
  encodePolicyReplaceRequest,
  inspectPolicyReplace,
  issuePolicyReplaceReceipt,
  policyBodyDigest,
  replacePolicy,
  type Policy,
} from '../src/policy';
import { bytesToHex } from '../src/utils/bytes';

function policy(overrides: Partial<Policy> = {}): Policy {
  return {
    id: 'vault-main',
    name: 'Main vault',
    signers: [{ id: 'alice' }, { id: 'bob' }, { id: 'carol' }],
    threshold: 2,
    limits: [{ asset: 'ETH', maxValue: '100' }],
    ...overrides,
  };
}

function keys() {
  return { alice: generateKeyPair(), bob: generateKeyPair(), carol: generateKeyPair() };
}

function draft(current: Policy, next: Policy, k: ReturnType<typeof keys>, threshold = 2) {
  return {
    current,
    next,
    threshold,
    approvers: [
      { id: 'alice', publicKey: k.alice.publicKey },
      { id: 'bob', publicKey: k.bob.publicKey },
      { id: 'carol', publicKey: k.carol.publicKey },
    ],
  };
}

describe('policy replace requests', () => {
  it('binds receipts to both policy digests and replaces only at threshold', () => {
    const k = keys();
    const current = policy();
    const next = policy({ limits: [{ asset: 'ETH', maxValue: '50' }] });
    expect(policyBodyDigest(current)).not.toBe(policyBodyDigest(next));

    const request = buildPolicyReplaceRequest(draft(current, next, k));
    expect(request.data.currentDigest).toBe(policyBodyDigest(current));
    expect(request.data.nextDigest).toBe(policyBodyDigest(next));
    expect(inspectPolicyReplace(request).ready).toBe(false);
    expect(() => replacePolicy(current, next, request)).toThrow(/need 2 more receipt/);

    const withAlice = addPolicyReplaceReceipt(
      request,
      issuePolicyReplaceReceipt(request, 'alice', k.alice.privateKey)
    );
    expect(inspectPolicyReplace(withAlice)).toMatchObject({
      ready: false,
      receiptCount: 1,
      needed: 1,
      signerIds: ['alice'],
    });
    expect(() => replacePolicy(current, next, withAlice)).toThrow(/need 1 more receipt/);

    const ready = addPolicyReplaceReceipt(
      withAlice,
      issuePolicyReplaceReceipt(withAlice, 'bob', k.bob.privateKey)
    );
    const status = inspectPolicyReplace(ready);
    expect(status.ready).toBe(true);
    expect(status.signerIds).toEqual(['alice', 'bob']);
    expect(replacePolicy(current, next, ready)).toEqual(next);
  });

  it('round-trips as JSON and refuses a replayed or swapped policy', () => {
    const k = keys();
    const current = policy();
    const next = policy({ name: 'Tight vault', limits: [{ asset: 'ETH', maxValue: '10' }] });
    const other = policy({ name: 'Other vault', limits: [{ asset: 'ETH', maxValue: '1' }] });
    let request = buildPolicyReplaceRequest(draft(current, next, k));
    request = addPolicyReplaceReceipt(request, issuePolicyReplaceReceipt(request, 'alice', k.alice.privateKey));
    request = addPolicyReplaceReceipt(request, issuePolicyReplaceReceipt(request, 'bob', k.bob.privateKey));

    const loaded = decodePolicyReplaceRequest(encodePolicyReplaceRequest(request));
    expect(loaded).toEqual(request);
    expect(replacePolicy(current, next, loaded)).toEqual(next);

    expect(() => replacePolicy(other, next, loaded)).toThrow(/current policy does not match/);
    expect(() => replacePolicy(current, other, loaded)).toThrow(/next policy does not match/);
  });

  it('refuses a no-op, a duplicate receipt, a foreign key, and an expired request', () => {
    const k = keys();
    const current = policy();
    expect(() => buildPolicyReplaceRequest(draft(current, current, k))).toThrow(/must differ/);

    const next = policy({ limits: [{ asset: 'ETH', maxValue: '5' }] });
    const now = new Date('2026-12-01T08:00:00.000Z');
    const request = buildPolicyReplaceRequest({
      ...draft(current, next, k),
      createdAt: '2026-12-01T07:00:00.000Z',
      expiresAt: '2026-12-01T09:00:00.000Z',
    });

    const receipt = issuePolicyReplaceReceipt(request, 'alice', k.alice.privateKey, now);
    const withAlice = addPolicyReplaceReceipt(request, receipt, now);
    expect(() => addPolicyReplaceReceipt(withAlice, receipt, now)).toThrow(/duplicate receipt from alice/);
    expect(() => issuePolicyReplaceReceipt(request, 'alice', k.bob.privateKey, now)).toThrow(
      /does not match approver alice/
    );
    expect(() => issuePolicyReplaceReceipt(request, 'dave', k.alice.privateKey, now)).toThrow(/not a valid signer id|unknown/);

    const later = new Date('2026-12-01T09:00:00.000Z');
    expect(() => issuePolicyReplaceReceipt(request, 'bob', k.bob.privateKey, later)).toThrow(/expiresAt/);
    expect(() => addPolicyReplaceReceipt(withAlice, receipt, later)).toThrow(/expiresAt/);
    expect(inspectPolicyReplace(withAlice, later)).toMatchObject({ ready: false, expired: true });
    expect(() => replacePolicy(current, next, withAlice, later)).toThrow(/expiresAt/);
  });

  it('ignores a hand-edited checksum', () => {
    const k = keys();
    const current = policy();
    const next = policy({ limits: [{ asset: 'BTC', maxValue: '2' }] });
    const request = buildPolicyReplaceRequest(draft(current, next, k, 1));
    const parsed = JSON.parse(encodePolicyReplaceRequest(request));
    parsed.checksum.hex = 'aaaaaaaaaaaaaaaa';
    expect(() => decodePolicyReplaceRequest(JSON.stringify(parsed))).toThrow(/checksum mismatch/);
  });
});
