import { describe, expect, it } from 'vitest';
import { generateKeyPair } from '../src/crypto/secp256k1';
import {
  addPolicyReplaceReceipt,
  buildPolicyReplaceRequest,
  computePolicyReplaceChecksumHex,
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

type Keys = ReturnType<typeof keys>;

/** alice, bob and carol, each with the public key the policy trusts. */
function signersOf(k: Keys): Policy['signers'] {
  return [
    { id: 'alice', publicKey: bytesToHex(k.alice.publicKey) },
    { id: 'bob', publicKey: bytesToHex(k.bob.publicKey) },
    { id: 'carol', publicKey: bytesToHex(k.carol.publicKey) },
  ];
}

function draft(current: Policy, next: Policy, k: Keys, threshold = 2) {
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
    const current = policy({ signers: signersOf(k) });
    const next = policy({ signers: signersOf(k), limits: [{ asset: 'ETH', maxValue: '50' }] });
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
    const current = policy({ signers: signersOf(k) });
    const next = policy({ signers: signersOf(k), name: 'Tight vault', limits: [{ asset: 'ETH', maxValue: '10' }] });
    const other = policy({ signers: signersOf(k), name: 'Other vault', limits: [{ asset: 'ETH', maxValue: '1' }] });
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
    const current = policy({ signers: signersOf(k) });
    expect(() => buildPolicyReplaceRequest(draft(current, current, k))).toThrow(/must differ/);

    const next = policy({ signers: signersOf(k), limits: [{ asset: 'ETH', maxValue: '5' }] });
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
    const current = policy({ signers: signersOf(k) });
    const next = policy({ signers: signersOf(k), limits: [{ asset: 'BTC', maxValue: '2' }] });
    const request = buildPolicyReplaceRequest(draft(current, next, k));
    const parsed = JSON.parse(encodePolicyReplaceRequest(request));
    parsed.checksum.hex = 'aaaaaaaaaaaaaaaa';
    expect(() => decodePolicyReplaceRequest(JSON.stringify(parsed))).toThrow(/checksum mismatch/);
  });

  it('refuses approvers whose keys the current policy does not list', () => {
    const k = keys();
    const attacker = keys();
    const current = policy({ signers: signersOf(k) });
    const next = policy({ signers: signersOf(attacker), limits: [{ asset: 'ETH', maxValue: '999999' }] });

    expect(() => buildPolicyReplaceRequest(draft(current, next, attacker))).toThrow(
      /approver alice does not use the key policy vault-main lists/
    );
    const stranger = { ...draft(current, next, k), approvers: [{ id: 'mallory', publicKey: attacker.alice.publicKey }] };
    expect(() => buildPolicyReplaceRequest({ ...stranger, threshold: 1 })).toThrow(/does not list signer mallory/);
    expect(() => buildPolicyReplaceRequest(draft(policy(), next, k))).toThrow(/has no publicKey for alice/);
  });

  it('refuses a request file rebuilt with other keys or a lower threshold', () => {
    const k = keys();
    const attacker = keys();
    const current = policy({ signers: signersOf(k) });
    const next = policy({ signers: signersOf(k), limits: [{ asset: 'ETH', maxValue: '999999' }] });
    const request = buildPolicyReplaceRequest(draft(current, next, k));

    // Write the file by hand, with a checksum that matches the edited content.
    const rewrite = (source: typeof request, edit: (data: typeof request.data) => void) => {
      const copy = JSON.parse(encodePolicyReplaceRequest(source)) as typeof request;
      edit(copy.data);
      copy.checksum.hex = computePolicyReplaceChecksumHex(copy.data);
      return decodePolicyReplaceRequest(JSON.stringify(copy));
    };

    let forged = rewrite(request, (data) => {
      data.approvers = data.approvers.map((a) => ({
        ...a,
        publicKey: bytesToHex(attacker[a.id as keyof Keys].publicKey),
      }));
    });
    forged = addPolicyReplaceReceipt(forged, issuePolicyReplaceReceipt(forged, 'alice', attacker.alice.privateKey));
    forged = addPolicyReplaceReceipt(forged, issuePolicyReplaceReceipt(forged, 'bob', attacker.bob.privateKey));
    expect(inspectPolicyReplace(forged).ready).toBe(true);
    expect(() => replacePolicy(current, next, forged)).toThrow(/does not use the key/);

    let lowered = rewrite(request, (data) => {
      data.threshold = 1;
    });
    lowered = addPolicyReplaceReceipt(lowered, issuePolicyReplaceReceipt(lowered, 'alice', k.alice.privateKey));
    expect(inspectPolicyReplace(lowered).ready).toBe(true);
    expect(() => replacePolicy(current, next, lowered)).toThrow(/threshold 1 is below the current policy's 2/);
  });

  it('signs the deadline and threshold, so editing either breaks the receipts', () => {
    const k = keys();
    const now = new Date('2026-12-01T08:00:00.000Z');
    const current = policy({ signers: signersOf(k) });
    const next = policy({ signers: signersOf(k), limits: [{ asset: 'ETH', maxValue: '5' }] });
    let request = buildPolicyReplaceRequest({
      ...draft(current, next, k),
      createdAt: '2026-12-01T07:00:00.000Z',
      expiresAt: '2026-12-01T09:00:00.000Z',
    });
    request = addPolicyReplaceReceipt(request, issuePolicyReplaceReceipt(request, 'alice', k.alice.privateKey, now), now);

    const edits: Array<(data: typeof request.data) => void> = [
      (data) => { data.expiresAt = '2027-12-01T09:00:00.000Z'; },
      (data) => { delete data.expiresAt; },
      (data) => { data.threshold = 1; },
    ];
    for (const edit of edits) {
      const copy = JSON.parse(encodePolicyReplaceRequest(request)) as typeof request;
      edit(copy.data);
      copy.checksum.hex = computePolicyReplaceChecksumHex(copy.data);
      const loaded = decodePolicyReplaceRequest(JSON.stringify(copy));
      expect(inspectPolicyReplace(loaded, now)).toMatchObject({ ready: false, receiptCount: 0 });
      expect(inspectPolicyReplace(loaded, now).reasons[0].code).toBe('invalid-receipt');
    }
  });

  it('loads a v1 request without its receipts', () => {
    const k = keys();
    const current = policy({ signers: signersOf(k) });
    const next = policy({ signers: signersOf(k), limits: [{ asset: 'ETH', maxValue: '5' }] });
    let request = buildPolicyReplaceRequest(draft(current, next, k));
    request = addPolicyReplaceReceipt(request, issuePolicyReplaceReceipt(request, 'alice', k.alice.privateKey));
    const old = { ...JSON.parse(encodePolicyReplaceRequest(request)), version: 1 };
    const loaded = decodePolicyReplaceRequest(JSON.stringify(old));
    expect(loaded.version).toBe(2);
    expect(loaded.data.receipts).toEqual([]);
    expect(loaded.data.approvers).toEqual(request.data.approvers);
  });
});
