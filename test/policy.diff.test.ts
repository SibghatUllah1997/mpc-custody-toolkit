import { describe, expect, it } from 'vitest';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { describePolicyChange, diffPolicies, formatPolicyDiff, type Policy } from '../src/policy';
import { bytesToHex } from '../src/utils/bytes';

const base: Policy = {
  id: 'vault-main',
  name: 'Main vault',
  signers: [{ id: 'alice' }, { id: 'bob', label: 'Bob' }],
  threshold: 2,
  limits: [{ asset: 'ETH', maxValue: '100', allowTo: ['bb', 'aa'] }],
};

describe('diffPolicies', () => {
  it('reports no differences for an identical pair', () => {
    const diff = diffPolicies(base, structuredClone(base));
    expect(diff.same).toBe(true);
    expect(diff.changes).toEqual([]);
    expect(formatPolicyDiff(diff)).toBe('no differences');
  });

  it('lists threshold, name and signer changes in a fixed order', () => {
    const next: Policy = {
      ...base,
      name: 'Cold vault',
      threshold: 3,
      signers: [{ id: 'bob', label: 'Robert' }, { id: 'dave' }, { id: 'carol' }],
    };
    const diff = diffPolicies(base, next);
    expect(diff.same).toBe(false);
    expect(diff.changes.map((c) => c.kind)).toEqual([
      'name',
      'threshold',
      'signer-added',
      'signer-added',
      'signer-removed',
      'signer-label',
    ]);
    expect(diff.changes.filter((c) => c.kind === 'signer-added')).toEqual([
      { kind: 'signer-added', signerId: 'carol' },
      { kind: 'signer-added', signerId: 'dave' },
    ]);
  });

  it('flags tighter and looser limits per field', () => {
    const next: Policy = {
      ...base,
      limits: [
        { asset: 'ETH', maxValue: '40', allowTo: ['aa', 'bb'], windowSeconds: 3600, maxWindowValue: '90' },
        { asset: 'USDC', maxValue: '5' },
      ],
    };
    const diff = diffPolicies(base, next);
    expect(diff.changes).toEqual([
      { kind: 'limit-added', asset: 'USDC' },
      { kind: 'limit-changed', asset: 'ETH', field: 'maxValue', from: '100', to: '40' },
      { kind: 'limit-changed', asset: 'ETH', field: 'windowSeconds', from: undefined, to: '3600' },
      { kind: 'limit-changed', asset: 'ETH', field: 'maxWindowValue', from: undefined, to: '90' },
    ]);
  });

  it('treats allowlist order as irrelevant', () => {
    const next: Policy = { ...base, limits: [{ asset: 'ETH', maxValue: '100', allowTo: ['aa', 'bb'] }] };
    expect(diffPolicies(base, next).same).toBe(true);
  });

  it('detects removed limits and signer rate limit edits', () => {
    const next: Policy = { ...base, limits: [], signerLimits: { cooldownSeconds: 60 } };
    const diff = diffPolicies(base, next);
    expect(diff.changes).toEqual([
      { kind: 'limit-removed', asset: 'ETH' },
      { kind: 'signer-limits', field: 'cooldownSeconds', from: undefined, to: 60 },
    ]);
  });

  it('marks a changed policy id', () => {
    const diff = diffPolicies(base, { ...base, id: 'vault-other' });
    expect(diff.idChanged).toBe(true);
    expect(diff.same).toBe(false);
    expect(formatPolicyDiff(diff)).toBe('id: vault-main -> vault-other');
  });

  it('describes each change as one readable line', () => {
    expect(describePolicyChange({ kind: 'threshold', from: 2, to: 3 })).toBe('threshold: 2 -> 3');
    expect(describePolicyChange({ kind: 'signer-removed', signerId: 'alice' })).toBe('signer removed: alice');
    expect(
      describePolicyChange({ kind: 'limit-changed', asset: 'ETH', field: 'maxValue', from: '100', to: '40' })
    ).toBe('limit ETH maxValue: 100 -> 40');
    expect(describePolicyChange({ kind: 'signer-label', signerId: 'bob', from: undefined, to: 'Bob' })).toBe(
      'signer bob label: unset -> Bob'
    );
  });

  it('shows a changed signer key and the key of a new signer', () => {
    const [oldKey, newKey, daveKey] = [1, 2, 3].map(() => bytesToHex(generateKeyPair().publicKey));
    const before: Policy = { ...base, signers: [{ id: 'alice', publicKey: oldKey }, { id: 'bob' }] };
    const after: Policy = {
      ...base,
      signers: [{ id: 'alice', publicKey: newKey }, { id: 'bob' }, { id: 'dave', publicKey: daveKey }],
    };
    expect(formatPolicyDiff(diffPolicies(before, after)).split('\n')).toEqual([
      `signer added: dave (key ${daveKey})`,
      `signer alice public key: ${oldKey} -> ${newKey}`,
    ]);
  });
});
