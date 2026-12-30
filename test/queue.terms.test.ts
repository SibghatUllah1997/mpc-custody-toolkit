import { describe, expect, it } from 'vitest';
import {
  addReceipt,
  computeApprovalChecksumHex,
  decodeApprovalItem,
  encodeApprovalItem,
  inspectApprovalItem,
  isReady,
  issueReceipt,
  verifyReceipt,
  type ApprovalItem,
  type ApprovalItemData,
} from '../src/queue';
import { generateKeyPair } from '../src/crypto/secp256k1';

const TX = { from: 'aa11', to: 'bb22', value: '40', data: '' };
const T0 = new Date('2026-12-30T06:00:00.000Z');
const alice = generateKeyPair();
const bob = generateKeyPair();
const carol = generateKeyPair();

function item(): ApprovalItem {
  return decodeApprovalItem(
    encodeApprovalItem({
      threshold: 2,
      approvers: [
        { id: 'alice', publicKey: alice.publicKey },
        { id: 'bob', publicKey: bob.publicKey },
        { id: 'carol', publicKey: carol.publicKey },
      ],
      tx: TX,
      id: 'aaaaaaaaaaaaaaaa',
      createdAt: '2026-12-30T05:00:00.000Z',
      expiresAt: '2026-12-31T06:00:00.000Z',
      delaySeconds: 3600,
    })
  );
}

function sign(target: ApprovalItem, id: string, at: Date = T0): ApprovalItem {
  const key = { alice, bob, carol }[id]!.privateKey;
  return addReceipt(target, issueReceipt(target, id, key, at), at);
}

/** Someone with write access to queue.json: edit the item, then fix the checksum. */
function edited(source: ApprovalItem, change: (data: ApprovalItemData) => void): string {
  const copy = JSON.parse(JSON.stringify(source)) as ApprovalItem;
  change(copy.data);
  copy.checksum.hex = computeApprovalChecksumHex(copy.data);
  return JSON.stringify(copy);
}

describe('receipts cover every term of the item', () => {
  const edits: Array<[string, (data: ApprovalItemData) => void]> = [
    ['a lower threshold', (d) => void (d.threshold = 1)],
    ['no delay', (d) => void delete d.delaySeconds],
    ['a shorter delay', (d) => void (d.delaySeconds = 1)],
    ['no deadline', (d) => void delete d.expiresAt],
    ['a later deadline', (d) => void (d.expiresAt = '2027-12-31T06:00:00.000Z')],
    ['an earlier createdAt', (d) => void (d.createdAt = '2026-12-01T00:00:00.000Z')],
    ['a removed approver', (d) => void d.approvers.pop()],
    [
      'another key for a different approver',
      (d) => {
        const mallory = JSON.parse(
          encodeApprovalItem({
            threshold: 1,
            approvers: [{ id: 'mallory', publicKey: generateKeyPair().publicKey }],
            tx: TX,
          })
        ) as ApprovalItem;
        d.approvers[2] = { id: 'carol', publicKey: mallory.data.approvers[0].publicKey };
      },
    ],
  ];

  it.each(edits)('refuses the file after an edit to %s', (_name, change) => {
    const signed = sign(item(), 'alice');
    expect(() => decodeApprovalItem(edited(signed, change))).toThrow(
      /receipt signature does not verify for alice/
    );
  });

  it('still lets the terms change while nobody has signed', () => {
    const relaxed = decodeApprovalItem(edited(item(), (d) => void (d.threshold = 1)));
    expect(relaxed.data.threshold).toBe(1);
  });
});

describe('the delay is timed by the receipts', () => {
  it('starts at the k-th signed receipt, whatever order they are stored in', () => {
    const later = new Date('2026-12-30T07:30:00.000Z');
    const ready = sign(sign(item(), 'bob', later), 'alice');
    expect(inspectApprovalItem(ready, later)).toMatchObject({
      delayPending: true,
      readyAt: '2026-12-30T07:30:00.000Z',
      delayUntil: '2026-12-30T08:30:00.000Z',
    });
    expect(isReady(ready, new Date('2026-12-30T08:30:00.000Z'))).toBe(true);
  });

  it('does not restart when an extra receipt arrives', () => {
    const later = new Date('2026-12-30T06:50:00.000Z');
    const three = sign(sign(sign(item(), 'alice'), 'bob'), 'carol', later);
    expect(inspectApprovalItem(three, later).readyAt).toBe(T0.toISOString());
  });

  it('cannot be skipped by backdating a receipt or adding readyAt to the file', () => {
    const ready = sign(sign(item(), 'alice'), 'bob');
    expect(() =>
      decodeApprovalItem(
        edited(ready, (d) => void (d.receipts[1].createdAt = '2026-12-01T00:00:00.000Z'))
      )
    ).toThrow(/does not verify for bob/);

    const withField = JSON.parse(JSON.stringify(ready));
    withField.data.readyAt = '2026-12-01T00:00:00.000Z';
    expect(isReady(decodeApprovalItem(JSON.stringify(withField)), T0)).toBe(false);
  });

  it('refuses a receipt whose signed time is past the deadline', () => {
    const open = item();
    const { expiresAt: _dropped, ...rest } = open.data;
    const noDeadline = decodeApprovalItem(encodeApprovalItem(rest));
    const late = issueReceipt(noDeadline, 'alice', alice.privateKey, new Date('2027-01-05T00:00:00.000Z'));
    expect(() => verifyReceipt(open, late)).toThrow(/signed after expiresAt/);
  });
});

describe('version 1 items', () => {
  function v1(change: (data: Record<string, unknown>) => void = () => {}): string {
    const { data } = item();
    const old: Record<string, unknown> = {
      ...data,
      readyAt: '2026-12-30T06:00:00.000Z',
      // A v1 receipt signed only the request id and digest.
      receipts: [
        {
          signerId: 'alice',
          publicKey: data.approvers[0].publicKey,
          signature: '11'.repeat(64),
          createdAt: '2026-12-30T06:00:00.000Z',
        },
      ],
    };
    const hex = computeApprovalChecksumHex(old);
    change(old);
    return JSON.stringify({
      version: 1,
      type: 'approval-item',
      data: old,
      checksum: { algo: 'sha256', hex },
    });
  }

  it('load without their receipts, so approvers sign the full terms', () => {
    const upgraded = decodeApprovalItem(v1());
    expect(upgraded.version).toBe(2);
    expect(upgraded.data.receipts).toEqual([]);
    expect(upgraded.data.delaySeconds).toBe(3600);
    expect(inspectApprovalItem(upgraded, T0)).toMatchObject({ ready: false, needed: 2 });
  });

  it('are refused when the old checksum does not match', () => {
    expect(() => decodeApprovalItem(v1((d) => void (d.threshold = 1)))).toThrow(/checksum mismatch/);
  });
});

describe('approver keys', () => {
  it('refuses one key listed under two names', () => {
    expect(() =>
      encodeApprovalItem({
        threshold: 2,
        approvers: [
          { id: 'alice', publicKey: alice.publicKey },
          { id: 'bob', publicKey: alice.publicKey },
        ],
        tx: TX,
      })
    ).toThrow(/approvers\[1\] reuses the public key/);
  });
});
