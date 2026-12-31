import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import {
  parseArgs,
  parsePolicyReplaceArgs,
  parsePolicyReplaceReceiptArgs,
  parsePolicyReplaceRequestArgs,
  runPolicyReplace,
  runPolicyReplaceReceipt,
  runPolicyReplaceRequest,
} from '../src/cli';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { decodePolicyReplaceRequest, type Policy } from '../src/policy';
import { explainError } from '../src/ux/errors';
import { bytesToHex } from '../src/utils/bytes';

const current: Policy = {
  id: 'vault-main',
  name: 'Main vault',
  signers: [{ id: 'alice' }, { id: 'bob' }],
  threshold: 2,
  limits: [{ asset: 'ETH', maxValue: '100' }],
};

const next: Policy = {
  ...current,
  limits: [{ asset: 'ETH', maxValue: '40' }],
};

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'mpc-cli-policy-replace-'));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('policy-replace CLI', () => {
  it('parses flags and rejects a key on argv', () => {
    const parsed = parsePolicyReplaceRequestArgs(
      parseArgs([
        'policy-replace-request',
        '--current',
        'a.json',
        '--next',
        'b.json',
        '--approvers',
        'alice:aa,bob:bb',
        '--out',
        'r.json',
        '--threshold',
        '2',
        '--ttl',
        '1h',
      ])
    );
    expect(parsed).toMatchObject({
      current: 'a.json',
      next: 'b.json',
      out: 'r.json',
      threshold: 2,
      ttl: '1h',
    });
    expect(() =>
      parsePolicyReplaceReceiptArgs(
        parseArgs(['policy-replace-receipt', '--request', 'r.json', '--signer', 'alice', '--key', 'aa'])
      )
    ).toThrow(/not accepted on the command line/);
    expect(() => parsePolicyReplaceArgs(parseArgs(['policy-replace', '--current', 'a.json']))).toThrow(
      /requires --next/
    );
    expect(explainError(new Error('cannot replace policy: need 1 more receipt(s) to reach threshold 2')).hint).toMatch(
      /policy-replace-receipt/
    );
  });

  it('replaces the current file only after two receipts', async () => {
    await withDir(async (dir) => {
      const alice = generateKeyPair();
      const bob = generateKeyPair();
      const currentFile = join(dir, 'vault.json');
      const nextFile = join(dir, 'vault-new.json');
      const requestFile = join(dir, 'replace.json');
      const signers = [
        { id: 'alice', publicKey: bytesToHex(alice.publicKey) },
        { id: 'bob', publicKey: bytesToHex(bob.publicKey) },
      ];
      writeFileSync(currentFile, JSON.stringify({ ...current, signers }));
      writeFileSync(nextFile, JSON.stringify({ ...next, signers }));
      writeFileSync(join(dir, 'alice.key'), bytesToHex(alice.privateKey) + '\n');
      writeFileSync(join(dir, 'bob.key'), bytesToHex(bob.privateKey) + '\n');

      const now = new Date('2026-12-01T08:00:00.000Z');
      const request = await runPolicyReplaceRequest(
        parsePolicyReplaceRequestArgs(
          parseArgs([
            'policy-replace-request',
            '--current',
            currentFile,
            '--next',
            nextFile,
            '--approvers',
            `alice:${bytesToHex(alice.publicKey)},bob:${bytesToHex(bob.publicKey)}`,
            '--out',
            requestFile,
            '--ttl',
            '1h',
          ])
        ),
        { now }
      );
      expect(request.data.expiresAt).toBe('2026-12-01T09:00:00.000Z');
      expect(decodePolicyReplaceRequest(readFileSync(requestFile, 'utf8')).data.id).toBe(request.data.id);

      await expect(
        runPolicyReplace(
          parsePolicyReplaceArgs(
            parseArgs(['policy-replace', '--current', currentFile, '--next', nextFile, '--request', requestFile])
          ),
          { now }
        )
      ).rejects.toThrow(/need 2 more receipt/);

      await runPolicyReplaceReceipt(
        parsePolicyReplaceReceiptArgs(
          parseArgs([
            'policy-replace-receipt',
            '--request',
            requestFile,
            '--signer',
            'alice',
            '--key-file',
            join(dir, 'alice.key'),
          ])
        ),
        { now }
      );
      await expect(
        runPolicyReplace({ current: currentFile, next: nextFile, request: requestFile }, { now })
      ).rejects.toThrow(/need 1 more receipt/);

      const { status } = await runPolicyReplaceReceipt(
        {
          request: requestFile,
          signer: 'bob',
          keyFile: join(dir, 'bob.key'),
        },
        { now }
      );
      expect(status.ready).toBe(true);

      const out = await runPolicyReplace(
        { current: currentFile, next: nextFile, request: requestFile },
        { now }
      );
      expect(out).toMatchObject({ ok: true, path: currentFile, policyId: 'vault-main', receiptCount: 2 });
      expect(JSON.parse(readFileSync(currentFile, 'utf8')).limits[0].maxValue).toBe('40');
    });
  });

  it('takes the approvers from the current policy when --approvers is left out', async () => {
    await withDir(async (dir) => {
      const publicKey = bytesToHex(generateKeyPair().publicKey);
      const bobKey = bytesToHex(generateKeyPair().publicKey);
      const signers = [{ id: 'alice', publicKey }, { id: 'bob', publicKey: bobKey }];
      const paths = { current: join(dir, 'vault.json'), next: join(dir, 'vault-new.json') };
      writeFileSync(paths.current, JSON.stringify({ ...current, signers }));
      writeFileSync(paths.next, JSON.stringify({ ...next, signers }));
      const request = await runPolicyReplaceRequest({ ...paths, out: join(dir, 'replace.json') });
      expect(request.data.approvers).toEqual(signers);
      expect(request.data.threshold).toBe(2);

      const foreign = bytesToHex(generateKeyPair().publicKey);
      await expect(
        runPolicyReplaceRequest({ ...paths, out: join(dir, 'other.json'), approvers: `alice:${foreign},bob:${bobKey}` })
      ).rejects.toThrow(/approver alice does not use the key/);

      writeFileSync(paths.current, JSON.stringify(current));
      await expect(runPolicyReplaceRequest({ ...paths, out: join(dir, 'third.json') })).rejects.toThrow(
        /lists no signer public keys/
      );
    });
  });

  it('keeps receipts signed at the same moment, and applies one of two approved edits', async () => {
    await withDir(async (dir) => {
      const people = ['alice', 'bob'].map((id) => {
        const keys = generateKeyPair();
        writeFileSync(join(dir, `${id}.key`), bytesToHex(keys.privateKey));
        return { id, publicKey: bytesToHex(keys.publicKey) };
      });
      const currentFile = join(dir, 'vault.json');
      writeFileSync(currentFile, JSON.stringify({ ...current, signers: people }));
      const edits = await Promise.all(
        ['40', '41'].map(async (maxValue) => {
          const edit = { next: join(dir, `next-${maxValue}.json`), request: join(dir, `request-${maxValue}.json`) };
          writeFileSync(edit.next, JSON.stringify({ ...next, signers: people, limits: [{ asset: 'ETH', maxValue }] }));
          await runPolicyReplaceRequest({ current: currentFile, next: edit.next, out: edit.request });
          await Promise.all(
            people.map(({ id }) =>
              runPolicyReplaceReceipt({ request: edit.request, signer: id, keyFile: join(dir, `${id}.key`) })
            )
          );
          expect(decodePolicyReplaceRequest(readFileSync(edit.request, 'utf8')).data.receipts).toHaveLength(2);
          return edit;
        })
      );
      const results = await Promise.allSettled(edits.map((edit) => runPolicyReplace({ current: currentFile, ...edit })));
      expect(results.map((r) => r.status).sort()).toEqual(['fulfilled', 'rejected']);
      const refused = results.find((r) => r.status === 'rejected') as PromiseRejectedResult;
      expect(String(refused.reason)).toMatch(/current policy does not match the replace request digest/);
      const winner = results[0].status === 'fulfilled' ? '40' : '41';
      expect(JSON.parse(readFileSync(currentFile, 'utf8')).limits[0].maxValue).toBe(winner);
    });
  });
});
