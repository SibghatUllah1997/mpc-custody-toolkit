import { spawnSync } from 'child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';
import { parseArgs, parsePolicyDiffArgs, runPolicyDiff } from '../src/cli';
import { generateKeyPair } from '../src/crypto/secp256k1';
import type { Policy } from '../src/policy';
import { bytesToHex } from '../src/utils/bytes';

const built = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist/src/cli.js');

const current: Policy = {
  id: 'vault-main',
  name: 'Main vault',
  signers: [{ id: 'alice' }, { id: 'bob' }],
  threshold: 2,
  limits: [{ asset: 'ETH', maxValue: '100' }],
};

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'mpc-cli-policy-diff-'));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('policy-diff CLI', () => {
  it('requires both policy files', () => {
    expect(() => parsePolicyDiffArgs(parseArgs(['policy-diff', '--current', 'a.json']))).toThrow(
      /requires --next/
    );
    expect(() => parsePolicyDiffArgs(parseArgs(['policy-diff', '--next', 'b.json']))).toThrow(
      /requires --current/
    );
    expect(parsePolicyDiffArgs(parseArgs(['policy-diff', '--current', 'a.json', '--next', 'b.json']))).toEqual({
      current: 'a.json',
      next: 'b.json',
    });
  });

  it('reads two policy files and reports what changed', async () => {
    await withDir(async (dir) => {
      const a = join(dir, 'current.json');
      const b = join(dir, 'next.json');
      writeFileSync(a, JSON.stringify(current));
      writeFileSync(b, JSON.stringify({ ...current, threshold: 1, limits: [{ asset: 'ETH', maxValue: '40' }] }));
      const diff = await runPolicyDiff({ current: a, next: b });
      expect(diff.same).toBe(false);
      expect(diff.changes).toEqual([
        { kind: 'threshold', from: 2, to: 1 },
        { kind: 'limit-changed', asset: 'ETH', field: 'maxValue', from: '100', to: '40' },
      ]);
    });
  });

  it('says so when the files match', async () => {
    await withDir(async (dir) => {
      const a = join(dir, 'a.json');
      writeFileSync(a, JSON.stringify(current));
      const diff = await runPolicyDiff({ current: a, next: a });
      expect(diff.same).toBe(true);
    });
  });

  it('rejects a policy file that is not valid', async () => {
    await withDir(async (dir) => {
      const a = join(dir, 'a.json');
      const bad = join(dir, 'bad.json');
      writeFileSync(a, JSON.stringify(current));
      writeFileSync(bad, JSON.stringify({ ...current, threshold: 9 }));
      await expect(runPolicyDiff({ current: a, next: bad })).rejects.toThrow();
      writeFileSync(bad, '{not json');
      await expect(runPolicyDiff({ current: a, next: bad })).rejects.toThrow(/Invalid JSON/);
    });
  });

  it.skipIf(!existsSync(built))('prints readable lines, and a diff next to a new replace request', async () => {
    await withDir(async (dir) => {
      const a = join(dir, 'current.json');
      const b = join(dir, 'next.json');
      writeFileSync(a, JSON.stringify(current));
      writeFileSync(b, JSON.stringify({ ...current, threshold: 1 }));
      const text = spawnSync(process.execPath, [built, 'policy-diff', '--current', a, '--next', b], {
        encoding: 'utf8',
      });
      expect(text.status).toBe(0);
      expect(text.stdout.trim()).toBe('threshold: 2 -> 1');

      const out = join(dir, 'request.json');
      const signers = current.signers.map((s) => ({ ...s, publicKey: bytesToHex(generateKeyPair().publicKey) }));
      writeFileSync(a, JSON.stringify({ ...current, signers }));
      writeFileSync(b, JSON.stringify({ ...current, signers, threshold: 1 }));
      const res = spawnSync(
        process.execPath,
        [built, 'policy-replace-request', '--current', a, '--next', b, '--out', out, '--json'],
        { encoding: 'utf8' }
      );
      expect(res.status).toBe(0);
      const body = JSON.parse(res.stdout);
      expect(body.changes.changes).toEqual([{ kind: 'threshold', from: 2, to: 1 }]);
    });
  });
});
