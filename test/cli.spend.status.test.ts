import { spawnSync } from 'child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';
import { parseArgs, parseSpendStatusArgs, runSpendRecord, runSpendStatus } from '../src/cli';
import { formatWindowHeadroom, type Policy } from '../src/policy';

const built = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist/src/cli.js');

const policy: Policy = {
  id: 'vault-main',
  name: 'Main vault',
  signers: [{ id: 'alice' }, { id: 'bob' }],
  threshold: 2,
  limits: [{ asset: 'ETH', maxValue: '80', windowSeconds: 3600, maxWindowValue: '100' }],
};

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'mpc-cli-status-'));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('spend-status flags', () => {
  it('needs a policy and treats the log as optional', () => {
    expect(parseSpendStatusArgs(parseArgs(['spend-status', '--policy', 'p.json']))).toEqual({
      policy: 'p.json',
    });
    expect(
      parseSpendStatusArgs(parseArgs(['spend-status', '--policy', 'p.json', '--file', 's.jsonl']))
    ).toEqual({ policy: 'p.json', file: 's.jsonl' });
    expect(
      parseSpendStatusArgs(parseArgs(['spend-status', '--policy', 'p.json', '--asset', 'ETH']))
    ).toEqual({ policy: 'p.json', asset: 'ETH' });
    expect(() => parseSpendStatusArgs(parseArgs(['spend-status']))).toThrow(/requires --policy/);
  });
});

describe('runSpendStatus', () => {
  it('shows the full cap with no log, then what is left after a spend', async () => {
    await withDir(async (dir) => {
      const policyFile = join(dir, 'policy.json');
      const log = join(dir, 'spends.jsonl');
      writeFileSync(policyFile, JSON.stringify(policy));
      const now = new Date('2026-12-03T08:20:00.000Z');

      const empty = await runSpendStatus({ policy: policyFile }, { now });
      expect(empty.history).toBe(0);
      expect(empty.windows[0].remaining).toBe('100');

      await runSpendRecord({ file: log, asset: 'ETH', value: '70', at: '2026-12-03T08:00:00.000Z' }, { now });
      const after = await runSpendStatus({ policy: policyFile, file: log }, { now });
      expect(after.history).toBe(1);
      expect(after.windows[0]).toMatchObject({ used: '70', remaining: '30', events: 1 });
      expect(formatWindowHeadroom(after.windows)).toBe(
        'ETH: 70 of 100 used in 3600s, 30 left, oldest spend leaves at 2026-12-03T09:00:00.000Z'
      );
    });
  });

  it('limits the rows to one asset', async () => {
    await withDir(async (dir) => {
      const two: Policy = {
        ...policy,
        limits: [
          ...policy.limits,
          { asset: 'USDC', maxValue: '500', windowSeconds: 86_400, maxWindowValue: '2000' },
        ],
      };
      const policyFile = join(dir, 'policy.json');
      writeFileSync(policyFile, JSON.stringify(two));
      const now = new Date('2026-12-03T08:20:00.000Z');
      const all = await runSpendStatus({ policy: policyFile }, { now });
      expect(all.windows.map((w) => w.asset)).toEqual(['ETH', 'USDC']);
      const one = await runSpendStatus({ policy: policyFile, asset: 'USDC' }, { now });
      expect(one.windows.map((w) => w.asset)).toEqual(['USDC']);
      const missing = await runSpendStatus({ policy: policyFile, asset: 'DAI' }, { now });
      expect(missing.windows).toEqual([]);
    });
  });

  it('says so when the policy has no rolling window', () => {
    expect(formatWindowHeadroom([])).toBe('no rolling spend windows in this policy');
  });

  it.skipIf(!existsSync(built))('prints one line per asset from the built CLI', async () => {
    await withDir(async (dir) => {
      const policyFile = join(dir, 'policy.json');
      writeFileSync(policyFile, JSON.stringify(policy));
      const res = spawnSync(process.execPath, [built, 'spend-status', '--policy', policyFile], {
        encoding: 'utf8',
      });
      expect(res.status).toBe(0);
      expect(res.stdout.trim()).toBe('ETH: 0 of 100 used in 3600s, 100 left');
      const json = spawnSync(process.execPath, [built, 'spend-status', '--policy', policyFile, '--json'], {
        encoding: 'utf8',
      });
      expect(JSON.parse(json.stdout).windows[0].remaining).toBe('100');
      const none = spawnSync(
        process.execPath,
        [built, 'spend-status', '--policy', policyFile, '--asset', 'DAI'],
        { encoding: 'utf8' }
      );
      expect(none.stdout.trim()).toBe('no rolling spend window for DAI');
    });
  });
});
