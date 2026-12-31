import { spawn } from 'child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';
import {
  appendSpendEvent,
  encodeSpendEvent,
  evaluateSpendLimits,
  MAX_SPEND_EVENTS,
  readSpendLog,
  reserveSpend,
  spendActivityFromLog,
  type Policy,
} from '../src/policy';
import { reservePreSign } from '../src/presign';

const built = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist/src/cli.js');
const now = new Date('2026-12-31T08:20:00.000Z');

const policy: Policy = {
  id: 'vault-main',
  name: 'Main vault',
  signers: [{ id: 'alice' }, { id: 'bob' }],
  threshold: 2,
  limits: [{ asset: 'ETH', maxValue: '80', allowTo: ['bb22'], windowSeconds: 3600, maxWindowValue: '100' }],
};

async function withLog(fn: (log: string, dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'mpc-reserve-'));
  try {
    await fn(join(dir, 'spends.jsonl'), dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const total = async (log: string) => (await readSpendLog(log)).reduce((sum, r) => sum + BigInt(r.value), 0n);

describe('reserveSpend', () => {
  it('records an allowed spend with its time and leaves a refused one out', async () => {
    await withLog(async (log) => {
      const first = await reserveSpend(log, policy, { asset: 'ETH', value: '70', to: 'bb22' }, { now });
      expect(first.decision.allowed).toBe(true);
      expect(first.history).toBe(0);
      expect(first.record).toMatchObject({ asset: 'ETH', value: '70', at: now.toISOString() });

      const second = await reserveSpend(log, policy, { asset: 'ETH', value: '31', to: 'bb22' }, { now });
      expect(second.decision.reasons[0].code).toBe('window-exceeded');
      expect(second).not.toHaveProperty('record');
      const wrongPlace = await reserveSpend(log, policy, { asset: 'ETH', value: '1', to: 'cc33' }, { now });
      expect(wrongPlace.decision.reasons[0].code).toBe('destination-not-allowed');
      const nonsense = await reserveSpend(log, policy, { asset: 'ETH', value: '-5', to: 'bb22' }, { now });
      expect(nonsense.decision.reasons[0].code).toBe('invalid-request');
      expect(await readSpendLog(log)).toEqual([first.record]);
    });
  });

  it('lets only as many callers through as the window has room for', async () => {
    await withLog(async (log) => {
      const all = await Promise.all(
        Array.from({ length: 12 }, () => reserveSpend(log, policy, { asset: 'ETH', value: '30', to: 'bb22' }, { now }))
      );
      expect(all.filter((r) => r.decision.allowed)).toHaveLength(3);
      expect(await total(log)).toBe(90n);
    });
  });

  it('frees the room again once the spend has left the window', async () => {
    await withLog(async (log) => {
      await reserveSpend(log, policy, { asset: 'ETH', value: '80', to: 'bb22' }, { now });
      const at = (seconds: number) => ({ now: new Date(now.getTime() + seconds * 1000) });
      const request = { asset: 'ETH', value: '80', to: 'bb22' };
      expect((await reserveSpend(log, policy, request, at(3599))).decision.allowed).toBe(false);
      expect((await reserveSpend(log, policy, request, at(3600))).decision.allowed).toBe(true);
    });
  });

  it('refuses a damaged log instead of counting what is left of it', async () => {
    await withLog(async (log) => {
      await reserveSpend(log, policy, { asset: 'ETH', value: '40', to: 'bb22' }, { now });
      const torn = readFileSync(log, 'utf8').slice(0, 60);
      writeFileSync(log, torn);
      await expect(reserveSpend(log, policy, { asset: 'ETH', value: '40', to: 'bb22' }, { now })).rejects.toThrow();
      expect(readFileSync(log, 'utf8')).toBe(torn);
      expect(existsSync(`${log}.lock`)).toBe(false);
    });
  });

  it('waits its turn behind spend-record', async () => {
    await withLog(async (log) => {
      const [, reserved] = await Promise.all([
        appendSpendEvent(log, { asset: 'ETH', value: '60', at: now.toISOString() }),
        reserveSpend(log, policy, { asset: 'ETH', value: '60', to: 'bb22' }, { now }),
      ]);
      // Either order is fine; what matters is that both lines are whole.
      expect(await readSpendLog(log)).toHaveLength(reserved.decision.allowed ? 2 : 1);
    });
  });

  it.skipIf(!existsSync(built))('holds across separate processes', async () => {
    await withLog(async (log, dir) => {
      const policyFile = join(dir, 'policy.json');
      writeFileSync(policyFile, JSON.stringify(policy));
      const flags = ['--policy', policyFile, '--file', log, '--asset', 'ETH', '--value', '40', '--to', 'bb22', '--json'];
      const codes = await Promise.all(
        Array.from(
          { length: 6 },
          () =>
            new Promise<number | null>((resolve, reject) => {
              const child = spawn(process.execPath, [built, 'spend-reserve', ...flags], { stdio: 'ignore' });
              child.on('error', reject);
              child.on('close', resolve);
            })
        )
      );
      expect(codes.sort()).toEqual([0, 0, 1, 1, 1, 1]);
      expect(await total(log)).toBe(80n);
    });
  });
});

describe('spendActivityFromLog on a long log', () => {
  it('drops spends no window can count, so the log can keep growing', async () => {
    await withLog(async (log) => {
      const old = encodeSpendEvent({ asset: 'ETH', value: '1', at: '2026-10-01T00:00:00.000Z' });
      const recent = encodeSpendEvent({ asset: 'ETH', value: '95', at: '2026-12-31T08:00:00.000Z' });
      writeFileSync(log, `${old}\n`.repeat(MAX_SPEND_EVENTS) + `${recent}\n`);
      const spend = spendActivityFromLog(await readSpendLog(log), now);
      expect(spend.history).toHaveLength(1);
      const check = (value: string) => evaluateSpendLimits(policy, { asset: 'ETH', value, to: 'bb22' }, spend);
      expect(check('5').allowed).toBe(true);
      expect(check('6').reasons[0].code).toBe('window-exceeded');
    });
  });

  it('keeps a spend for the whole of the longest window', () => {
    const month = 30 * 24 * 3600 * 1000;
    const record = (ago: number) =>
      JSON.parse(encodeSpendEvent({ asset: 'ETH', value: '1', at: new Date(now.getTime() - ago).toISOString() }));
    expect(spendActivityFromLog([record(month - 1000), record(month), record(-60_000)], now).history).toHaveLength(2);
  });
});

describe('reservePreSign', () => {
  const tx = { from: 'aa11', to: 'bb22', value: '60', data: '' };

  it('records the transfer only when every stage passes', async () => {
    await withLog(async (log) => {
      const missing = await reservePreSign(log, { tx, policy, asset: 'ETH', approvals: ['alice'], now });
      expect(missing.reasons[0].code).toBe('insufficient-approvals');
      expect(await readSpendLog(log)).toEqual([]);

      const both = { tx, policy, asset: 'ETH', approvals: ['alice', 'bob'], now };
      const [a, b] = await Promise.all([reservePreSign(log, both), reservePreSign(log, both)]);
      expect([a.ok, b.ok].sort()).toEqual([false, true]);
      const refused = a.ok ? b : a;
      expect(refused.reasons[0].code).toBe('window-exceeded');
      expect((a.ok ? a : b).record).toMatchObject({ value: '60', at: now.toISOString() });
      expect(await total(log)).toBe(60n);
    });
  });

  it('reports a malformed transfer the way runPreSign does', async () => {
    await withLog(async (log) => {
      const bad = { policy, asset: 'ETH', approvals: [], now } as unknown as Parameters<typeof reservePreSign>[1];
      expect((await reservePreSign(log, bad)).reasons[0].code).toBe('invalid-transaction');
      expect(existsSync(log)).toBe(false);
    });
  });
});
