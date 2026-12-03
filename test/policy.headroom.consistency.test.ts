import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  checkSpendWindow,
  windowHeadroom,
  type Policy,
  type SpendActivity,
  type SpendEvent,
} from '../src/policy';

const NOW = 1_800_000_000;
const WINDOW = 3600;
const MAX = 1000n;

const policy: Policy = {
  id: 'vault-main',
  name: 'Main vault',
  signers: [{ id: 'alice' }, { id: 'bob' }],
  threshold: 2,
  limits: [{ asset: 'ETH', maxValue: '1000', windowSeconds: WINDOW, maxWindowValue: MAX.toString() }],
};

const eventArb: fc.Arbitrary<SpendEvent> = fc.record({
  asset: fc.constantFrom('ETH', 'USDC'),
  value: fc.bigInt({ min: 0n, max: 400n }).map((v) => v.toString()),
  at: fc.integer({ min: NOW - 2 * WINDOW, max: NOW + 120 }),
});

function fits(history: SpendEvent[], value: bigint): boolean {
  const spend: SpendActivity = { now: NOW, history };
  const denial = checkSpendWindow(policy.limits[0], { asset: 'ETH', value: value.toString() }, spend);
  return denial === undefined;
}

describe('windowHeadroom agrees with checkSpendWindow', () => {
  it('the remaining amount passes (unless already over the cap) and one more unit is refused', () => {
    fc.assert(
      fc.property(fc.array(eventArb, { maxLength: 12 }), (history) => {
        const [row] = windowHeadroom(policy, { now: NOW, history });
        const remaining = BigInt(row.remaining);
        if (BigInt(row.used) <= MAX) expect(fits(history, remaining)).toBe(true);
        expect(fits(history, remaining + 1n)).toBe(false);
      }),
      { numRuns: 200 }
    );
  });

  it('used plus remaining equals the cap until the cap is exceeded', () => {
    fc.assert(
      fc.property(fc.array(eventArb, { maxLength: 12 }), (history) => {
        const [row] = windowHeadroom(policy, { now: NOW, history });
        const used = BigInt(row.used);
        const remaining = BigInt(row.remaining);
        if (used <= MAX) expect(used + remaining).toBe(MAX);
        else expect(remaining).toBe(0n);
      }),
      { numRuns: 200 }
    );
  });

  it('only counts spends of the same asset', () => {
    fc.assert(
      fc.property(fc.array(eventArb, { maxLength: 12 }), (history) => {
        const [row] = windowHeadroom(policy, { now: NOW, history });
        const expected = history
          .filter((e) => e.asset === 'ETH' && NOW - e.at < WINDOW)
          .reduce((sum, e) => sum + BigInt(e.value), 0n);
        expect(row.used).toBe(expected.toString());
      }),
      { numRuns: 200 }
    );
  });
});
