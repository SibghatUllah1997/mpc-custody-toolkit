import { describe, expect, it } from 'vitest';
import { windowHeadroom, type Policy, type SpendActivity } from '../src/policy';

const policy: Policy = {
  id: 'vault-main',
  name: 'Main vault',
  signers: [{ id: 'alice' }, { id: 'bob' }],
  threshold: 2,
  limits: [
    { asset: 'ETH', maxValue: '80', windowSeconds: 3600, maxWindowValue: '100' },
    { asset: 'USDC', maxValue: '500' },
  ],
};

const NOW = 1_800_000_000;

describe('windowHeadroom', () => {
  it('reports the full cap when nothing has been spent', () => {
    const spend: SpendActivity = { now: NOW, history: [] };
    expect(windowHeadroom(policy, spend)).toEqual([
      {
        asset: 'ETH',
        limitAsset: 'ETH',
        windowSeconds: 3600,
        maxWindowValue: '100',
        used: '0',
        remaining: '100',
        events: 0,
      },
    ]);
  });

  it('sums spends inside the window and says when the oldest one leaves', () => {
    const spend: SpendActivity = {
      now: NOW,
      history: [
        { asset: 'ETH', value: '30', at: NOW - 600 },
        { asset: 'ETH', value: '25', at: NOW - 3000 },
        { asset: 'USDC', value: '999', at: NOW - 10 },
      ],
    };
    const [row] = windowHeadroom(policy, spend);
    expect(row.used).toBe('55');
    expect(row.remaining).toBe('45');
    expect(row.events).toBe(2);
    expect(row.nextFreeAt).toBe(NOW - 3000 + 3600);
  });

  it('drops a spend exactly one window old', () => {
    const spend: SpendActivity = {
      now: NOW,
      history: [{ asset: 'ETH', value: '90', at: NOW - 3600 }],
    };
    const [row] = windowHeadroom(policy, spend);
    expect(row.used).toBe('0');
    expect(row.events).toBe(0);
    expect(row.nextFreeAt).toBeUndefined();
  });

  it('never goes below zero when the cap is already exceeded', () => {
    const spend: SpendActivity = {
      now: NOW,
      history: [
        { asset: 'ETH', value: '70', at: NOW - 100 },
        { asset: 'ETH', value: '70', at: NOW - 50 },
      ],
    };
    const [row] = windowHeadroom(policy, spend);
    expect(row.used).toBe('140');
    expect(row.remaining).toBe('0');
  });

  it('counts spends dated in the future as recent', () => {
    const spend: SpendActivity = {
      now: NOW,
      history: [{ asset: 'ETH', value: '10', at: NOW + 500 }],
    };
    const [row] = windowHeadroom(policy, spend);
    expect(row.used).toBe('10');
    expect(row.nextFreeAt).toBe(NOW + 500 + 3600);
  });

  it('applies a catch-all window to each asset seen in the history', () => {
    const wild: Policy = {
      ...policy,
      limits: [
        { asset: 'ETH', maxValue: '80' },
        { asset: '*', maxValue: '10', windowSeconds: 60, maxWindowValue: '20' },
      ],
    };
    const spend: SpendActivity = {
      now: NOW,
      history: [
        { asset: 'DAI', value: '5', at: NOW - 10 },
        { asset: 'ETH', value: '5', at: NOW - 10 },
        { asset: 'WBTC', value: '7', at: NOW - 20 },
      ],
    };
    const rows = windowHeadroom(wild, spend);
    expect(rows.map((r) => [r.asset, r.limitAsset, r.remaining])).toEqual([
      ['DAI', '*', '15'],
      ['WBTC', '*', '13'],
    ]);
  });

  it('returns nothing when no limit has a window', () => {
    const plain: Policy = { ...policy, limits: [{ asset: 'ETH', maxValue: '80' }] };
    expect(windowHeadroom(plain, { now: NOW, history: [] })).toEqual([]);
  });
});
