/**
 * How much of each rolling spend cap is left right now. This is a read-only
 * view over the same history `checkSpendWindow` uses, so the number printed
 * here is the largest request that would still pass the window check.
 */

import { parseDecimalInteger } from './amount.js';
import { matchingLimit } from './evaluate.js';
import { formatUtcTimestamp } from '../time/parse.js';
import type { Policy } from './types.js';
import type { SpendActivity } from './window.js';

export type WindowHeadroom = {
  /** Asset the history was counted for. */
  asset: string;
  /** Policy limit that applies: the asset itself, or "*". */
  limitAsset: string;
  windowSeconds: number;
  maxWindowValue: string;
  /** Sum of spends still inside the window, as a decimal integer string. */
  used: string;
  /** Largest further spend that still fits; "0" once the cap is reached. */
  remaining: string;
  /** Number of recorded spends inside the window. */
  events: number;
  /** Unix seconds when the oldest counted spend leaves the window. */
  nextFreeAt?: number;
};

function assetsToReport(policy: Policy, spend: SpendActivity): string[] {
  const seen = new Set<string>();
  for (const limit of policy.limits) {
    if (limit.asset !== '*') seen.add(limit.asset);
  }
  const hasCatchAll = policy.limits.some((l) => l.asset === '*');
  if (hasCatchAll) {
    for (const event of spend.history) seen.add(event.asset);
  }
  return [...seen].sort();
}

/**
 * One row per asset whose matching limit has a rolling window. Assets with
 * no window, or no matching limit, are left out. Rows are sorted by asset.
 */
export function windowHeadroom(policy: Policy, spend: SpendActivity): WindowHeadroom[] {
  const rows: WindowHeadroom[] = [];
  for (const asset of assetsToReport(policy, spend)) {
    const limit = matchingLimit(policy, asset);
    if (!limit || limit.windowSeconds === undefined || limit.maxWindowValue === undefined) continue;
    const max = parseDecimalInteger(limit.maxWindowValue, 'limit.maxWindowValue');
    let used = 0n;
    let events = 0;
    let oldest: number | undefined;
    for (const event of spend.history) {
      if (event.asset !== asset) continue;
      if (spend.now - event.at >= limit.windowSeconds) continue;
      used += parseDecimalInteger(event.value, 'spend.value');
      events += 1;
      if (oldest === undefined || event.at < oldest) oldest = event.at;
    }
    const row: WindowHeadroom = {
      asset,
      limitAsset: limit.asset,
      windowSeconds: limit.windowSeconds,
      maxWindowValue: limit.maxWindowValue,
      used: used.toString(),
      remaining: (used >= max ? 0n : max - used).toString(),
      events,
    };
    if (oldest !== undefined) row.nextFreeAt = oldest + limit.windowSeconds;
    rows.push(row);
  }
  return rows;
}

/** One line per row, or a short note when no limit has a rolling window. */
export function formatWindowHeadroom(rows: readonly WindowHeadroom[]): string {
  if (rows.length === 0) return 'no rolling spend windows in this policy';
  return rows
    .map((r) => {
      const base = `${r.asset}: ${r.used} of ${r.maxWindowValue} used in ${r.windowSeconds}s, ${r.remaining} left`;
      if (r.nextFreeAt === undefined) return base;
      return `${base}, oldest spend leaves at ${formatUtcTimestamp(new Date(r.nextFreeAt * 1000))}`;
    })
    .join('\n');
}
