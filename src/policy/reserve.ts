/**
 * Check a transfer against a policy and record it in the spend log as one
 * step, so the window it was allowed under is already used up when the next
 * caller looks.
 */

import { evaluateSpendLimits, type SpendRequest } from './evaluate.js';
import { recordSpendIf, type RecordSpendOptions, type SpendLogRecord } from './spendlog.js';
import type { Policy, PolicyDecision } from './types.js';

export type SpendReservation = {
  decision: PolicyDecision;
  /** Spends in the log before this one. */
  history: number;
  /** The line that was written. Missing when the policy refused. */
  record?: SpendLogRecord;
};

/**
 * Reserve `request` in the log at `path`. The amount counts from now on, even
 * if the transfer is never signed or sent; it leaves the window with time.
 * Only spend caps and destination lists are checked, as in
 * `evaluateSpendLimits`. For approvals as well, see `PreSign.reservePreSign`.
 */
export async function reserveSpend(
  path: string,
  policy: Policy,
  request: SpendRequest,
  opts?: RecordSpendOptions
): Promise<SpendReservation> {
  const { result, history, record } = await recordSpendIf(
    path,
    { asset: request.asset, value: request.value },
    (activity) => {
      const decision = evaluateSpendLimits(policy, request, activity);
      return { allowed: decision.allowed, result: decision };
    },
    opts
  );
  const out: SpendReservation = { decision: result, history };
  if (record !== undefined) out.record = record;
  return out;
}
