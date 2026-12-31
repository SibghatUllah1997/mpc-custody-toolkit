import { recordSpendIf, type SpendLogRecord } from '../policy/spendlog.js';
import type { FileLockOptions } from '../utils/logfile.js';
import { runPreSign } from './pipeline.js';
import type { PreSignInput, PreSignResult } from './types.js';

export type ReservedPreSign = PreSignResult & {
  /** The spend-log line for this transfer. Missing when pre-sign refused. */
  record?: SpendLogRecord;
};

/**
 * `runPreSign` against the spend log at `path`, recording the transfer in the
 * same step when every stage passes. Two transfers cannot both be let through
 * on the same free room in a window.
 */
export async function reservePreSign(
  path: string,
  input: Omit<PreSignInput, 'spend'>,
  opts?: FileLockOptions
): Promise<ReservedPreSign> {
  const { result, record } = await recordSpendIf(
    path,
    { asset: input.asset, value: input.tx?.value },
    (spend, now) => {
      const checked = runPreSign({ ...input, now, spend });
      return { allowed: checked.ok, result: checked };
    },
    { ...opts, now: input.now }
  );
  return record === undefined ? result : { ...result, record };
}
