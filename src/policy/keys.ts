/**
 * The policy decides whose key counts. Queue items and replace requests list
 * approver keys too, but whoever writes those files could list their own, so
 * every key is compared with the one the policy names for that signer.
 */

import type { Approver } from '../queue/types.js';
import type { Policy } from './types.js';

export type SignerKeyCode = 'unknown-signer' | 'signer-key-required' | 'signer-key-mismatch';

export type SignerKeyProblem = {
  code: SignerKeyCode;
  message: string;
};

/**
 * Compare one approver with the policy. Returns undefined when the policy lists
 * that signer with the same key. A signer without a key in the policy is a
 * problem too: nothing would tie the receipt to a known person.
 */
export function checkSignerKey(policy: Policy, approver: Approver): SignerKeyProblem | undefined {
  const signer = policy.signers.find((s) => s.id === approver.id);
  if (signer === undefined) {
    return { code: 'unknown-signer', message: `policy ${policy.id} does not list signer ${approver.id}` };
  }
  if (signer.publicKey === undefined) {
    return {
      code: 'signer-key-required',
      message: `policy ${policy.id} has no publicKey for ${approver.id}, so a receipt from ${approver.id} cannot be trusted`,
    };
  }
  if (signer.publicKey.toLowerCase() !== approver.publicKey.toLowerCase()) {
    return {
      code: 'signer-key-mismatch',
      message: `approver ${approver.id} does not use the key policy ${policy.id} lists for ${approver.id}`,
    };
  }
  return undefined;
}

/** The policy's signers that have a key, in the shape queue items use. */
export function policyApprovers(policy: Policy): Approver[] {
  return policy.signers.flatMap((s) => (s.publicKey === undefined ? [] : [{ id: s.id, publicKey: s.publicKey }]));
}
