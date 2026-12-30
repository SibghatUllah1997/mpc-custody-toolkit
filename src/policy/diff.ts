/**
 * Compare two policies and list what an approver is actually agreeing to.
 * The result is plain data, sorted so the same pair always prints the same way.
 */

import type { Policy, SignerRateLimit, SpendLimit } from './types.js';

export type PolicyChange =
  | { kind: 'name'; from: string; to: string }
  | { kind: 'threshold'; from: number; to: number }
  | { kind: 'signer-added'; signerId: string; publicKey?: string }
  | { kind: 'signer-removed'; signerId: string }
  | { kind: 'signer-label'; signerId: string; from?: string; to?: string }
  | { kind: 'signer-key'; signerId: string; from?: string; to?: string }
  | { kind: 'limit-added'; asset: string }
  | { kind: 'limit-removed'; asset: string }
  | { kind: 'limit-changed'; asset: string; field: LimitField; from?: string; to?: string }
  | { kind: 'signer-limits'; field: SignerLimitField; from?: number; to?: number };

export type LimitField = 'maxValue' | 'allowTo' | 'denyTo' | 'windowSeconds' | 'maxWindowValue';
export type SignerLimitField = 'cooldownSeconds' | 'maxApprovals' | 'windowSeconds';

export type PolicyDiff = {
  /** True when the two policies have no differences at all. */
  same: boolean;
  /** True when the policy ids differ; a replace should normally keep the id. */
  idChanged: boolean;
  fromId: string;
  toId: string;
  changes: PolicyChange[];
};

const LIMIT_FIELDS: LimitField[] = ['maxValue', 'allowTo', 'denyTo', 'windowSeconds', 'maxWindowValue'];
const SIGNER_LIMIT_FIELDS: SignerLimitField[] = ['cooldownSeconds', 'maxApprovals', 'windowSeconds'];

function byId<T extends { id: string }>(items: readonly T[]): Map<string, T> {
  return new Map(items.map((item) => [item.id, item]));
}

function limitFieldText(limit: SpendLimit | undefined, field: LimitField): string | undefined {
  if (limit === undefined) return undefined;
  const value = limit[field];
  if (value === undefined) return undefined;
  if (Array.isArray(value)) return [...value].sort().join(',');
  return String(value);
}

/** List every change from `current` to `next`. Inputs are not modified. */
export function diffPolicies(current: Policy, next: Policy): PolicyDiff {
  const changes: PolicyChange[] = [];

  if (current.name !== next.name) changes.push({ kind: 'name', from: current.name, to: next.name });
  if (current.threshold !== next.threshold) {
    changes.push({ kind: 'threshold', from: current.threshold, to: next.threshold });
  }

  const before = byId(current.signers);
  const after = byId(next.signers);
  for (const id of [...after.keys()].filter((key) => !before.has(key)).sort()) {
    const added: PolicyChange = { kind: 'signer-added', signerId: id };
    const publicKey = after.get(id)?.publicKey;
    if (publicKey !== undefined) added.publicKey = publicKey.toLowerCase();
    changes.push(added);
  }
  for (const id of [...before.keys()].filter((key) => !after.has(key)).sort()) {
    changes.push({ kind: 'signer-removed', signerId: id });
  }
  for (const id of [...after.keys()].filter((key) => before.has(key)).sort()) {
    const from = before.get(id)?.label;
    const to = after.get(id)?.label;
    if (from !== to) changes.push({ kind: 'signer-label', signerId: id, from, to });
    const oldKey = before.get(id)?.publicKey?.toLowerCase();
    const newKey = after.get(id)?.publicKey?.toLowerCase();
    if (oldKey !== newKey) changes.push({ kind: 'signer-key', signerId: id, from: oldKey, to: newKey });
  }

  const limitsBefore = new Map(current.limits.map((limit) => [limit.asset, limit]));
  const limitsAfter = new Map(next.limits.map((limit) => [limit.asset, limit]));
  for (const asset of [...limitsAfter.keys()].filter((key) => !limitsBefore.has(key)).sort()) {
    changes.push({ kind: 'limit-added', asset });
  }
  for (const asset of [...limitsBefore.keys()].filter((key) => !limitsAfter.has(key)).sort()) {
    changes.push({ kind: 'limit-removed', asset });
  }
  for (const asset of [...limitsAfter.keys()].filter((key) => limitsBefore.has(key)).sort()) {
    const oldLimit = limitsBefore.get(asset);
    const newLimit = limitsAfter.get(asset);
    for (const field of LIMIT_FIELDS) {
      const from = limitFieldText(oldLimit, field);
      const to = limitFieldText(newLimit, field);
      if (from !== to) changes.push({ kind: 'limit-changed', asset, field, from, to });
    }
  }

  const oldRate: SignerRateLimit = current.signerLimits ?? {};
  const newRate: SignerRateLimit = next.signerLimits ?? {};
  for (const field of SIGNER_LIMIT_FIELDS) {
    if (oldRate[field] !== newRate[field]) {
      changes.push({ kind: 'signer-limits', field, from: oldRate[field], to: newRate[field] });
    }
  }

  const idChanged = current.id !== next.id;
  return {
    same: !idChanged && changes.length === 0,
    idChanged,
    fromId: current.id,
    toId: next.id,
    changes,
  };
}

function shown(value: string | number | undefined): string {
  return value === undefined ? 'unset' : String(value);
}

/** One readable line per change, in the order `diffPolicies` returns them. */
export function describePolicyChange(change: PolicyChange): string {
  switch (change.kind) {
    case 'name':
      return `name: "${change.from}" -> "${change.to}"`;
    case 'threshold':
      return `threshold: ${change.from} -> ${change.to}`;
    case 'signer-added':
      return change.publicKey === undefined
        ? `signer added: ${change.signerId}`
        : `signer added: ${change.signerId} (key ${change.publicKey})`;
    case 'signer-removed':
      return `signer removed: ${change.signerId}`;
    case 'signer-label':
      return `signer ${change.signerId} label: ${shown(change.from)} -> ${shown(change.to)}`;
    case 'signer-key':
      return `signer ${change.signerId} public key: ${shown(change.from)} -> ${shown(change.to)}`;
    case 'limit-added':
      return `limit added for ${change.asset}`;
    case 'limit-removed':
      return `limit removed for ${change.asset}`;
    case 'limit-changed':
      return `limit ${change.asset} ${change.field}: ${shown(change.from)} -> ${shown(change.to)}`;
    case 'signer-limits':
      return `signer limits ${change.field}: ${shown(change.from)} -> ${shown(change.to)}`;
  }
}

/** Render a whole diff as text; an identical pair says so in one line. */
export function formatPolicyDiff(diff: PolicyDiff): string {
  const lines: string[] = [];
  if (diff.idChanged) lines.push(`id: ${diff.fromId} -> ${diff.toId}`);
  for (const change of diff.changes) lines.push(describePolicyChange(change));
  if (lines.length === 0) return 'no differences';
  return lines.join('\n');
}
