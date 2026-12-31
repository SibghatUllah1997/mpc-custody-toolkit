# Pending-approval queue

A local queue holds unsigned requests until **k distinct approvers** each attach a signed receipt. Pre-sign does not evaluate policy until that threshold is met.

## Receipts

Each receipt is an ECDSA signature over a domain-separated hash of the whole item and the signing time: request id, transaction digest, threshold, approver ids and keys, `createdAt`, `expiresAt`, and the delay. The signer’s compressed public key must match the key listed on the item. Duplicate signers, unknown ids, and signatures from the wrong key are refused.

The checksum in the file only catches copy damage, since anyone who can edit the file can recompute it. The signatures are what protect the terms: lowering the threshold, dropping the delay, moving the deadline, or changing an approver after someone has signed makes that receipt fail, and the file no longer loads.

The delay is counted from the signed time of the k-th receipt. That time is worked out from the receipts and never stored, so it cannot be moved by editing the file. An approver could sign with a wrong clock, but moving the start back takes k of them.

Version 1 files signed only the request id and digest. They still load, without their receipts, so the approvers sign again.

## CLI

```bash
mpc-toolkit queue-create --file queue.json --threshold 2 --approvers alice:<pubkey>,bob:<pubkey> --tx '<json>' --ttl 1h --delay 15m
mpc-toolkit queue-receipt --file queue.json --signer alice --key-file alice.key
mpc-toolkit queue-status --file queue.json --json
```

`queue-create` appends to an existing file (or creates it). Optional `--ttl 30s|15m|2h|7d` (max 30 days) or `--expires <utc>` stamps `expiresAt` on the item; pass only one of them. Optional `--delay 30s|15m|2h|7d` (max 30 days) is how long the item must sit after k receipts before it is ready. `queue-receipt` writes the updated item back; the key comes from `--key-file` only. `queue-status` reports `ready`, `receiptCount`, `needed`, and `delayPending`.

Approvers can sign at the same time: each command holds `<file>.lock` while it reads and writes the queue, and the file is replaced in one step. What happens when a lock is left behind is in [POLICY.md](POLICY.md).

Once `expiresAt` has passed, receipts no longer count: status is not ready, new receipts are refused, and `queue-status` / `queue-receipt` drop stored receipts from the file. Items without `expiresAt` never expire on their own. Items without `--delay` become ready as soon as k receipts verify.

Pass a sealed item as `queueItem` to `PreSign.runPreSign`. Receipt signer ids become the approvals; a queue that is not ready (missing receipts, expired, or still in its delay) stops the pipeline at the approval stage. So does a receipt whose key is not the `publicKey` the policy lists for that signer: the item names its own approvers, so on its own it only shows that some keys signed. See [POLICY.md](POLICY.md).

Library entry: `import { Queue } from 'mpc-custody-toolkit'`.
