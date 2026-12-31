# Policy Engine (v0)

A custody policy names who may approve a sign request, how many of them must agree, the largest amount allowed per asset, and optionally which destinations that asset may be sent to. The store is in-process only; it is not a durable control plane.

## Policy shape

- `id` / signer `id`: lowercase letter, then letters, digits, or hyphens
- Optional signer `publicKey`: compressed secp256k1 key as 66 hex characters. Signed receipts only count for signers that have one. The same key cannot be listed for two signers.
- `threshold`: integer from 1 through the signer count
- `limits`: unique asset codes (`ETH`, `BTC`, or `*` as a catch-all) with a canonical decimal `maxValue`
- Optional `allowTo` / `denyTo` on a limit: lists of 1..32 byte hex addresses (0x optional, stored lowercase). At most 64 each. The same address cannot appear on both lists. An empty `allowTo` denies every destination.
- Optional `signerLimits`: `cooldownSeconds` (minimum gap between two approvals by the same signer) and/or `maxApprovals` + `windowSeconds` (at most that many approvals per signer in a sliding window). Whole seconds, up to 30 days.
- Optional `windowSeconds` + `maxWindowValue` on a limit: a sliding cap on the sum of this asset's recent spends plus the request. Both fields must be set. Whole seconds, up to 30 days.

## Evaluation

A request is allowed only when:

1. Every approval is a listed signer and appears once
2. The number of approvals is at least `threshold`
3. If the policy sets `signerLimits`, no approving signer is in cooldown or over its window count
4. Some limit covers the asset (exact ticker, else `*`)
5. The requested value is not greater than that limit
6. If the matched limit has destination lists, `to` is present and canonical, is not on `denyTo`, and is on `allowTo` when that list is set
7. If the matched limit has a rolling window, the sum of this asset's recent spends plus the request is not greater than `maxWindowValue`

Otherwise the decision lists a reason code (`unknown-signer`, `insufficient-approvals`, `limit-exceeded`, `destination-denied`, `destination-not-allowed`, `window-exceeded`, and so on). Missing limits fail closed. Pre-sign copies the transfer `to` into the policy request.

### Signer cooldown and rate limit

Evaluation stays pure: the caller passes recent approvals as `activity = { now, history: [{ signer, at }] }` (Unix seconds), as the third argument to `evaluatePolicy` or as `activity` on the pre-sign input. A policy with `signerLimits` and no activity is denied with `activity-required`, so a forgotten history never turns the limit off. Denials are `signer-cooldown` (with the seconds left) or `signer-rate-limited`. Events dated in the future count as recent, so clock skew only makes the check stricter.

`MemoryApprovalLedger` is a small in-memory helper: `record(approvals, now)` after a request is allowed, `activity(now)` to build the input, and `prune(before)` to drop old events.

### Rolling spend window

A limit may set `windowSeconds` and `maxWindowValue` together. Evaluation stays pure: the caller passes recent spends as `spend = { now, history: [{ asset, value, at }] }` (Unix seconds), as the fourth argument to `evaluatePolicy`, the third to `evaluateSpendLimits`, or as `spend` on the pre-sign input. Only history for the requested asset counts. A windowed limit with no history is denied with `spend-history-required`. Events dated in the future count as recent.

`spend-reserve --policy <file> --file <spends.jsonl> --asset <ticker> --value <n> [--to <hex>]` checks a transfer against the log and records it in the same step, under a lock on the file. Use it before signing: with a separate check and record, two transfers started together can both see the same free room. A refused spend exits 1 and is not recorded. A reserved one counts from that moment, even if the transfer is never signed; it leaves the window with time. In code this is `Policy.reserveSpend`, or `PreSign.reservePreSign` for the whole pre-sign pipeline.

`spend-check` answers without recording, and `spend-record` appends a line (`type: spend-event`) without checking, for a transfer that was sent some other way. `spend-check` without `--file` refuses a windowed limit, because nothing says what was already spent. `MemorySpendLedger` is the in-memory version. Spends older than 30 days, the longest window, are skipped when the log is read. Deleting a line lets that amount leave the window early; the log is a local record, not a MAC against a hostile operator.

`spend-status --policy <file> [--file <spends.jsonl>] [--asset <ticker>]` shows, for each asset whose limit has a rolling window, how much is used, how much is left, and when the oldest counted spend leaves the window. The left-over amount is the largest request that would still pass `spend-check`. A catch-all `*` window is reported once per asset found in the log. `--json` gives the same rows as data.

### Signed receipts

String approval ids are enough for a demo. For a local pending queue, each listed signer attaches an ECDSA receipt over the whole item (`Queue.issueReceipt`). Pre-sign accepts `queueItem` and will not run policy until `threshold` distinct receipts verify. It then compares the key behind each receipt with the signer's `publicKey` in the policy, because the queue file names its own approvers and whoever writes it could name themselves. A different key stops with `signer-key-mismatch`, a signer without a key with `signer-key-required`, and a signer the policy does not list with `unknown-signer`. See [QUEUE.md](QUEUE.md).

## Audit log

Policy decisions and pre-sign outcomes can be appended as JSONL (`type: audit-event`) with a SHA-256 checksum and a `prev` hash of the previous line. `Audit.appendAuditEvent` / `recordPolicyDecision` / `recordPreSign` only open the file for append. `mpc-toolkit audit-append` and `audit-read` wrap the same store. A torn or hand-edited line fails the chain check and is not extended.

The spend, audit and spent-request logs are each read and extended while holding `<file>.lock`, so commands running at the same time take turns. A command that cannot get the lock in 5 seconds stops with `locked` and names the process that holds it. If that process crashed, look at the last line of the log and delete the `.lock` file by hand; the toolkit never does that for you. The lock is for processes on machines that share the folder. It does not protect two copies of the log.

## Store JSON (v2)

```json
{
  "version": 2,
  "type": "policy-store",
  "policies": [],
  "digest": { "algo": "sha256", "hex": "<64-hex>" }
}
```

`encodeStore` / `decodeStore` round-trip the map. `digest` is SHA-256 over the canonical (sorted-key) JSON of `policies`, so a hand-edited limit or threshold fails to load. Duplicate ids and invalid nested policies are rejected on load.

Version 1 snapshots (no `digest`) still load and are upgraded in memory; the next `encodeStore` writes v2. See [SCHEMAS.md](SCHEMAS.md).

## Signed policy snapshot

`policy-export` signs one policy with a dedicated key and writes a `policy-snapshot` file. The digest is SHA-256 over a domain-separated canonical body; the signature is compact low-S ECDSA. `policy-verify --snapshot --pubkey` checks that file against the trusted public key. Optional `--ttl` / `--expires` stamps `expiresAt`; once that instant has passed the snapshot is refused.

Carry the snapshot to the offline machine and pass it to `airgap-sign --policy-snapshot --policy-pubkey`. The signer sees the policy id, the signature is checked, and a transaction request is also checked against the snapshot's spend cap and destination lists (`evaluateSpendLimits`). For a limit with a rolling window, add `--ledger spends.jsonl`: the transfer is checked against that log and recorded in it. Approvals are not replayed on the offline side.

`airgap-request --policy-snapshot` (or `--policy-digest`) binds the request to that snapshot's digest. `airgap-sign` then refuses a different, even validly signed, snapshot.

## Replacing a policy file

A leftover policy file can be overwritten by anyone who can write the disk. `policy-replace` will not do that until a k-of-n receipt set has been collected for that exact edit.

`policy-replace-request` writes a `policy-replace` file bound to the SHA-256 of both the current and the proposed policy. Approvers add compact ECDSA receipts with `policy-replace-receipt` (under a separate domain from the approval queue, so a transfer receipt cannot be reused). `policy-replace --current --next --request` overwrites the current file only when the threshold is met and both files still match those digests. An optional `--ttl` / `--expires` refuses leftover requests after the deadline.

The approvers come from the current policy: every signer with a `publicKey`, or the subset given as `--approvers id:pubkey,...`. An approver the current policy does not list, a key that differs from the policy, or a threshold below the policy's own is refused when the request is made and again when it is applied. Each receipt signs the threshold, the deadline, and its own signing time along with both digests.

This guards the replace step, not the disk. Someone who can overwrite the policy file itself does not need `policy-replace`, so keep the policy where the signing host only reads it, or use a signed snapshot (above). A policy whose signers have no keys yet cannot approve its own replacement: add the keys by hand once, after checking each one with its owner.

Before anyone signs, `policy-diff --current --next` prints what the edit would change: the threshold, signers added or removed, signer public keys, per-asset limits and allowlists, and signer rate limits. It reads the same two files and writes nothing; `--json` gives the structured list. `policy-replace-request` includes the same list as `changes` in its output, and warns when the policy id differs. Allowlists and denylists are compared as sets, so reordering an address list is not a change.

Default `--threshold` is the current policy's threshold; it can be raised, not lowered. Receipts are stored on the request file itself. Collecting a receipt and applying an edit each hold a lock on the file they change, so when two edits of one policy have both been approved, only the first is applied and the second has to be requested again.
