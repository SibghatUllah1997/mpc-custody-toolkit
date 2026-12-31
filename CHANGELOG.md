## 2026-12-31

- `queue-create`, `queue-receipt`, `policy-replace-receipt` and `policy-replace` change their file under the same kind of lock as the logs. Before, two approvers signing at the same moment could lose one of the receipts, and two approved edits of one policy could both be applied, the second silently undoing the first. The second edit is now refused because the policy it was approved against is gone.
- These files are replaced in one step (written next to the old one, then renamed), so a crash in the middle no longer leaves half a policy or queue. Permissions and symlinks are kept.
- `spend-reserve` checks a transfer against the rolling window and records it in one step. `Policy.reserveSpend` and `PreSign.reservePreSign` do the same from code. Before, a separate `spend-check` and `spend-record` let two transfers started together both use the last free room.
- `airgap-sign --ledger <spends.jsonl>` checks the snapshot's rolling window and records what it signs. Before, an offline signer refused every transfer under a windowed policy because it had no way to see earlier spends. The prompt shows how much of the window is used.
- `airgap-sign` checks for an existing output file before it asks or records anything, and checks the deadline again after the yes.
- `spend-check` without `--file` now refuses a windowed limit with `spend-history-required`. It used to act as if nothing had been spent.
- Spends older than 30 days are skipped when the log is read, so a log past 10,000 lines no longer gets every request refused.
- The audit log and the spent-request log are read and extended under a lock file. Before, two `audit-append` runs at the same moment could write the same `seq`, and the log then failed its own chain check for good; two `airgap-sign --spent-log` runs could both sign one request. A lock that is still there after 5 seconds stops the command with `locked` and the process that holds it. It is never removed for you.
- Log lines are flushed to disk before a command reports success. A log whose last line lost its newline is continued on a new line.

## 2026-12-30

- Approver receipts now sign the whole queue item: threshold, approver keys, deadline, delay, and the signing time, not just the request id and digest. Before, anyone who could edit `queue.json` could turn a 2-of-3 item with one receipt into a ready 1-of-3 item, or drop its delay or deadline, because the file checksum can be recomputed. Such an edit now makes the receipts fail and the file refuse to load.
- The ready-delay is counted from the signed time of the k-th receipt. `readyAt` is no longer stored on the item, so it cannot be backdated; `queue-status` still prints it.
- `approval-item` files move to version 2. Version 1 files load without their receipts, so approvers have to sign again. `Queue.receiptDigest` takes the item's terms and the signing time.
- Policy signers can list a `publicKey`, and signed receipts only count when they come from that key. Before, a queue item named its own approver keys, so an item listing the attacker's keys under the names `alice` and `bob` passed pre-sign. `runPreSign` now stops with `signer-key-mismatch`, `signer-key-required` or `unknown-signer`. **Policies used with `queueItem` need signer keys.**
- `policy-replace` takes its approvers and lowest threshold from the current policy, checked when the request is made and again when it is applied. `--approvers` is now optional and can only pick a subset. Replace receipts also sign the threshold, the deadline and the signing time; `policy-replace` files move to version 2 and version 1 files load without their receipts.
- One public key can no longer be listed under two names in a policy, a queue item or a replace request. `policy-diff` shows changed signer keys.

## 2026-12-29

- Say clearly that the FROST crate is for learning only. The Zcash Foundation crates it uses are now in minimal maintenance and their authors advise planning a move to post-quantum schemes; `README.md`, `docs/FROST.md` and `THREAT_MODEL.md` explain what that means for this code.

## 2026-12-16

- New Rust crate `frost/` with the `frost-custody` CLI for FROST threshold signing over secp256k1, built on the Zcash Foundation `frost-secp256k1-tr` crate. `dkg` runs a dealerless t-of-n key generation (default 2-of-3) and `dealer` the simpler trusted-dealer path; both write the group key and its `bc1p` / `tb1p` address.
- `sign` runs round 1 (nonce commitments) and round 2 (signature shares) for the chosen share files, aggregates, and verifies the 64-byte BIP-340 signature against the group key. Each signer first checks the request against its policy (`max_amount_sats`, `allowed_destinations`, `required_approvers`, `known_approvers`) and refuses a package whose message is not the request digest. `verify` checks a signature file, optionally against its request.
- Shares are written encrypted (Argon2id + XChaCha20-Poly1305, header bound as associated data, mode 0600, never overwritten), and `refresh` gives every holder a new share for the same group key so old shares stop combining with new ones.
- Tests cover every 2-of-3 subset, 1-of-3 refusal, tampered signature shares and share files, wrong messages, refresh, and policy rejection. CI has a new job for fmt, clippy, tests and a 2-of-3 sign/verify run.
- `docs/FROST.md` explains the flow, the threat model, and the trade-offs against threshold ECDSA. Roadmap phase 6 is added.

## 2026-12-15

- Watch-only commands accept SLIP-132 ypub/zpub keys (and the testnet upub/vpub forms) and infer the script type from the prefix, so `--kind` can be omitted.
- `descriptor --xpub` writes a BIP-380 output descriptor with a checksum, always using a BIP-32 xpub inside the string.
- Roadmap items for SLIP-132 keys and output descriptors are marked done.

## 2026-12-14

- `checkOwnedAddresses` runs the xpub lookup for a list of up to 500 Bitcoin addresses and marks each one `owned` (with chain, index, path and type), `foreign` or `invalid`, with a count of each. Bad xpub, chain or limit options are reported as errors, not as invalid addresses.
- New `address-owned --xpub <xpub> --addresses <a,b,...>` command. It exits 1 when any address is foreign or invalid, so a payout list can be checked before funds move.
- Roadmap item for batch ownership checks is marked done.

## 2026-12-11

- `listBtcWatchAddresses` turns an xpub into P2PKH, P2SH-P2WPKH, P2WPKH or P2TR addresses (BIP-44, 49, 84 and 86 accounts), checked against the published abandon-mnemonic test vectors. `findBtcAddress` scans chains 0 and 1 for the index that produces a given address.
- New `btc-addresses --xpub <xpub> --kind <form>` and `address-find --xpub <xpub> --address <addr>` commands; `address-find` exits 1 when the address is not in the scanned range.
- Roadmap item for Bitcoin watch-only listing and lookup is marked done.

## 2026-12-10

- `publicKeyToP2shP2wpkh` builds the wrapped segwit (BIP-49) address of a compressed key, and `addressMatchesPublicKey` checks whether any P2PKH, P2SH-P2WPKH, P2WPKH or P2TR address belongs to a key. Script hashes such as P2WSH never match because a key cannot produce them.
- New `address-match --address <addr> --pubkey <hex>` command (and `runAddressMatch`) prints the result, exits 1 with a reason when the address is another key's, and treats a bad checksum as an error.
- Roadmap item for address matching is marked done.

## 2026-12-09

- Legacy base58check addresses: `decodeLegacyAddress` checks the checksum and names the network and script type (P2PKH or P2SH), `encodeP2pkh` / `encodeP2sh` build them from a 20-byte hash, and `publicKeyToP2pkh` derives one from a compressed key.
- `address-info` now accepts `1...` and `3...` addresses as well as `bc1` / `tb1` ones, and `address` also prints a `legacy` field and takes `--chain legacy`.
- Roadmap item for legacy address support is marked done.

## 2026-12-08

- `decodeSegwitAddress` reads native segwit addresses (BIP-173 / BIP-350) and checks the checksum variant for the witness version, mixed case, and program length. It names the script type (P2WPKH, P2WSH, P2TR, or unknown) and the network.
- New `address-info --address <addr>` command (and `runAddressInfo`) prints those fields; `--json` prints them as data and an invalid address exits non-zero.
- Roadmap item for segwit address decoding is marked done.

## 2026-12-07

- Compressed secp256k1 public keys encode to key-path Taproot (P2TR) bech32m addresses using the BIP-341 output key with no script tree. The BIP-86 first receive address is a test vector.
- `address` now also returns a `taproot` field and accepts `--chain taproot` (with `--network testnet` for `tb1p`). Signing prompts show the `bc1p` address next to the EIP-55 and P2WPKH ones.
- Roadmap item for Taproot addresses is marked done.

## 2026-12-03

- `spend-status --policy [--file] [--asset]` shows, for each rolling spend window, how much is used, how much is left, and when the oldest counted spend leaves the window. `--json` prints the same rows as data.
- The left-over amount matches `spend-check`: it is the largest request that still passes, which a generated-history test now checks.
- Roadmap item for the window headroom view is marked done.

## 2026-12-02

- `policy-diff --current --next` lists what a proposed policy edit changes: threshold, signers, per-asset limits and allowlists, and signer rate limits. `--json` prints the structured list.
- `policy-replace-request` now includes the same list as `changes` and warns when the policy id differs.
- Roadmap item for the policy diff is marked done.

## 2026-12-01

- `policy-replace-request` binds a proposed policy file to the SHA-256 of both the current and the next policy. Approvers add compact ECDSA receipts with `policy-replace-receipt`.
- `policy-replace` overwrites the current file only when the k-of-n threshold is met and both files still match those digests. Transfer receipts cannot be reused.
- Roadmap item for policy-replace receipts is marked done.

## 2026-11-30

- Compressed secp256k1 public keys encode to Bitcoin P2WPKH bech32 addresses (`address --pubkey --chain bitcoin`, optional `--network testnet`). Signing prompts show that `bc1q` address next to the EIP-55 one.
- Roadmap item for Bitcoin P2WPKH addresses is marked done.

## 2026-11-27

- Air-gap requests can bind to a policy snapshot digest (`airgap-request --policy-snapshot` or `--policy-digest`). `airgap-sign` refuses a different snapshot, even if that file is still validly signed.
- Request files are version 3; older files still load and are not bound to a snapshot.
- Roadmap item for binding air-gap requests to a policy snapshot is marked done.

## 2026-11-26

- Spend limits can set a rolling window (`windowSeconds` plus `maxWindowValue`). `spend-record` and `spend-check` keep a local JSONL ledger of allowed amounts.
- `split --commitments` publishes Feldman points so `verify-share` can check one backup without reconstructing the secret.
- Roadmap items for the spend window and Feldman verification are marked done.

## 2026-11-25

- Version 0.2.0: release notes cover Phase 2 (Argon2id backups, audit log, air-gap signing) and request expiry / spent-request logs.
- `release-check` confirms the notes file is newest-first and matches the package version before a tag is published.
- Roadmap item for the v0.2.0 notes is marked done.

## 2026-11-24

- Queue items can wait after the last receipt (`--delay 15m`) so pre-sign only proceeds once that window has passed.
- `policy-export` writes a signed policy snapshot; the offline machine checks it with `policy-verify` or `airgap-sign --policy-snapshot` before signing.
- Roadmap items for the pre-sign time delay and the signed policy snapshot are marked done.

## 2026-11-23

- Watch-only listing from a BIP-32 xpub (`addresses --xpub`) prints EIP-55 addresses for a range of indexes without the secret.
- `doctor` checks share backups, audit chains, spent-request logs, and approval queue files and exits non-zero when any check fails.
- Roadmap items for xpub address listing and the doctor command are marked done.

## 2026-11-22

- Pending-approval queue items may carry an `expiresAt` deadline (`--ttl 1h` or `--expires <utc>`). After that instant receipts no longer count, new receipts are refused, and `queue-status` / `queue-receipt` drop stored receipts from the file.
- Compressed secp256k1 public keys encode to EIP-55 Ethereum addresses (`address --pubkey`), and signing prompts show that checksum address next to the key.
- Roadmap items for queue expiry and EIP-55 addresses are marked done.

## 2026-11-21

- Air-gap requests may carry an `expiresAt` deadline (`--ttl 1h` or `--expires <utc>`). Sign and verify refuse a file once that instant has passed; older v1 request files still load and never expire on their own.
- The offline machine can keep a spent-request log (`airgap-sign --spent-log`) so the same request id is signed only once.
- Roadmap items for request expiry and the spent-request log are marked done.

## 2026-11-20

- Air-gap signing flow (new `Airgap` module): `airgap-request` writes an unsigned request file for a transaction or raw digest, `airgap-sign` shows the prompt on the offline machine and signs with the key named in the request, and `airgap-verify` checks the returned signature against the original request.
- Request files recompute the digest from the transaction on every read and refuse unknown fields; keys come from `--key-file` only and output files are never overwritten.
- Roadmap item for the air-gap signing flow is marked done.
- Pending-approval queue: collect k distinct signed receipts before pre-sign proceeds (`queue-create` / `queue-receipt` / `queue-status`).
- Threat model refreshed for v0.2 (KDF, audit log, air-gap assumptions) with ceremony runbooks in `docs/CEREMONY.md`.
- Roadmap items for the approval queue and the v0.2 threat model are marked done.

## 2026-11-19

- Personal messages (EIP-191) and typed data (EIP-712) hash with keccak-256, and signing prompts now show those digests (`hash-message`, `hash-typed`, `prompt --text` / `--typed`).
- Roadmap item for EIP-191 / EIP-712 hashing is marked done.
- Optional BIP-39 / BIP-32 keygen path via `@scure/bip39` and `@scure/bip32` (new `Hd` module): `keygen --new-mnemonic [--words 12|24]` creates words and derives a key, and `keygen --mnemonic-file` (with optional `--passphrase-file` and `--path`, default `m/44'/60'/0'/0/0`) restores it. Output includes the path, xpub, and master fingerprint.
- Mnemonics are only read from files, never from argv, so they stay out of shell history; bad checksums and malformed paths fail with coded errors.
- Roadmap item for BIP-39 mnemonics and BIP-32 HD derivation is marked done.

## 2026-11-18

- Policy decisions and pre-sign outcomes can be written to an append-only JSONL audit log (`audit-append` / `audit-read`) with a hash chain so earlier lines cannot be rewritten quietly.
- Spend limits may name per-asset destination allowlists and denylists; unknown or blocked `to` addresses are denied before signing.
- Roadmap items for the audit log and destination lists are marked done.
- Policies may set `signerLimits` (per-signer `cooldownSeconds` and/or `maxApprovals` per `windowSeconds`). Callers pass recent approvals as `activity`; a missing history fails closed with `activity-required`, and `MemoryApprovalLedger` keeps that history in memory.
- Roadmap item for the per-signer cooldown and rate limit is marked done.

## 2026-11-17

- Encrypted share export now rejects weak passphrases (at least 12 characters mixing case, digits, and symbols) and requires a matching confirmation (`--confirm-password`, or a TTY re-entry).
- `recover-dry-run` checks share integrity and threshold, then reports the recovered public key without printing the secret.
- Roadmap items for passphrase checks and the recovery dry-run are marked done.
- `rotate-shares` (and `Recovery.rotateShareSet` / `rotateShareFiles`) re-split the same key into a new (k, n) set with a fresh set id, verify the written files rebuild the same public key, then rename the old files to `*.retired`.
- Rotation never overwrites files, cleans up on failure, and will not turn encrypted backups into plaintext unless `--allow-plaintext` is given.
- Tests allow up to 30s each, since Argon2id share encryption is slow under coverage.
- Roadmap item for share rotation is marked done.

## 2026-11-16

- Encrypted share backups now use Argon2id via `@noble/hashes` (19 MiB memory, 2 passes, parallelism 1, per OWASP) and still wrap the payload in AES-256-GCM.
- Version 1 scrypt envelopes keep decrypting; decrypt caps reject oversized KDF parameters so a crafted file cannot exhaust memory.
- Roadmap item for the Argon2id upgrade is marked done.

## 2026-11-13

- Version 0.1.0: `docs/RELEASE_NOTES.md` holds per-version notes (also in the docs site), and `mpc-toolkit --version` / `version` print the package version.
- Added `src/release` (semver parse, tag-vs-version check, notes extraction) and a `release-notes` CLI command.
- New tag-triggered release workflow builds, tests, refuses a tag that does not match `package.json`, and publishes the notes as the GitHub release with the built docs site attached.
- Docs workflow keeps the built site as an artifact; the Pages deploy only runs when the `PAGES_ENABLED` repo variable is `true`, so main no longer fails while Pages is off.
- Roadmap item for the v0.1.0 tag, release notes, and docs site is marked done.
- Added a keygen → split → combine roundtrip (`mpc-toolkit check`) so the secp256k1/Shamir foundation can be verified in one call.
- CI runs that check after tests, and a short foundation guide is in the docs site.
- Roadmap item for the foundation ship is marked done.

## 2026-11-12

- Hardened CLI and library input checks: missing flag values, non-integer thresholds, and malformed share JSON now fail with coded InputError messages and hints.
- CI now tests Node 20, 22, and 24, and uploads an lcov coverage report from the test run.
- Roadmap items for the DX validation pass and CI matrix/coverage are marked done.

- Fixed the package entry: `main`/`types` pointed at missing files and `src/index.ts` used extensionless imports, so `import 'mpc-custody-toolkit'` failed under Node. Added an `exports` map with types.
- Added generated API reference tables (`docs/API.md`, also in the docs site) built from the public exports with the TypeScript compiler; a test fails if the page drifts (`npm run docs:api` refreshes it).
- Roadmap item for TypeScript types and API reference tables is marked done.

## 2026-11-11

- Added seeded property-based fuzz tests (`fast-check`) for `combineShares` covering duplicate x, malformed x/y, junk entries, too-few shares, and corrupted backup files.
- Fuzzing found two gaps, now fixed: combine accepted a share `y` at or above the curve order (silently reducing it to a wrong key) and threw a raw `TypeError` on `null` entries.
- Roadmap item for combine fuzz tests is marked done.
- Added a keygen/split/combine timer (`mpc-toolkit bench`) and recorded numbers in `docs/BENCHMARKS.md`.
- Scaffolded an mdbook docs site under `website/` (sidebar generated from the in-repo page catalog).
- Roadmap items for Shamir benchmarks and the docs site scaffold are marked done.

## 2026-11-10

- Share backups can be streamed as NDJSON for large import/export (`export-shares`, `import-shares`, `combine --stream`, `threshold-sign --stream`).
- An end-to-end custody workflow example covers keygen, split, policy, pre-sign, and threshold signing (`docs/examples/custody-workflow.md`).
- Roadmap items for the stream helpers and the sample workflow are marked done.

- Added `src/schema`: a shared `{ type, version }` header check, step-by-step migrations, and `SchemaError` codes (including `newer-version`).
- Share backups now write v2: the MAC is required, and an optional `data.set` (split id, threshold, total) lets combine reject shares from different splits or too few files. v1 files still load.
- Policy store snapshots now write v2 with a SHA-256 digest over the policies; v1 snapshots are upgraded on load.

## 2026-11-09

- Added a 2-of-3 offline threshold signing demo (reconstruct, then ECDSA) plus CLI `threshold-setup` / `threshold-sign`.
- Signing prompts spell out the transfer or digest being approved; the CLI gained colors, hints, `--json`, and leveled logs (error/warn/info/debug).
- Roadmap items for the threshold demo, signing prompts, CLI UX, and logging are marked done.

## Day 1 — Foundation

- Set up a clean TypeScript + Node + Vitest project.
- Added secp256k1 key generation and Shamir (t, n) split/combine for private keys, with tests and CI. 

## 2026-10-31

- Added hex/bytes utilities with strict validation and hardened input checks across modules.
- Introduced a minimal `mpc-toolkit` CLI with `keygen`, `split`, and `combine` commands.
- Updated the roadmap to tick off the next items and documented basic CLI usage.

## 2026-11-01

- Added v0 threat model and non‑goals; implemented share backup JSON (v1) with SHA‑256 checksum plus encode/decode APIs and tests.
- Documented the share format and introduced stable JSON stringify to make checksums deterministic.

## 2026-11-02

- Added CLI share file import/export with validation based on the v1 JSON+checksum format.
- Introduced optional password-based encryption at rest for shares (scrypt + AES‑256‑GCM) and integrated it into the CLI.
- Enabled `combine --files` to reconstruct secrets directly from (plain or encrypted) share files.

## 2026-11-03

- Capped Shamir splits at k-of-n with n at most 8, and now reject duplicate or out-of-range share indexes.
- Share backups include an HMAC-SHA256 integrity MAC next to the existing checksum; older checksum-only files still decode.
- The CLI fails clearly on oversized `--total` values and on combine-from-files when two backups share the same x.

## 2026-11-05

- Published a frozen Shamir test-vector suite (linear, quadratic, wrap-around, and a wide scalar) and a deterministic split helper that evaluates caller-supplied coefficients.
- Added a chain-agnostic transaction object (`from`, `to`, `value`, `data`) with validation, versioned JSON encode/decode, and a stable SHA-256 digest.
- Tickets on the roadmap for the vector suite and the transaction model are marked done.

## 2026-11-04

- Added a small policy engine: named signers, an approval threshold, and per-asset spend caps checked before a request is allowed.
- Policies live in a process-local store that can be saved and loaded as versioned JSON.
- Unknown signers, duplicate approvals, and amounts over the matched cap are denied.

## 2026-11-06

- Added a pure transaction simulation module: gas, fee, and total outflow from a configurable mock cost model, with an optional spend-limit check (headroom or excess).
- Fixed the share encryption helper so `npm run build` type-checks cleanly.
- The roadmap item for the simulation module is marked done.
- Pre-sign now validates the transfer, evaluates custody policy, and can run the mock simulator (including a value-plus-fee check against the matched cap).
- Added a single-party ECDSA wrapper for compact low-S signatures, plus helpers to sign and verify a transaction digest.
- Roadmap items for the pre-sign pipeline and the ECDSA signing wrapper are marked done.
