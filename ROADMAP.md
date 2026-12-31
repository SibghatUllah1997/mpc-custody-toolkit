## 30‑Day Roadmap

Focus: a minimal but real MPC/custody toolkit with a threshold signing demo, key‑share backup and recovery, a simple policy engine, transaction simulation, and strong tests/docs.

Note: each day is one small, shippable step.

1. [x] Ship foundation: secp256k1 keygen, Shamir split/combine, tests, CI. (2026‑11‑13)
2. [x] Add CLI scaffolding (`mpc-toolkit`): `keygen`, `split`, `combine`. (2026‑10‑31)
3. [x] Add hex/bytes utilities and safer input validation across modules. (2026‑10‑31)
4. [x] Document threat model and explicit non‑goals for v0. (2026‑11‑01)
5. [x] Implement share encoding format (JSON + checksum) for backups. (2026‑11‑01)
6. [x] Add share file import/export in CLI with validation. (2026‑11‑02)
7. [x] Add optional encryption-at-rest for shares (password‑based). (2026‑11‑02)
8. [x] Implement k-of-n split where n ≤ 8 and validate uniqueness of x. (2026‑11‑03)
9. [x] Add share integrity MAC using `@noble/hashes` (BLAKE3 or SHA‑256). (2026‑11‑03)
10. [x] Build a tiny “policy engine” interface (signers, thresholds, limits). (2026‑11‑04)
11. [x] Add a local in‑memory policy store with JSON serialization. (2026‑11‑04)
12. [x] Implement a deterministic test vector suite for Shamir routines. (2026‑11‑05)
13. [x] Add transaction object model (chain‑agnostic: from, to, value, data). (2026‑11‑05)
14. [x] Add “simulation” module: pure function cost/limit estimator (mock). (2026‑11‑06)
15. [x] Integrate policy checks into a “pre‑sign” validation pipeline. (2026‑11‑06)
16. [x] Add ECDSA signing wrapper (single‑party) via `@noble/curves`. (2026‑11‑06)
17. [x] Create a toy threshold signing demo (2‑of‑3, offline combine). (2026‑11‑09)
18. [x] Add human‑readable signing prompts (what is being signed?). (2026‑11‑09)
19. [x] Improve CLI UX: colors, helpful errors, `--json` output flag. (2026‑11‑09)
20. [x] Add basic logging with levels (error/warn/info/debug). (2026‑11‑09)
21. [x] Introduce versioned share and policy schemas. (2026‑11‑10)
22. [x] Add Node stream helpers for large backup import/export. (2026‑11‑10)
23. [x] Create docs/examples: sample custody workflow end‑to‑end. (2026‑11‑10)
24. [x] Add fuzz tests for combine under malformed/duplicate shares. (2026‑11‑11)
25. [x] Benchmark keygen/split/combine; record results in docs. (2026‑11‑11)
26. [x] Add GitHub Pages docs site scaffold (Docusaurus or mdbook). (2026‑11‑11)
27. [x] Provide TypeScript types and API reference tables. (2026‑11‑12)
28. [x] Harden input validation and error messages (DX pass). (2026‑11‑12)
29. [x] CI enhancements: matrix of Node LTS versions; code coverage. (2026‑11‑12)
30. [x] Tag v0.1.0, write release notes, and publish docs site. (2026‑11‑13)

## Phase 2

Focus: harden share backup and recovery, make policy decisions auditable, and add standard message hashing plus an offline signing flow. Each item is one small, shippable step. Crypto stays on audited libraries only (`@noble/*`, `@scure/*`). This project remains educational and is not for real funds.

31. [x] Upgrade share encryption to Argon2id via `@noble/hashes`, with documented memory and time parameters. (2026‑11‑16)
32. [x] Add passphrase strength checks and a confirmation prompt for encrypted share export. (2026‑11‑17)
33. [x] Add a recovery dry-run that validates share integrity and threshold without printing the secret. (2026‑11‑17)
34. [x] Implement share rotation: re-split a reconstructed key into a new (k, n) set and retire the old files. (2026‑11‑17)
35. [x] Add an append-only JSONL audit log of policy decisions and pre-sign outcomes. (2026‑11‑18)
36. [x] Extend the policy engine with per-asset destination allowlists and denylists. (2026‑11‑18)
37. [x] Add a per-signer cooldown and rate limit to the policy engine. (2026‑11‑18)
38. [x] Hash EIP-191 personal messages and EIP-712 typed data with `@noble/hashes` and show them in signing prompts. (2026‑11‑19)
39. [x] Add BIP-39 mnemonic and BIP-32 HD derivation via `@scure/bip39` and `@scure/bip32` as an optional keygen path. (2026‑11‑19)
40. [x] Add an air-gap signing flow: export an unsigned request file, import a signature, and verify it offline. (2026‑11‑20)
41. [x] Add a local pending-approval queue that requires k distinct approver receipts before pre-sign proceeds. (2026‑11‑20)
42. [x] Refresh the threat model for v0.2 (KDF, audit log, air-gap assumptions) and add ceremony runbooks. (2026‑11‑20)

## Phase 3

Focus: request expiry and one-time air-gap request ids, so a leftover request file cannot be signed after the window or signed twice. Crypto stays on audited libraries only (`@noble/*`, `@scure/*`). This project remains educational and is not for real funds.

43. [x] Add expiry timestamps to air-gap signing requests and refuse expired files on sign and verify. (2026‑11‑21)
44. [x] Keep a local spent-request log so an air-gap request id can only be signed once. (2026‑11‑21)
45. [x] Add expiry to pending-approval queue items and drop receipts after the deadline. (2026‑11‑22)
46. [x] Encode Ethereum addresses (EIP-55) from compressed public keys for signing prompts. (2026‑11‑22)
47. [x] Watch-only xpub address listing for BIP-32 accounts without the secret. (2026‑11‑23)
48. [x] Add a CLI `doctor` that checks share backups, audit chains, spent logs, and queue files. (2026‑11‑23)
49. [x] Time-delay on pre-sign: a request must sit in the queue for N minutes after it is ready. (2026‑11‑24)
50. [x] Export a signed policy snapshot that the offline machine can check before signing. (2026‑11‑24)
51. [x] Tag v0.2.0 with release notes covering Phase 2 and the expiry / spent-log work. (2026‑11‑25)

## Phase 4

Focus: rolling spend caps so a vault cannot drip its budget out one allowed transfer at a time, and Feldman verification of individual shares so a backup can be checked without reconstructing the secret. Crypto stays on audited libraries only (`@noble/*`, `@scure/*`). This project remains educational and is not for real funds.

52. [x] Add a rolling spend window (`windowSeconds` + `maxWindowValue`) to spend limits, with a local spend ledger. (2026‑11‑26)
53. [x] Publish Feldman VSS commitments with a split so a single share can be checked without combining. (2026‑11‑26)
54. [x] Bind air-gap signing requests to a policy snapshot digest so a swapped snapshot is refused. (2026‑11‑27)
55. [x] Encode Bitcoin P2WPKH (bech32) addresses from compressed public keys for signing prompts. (2026‑11‑30)
56. [x] Require a k-of-n receipt set before a policy file can be replaced. (2026‑12‑01)
57. [x] Add a policy diff so approvers can see what a proposed replacement changes before they sign. (2026‑12‑02)
58. [x] Add a window headroom view so approvers can see what is left in each rolling spend cap. (2026‑12‑03)
59. [x] Encode Bitcoin P2TR (bech32m) key-path taproot addresses from compressed public keys for signing prompts. (2026‑12‑07)
60. [x] Decode and validate segwit addresses (bech32 / bech32m) and add an `address-info` command. (2026‑12‑08)
61. [x] Support legacy base58check (P2PKH / P2SH) addresses in `address` and `address-info`. (2026‑12‑09)
62. [x] Add `address-match` to check that a Bitcoin address belongs to a public key, including wrapped segwit (P2SH-P2WPKH). (2026‑12‑10)
63. [x] List Bitcoin addresses from an xpub (BIP-44/49/84/86 forms) and add `address-find` to locate an address's path. (2026‑12‑11)
64. [x] Add `address-owned` to check a batch of Bitcoin addresses against an xpub and report which ones it owns. (2026‑12‑14)

## Phase 5

Focus: SLIP-132 watch-only exports and BIP-380 descriptors, so an account that arrived as ypub or zpub can be listed, matched, and imported elsewhere without the secret. Crypto stays on audited libraries only (`@noble/*`, `@scure/*`). This project remains educational and is not for real funds.

65. [x] Accept SLIP-132 extended public keys (ypub/zpub and testnet upub/vpub) in watch-only listing, find, and ownership checks, and infer the script type from the prefix. (2026‑12‑15)
66. [x] Encode BIP-380 output descriptors (`pkh`, `sh(wpkh)`, `wpkh`, `tr`) from an xpub so a watch-only account can be imported elsewhere. (2026‑12‑15)

## Phase 6

Focus: real threshold signing, where the key is never rebuilt. FROST comes from the Zcash Foundation `frost-secp256k1-tr` crate in a small Rust crate (`frost/`), since there is no audited FROST library for TypeScript. This project remains educational and is not for real funds.

67. [x] Add FROST key generation (DKG and trusted dealer) with key-path Taproot addresses for the group key. (2026‑12‑16)
68. [x] Add two-round FROST signing where each signer checks its policy and the request digest before releasing a share. (2026‑12‑16)
69. [x] Store FROST shares encrypted at rest (Argon2id + XChaCha20-Poly1305) and add proactive share refresh. (2026‑12‑16)
70. [x] Add the `frost-custody` CLI, tests, and a CI job running fmt, clippy, tests and a 2-of-3 sign/verify. (2026‑12‑16)
71. [x] Write `docs/FROST.md`: flow, threat model, and trade-offs against threshold ECDSA. (2026‑12‑16)
72. [ ] Sign a real BIP-341 key-path sighash from a PSBT instead of a request digest.
73. [ ] Move the DKG and signing rounds onto separate processes that only exchange files.

## Phase 7

Focus: approvals that hold up when someone can edit the files. A checksum only catches copy damage, so anything that decides whether a transfer is approved has to be signed or come from the policy.

74. [x] Sign every term of a queue item in each receipt, and time the ready-delay from the receipts. (2026‑12‑30)
75. [x] Take approver keys from the policy, not from the queue or replace file they are supposed to approve. (2026‑12‑30)
76. [x] Check a spend and record it in one step, so two transfers cannot both use the same window. (2026‑12‑31)
77. [x] Change the queue and policy files under a lock and replace them in one step, so two approvers cannot undo each other. (2026‑12‑31)
