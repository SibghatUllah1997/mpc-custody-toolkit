# FROST threshold signing (Rust)

`frost/` is a small Rust crate and CLI (`frost-custody`) that does real threshold signing: the private key is never put back together, not even for a moment. It sits next to the toy demo in `docs/THRESHOLD.md`, which rebuilds the key from Shamir shares and then signs alone.

All cryptography comes from the Zcash Foundation `frost-secp256k1-tr` crate (FROST over secp256k1 with BIP-340 signatures and BIP-341 Taproot tweaks). This crate adds the custody parts around it: key generation commands, a per-signer policy check, encrypted share files, share refresh, and Taproot addresses.

Educational code. Not audited as a whole. Do not use it to protect real funds.

## Status of the FROST library

In December 2026 the Zcash Foundation put its [FROST crates](https://github.com/ZcashFoundation/frost) into minimal maintenance. They still fix security issues and bugs, but no longer review new features. They recommend against new FROST deployments for Zcash, and strongly advise other users to plan a move to a post-quantum scheme.

The reason is the curve, not a bug in FROST. A large enough quantum computer could recover the group private key from the group public key, and then the threshold does not matter: the attacker signs alone, without any share. Refreshing shares does not help either, because the group key stays the same. Every secp256k1 signature has the same problem, including plain ECDSA and single-key Taproot, so moving this crate to another elliptic-curve scheme would not fix it.

What that means here:

- This crate stays in the toolkit to show how threshold signing, share refresh and per-signer policy fit together. It is not a base for a new custody system.
- The dependency is pinned by `frost/Cargo.lock`. Security releases of `frost-secp256k1-tr` should still be picked up.
- There is no post-quantum signing in this repository.

## Why a Rust crate

There is no audited FROST implementation for TypeScript, and `@noble/*` does not ship one. The Zcash Foundation crates are the reference implementation of RFC 9591; `frost-core` and `frost-secp256k1` were reviewed by NCC Group, and the Taproot ciphersuite is built on the same core. Writing FROST by hand in TypeScript would mean hand-rolled crypto, which this project avoids.

The crate is a separate binary rather than a native addon so the npm package stays plain JavaScript with no Rust toolchain needed to install it. Everything the two halves share is JSON on disk (group file, request, signature), so the TypeScript side can read a FROST group file the same way it reads its own share files.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant P1 as Signer 1
    participant P2 as Signer 2
    participant P3 as Signer 3
    participant C as Coordinator

    Note over P1,P3: Key generation (DKG, once)
    P1->>P2: round 1 commitment + proof of knowledge (broadcast)
    P1->>P3: round 1 commitment + proof of knowledge (broadcast)
    P1->>P2: round 2 secret share (private)
    P1->>P3: round 2 secret share (private)
    Note over P1,P3: every signer ends with its own share and the same group key

    Note over P1,C: Signing a spend request (any 2 of 3)
    C->>P1: spend request
    C->>P3: spend request
    P1->>C: round 1 nonce commitments
    P3->>C: round 1 nonce commitments
    C->>P1: signing package (all commitments + request digest)
    C->>P3: signing package
    P1->>P1: policy check + digest check
    P3->>P3: policy check + digest check
    P1->>C: round 2 signature share
    P3->>C: round 2 signature share
    C->>C: check each share, aggregate, verify against group key
```

1. **Key generation.** Either a trusted dealer makes the key and splits it (`dealer`), or the signers run the three-part Pedersen DKG (`dkg`) so nobody ever holds the full key. Both paths end with a key-path-only Taproot key: the group key is tweaked with an unspendable script path as BIP-341 recommends. For DKG the library does this itself; for the dealer path the crate applies the same tweak.
2. **Round 1.** Each chosen signer makes fresh nonces, keeps them in memory, and sends only their commitments.
3. **Round 2.** The coordinator sends everyone the same signing package. Each signer checks the request against its own policy and checks that the package message is the digest of that request. Only then does it release a signature share.
4. **Aggregate.** The coordinator checks every share against that signer's public share (so a bad share names its sender), adds them up, and verifies the final 64-byte BIP-340 signature against the group key before returning it.
5. **Refresh.** Every holder adds a fresh sharing of zero to its share. The group key and address stay the same, but old shares stop working with new ones. Leaving a holder out of the refresh retires that share.

The message is `SHA-256("mpc-custody-toolkit/frost-spend/v1" || 0x00 || request JSON)`. It is not a Bitcoin sighash; building and signing a real PSBT is out of scope.

## CLI

```bash
cd frost
cargo build --release
export FROST_PASSPHRASE='a long passphrase'

./target/release/frost-custody dkg --threshold 2 --total 3 --out-dir vault
./target/release/frost-custody dealer --threshold 2 --total 3 --out-dir vault-dealer
./target/release/frost-custody address --group vault/group.json --network testnet
./target/release/frost-custody sign --group vault/group.json \
  --shares vault/share-1.json,vault/share-3.json \
  --request request.json --policy policy.json --out sig.json
./target/release/frost-custody verify --group vault/group.json --signature sig.json --request request.json
./target/release/frost-custody refresh --group vault/group.json \
  --shares vault/share-1.json,vault/share-2.json,vault/share-3.json --out-dir vault-next
```

`request.json`:

```json
{ "id": "payout-42", "destination": "bc1qcoldvault", "amount_sats": 75000, "approvers": ["ops", "risk"], "memo": "weekly sweep" }
```

`policy.json` (every field is optional):

```json
{ "max_amount_sats": 100000, "allowed_destinations": ["bc1qcoldvault"], "required_approvers": 2, "known_approvers": ["ops", "risk", "cfo"] }
```

A rejected request exits 1 and lists every rule it broke, for example `amount-over-limit (500000 > 100000 sats), destination-not-allowed (bc1qsomeoneelse), not-enough-approvers (1 of 2)`. Fewer shares than the threshold, a wrong passphrase, or a signature checked against a different request also exit 1.

## Share files

Each `share-N.json` holds one serialized FROST key package, encrypted:

- Key: Argon2id (19 MiB, 2 passes, 1 lane) over the passphrase with a random 16-byte salt.
- Cipher: XChaCha20-Poly1305 with a random 24-byte nonce.
- The readable header (version, index, threshold, group key, KDF settings) is bound as associated data, so relabelling a share as another index or group fails to decrypt.
- After decrypting, the share must match its header (identifier, threshold, group key).
- Files are created with mode 0600 and never overwritten. The passphrase comes from an environment variable, not a flag, so it does not show up in `ps`.

`group.json` is public: threshold, total, group key, the x-only key, `bc1p` / `tb1p` addresses, and the public key package. Secret shares are never printed.

## Threat model

**One compromised share (below the threshold).**
- Cannot sign. A 2-of-3 signature needs two shares, and frost refuses a signing package with fewer commitments than the threshold.
- Learns nothing about the group private key. With Shamir sharing, any set smaller than the threshold reveals nothing.
- Can refuse to sign, which is a denial of service if only the threshold number of signers is online.
- Can send a bad signature share. Aggregation checks each share and returns the culprit's identifier, so the session is retried with another signer. FROST is not robust on its own (see ROAST below).
- During DKG, can abort the run. Proofs of knowledge in round 1 stop rogue-key attacks, and round 2 shares are checked against round 1 commitments, naming the cheater. The unspendable Taproot tweak stops a participant from hiding a script path inside the group key.

**The coordinator.**
- Never holds a share and cannot forge a signature.
- Can pick which signers take part, delay or drop sessions, and see the requests.
- Could try to get a signature over something other than what the signers approved. Each signer checks that the package message equals the digest of the request it evaluated, and refuses otherwise. In this demo the signer also gets the request from the coordinator, so a real deployment should deliver requests and approvals over a separate, authenticated channel.

**Nonce reuse.** Reusing a nonce for two different messages leaks the signing share, just like single-key Schnorr. Nonces come from frost's `round1::commit`, which mixes fresh randomness with the share. They live only in memory for one session, `Signer::sign` takes them by value so the same nonces cannot be passed twice, and they are never written to disk. Pre-generating nonces and storing them would need much more care.

**Compromised threshold.** Two of three shares together can sign anything. Refresh limits how long a stolen share stays useful: once everyone refreshes, an attacker has to steal two shares from the same epoch.

**This demo specifically.** The CLI simulates all signers in one process, so it decrypts every share it is given on one machine. That is fine for a demo and wrong for production, where each share stays on its own device. The library API (`Signer`, `sign_request`) is already split per party. One passphrase covers all shares in the CLI; in practice every holder has their own.

## FROST vs threshold ECDSA (GG20, CGGMP21)

| | FROST (this crate) | GG20 / CGGMP21 ECDSA |
| --- | --- | --- |
| Signature | BIP-340 Schnorr, 64 bytes | ECDSA |
| Where it works | Bitcoin Taproot key path, any Schnorr verifier | Ethereum and EVM chains, legacy and segwit v0 Bitcoin |
| Signing rounds | 2 (round 1 can be done ahead) | several for GG20; CGGMP21 has a 1-round online phase after presigning |
| Heavy machinery | none beyond the curve and hashes | Paillier encryption and zero-knowledge range proofs |
| On-chain footprint | looks like a single-key spend | looks like a single-key spend |
| Misbehaving signer | detected and named, session aborts | CGGMP21 has identifiable abort; GG20 implementations have had serious bugs |

FROST is much simpler to implement and review, because Schnorr signatures add up linearly. Threshold ECDSA needs Paillier keys and range proofs to multiply secret values, and several production libraries have shipped key-extraction bugs in exactly those parts. The cost is reach: FROST cannot sign an Ethereum transaction or a segwit v0 Bitcoin spend. A custody stack that needs EVM chains still needs CGGMP-style ECDSA next to it.

## Out of scope

- Networking between signers. DKG round 2 packages must travel over authenticated, encrypted channels; here they move through an in-memory map.
- HSMs, secure enclaves, and hardware wallets holding shares.
- Building or signing real Bitcoin transactions (PSBT, BIP-341 sighash, script paths).
- Robust signing (ROAST), so one bad signer does not stall a session.
- DKG-based refresh and share repair. `frost-core` has both (`refresh_dkg_*`, `repairable`); this crate uses the dealer-based refresh, where the dealer only ever sees shares of zero.
- Signed approvals. Approvers in a request are plain names here; the TypeScript side has signed receipts (`docs/QUEUE.md`).

## Tests

`cargo test` in `frost/` covers: 2-of-3 signing with both keygen paths, every 2-of-3 subset and a 3-of-5 group, a single signer being refused (by the crate and by frost itself), duplicate signers, a flipped bit in a signature share (caught at aggregation with the right culprit), tampered, relabelled or wrong-passphrase share files, a signature checked against a different message or group, a signer refusing a package for another request, refresh keeping the group key while old and new shares stop mixing, refresh dropping a lost share, policy rejection with every violation code, and bad thresholds. One test checks the signature with an independent BIP-340 verifier (RustCrypto `k256`) under the x-only key in the address.
