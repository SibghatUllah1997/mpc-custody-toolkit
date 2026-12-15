use std::collections::BTreeMap;

use frost_custody::frost::{self, SigningPackage};
use frost_custody::keygen::{self, GroupKeys};
use frost_custody::policy::{Policy, Violation};
use frost_custody::request::SpendRequest;
use frost_custody::signing::{self, Signer};
use frost_custody::store::{self, KdfParams};
use frost_custody::taproot::{self, Network};
use frost_custody::{refresh, Error};
use rand_core::OsRng;

// Cheap Argon2 settings so the tests stay fast. Real files use the default.
const FAST_KDF: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

fn request(amount: u64) -> SpendRequest {
    SpendRequest {
        id: "payout-7".into(),
        destination: "bc1qcold".into(),
        amount_sats: amount,
        approvers: vec!["ops".into(), "risk".into()],
        memo: "weekly sweep".into(),
    }
}

fn signers(keys: &GroupKeys, pick: &[u16], policy: &Policy) -> Vec<Signer> {
    pick.iter()
        .map(|i| {
            let (index, key) = keys.shares.iter().find(|(idx, _)| idx == i).unwrap();
            Signer::new(*index, key.clone(), policy.clone())
        })
        .collect()
}

fn both_keygens() -> Vec<(&'static str, GroupKeys)> {
    vec![
        ("dkg", keygen::dkg(2, 3, &mut OsRng).unwrap()),
        ("dealer", keygen::trusted_dealer(2, 3, &mut OsRng).unwrap()),
    ]
}

#[test]
fn two_of_three_signs_and_verifies() {
    for (name, keys) in both_keygens() {
        assert_eq!(keys.shares.len(), 3, "{name}");
        let req = request(50_000);
        let signed = signing::sign_request(
            &signers(&keys, &[1, 2], &Policy::default()),
            &req,
            &keys.public,
            &mut OsRng,
        )
        .unwrap();
        assert_eq!(signed.signers, vec![1, 2]);
        assert_eq!(signed.digest, req.digest());
        signing::verify(
            keys.public.verifying_key(),
            &req.digest(),
            &signed.signature,
        )
        .unwrap();
    }
}

#[test]
fn signature_is_plain_bip340_for_the_taproot_output_key() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let req = request(1_000);
    let signed = signing::sign_request(
        &signers(&keys, &[2, 3], &Policy::default()),
        &req,
        &keys.public,
        &mut OsRng,
    )
    .unwrap();

    // An independent BIP-340 verifier (RustCrypto k256) accepts it under the
    // x-only key that goes into the address.
    let x = taproot::x_only(keys.public.verifying_key()).unwrap();
    let vk = k256::schnorr::VerifyingKey::from_bytes(&x).unwrap();
    let sig_bytes = signed.signature.serialize().unwrap();
    let sig = k256::schnorr::Signature::try_from(sig_bytes.as_slice()).unwrap();
    vk.verify_raw(&req.digest(), &sig).unwrap();

    let main = taproot::address(keys.public.verifying_key(), Network::Mainnet).unwrap();
    let test = taproot::address(keys.public.verifying_key(), Network::Testnet).unwrap();
    assert!(main.starts_with("bc1p") && main.len() == 62, "{main}");
    assert!(test.starts_with("tb1p"), "{test}");
}

#[test]
fn any_two_of_three_work() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let req = request(10);
    for pick in [[1, 2], [1, 3], [2, 3]] {
        let signed = signing::sign_request(
            &signers(&keys, &pick, &Policy::default()),
            &req,
            &keys.public,
            &mut OsRng,
        )
        .unwrap();
        signing::verify(
            keys.public.verifying_key(),
            &req.digest(),
            &signed.signature,
        )
        .unwrap();
    }
    // All three also works, and so does a 3-of-5 group with any three.
    signing::sign_request(
        &signers(&keys, &[1, 2, 3], &Policy::default()),
        &req,
        &keys.public,
        &mut OsRng,
    )
    .unwrap();
    let five = keygen::dkg(3, 5, &mut OsRng).unwrap();
    signing::sign_request(
        &signers(&five, &[1, 4, 5], &Policy::default()),
        &req,
        &five.public,
        &mut OsRng,
    )
    .unwrap();
}

#[test]
fn one_of_three_cannot_sign() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let req = request(10);
    let err = signing::sign_request(
        &signers(&keys, &[1], &Policy::default()),
        &req,
        &keys.public,
        &mut OsRng,
    )
    .unwrap_err();
    assert!(
        matches!(err, Error::NotEnoughSigners { need: 2, got: 1 }),
        "{err}"
    );

    // Skipping the coordinator check does not help: frost itself refuses a
    // signing package with fewer commitments than the threshold.
    let (index, key) = &keys.shares[0];
    let signer = Signer::new(*index, key.clone(), Policy::default());
    let (nonces, commitments) = signer.commit(&mut OsRng);
    let package = SigningPackage::new(
        BTreeMap::from([(signer.identifier(), commitments)]),
        &req.digest(),
    );
    assert!(signer.sign(&req, &package, nonces).is_err());
}

#[test]
fn duplicate_signer_does_not_count_twice() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let err = signing::sign_request(
        &signers(&keys, &[2, 2], &Policy::default()),
        &request(1),
        &keys.public,
        &mut OsRng,
    )
    .unwrap_err();
    assert!(matches!(err, Error::DuplicateSigner(2)), "{err}");
}

#[test]
fn tampered_signature_share_is_caught_at_aggregation() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let req = request(10);
    let group = signers(&keys, &[1, 3], &Policy::default());
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for s in &group {
        let (n, c) = s.commit(&mut OsRng);
        nonces.insert(s.identifier(), n);
        commitments.insert(s.identifier(), c);
    }
    let package = SigningPackage::new(commitments, &req.digest());
    let mut shares = BTreeMap::new();
    for s in &group {
        let share = s
            .sign(&req, &package, nonces.remove(&s.identifier()).unwrap())
            .unwrap();
        shares.insert(s.identifier(), share);
    }

    // Flip one bit in signer 3's share.
    let id3 = group[1].identifier();
    let mut bytes = shares[&id3].serialize();
    bytes[31] ^= 1;
    shares.insert(
        id3,
        frost::round2::SignatureShare::deserialize(&bytes).unwrap(),
    );

    let err = signing::aggregate_and_verify(&package, &shares, &keys.public).unwrap_err();
    match err {
        Error::Frost(frost::Error::InvalidSignatureShare { culprits }) => {
            assert_eq!(culprits, vec![id3])
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn tampered_share_file_fails_to_decrypt() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let (index, key) = &keys.shares[0];
    let file = store::encrypt_share(*index, key, b"correct horse", FAST_KDF, &mut OsRng).unwrap();

    let back = store::decrypt_share(&file, b"correct horse").unwrap();
    assert_eq!(back, *key);
    assert!(!file
        .ciphertext
        .contains(&hex::encode(key.signing_share().serialize())));

    assert!(matches!(
        store::decrypt_share(&file, b"wrong horse"),
        Err(Error::Decrypt)
    ));

    let mut flipped = file.clone();
    let mut ct = hex::decode(&flipped.ciphertext).unwrap();
    ct[10] ^= 0x01;
    flipped.ciphertext = hex::encode(ct);
    assert!(matches!(
        store::decrypt_share(&flipped, b"correct horse"),
        Err(Error::Decrypt)
    ));

    // The header is bound as associated data, so relabelling a share fails too.
    let mut relabelled = file.clone();
    relabelled.index = 2;
    assert!(matches!(
        store::decrypt_share(&relabelled, b"correct horse"),
        Err(Error::Decrypt)
    ));
}

#[test]
fn wrong_message_does_not_verify() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let req = request(10);
    let signed = signing::sign_request(
        &signers(&keys, &[1, 2], &Policy::default()),
        &req,
        &keys.public,
        &mut OsRng,
    )
    .unwrap();
    let other = request(11);
    assert!(matches!(
        signing::verify(
            keys.public.verifying_key(),
            &other.digest(),
            &signed.signature
        ),
        Err(Error::BadSignature)
    ));

    // And a different group's key rejects it as well.
    let stranger = keygen::dkg(2, 3, &mut OsRng).unwrap();
    assert!(signing::verify(
        stranger.public.verifying_key(),
        &req.digest(),
        &signed.signature
    )
    .is_err());
}

#[test]
fn signer_refuses_a_package_for_another_request() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let approved = request(10);
    let swapped = request(9_999_999);
    let (index, key) = &keys.shares[0];
    let signer = Signer::new(*index, key.clone(), Policy::default());
    let (nonces, commitments) = signer.commit(&mut OsRng);
    let package = SigningPackage::new(
        BTreeMap::from([(signer.identifier(), commitments)]),
        &swapped.digest(),
    );
    assert!(matches!(
        signer.sign(&approved, &package, nonces),
        Err(Error::MessageMismatch)
    ));
}

#[test]
fn refresh_keeps_the_group_key_and_retires_old_shares() {
    for (name, keys) in both_keygens() {
        let all: Vec<_> = keys.shares.clone();
        let fresh = refresh::refresh_with_dealer(&keys.public, &all, &mut OsRng).unwrap();
        assert_eq!(
            fresh.public.verifying_key(),
            keys.public.verifying_key(),
            "{name}"
        );
        for ((_, old), (_, new)) in keys.shares.iter().zip(&fresh.shares) {
            assert_ne!(old.signing_share(), new.signing_share(), "{name}");
        }

        let req = request(10);
        let signed = signing::sign_request(
            &signers(&fresh, &[1, 3], &Policy::default()),
            &req,
            &fresh.public,
            &mut OsRng,
        )
        .unwrap();
        signing::verify(
            keys.public.verifying_key(),
            &req.digest(),
            &signed.signature,
        )
        .unwrap();

        // An old share mixed with a new one no longer produces a valid signature.
        let mixed = vec![
            Signer::new(1, keys.shares[0].1.clone(), Policy::default()),
            Signer::new(3, fresh.shares[2].1.clone(), Policy::default()),
        ];
        assert!(
            signing::sign_request(&mixed, &req, &fresh.public, &mut OsRng).is_err(),
            "{name}"
        );
    }
}

#[test]
fn refresh_can_drop_a_lost_share() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let kept = vec![keys.shares[0].clone(), keys.shares[1].clone()];
    let fresh = refresh::refresh_with_dealer(&keys.public, &kept, &mut OsRng).unwrap();
    assert_eq!(fresh.shares.len(), 2);
    assert_eq!(fresh.public.verifying_shares().len(), 2);
    let req = request(10);
    signing::sign_request(
        &signers(&fresh, &[1, 2], &Policy::default()),
        &req,
        &fresh.public,
        &mut OsRng,
    )
    .unwrap();
    let lost = vec![
        Signer::new(1, fresh.shares[0].1.clone(), Policy::default()),
        Signer::new(3, keys.shares[2].1.clone(), Policy::default()),
    ];
    assert!(signing::sign_request(&lost, &req, &fresh.public, &mut OsRng).is_err());
}

#[test]
fn policy_rejection_stops_the_signer() {
    let keys = keygen::dkg(2, 3, &mut OsRng).unwrap();
    let policy = Policy {
        max_amount_sats: Some(100_000),
        allowed_destinations: vec!["bc1qcold".into()],
        required_approvers: 2,
        known_approvers: vec!["ops".into(), "risk".into(), "cfo".into()],
    };

    let ok = request(100_000);
    signing::sign_request(
        &signers(&keys, &[1, 2], &policy),
        &ok,
        &keys.public,
        &mut OsRng,
    )
    .unwrap();

    let mut bad = request(250_000);
    bad.destination = "bc1qattacker".into();
    bad.approvers = vec!["ops".into(), "ops".into(), "mallory".into()];
    let err = signing::sign_request(
        &signers(&keys, &[1, 2], &policy),
        &bad,
        &keys.public,
        &mut OsRng,
    )
    .unwrap_err();
    let Error::PolicyRejected { index, violations } = err else {
        panic!("expected a policy rejection");
    };
    assert_eq!(index, 1);
    let codes: Vec<_> = violations.iter().map(Violation::code).collect();
    assert_eq!(
        codes,
        vec![
            "amount-over-limit",
            "destination-not-allowed",
            "duplicate-approver",
            "unknown-approver",
            "not-enough-approvers"
        ]
    );
}

#[test]
fn bad_thresholds_are_refused() {
    for (t, n) in [(1, 3), (4, 3), (0, 0)] {
        assert!(matches!(
            keygen::dkg(t, n, &mut OsRng),
            Err(Error::BadThreshold { .. })
        ));
        assert!(matches!(
            keygen::trusted_dealer(t, n, &mut OsRng),
            Err(Error::BadThreshold { .. })
        ));
    }
}
