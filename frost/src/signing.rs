//! FROST round 1 (nonce commitments), round 2 (signature shares), aggregation
//! and verification.

use std::collections::{BTreeMap, BTreeSet};

use frost::keys::{KeyPackage, PublicKeyPackage};
use frost::round1::{SigningCommitments, SigningNonces};
use frost::round2::SignatureShare;
use frost::{Identifier, Signature, SigningPackage, VerifyingKey};
use frost_secp256k1_tr as frost;
use rand_core::{CryptoRng, RngCore};

use crate::policy::Policy;
use crate::request::SpendRequest;
use crate::Error;

/// One share holder: its key package and its own policy.
pub struct Signer {
    index: u16,
    key: KeyPackage,
    policy: Policy,
}

impl Signer {
    pub fn new(index: u16, key: KeyPackage, policy: Policy) -> Self {
        Self { index, key, policy }
    }

    pub fn index(&self) -> u16 {
        self.index
    }

    pub fn identifier(&self) -> Identifier {
        *self.key.identifier()
    }

    pub fn group_key(&self) -> &VerifyingKey {
        self.key.verifying_key()
    }

    /// Round 1: fresh nonces (kept by the signer) and their commitments (sent
    /// to the coordinator). Nonces must be used for one signature only.
    pub fn commit<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> (SigningNonces, SigningCommitments) {
        frost::round1::commit(self.key.signing_share(), rng)
    }

    /// Round 2: check the request against this signer's policy, check that the
    /// coordinator is asking to sign exactly that request, then release a
    /// signature share. The nonces are taken by value so they cannot be reused.
    pub fn sign(
        &self,
        request: &SpendRequest,
        package: &SigningPackage,
        nonces: SigningNonces,
    ) -> Result<SignatureShare, Error> {
        let violations = self.policy.evaluate(request);
        if !violations.is_empty() {
            return Err(Error::PolicyRejected {
                index: self.index,
                violations,
            });
        }
        if package.message()[..] != request.digest()[..] {
            return Err(Error::MessageMismatch);
        }
        Ok(frost::round2::sign(package, &nonces, &self.key)?)
    }
}

/// A finished threshold signature over a spend request.
#[derive(Debug, Clone)]
pub struct SignedRequest {
    pub digest: [u8; 32],
    pub signature: Signature,
    pub signers: Vec<u16>,
}

/// Coordinator side of a signing session with the given signers.
///
/// The coordinator never holds a share. It only routes commitments and
/// signature shares, then aggregates and checks the result.
pub fn sign_request<R: RngCore + CryptoRng>(
    signers: &[Signer],
    request: &SpendRequest,
    public: &PublicKeyPackage,
    rng: &mut R,
) -> Result<SignedRequest, Error> {
    let need = public
        .min_signers()
        .ok_or_else(|| Error::Invalid("group data has no threshold".into()))?;
    if signers.len() < need as usize {
        return Err(Error::NotEnoughSigners {
            need,
            got: signers.len(),
        });
    }
    let mut seen = BTreeSet::new();
    for signer in signers {
        if !seen.insert(signer.index()) {
            return Err(Error::DuplicateSigner(signer.index()));
        }
        if signer.group_key() != public.verifying_key() {
            return Err(Error::WrongGroup(signer.index()));
        }
    }

    let digest = request.digest();
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for signer in signers {
        let (n, c) = signer.commit(rng);
        nonces.insert(signer.identifier(), n);
        commitments.insert(signer.identifier(), c);
    }
    let package = SigningPackage::new(commitments, &digest);

    let mut shares = BTreeMap::new();
    for signer in signers {
        let n = nonces
            .remove(&signer.identifier())
            .ok_or_else(|| Error::Invalid("missing nonces".into()))?;
        shares.insert(signer.identifier(), signer.sign(request, &package, n)?);
    }

    let signature = aggregate_and_verify(&package, &shares, public)?;
    Ok(SignedRequest {
        digest,
        signature,
        signers: signers.iter().map(Signer::index).collect(),
    })
}

/// Check every share against its signer's public share, combine them, and
/// verify the final signature against the group key before returning it.
pub fn aggregate_and_verify(
    package: &SigningPackage,
    shares: &BTreeMap<Identifier, SignatureShare>,
    public: &PublicKeyPackage,
) -> Result<Signature, Error> {
    let signature = frost::aggregate(package, shares, public)?;
    verify(public.verifying_key(), package.message(), &signature)?;
    Ok(signature)
}

/// Plain BIP-340 Schnorr verification against the group key.
pub fn verify(
    group_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), Error> {
    group_key
        .verify(message, signature)
        .map_err(|_| Error::BadSignature)
}
