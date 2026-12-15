use crate::policy::Violation;

/// Everything that can go wrong in key generation, signing or share storage.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("frost: {0}")]
    Frost(#[from] frost_secp256k1_tr::Error),
    #[error("threshold must be between 2 and the total (got {threshold}-of-{total})")]
    BadThreshold { threshold: u16, total: u16 },
    #[error("need at least {need} signers, got {got}")]
    NotEnoughSigners { need: u16, got: usize },
    #[error("signer {0} appears more than once")]
    DuplicateSigner(u16),
    #[error("signer {0} holds a share for a different group key")]
    WrongGroup(u16),
    #[error("signer {index} refused to sign: {}", join(violations))]
    PolicyRejected {
        index: u16,
        violations: Vec<Violation>,
    },
    #[error("the signing package message is not the digest of the approved request")]
    MessageMismatch,
    #[error("signature does not verify against the group key")]
    BadSignature,
    #[error("dkg participants ended up with different group keys")]
    DkgMismatch,
    #[error("refresh changed the group key")]
    RefreshChangedKey,
    #[error("wrong passphrase or the share file was modified")]
    Decrypt,
    #[error("{0}")]
    Invalid(String),
}

fn join(violations: &[Violation]) -> String {
    violations
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}
