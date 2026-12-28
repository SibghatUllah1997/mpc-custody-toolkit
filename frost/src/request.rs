//! The thing signers actually approve: a spend request, hashed into the message.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"mpc-custody-toolkit/frost-spend/v1";

/// A transfer the coordinator wants signed.
///
/// `approvers` are names of people who signed off. They are plain strings
/// here; the TypeScript side of the toolkit has signed approval receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendRequest {
    pub id: String,
    pub destination: String,
    pub amount_sats: u64,
    #[serde(default)]
    pub approvers: Vec<String>,
    #[serde(default)]
    pub memo: String,
}

impl SpendRequest {
    /// Domain-separated SHA-256 of the request. This is the FROST message.
    pub fn digest(&self) -> [u8; 32] {
        let body = serde_json::to_vec(self).expect("a plain struct always serializes");
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN);
        hasher.update([0u8]);
        hasher.update(&body);
        hasher.finalize().into()
    }
}
