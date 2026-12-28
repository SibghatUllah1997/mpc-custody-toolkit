//! Taproot (BIP-341 key path) addresses for a FROST group key.

use bech32::{hrp, segwit};
use frost_secp256k1_tr::VerifyingKey;

use crate::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
}

/// The 32-byte x-only form used in BIP-340 keys and Taproot outputs.
pub fn x_only(key: &VerifyingKey) -> Result<[u8; 32], Error> {
    let compressed = key.serialize()?;
    if compressed.len() != 33 {
        return Err(Error::Invalid("unexpected group key length".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&compressed[1..]);
    Ok(out)
}

/// `bc1p...` / `tb1p...` address paying to the group key.
///
/// The group key is already the tweaked output key Q, so it goes into the
/// witness program as-is.
pub fn address(key: &VerifyingKey, network: Network) -> Result<String, Error> {
    let program = x_only(key)?;
    let hrp = match network {
        Network::Mainnet => hrp::BC,
        Network::Testnet => hrp::TB,
    };
    segwit::encode(hrp, segwit::VERSION_1, &program).map_err(|e| Error::Invalid(e.to_string()))
}
