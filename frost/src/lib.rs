//! FROST threshold signing over secp256k1 with BIP-340 / Taproot output keys.
//!
//! All of the cryptography comes from the Zcash Foundation `frost-secp256k1-tr`
//! crate. This crate only wires it into a custody flow: key generation, signer
//! policy checks, encrypted share files and share refresh.
//!
//! Educational code. It has not been audited and must not protect real funds.

mod error;
pub mod keygen;
pub mod policy;
pub mod refresh;
pub mod request;
pub mod signing;
pub mod store;
pub mod taproot;

pub use error::Error;
pub use frost_secp256k1_tr as frost;
