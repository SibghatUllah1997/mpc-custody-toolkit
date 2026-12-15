//! Share files encrypted at rest (Argon2id + XChaCha20-Poly1305) and the
//! public group / signature files.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use frost_secp256k1_tr::keys::{KeyPackage, PublicKeyPackage};
use frost_secp256k1_tr::VerifyingKey;
use rand_core::{CryptoRng, RngCore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keygen::identifier;
use crate::taproot::{self, Network};
use crate::Error;

pub const SHARE_KIND: &str = "frost-secp256k1-tr-share";
pub const GROUP_KIND: &str = "frost-secp256k1-tr-group";
pub const SIGNATURE_KIND: &str = "frost-secp256k1-tr-signature";
const VERSION: u8 = 1;

/// Argon2id cost. The default follows the OWASP minimum (19 MiB, 2 passes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// An encrypted key share. Only the header is readable without the passphrase,
/// and the header is bound to the ciphertext as associated data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareFile {
    pub version: u8,
    pub kind: String,
    pub index: u16,
    pub threshold: u16,
    pub group_key: String,
    pub kdf: KdfParams,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl ShareFile {
    fn aad(&self) -> Vec<u8> {
        format!(
            "{}|v{}|{}|{}|{}|{}|{}|{}",
            self.kind,
            self.version,
            self.index,
            self.threshold,
            self.group_key,
            self.kdf.memory_kib,
            self.kdf.iterations,
            self.kdf.parallelism
        )
        .into_bytes()
    }
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    kdf: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| Error::Invalid(format!("bad kdf params: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| Error::Invalid(format!("kdf failed: {e}")))?;
    Ok(key)
}

fn cipher_for(secret: &[u8; 32]) -> Result<XChaCha20Poly1305, Error> {
    XChaCha20Poly1305::new_from_slice(secret).map_err(|_| Error::Invalid("bad key length".into()))
}

fn group_key_hex(key: &VerifyingKey) -> Result<String, Error> {
    Ok(hex::encode(key.serialize()?))
}

/// Encrypt one key share under a passphrase.
pub fn encrypt_share<R: RngCore + CryptoRng>(
    index: u16,
    key: &KeyPackage,
    passphrase: &[u8],
    kdf: KdfParams,
    rng: &mut R,
) -> Result<ShareFile, Error> {
    let plaintext = Zeroizing::new(key.serialize()?);
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    let mut file = ShareFile {
        version: VERSION,
        kind: SHARE_KIND.into(),
        index,
        threshold: *key.min_signers(),
        group_key: group_key_hex(key.verifying_key())?,
        kdf,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: String::new(),
    };
    let secret = derive_key(passphrase, &salt, kdf)?;
    let cipher = cipher_for(&secret)?;
    let aad = file.aad();
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| Error::Invalid("encryption failed".into()))?;
    file.ciphertext = hex::encode(ciphertext);
    Ok(file)
}

/// Decrypt a share file and check it matches its own header.
pub fn decrypt_share(file: &ShareFile, passphrase: &[u8]) -> Result<KeyPackage, Error> {
    if file.version != VERSION || file.kind != SHARE_KIND {
        return Err(Error::Invalid("not a v1 FROST share file".into()));
    }
    let salt = hex::decode(&file.salt).map_err(|_| Error::Decrypt)?;
    let nonce = hex::decode(&file.nonce).map_err(|_| Error::Decrypt)?;
    let ciphertext = hex::decode(&file.ciphertext).map_err(|_| Error::Decrypt)?;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    let secret = derive_key(passphrase, &salt, file.kdf)?;
    let cipher = cipher_for(&secret)?;
    let aad = file.aad();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Decrypt)?,
    );
    let key = KeyPackage::deserialize(&plaintext)?;
    if *key.identifier() != identifier(file.index)?
        || *key.min_signers() != file.threshold
        || group_key_hex(key.verifying_key())? != file.group_key
    {
        return Err(Error::Invalid(
            "share does not match its file header".into(),
        ));
    }
    Ok(key)
}

/// Public data about a group: safe to share with anyone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupFile {
    pub version: u8,
    pub kind: String,
    pub keygen: String,
    pub threshold: u16,
    pub total: u16,
    pub group_key: String,
    pub x_only: String,
    pub address_mainnet: String,
    pub address_testnet: String,
    pub public_key_package: String,
}

impl GroupFile {
    pub fn new(keygen: &str, public: &PublicKeyPackage) -> Result<Self, Error> {
        let key = public.verifying_key();
        Ok(Self {
            version: VERSION,
            kind: GROUP_KIND.into(),
            keygen: keygen.into(),
            threshold: public
                .min_signers()
                .ok_or_else(|| Error::Invalid("group data has no threshold".into()))?,
            total: public.verifying_shares().len() as u16,
            group_key: group_key_hex(key)?,
            x_only: hex::encode(taproot::x_only(key)?),
            address_mainnet: taproot::address(key, Network::Mainnet)?,
            address_testnet: taproot::address(key, Network::Testnet)?,
            public_key_package: hex::encode(public.serialize()?),
        })
    }

    pub fn public_key_package(&self) -> Result<PublicKeyPackage, Error> {
        if self.version != VERSION || self.kind != GROUP_KIND {
            return Err(Error::Invalid("not a v1 FROST group file".into()));
        }
        let bytes = hex::decode(&self.public_key_package)
            .map_err(|_| Error::Invalid("group file is not hex".into()))?;
        let public = PublicKeyPackage::deserialize(&bytes)?;
        if group_key_hex(public.verifying_key())? != self.group_key {
            return Err(Error::Invalid(
                "group key does not match the key package".into(),
            ));
        }
        Ok(public)
    }
}

/// A finished signature plus what it signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureFile {
    pub version: u8,
    pub kind: String,
    pub request_id: String,
    pub digest: String,
    pub signature: String,
    pub group_key: String,
    pub signers: Vec<u16>,
}

/// Read and parse a JSON file.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, Error> {
    let text = fs::read_to_string(path)
        .map_err(|e| Error::Invalid(format!("cannot read {}: {e}", path.display())))?;
    serde_json::from_str(&text)
        .map_err(|e| Error::Invalid(format!("bad json in {}: {e}", path.display())))
}

/// Write JSON to a new file. Refuses to overwrite, and share files get 0600.
pub fn write_json_new<T: Serialize>(path: &Path, value: &T, private: bool) -> Result<(), Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options
        .open(path)
        .map_err(|e| Error::Invalid(format!("cannot create {}: {e}", path.display())))?;
    let mut text =
        serde_json::to_string_pretty(value).map_err(|e| Error::Invalid(e.to_string()))?;
    text.push('\n');
    file.write_all(text.as_bytes())
        .map_err(|e| Error::Invalid(format!("cannot write {}: {e}", path.display())))
}
