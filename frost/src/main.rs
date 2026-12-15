//! `frost-custody`: a small CLI around the FROST custody flow.
//!
//! Every share holder is simulated in this one process, reading its own
//! encrypted share file. Secret shares are never printed.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use frost_custody::frost::keys::KeyPackage;
use frost_custody::frost::Signature;
use frost_custody::keygen::{self, GroupKeys};
use frost_custody::policy::Policy;
use frost_custody::request::SpendRequest;
use frost_custody::signing::{self, Signer};
use frost_custody::store::{self, GroupFile, KdfParams, ShareFile, SignatureFile, SIGNATURE_KIND};
use frost_custody::taproot::{self, Network};
use frost_custody::{refresh, Error};
use rand_core::OsRng;
use serde_json::json;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "frost-custody",
    version,
    about = "FROST (secp256k1, Taproot) threshold signing for custody demos"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a t-of-n key with a trusted dealer and write encrypted shares
    Dealer(KeygenArgs),
    /// Create a t-of-n key with a distributed key generation run (no dealer)
    Dkg(KeygenArgs),
    /// Print the Taproot address of a group
    Address {
        #[arg(long)]
        group: PathBuf,
        #[arg(long, value_enum, default_value = "mainnet")]
        network: Net,
    },
    /// Threshold-sign a spend request with the given share files
    Sign {
        #[arg(long)]
        group: PathBuf,
        /// Comma-separated share files, one per signer taking part
        #[arg(long, value_delimiter = ',', required = true)]
        shares: Vec<PathBuf>,
        #[arg(long)]
        request: PathBuf,
        /// Policy every signer checks before releasing its share
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "FROST_PASSPHRASE")]
        passphrase_env: String,
    },
    /// Verify a signature file against the group key (and its request)
    Verify {
        #[arg(long)]
        group: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        request: Option<PathBuf>,
    },
    /// Refresh shares for the same group key; shares left out are retired
    Refresh {
        #[arg(long)]
        group: PathBuf,
        #[arg(long, value_delimiter = ',', required = true)]
        shares: Vec<PathBuf>,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "FROST_PASSPHRASE")]
        passphrase_env: String,
    },
}

#[derive(clap::Args)]
struct KeygenArgs {
    #[arg(long, default_value_t = 2)]
    threshold: u16,
    #[arg(long, default_value_t = 3)]
    total: u16,
    #[arg(long)]
    out_dir: PathBuf,
    /// Environment variable holding the share passphrase
    #[arg(long, default_value = "FROST_PASSPHRASE")]
    passphrase_env: String,
}

#[derive(Clone, Copy, ValueEnum)]
enum Net {
    Mainnet,
    Testnet,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<(), Error> {
    match cli.command {
        Command::Dealer(args) => {
            let keys = keygen::trusted_dealer(args.threshold, args.total, &mut OsRng)?;
            write_group(
                &args.out_dir,
                "dealer",
                &keys,
                &passphrase(&args.passphrase_env)?,
            )
        }
        Command::Dkg(args) => {
            let keys = keygen::dkg(args.threshold, args.total, &mut OsRng)?;
            write_group(
                &args.out_dir,
                "dkg",
                &keys,
                &passphrase(&args.passphrase_env)?,
            )
        }
        Command::Address { group, network } => {
            let public = store::read_json::<GroupFile>(&group)?.public_key_package()?;
            let network = match network {
                Net::Mainnet => Network::Mainnet,
                Net::Testnet => Network::Testnet,
            };
            println!("{}", taproot::address(public.verifying_key(), network)?);
            Ok(())
        }
        Command::Sign {
            group,
            shares,
            request,
            policy,
            out,
            passphrase_env,
        } => {
            let public = store::read_json::<GroupFile>(&group)?.public_key_package()?;
            let request: SpendRequest = store::read_json(&request)?;
            let policy: Policy = match policy {
                Some(path) => store::read_json(&path)?,
                None => Policy::default(),
            };
            let pass = passphrase(&passphrase_env)?;
            let signers = load_shares(&shares, &pass)?
                .into_iter()
                .map(|(index, key)| Signer::new(index, key, policy.clone()))
                .collect::<Vec<_>>();
            let signed = signing::sign_request(&signers, &request, &public, &mut OsRng)?;
            let file = SignatureFile {
                version: 1,
                kind: SIGNATURE_KIND.into(),
                request_id: request.id.clone(),
                digest: hex::encode(signed.digest),
                signature: hex::encode(signed.signature.serialize()?),
                group_key: hex::encode(public.verifying_key().serialize()?),
                signers: signed.signers.clone(),
            };
            if let Some(path) = out {
                store::write_json_new(&path, &file, false)?;
            }
            print_json(&json!({
                "ok": true,
                "request": request.id,
                "signers": file.signers,
                "digest": file.digest,
                "signature": file.signature,
            }));
            Ok(())
        }
        Command::Verify {
            group,
            signature,
            request,
        } => {
            let public = store::read_json::<GroupFile>(&group)?.public_key_package()?;
            let file: SignatureFile = store::read_json(&signature)?;
            let digest = hex::decode(&file.digest)
                .map_err(|_| Error::Invalid("digest is not hex".into()))?;
            if let Some(path) = request {
                let request: SpendRequest = store::read_json(&path)?;
                if request.digest()[..] != digest[..] {
                    return Err(Error::Invalid(
                        "signature was made for a different request".into(),
                    ));
                }
            }
            let bytes = hex::decode(&file.signature)
                .map_err(|_| Error::Invalid("signature is not hex".into()))?;
            let sig = Signature::deserialize(&bytes)?;
            signing::verify(public.verifying_key(), &digest, &sig)?;
            print_json(&json!({
                "ok": true,
                "request": file.request_id,
                "signers": file.signers,
                "address": taproot::address(public.verifying_key(), Network::Mainnet)?,
            }));
            Ok(())
        }
        Command::Refresh {
            group,
            shares,
            out_dir,
            passphrase_env,
        } => {
            let group_file: GroupFile = store::read_json(&group)?;
            let public = group_file.public_key_package()?;
            let pass = passphrase(&passphrase_env)?;
            let current = load_shares(&shares, &pass)?;
            let keys = refresh::refresh_with_dealer(&public, &current, &mut OsRng)?;
            write_group(&out_dir, &group_file.keygen, &keys, &pass)
        }
    }
}

fn passphrase(var: &str) -> Result<Zeroizing<String>, Error> {
    let value = Zeroizing::new(std::env::var(var).unwrap_or_default());
    if value.chars().count() < 8 {
        return Err(Error::Invalid(format!(
            "set {var} to a passphrase of at least 8 characters"
        )));
    }
    Ok(value)
}

fn load_shares(paths: &[PathBuf], pass: &str) -> Result<Vec<(u16, KeyPackage)>, Error> {
    paths
        .iter()
        .map(|path| {
            let file: ShareFile = store::read_json(path)?;
            Ok((file.index, store::decrypt_share(&file, pass.as_bytes())?))
        })
        .collect()
}

fn write_group(dir: &Path, keygen: &str, keys: &GroupKeys, pass: &str) -> Result<(), Error> {
    std::fs::create_dir_all(dir)
        .map_err(|e| Error::Invalid(format!("cannot create {}: {e}", dir.display())))?;
    let group = GroupFile::new(keygen, &keys.public)?;
    let mut share_paths = Vec::new();
    for (index, key) in &keys.shares {
        let file = store::encrypt_share(
            *index,
            key,
            pass.as_bytes(),
            KdfParams::default(),
            &mut OsRng,
        )?;
        let path = dir.join(format!("share-{index}.json"));
        store::write_json_new(&path, &file, true)?;
        share_paths.push(path.display().to_string());
    }
    store::write_json_new(&dir.join("group.json"), &group, false)?;
    print_json(&json!({
        "ok": true,
        "keygen": keygen,
        "threshold": group.threshold,
        "total": group.total,
        "group_key": group.x_only,
        "address": group.address_mainnet,
        "testnet_address": group.address_testnet,
        "shares": share_paths,
    }));
    Ok(())
}

fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_default()
    );
}
