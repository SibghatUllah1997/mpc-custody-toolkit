//! Two ways to create a t-of-n FROST key: a trusted dealer, or a DKG where no
//! single machine ever sees the full private key.

use std::collections::BTreeMap;

use frost::keys::dkg::{round1, round2};
use frost::keys::{IdentifierList, KeyPackage, PublicKeyPackage, Tweak};
use frost::Identifier;
use frost_secp256k1_tr as frost;
use rand_core::{CryptoRng, RngCore};

use crate::Error;

/// Key shares (one per participant, by 1-based index) plus the public group data.
///
/// The group verifying key is already the BIP-341 key-path output key, so it
/// can be put straight into a `bc1p` address.
pub struct GroupKeys {
    pub shares: Vec<(u16, KeyPackage)>,
    pub public: PublicKeyPackage,
}

/// FROST identifier for a 1-based participant index.
pub fn identifier(index: u16) -> Result<Identifier, Error> {
    Ok(Identifier::try_from(index)?)
}

fn check_threshold(threshold: u16, total: u16) -> Result<(), Error> {
    if threshold < 2 || threshold > total {
        return Err(Error::BadThreshold { threshold, total });
    }
    Ok(())
}

/// One machine creates the key and hands out shares.
///
/// Simple, but the dealer sees the whole key for a moment. The output is
/// tweaked with an unspendable script path (BIP-341), the same thing the DKG
/// path does, so both give a key-path-only Taproot key.
pub fn trusted_dealer<R: RngCore + CryptoRng>(
    threshold: u16,
    total: u16,
    rng: &mut R,
) -> Result<GroupKeys, Error> {
    check_threshold(threshold, total)?;
    let (secret_shares, public) =
        frost::keys::generate_with_dealer(total, threshold, IdentifierList::Default, &mut *rng)?;
    let mut shares = Vec::with_capacity(total as usize);
    for index in 1..=total {
        let share = secret_shares
            .get(&identifier(index)?)
            .cloned()
            .ok_or_else(|| Error::Invalid(format!("dealer produced no share {index}")))?;
        // try_from checks the share against the dealer's VSS commitment.
        let key = KeyPackage::try_from(share)?;
        shares.push((index, key.tweak::<&[u8]>(None)));
    }
    Ok(GroupKeys {
        shares,
        public: public.tweak::<&[u8]>(None),
    })
}

/// Run the three-part Pedersen DKG for every participant inside one process.
///
/// Real signers would run this on separate machines and pass the round
/// packages over authenticated channels (round 2 packages must also be
/// encrypted). Here the "network" is a map, which keeps the demo honest about
/// what each party sends and receives.
pub fn dkg<R: RngCore + CryptoRng>(
    threshold: u16,
    total: u16,
    rng: &mut R,
) -> Result<GroupKeys, Error> {
    check_threshold(threshold, total)?;
    let parties = (1..=total)
        .map(|index| Ok((index, identifier(index)?)))
        .collect::<Result<Vec<_>, Error>>()?;

    let mut round1_secrets = BTreeMap::new();
    let mut round1_broadcast: BTreeMap<Identifier, round1::Package> = BTreeMap::new();
    for (_, id) in &parties {
        let (secret, package) = frost::keys::dkg::part1(*id, total, threshold, &mut *rng)?;
        round1_secrets.insert(*id, secret);
        round1_broadcast.insert(*id, package);
    }

    let mut round2_secrets = BTreeMap::new();
    let mut inboxes: BTreeMap<Identifier, BTreeMap<Identifier, round2::Package>> = BTreeMap::new();
    for (_, id) in &parties {
        let secret = round1_secrets
            .remove(id)
            .ok_or_else(|| Error::Invalid("missing round 1 secret".into()))?;
        let (round2_secret, outgoing) =
            frost::keys::dkg::part2(secret, &from_others(&round1_broadcast, id))?;
        round2_secrets.insert(*id, round2_secret);
        for (to, package) in outgoing {
            inboxes.entry(to).or_default().insert(*id, package);
        }
    }

    let mut shares = Vec::with_capacity(total as usize);
    let mut public: Option<PublicKeyPackage> = None;
    for (index, id) in &parties {
        let round2_secret = round2_secrets
            .get(id)
            .ok_or_else(|| Error::Invalid("missing round 2 secret".into()))?;
        let received = inboxes.remove(id).unwrap_or_default();
        let (key, group) = frost::keys::dkg::part3(
            round2_secret,
            &from_others(&round1_broadcast, id),
            &received,
        )?;
        match &public {
            Some(first) if first.verifying_key() != group.verifying_key() => {
                return Err(Error::DkgMismatch)
            }
            Some(_) => {}
            None => public = Some(group),
        }
        shares.push((*index, key));
    }
    let public = public.ok_or_else(|| Error::Invalid("dkg had no participants".into()))?;
    Ok(GroupKeys { shares, public })
}

fn from_others<T: Clone>(
    all: &BTreeMap<Identifier, T>,
    me: &Identifier,
) -> BTreeMap<Identifier, T> {
    all.iter()
        .filter(|(id, _)| *id != me)
        .map(|(id, value)| (*id, value.clone()))
        .collect()
}
