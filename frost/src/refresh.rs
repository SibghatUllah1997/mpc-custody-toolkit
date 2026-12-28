//! Proactive share refresh: every holder gets a new share for the same group
//! key, and old shares stop combining with new ones.

use std::collections::BTreeSet;

use frost::keys::{KeyPackage, PublicKeyPackage};
use frost_secp256k1_tr as frost;

use rand_core::{CryptoRng, RngCore};

use crate::keygen::GroupKeys;
use crate::Error;

/// Trusted-dealer refresh using frost-core's refresh module.
///
/// The dealer only creates shares of zero, so it never learns the key. Any
/// participant left out of `shares` is dropped from the group, which is how a
/// lost or suspect share gets retired.
pub fn refresh_with_dealer<R: RngCore + CryptoRng>(
    public: &PublicKeyPackage,
    shares: &[(u16, KeyPackage)],
    rng: &mut R,
) -> Result<GroupKeys, Error> {
    let mut seen = BTreeSet::new();
    for (index, key) in shares {
        if !seen.insert(*index) {
            return Err(Error::DuplicateSigner(*index));
        }
        if key.verifying_key() != public.verifying_key() {
            return Err(Error::WrongGroup(*index));
        }
    }
    let ids: Vec<_> = shares.iter().map(|(_, key)| *key.identifier()).collect();
    let (zero_shares, new_public) =
        frost::keys::refresh::compute_refreshing_shares(public.clone(), &ids, rng)?;

    let mut refreshed = Vec::with_capacity(shares.len());
    for zero in zero_shares {
        let (index, current) = shares
            .iter()
            .find(|(_, key)| key.identifier() == zero.identifier())
            .ok_or_else(|| Error::Invalid("refresh returned an unknown participant".into()))?;
        refreshed.push((*index, frost::keys::refresh::refresh_share(zero, current)?));
    }
    refreshed.sort_by_key(|(index, _)| *index);

    if new_public.verifying_key() != public.verifying_key() {
        return Err(Error::RefreshChangedKey);
    }
    Ok(GroupKeys {
        shares: refreshed,
        public: new_public,
    })
}
