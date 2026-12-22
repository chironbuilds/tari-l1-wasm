// Feasibility spike: does the Zcash Foundation FROST DKG (frost-ristretto255) produce keys that
// are the same objects as Tari's Ristretto keys, and do Lagrange-weighted shares add up to the
// group key for every quorum? If so, the existing additive round can sign for a threshold key.
use std::collections::BTreeMap;

use frost_ristretto255 as frost;
use tari_common_types::types::{CompressedPublicKey, PrivateKey};
use tari_crypto::keys::PublicKey as _;
use tari_utilities::ByteArray;

/// FROST wants `rand_core` 0.6; the rest of the crate uses a newer `rand`. This feeds FROST bytes from
/// the same operating-system source the rest of the crate already uses (also in the browser build).
struct FrostRng;

impl frost::rand_core::RngCore for FrostRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand::Rng::fill_bytes(&mut rand::rng(), dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), frost::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl frost::rand_core::CryptoRng for FrostRng {}

fn id(i: u16) -> frost::Identifier {
    frost::Identifier::try_from(i).unwrap()
}

/// Runs the DKG for n participants and threshold m; returns each participant's key package and the public package.
pub(crate) fn dkg(m: u16, n: u16) -> (BTreeMap<frost::Identifier, frost::keys::KeyPackage>, frost::keys::PublicKeyPackage) {
    let mut rng = FrostRng;
    let mut r1_secret = BTreeMap::new();
    let mut r1_pub = BTreeMap::new();
    for i in 1..=n {
        let (s, p) = frost::keys::dkg::part1(id(i), n, m, &mut rng).unwrap();
        r1_secret.insert(id(i), s);
        r1_pub.insert(id(i), p);
    }
    let mut r2_secret = BTreeMap::new();
    let mut r2_inbox: BTreeMap<frost::Identifier, BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>> = BTreeMap::new();
    for i in 1..=n {
        let others: BTreeMap<_, _> = r1_pub.iter().filter(|(k, _)| **k != id(i)).map(|(k, v)| (*k, v.clone())).collect();
        let (s, out) = frost::keys::dkg::part2(r1_secret.remove(&id(i)).unwrap(), &others).unwrap();
        r2_secret.insert(id(i), s);
        for (to, pkg) in out {
            r2_inbox.entry(to).or_default().insert(id(i), pkg);
        }
    }
    let mut packages = BTreeMap::new();
    let mut public = None;
    for i in 1..=n {
        let others: BTreeMap<_, _> = r1_pub.iter().filter(|(k, _)| **k != id(i)).map(|(k, v)| (*k, v.clone())).collect();
        let (kp, pp) = frost::keys::dkg::part3(&r2_secret[&id(i)], &others, &r2_inbox[&id(i)]).unwrap();
        packages.insert(id(i), kp);
        public = Some(pp);
    }
    (packages, public.unwrap())
}

pub(crate) fn tari_secret(bytes: &[u8]) -> PrivateKey {
    PrivateKey::from_canonical_bytes(bytes).expect("canonical scalar")
}

pub(crate) fn tari_public(bytes: &[u8]) -> CompressedPublicKey {
    CompressedPublicKey::from_canonical_bytes(bytes).expect("canonical point")
}

/// Lagrange coefficient at zero for `who` among `quorum`, as a Tari scalar.
fn lagrange(who: u16, quorum: &[u16]) -> PrivateKey {
    let mut num = PrivateKey::from(1u64);
    let mut den = PrivateKey::from(1u64);
    for &j in quorum {
        if j != who {
            num = &num * &PrivateKey::from(j as u64);
            den = &den * &(&PrivateKey::from(j as u64) - &PrivateKey::from(who as u64));
        }
    }
    &num * &den.invert().expect("distinct identifiers")
}

#[test]
fn frost_keys_are_tari_keys_and_weighted_shares_sum_to_the_group_key() {
    for (m, n) in [(2u16, 3u16), (3, 5), (5, 7)] {
        let (packages, public) = dkg(m, n);
        let group = tari_public(&public.verifying_key().serialize().unwrap());
        // every participant agrees on the group key
        for kp in packages.values() {
            assert_eq!(tari_public(&kp.verifying_key().serialize().unwrap()), group);
        }
        // the public share of each participant is secret * G in Tari's own arithmetic
        for (i, kp) in &packages {
            let s = tari_secret(&kp.signing_share().serialize());
            assert_eq!(CompressedPublicKey::from_secret_key(&s), tari_public(&kp.verifying_share().serialize().unwrap()), "share {i:?}");
        }
        // for every m-subset, sum of lambda_i * s_i is the group secret: sum * G == Y
        let ids: Vec<u16> = (1..=n).collect();
        let mut checked = 0;
        for mask in 0u32..(1 << n) {
            if mask.count_ones() as usize != m as usize {
                continue;
            }
            let quorum: Vec<u16> = ids.iter().copied().filter(|i| mask & (1 << (i - 1)) != 0).collect();
            let mut sum = PrivateKey::default();
            for &i in &quorum {
                let s = tari_secret(&packages[&id(i)].signing_share().serialize());
                sum = &sum + &(&lagrange(i, &quorum) * &s);
            }
            assert_eq!(CompressedPublicKey::from_secret_key(&sum), group, "quorum {quorum:?}");
            checked += 1;
        }
        assert!(checked > 0);
    }
}
