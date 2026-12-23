// Distributed key generation for a threshold vault, using the Zcash Foundation FROST crate's DKG
// (Pedersen / Feldman, with a proof of possession of each member's contribution). Nobody, the vault's
// creator included, ever holds the group secret. This file only moves bytes in and out of the crate; it
// does no cryptography of its own.
//
// Message flow (each member runs one `WasmDkg`; identifiers are slot + 1):
//   1. `round1Package()`               broadcast to everyone
//   2. `round2(round1 of the others)`  one package per other member, each to be sent to that member only
//                                        (encrypted: it holds a secret share)
//   3. `finish(round1 of the others, round2 addressed to me)`  checks every share and every proof;
//                                        on any failure the error names the member responsible
use std::collections::BTreeMap;

use frost_ristretto255 as frost;
use serde_json::{json, Value};
use tari_common::configuration::Network;
use tari_common_types::types::{CompressedPublicKey, PrivateKey};
use tari_utilities::hex::Hex;
use wasm_bindgen::prelude::*;

use super::MAX_VAULT_MEMBERS;

/// FROST wants `rand_core` 0.6; the rest of the crate uses a newer `rand`. This feeds FROST bytes from
/// the same operating-system source the rest of the crate already uses (also in the browser build).
pub(crate) struct FrostRng;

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

/// A deterministic byte stream for a seed-recoverable key generation: Blake2b-512 in counter mode over a
/// 64-byte key derived from the wallet seed and the vault's whole definition. Used for `part1` only, which
/// draws the polynomial coefficients and the proof-of-possession nonce from it. Both are then fixed
/// functions of that key, and so is everything the proof's challenge covers (identifier, commitment, nonce
/// point), so a rerun reproduces the identical round 1 package and never signs a different challenge with
/// the same nonce.
pub(crate) struct SeedRng {
    key: [u8; 64],
    counter: u64,
    buf: [u8; 64],
    pos: usize,
}

impl SeedRng {
    pub(crate) fn new(key: [u8; 64]) -> Self {
        SeedRng { key, counter: 0, buf: [0u8; 64], pos: 64 }
    }
    fn refill(&mut self) {
        use blake2::{digest::consts::U64, Blake2b, Digest};
        let mut h = Blake2b::<U64>::new();
        h.update(b"outruna-vault-dkg-stream-v1");
        h.update(self.key);
        h.update(self.counter.to_le_bytes());
        self.buf.copy_from_slice(&h.finalize());
        self.counter += 1;
        self.pos = 0;
    }
}

impl Drop for SeedRng {
    fn drop(&mut self) {
        self.key = [0u8; 64];
        self.buf = [0u8; 64];
    }
}

impl frost::rand_core::RngCore for SeedRng {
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
        for byte in dest.iter_mut() {
            if self.pos == 64 {
                self.refill();
            }
            *byte = self.buf[self.pos];
            self.pos += 1;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), frost::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl frost::rand_core::CryptoRng for SeedRng {}

fn id(i: u16) -> Result<frost::Identifier, String> {
    frost::Identifier::try_from(i).map_err(|_| "invalid member identifier".to_string())
}

fn hex(bytes: &[u8]) -> String {
    tari_utilities::hex::to_hex(bytes)
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    Vec::<u8>::from_hex(text).map_err(|_| "invalid hex".to_string())
}

fn parse_map(text: &str, limit: usize) -> Result<BTreeMap<u16, Vec<u8>>, String> {
    if text.len() > 512 * 1024 {
        return Err("dkg: message too large".to_string());
    }
    let value: Value = serde_json::from_str(text).map_err(|_| "dkg: invalid json".to_string())?;
    let object = value.as_object().ok_or("dkg: expected an object")?;
    if object.len() > limit {
        return Err("dkg: too many packages".to_string());
    }
    let mut out = BTreeMap::new();
    for (key, value) in object {
        let who: u16 = key.parse().map_err(|_| "dkg: bad identifier".to_string())?;
        if who == 0 || who as usize > MAX_VAULT_MEMBERS {
            return Err("dkg: bad identifier".to_string());
        }
        out.insert(who, unhex(value.as_str().ok_or("dkg: expected hex")?)?);
    }
    Ok(out)
}

/// One member's side of the key generation.
#[wasm_bindgen]
pub struct WasmDkg {
    me: u16,
    n: u16,
    m: u16,
    network: Network,
    round1_secret: Option<frost::keys::dkg::round1::SecretPackage>,
    round1_package: Vec<u8>,
    round2_secret: Option<frost::keys::dkg::round2::SecretPackage>,
    /// The round 2 packages produced for the others (JSON), kept so a page that reloads between making
    /// them and posting them can still send them.
    round2_out: Option<String>,
    share: Option<PrivateKey>,
}

#[wasm_bindgen]
impl WasmDkg {
    /// `identifier` is this member's slot + 1.
    #[wasm_bindgen(constructor)]
    pub fn new(network: &str, identifier: u32, n: u32, m: u32) -> Result<WasmDkg, String> {
        let network: Network = network.parse().map_err(|_| "invalid network".to_string())?;
        if m < 2 || m > n || n as usize > MAX_VAULT_MEMBERS || identifier == 0 || identifier > n {
            return Err("dkg: invalid parameters".to_string());
        }
        let (secret, package) = frost::keys::dkg::part1(id(identifier as u16)?, n as u16, m as u16, FrostRng)
            .map_err(|e| format!("dkg round 1: {e}"))?;
        Ok(WasmDkg {
            me: identifier as u16,
            n: n as u16,
            m: m as u16,
            network,
            round1_secret: Some(secret),
            round1_package: package.serialize().map_err(|e| format!("dkg round 1: {e}"))?,
            round2_secret: None,
            round2_out: None,
            share: None,
        })
    }

    /// A seed-recoverable member: the same wallet and the same vault definition always give the same
    /// contribution, so the share can be rebuilt later from the seed and the other members' packages (which
    /// are encrypted to this member's address). `definition_hex` is the 32-byte hash of the vault's whole
    /// definition, computed by the caller from the description every member checked; never the id alone.
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(wallet: &crate::wallet::WasmWallet, identifier: u32, n: u32, m: u32, definition_hex: &str) -> Result<WasmDkg, String> {
        if m < 2 || m > n || n as usize > MAX_VAULT_MEMBERS || identifier == 0 || identifier > n {
            return Err("dkg: invalid parameters".to_string());
        }
        let bytes = unhex(definition_hex)?;
        let definition: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "dkg: the vault definition hash must be 32 bytes".to_string())?;
        if definition == [0u8; 32] {
            return Err("dkg: invalid vault definition hash".to_string());
        }
        let seed = wallet.derive_vault_dkg_seed(&definition, identifier as u16, n as u16, m as u16)?;
        let network = wallet.network_for_dkg();
        let (secret, package) = frost::keys::dkg::part1(id(identifier as u16)?, n as u16, m as u16, SeedRng::new(seed))
            .map_err(|e| format!("dkg round 1: {e}"))?;
        Ok(WasmDkg {
            me: identifier as u16,
            n: n as u16,
            m: m as u16,
            network,
            round1_secret: Some(secret),
            round1_package: package.serialize().map_err(|e| format!("dkg round 1: {e}"))?,
            round2_secret: None,
            round2_out: None,
            share: None,
        })
    }

    /// The state needed to carry on after a page reload (hex and JSON; **secret**: store it sealed, as a
    /// share would be). Not available once the key is finished (the share is exported instead).
    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Result<String, String> {
        if self.share.is_some() {
            return Err("dkg: already finished".to_string());
        }
        let r1 = match &self.round1_secret {
            Some(s) => Some(hex(&s.serialize().map_err(|e| format!("dkg: {e}"))?)),
            None => None,
        };
        let r2 = match &self.round2_secret {
            Some(s) => Some(hex(&s.serialize().map_err(|e| format!("dkg: {e}"))?)),
            None => None,
        };
        Ok(json!({
            "network": self.network.as_key_str(), "me": self.me, "n": self.n, "m": self.m,
            "round1Package": hex(&self.round1_package), "round1Secret": r1, "round2Secret": r2, "round2Out": self.round2_out,
        })
        .to_string())
    }

    /// Restores a member's key generation from `exportState`.
    #[wasm_bindgen(js_name = fromState)]
    pub fn from_state(state: &str) -> Result<WasmDkg, String> {
        let v: Value = serde_json::from_str(state).map_err(|_| "dkg: invalid state".to_string())?;
        let num = |k: &str| v.get(k).and_then(Value::as_u64).ok_or_else(|| "dkg: invalid state".to_string());
        let (me, n, m) = (num("me")? as u32, num("n")? as u32, num("m")? as u32);
        if m < 2 || m > n || n as usize > MAX_VAULT_MEMBERS || me == 0 || me > n {
            return Err("dkg: invalid state".to_string());
        }
        let network: Network = v.get("network").and_then(Value::as_str).ok_or("dkg: invalid state")?.parse().map_err(|_| "invalid network".to_string())?;
        let opt = |k: &str| -> Result<Option<Vec<u8>>, String> {
            match v.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(h)) => Ok(Some(unhex(h)?)),
                _ => Err("dkg: invalid state".to_string()),
            }
        };
        let round1_secret = match opt("round1Secret")? {
            Some(b) => Some(frost::keys::dkg::round1::SecretPackage::deserialize(&b).map_err(|_| "dkg: invalid state".to_string())?),
            None => None,
        };
        let round2_secret = match opt("round2Secret")? {
            Some(b) => Some(frost::keys::dkg::round2::SecretPackage::deserialize(&b).map_err(|_| "dkg: invalid state".to_string())?),
            None => None,
        };
        if round1_secret.is_some() == round2_secret.is_some() {
            return Err("dkg: invalid state".to_string());
        }
        let round1_package = opt("round1Package")?.ok_or("dkg: invalid state")?;
        let round2_out = match v.get("round2Out") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.len() < 512 * 1024 => Some(s.clone()),
            _ => return Err("dkg: invalid state".to_string()),
        };
        Ok(WasmDkg { me: me as u16, n: n as u16, m: m as u16, network, round1_secret, round1_package, round2_secret, round2_out, share: None })
    }

    /// The round 2 packages already produced (JSON as `round2` returns it), or an empty string.
    #[wasm_bindgen(js_name = round2Output)]
    pub fn round2_output(&self) -> String {
        self.round2_out.clone().unwrap_or_default()
    }

    /// This member's public round 1 package (hex), to be broadcast.
    #[wasm_bindgen(js_name = round1Package)]
    pub fn round1_package(&self) -> String {
        hex(&self.round1_package)
    }

    /// Takes everyone else's round 1 packages as `{"<identifier>": hex}` and returns the round 2 packages as
    /// `{"<recipient identifier>": hex}`. Each must reach only its recipient, encrypted.
    #[wasm_bindgen]
    pub fn round2(&mut self, round1_json: &str) -> Result<String, String> {
        let others = self.others(round1_json)?;
        let mut packages = BTreeMap::new();
        for (who, bytes) in &others {
            let package = frost::keys::dkg::round1::Package::deserialize(bytes).map_err(|_| format!("dkg: member {who} sent an unreadable package"))?;
            packages.insert(id(*who)?, package);
        }
        let secret = self.round1_secret.take().ok_or("dkg: round 2 already done")?;
        let (secret2, out) = frost::keys::dkg::part2(secret, &packages).map_err(|e| format!("dkg round 2: {}", blame(&e)))?;
        self.round2_secret = Some(secret2);
        let mut result = serde_json::Map::new();
        for who in others.keys() {
            let package = out.get(&id(*who)?).ok_or("dkg: missing package")?;
            result.insert(who.to_string(), Value::String(hex(&package.serialize().map_err(|e| format!("dkg: {e}"))?)));
        }
        let text = Value::Object(result).to_string();
        self.round2_out = Some(text.clone());
        Ok(text)
    }

    /// Takes everyone else's round 1 packages and the round 2 packages addressed to this member
    /// (both as `{"<sender identifier>": hex}`). Checks every share against its sender's commitments and
    /// every proof of possession. On success returns the public result as
    /// `{"groupKeyHex": ..., "sharesHex": [public share of identifier 1, 2, ...]}`; the secret share stays
    /// inside this object. On failure the error names the member whose package was bad.
    #[wasm_bindgen]
    pub fn finish(&mut self, round1_json: &str, round2_json: &str) -> Result<String, String> {
        let others = self.others(round1_json)?;
        let received = parse_map(round2_json, self.n as usize - 1)?;
        if received.keys().ne(others.keys()) {
            return Err("dkg: need exactly one round 2 package from every other member".to_string());
        }
        let mut r1 = BTreeMap::new();
        let mut r2 = BTreeMap::new();
        for (who, bytes) in &others {
            r1.insert(id(*who)?, frost::keys::dkg::round1::Package::deserialize(bytes).map_err(|_| format!("dkg: member {who} sent an unreadable package"))?);
        }
        for (who, bytes) in &received {
            r2.insert(id(*who)?, frost::keys::dkg::round2::Package::deserialize(bytes).map_err(|_| format!("dkg: member {who} sent an unreadable share"))?);
        }
        let secret2 = self.round2_secret.as_ref().ok_or("dkg: round 2 not done")?;
        let (key_package, public) = frost::keys::dkg::part3(secret2, &r1, &r2).map_err(|e| format!("dkg round 3: {}", blame(&e)))?;
        let group = CompressedPublicKey::from_canonical_bytes_vec(&public.verifying_key().serialize().map_err(|e| e.to_string())?)?;
        let mut shares = Vec::new();
        for i in 1..=self.n {
            let share = public.verifying_shares().get(&id(i)?).ok_or("dkg: missing public share")?;
            shares.push(CompressedPublicKey::from_canonical_bytes_vec(&share.serialize().map_err(|e| e.to_string())?)?.to_hex());
        }
        let secret = PrivateKey::from_canonical_bytes_vec(&key_package.signing_share().serialize())?;
        // The share must match this member's own public share.
        if CompressedPublicKey::from_secret_key(&secret).to_hex() != shares[self.me as usize - 1] {
            return Err("dkg: the finished share does not match its public share".to_string());
        }
        self.share = Some(secret);
        Ok(json!({ "groupKeyHex": group.to_hex(), "sharesHex": shares, "threshold": self.m, "members": self.n }).to_string())
    }

    /// The secret share (hex), to be stored encrypted and backed up. Only after `finish`.
    #[wasm_bindgen(js_name = exportShare)]
    pub fn export_share(&self) -> Result<String, String> {
        self.share.as_ref().map(|s| s.to_hex()).ok_or_else(|| "dkg: not finished".to_string())
    }

    #[wasm_bindgen(getter)]
    pub fn network(&self) -> String {
        self.network.as_key_str().to_string()
    }
}

impl WasmDkg {
    fn others(&self, round1_json: &str) -> Result<BTreeMap<u16, Vec<u8>>, String> {
        let others = parse_map(round1_json, self.n as usize - 1)?;
        if others.contains_key(&self.me) || others.len() != self.n as usize - 1 || others.keys().any(|k| *k > self.n) {
            return Err("dkg: need exactly one round 1 package from every other member".to_string());
        }
        Ok(others)
    }
}

/// An error from the crate, naming the culprit where it knows one.
fn blame(e: &frost::Error) -> String {
    match e.culprit() {
        Some(who) => format!("{e} (member {})", identifier_number(&who)),
        None => e.to_string(),
    }
}

/// The small integer behind an identifier (1..=12): its first serialized byte.
fn identifier_number(who: &frost::Identifier) -> u16 {
    who.serialize().first().copied().unwrap_or(0) as u16
}

trait FromCanonical: Sized {
    fn from_canonical_bytes_vec(bytes: &[u8]) -> Result<Self, String>;
}
impl FromCanonical for CompressedPublicKey {
    fn from_canonical_bytes_vec(bytes: &[u8]) -> Result<Self, String> {
        use tari_utilities::ByteArray;
        CompressedPublicKey::from_canonical_bytes(bytes).map_err(|_| "dkg: invalid point".to_string())
    }
}
impl FromCanonical for PrivateKey {
    fn from_canonical_bytes_vec(bytes: &[u8]) -> Result<Self, String> {
        use tari_utilities::ByteArray;
        PrivateKey::from_canonical_bytes(bytes).map_err(|_| "dkg: invalid scalar".to_string())
    }
}
