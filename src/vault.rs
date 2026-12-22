// Copyright 2026 The Tari Project
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
// disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
// following disclaimer in the documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
// products derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
// INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
// USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

pub mod round;
pub mod wasm;
pub mod dkg;
#[cfg(test)]
mod frost_spike;

use sha2::{Digest, Sha512};
use tari_common::configuration::Network;
use tari_common_types::{
    tari_address::{TariAddress, TariAddressFeatures},
    types::{
        CommitmentFactory, CompressedCommitment, CompressedPublicKey, FixedHash, PrivateKey,
        UncompressedPublicKey, WalletMessageSchnorrSignature,
    },
};
use tari_crypto::commitment::HomomorphicCommitmentFactory;
use tari_transaction_components::transaction_components::{
    EncryptedData,
    one_sided::{public_key_to_output_encryption_key, public_key_to_output_spending_key},
};
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_script::{Opcode, TariScript};
use tari_transaction_components::transaction_components::TransactionOutput;
use tari_utilities::{ByteArray, hex::Hex};

use crate::hashing::blake2b_256_hex;

/// Largest supported member count. Quorum validation enumerates every threshold-sized subset
/// (at most C(12,6) = 924), and every member key sits in the output script on chain.
pub const MAX_VAULT_MEMBERS: usize = 12;

#[derive(Clone)]
pub struct VaultPolicy {
    network: Network,
    threshold: usize,
    members: Vec<CompressedPublicKey>,
    /// Optional audit public key. When present it is committed to by the policy id, so the script
    /// (which carries the policy id) commits to it. See `audit_open` for what its secret can do.
    audit: Option<CompressedPublicKey>,
    /// Set for a threshold (FROST-keyed) vault: the single group key the chain sees. `members` then
    /// holds each member's public share (identifier = index + 1), not an independent signing key.
    group: Option<CompressedPublicKey>,
    id: FixedHash,
}

/// The Lagrange coefficient at zero for `who` among the identifiers `ids` (all distinct, non-zero).
fn lagrange_at_zero(ids: &[u64], who: u64) -> Option<PrivateKey> {
    if who == 0 || !ids.contains(&who) {
        return None;
    }
    let mut num = PrivateKey::from(1u64);
    let mut den = PrivateKey::from(1u64);
    for &j in ids {
        if j == 0 {
            return None;
        }
        if j != who {
            num = &num * &PrivateKey::from(j);
            den = &den * &(&PrivateKey::from(j) - &PrivateKey::from(who));
        }
    }
    Some(&num * &den.invert()?)
}

impl VaultPolicy {
    pub fn enrollment_id(
        network: Network,
        threshold: usize,
        members: &[CompressedPublicKey],
    ) -> FixedHash {
        Self::enrollment_id_with_audit(network, threshold, members, None)
    }

    /// The policy id. Without an audit key this is the original v1 id byte for byte, so existing
    /// vaults are unaffected. With one it is a different, domain-separated v2 id that also hashes the
    /// audit key, so a proof of possession for one cannot enrol the other.
    pub fn enrollment_id_with_audit(
        network: Network,
        threshold: usize,
        members: &[CompressedPublicKey],
        audit: Option<&CompressedPublicKey>,
    ) -> FixedHash {
        let list = members
            .iter()
            .map(|member| member.to_hex())
            .collect::<Vec<_>>()
            .join(":");
        let message = match audit {
            None => format!(
                "outruna-tari-vault-policy-v1:{}:{}:{}:{}",
                network.as_byte(),
                threshold,
                members.len(),
                list
            ),
            Some(audit) => format!(
                "outruna-tari-vault-policy-v2:{}:{}:{}:{}:audit:{}",
                network.as_byte(),
                threshold,
                members.len(),
                list,
                audit.to_hex()
            ),
        };
        FixedHash::from_hex(&blake2b_256_hex(message.as_bytes())).expect("32-byte digest")
    }

    /// Builds a `threshold`-of-`members.len()` policy. Every member must prove possession of its
    /// key over the policy id (blocks rogue-key attacks), keys must be strictly ascending, and
    /// every possible quorum must aggregate to a non-identity key.
    pub fn enroll(
        network: Network,
        threshold: usize,
        members: Vec<CompressedPublicKey>,
        proofs: &[WalletMessageSchnorrSignature],
    ) -> Option<Self> {
        Self::enroll_with_audit(network, threshold, members, None, proofs)
    }

    /// As `enroll`, with an optional audit key. The audit key must be a valid non-identity point
    /// that is not a member key and not the aggregate key of any quorum: it is only ever used to
    /// decrypt, and this keeps it from ever being a key the script could accept as authority.
    pub fn enroll_with_audit(
        network: Network,
        threshold: usize,
        members: Vec<CompressedPublicKey>,
        audit: Option<CompressedPublicKey>,
        proofs: &[WalletMessageSchnorrSignature],
    ) -> Option<Self> {
        let n = members.len();
        if threshold < 2 || threshold > n || n > MAX_VAULT_MEMBERS || proofs.len() != n {
            return None;
        }
        if !members
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
        {
            return None;
        }
        if let Some(audit) = &audit {
            if audit.to_public_key().ok()? == Default::default() || members.contains(audit) {
                return None;
            }
        }
        let id = Self::enrollment_id_with_audit(network, threshold, &members, audit.as_ref());
        for (member, proof) in members.iter().zip(proofs) {
            let key = member.to_public_key().ok()?;
            if key == Default::default()
                || *proof.get_public_nonce() == Default::default()
                || !proof.verify(&key, id.as_bytes())
            {
                return None;
            }
        }
        let policy = Self {
            network,
            threshold,
            members,
            audit,
            group: None,
            id,
        };
        for mask in 0u32..(1u32 << n) {
            if mask.count_ones() as usize != threshold {
                continue;
            }
            let quorum: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
            let key = policy.quorum(&quorum)?;
            if policy.audit.as_ref() == Some(&key) {
                return None;
            }
        }
        Some(policy)
    }

    pub fn audit(&self) -> Option<&CompressedPublicKey> {
        self.audit.as_ref()
    }

    pub fn is_threshold(&self) -> bool {
        self.group.is_some()
    }

    pub fn group(&self) -> Option<&CompressedPublicKey> {
        self.group.as_ref()
    }

    /// The id of a threshold policy. A different, domain-separated string from the multisig ids, and it
    /// covers the group key and every public share, so a proof made for one policy enrols no other.
    pub fn enrollment_id_threshold(
        network: Network,
        threshold: usize,
        group: &CompressedPublicKey,
        shares: &[CompressedPublicKey],
        audit: Option<&CompressedPublicKey>,
    ) -> FixedHash {
        let list = shares.iter().map(|s| s.to_hex()).collect::<Vec<_>>().join(":");
        let mut message = format!(
            "outruna-tari-vault-policy-v3-threshold:{}:{}:{}:{}:{}",
            network.as_byte(),
            threshold,
            shares.len(),
            group.to_hex(),
            list
        );
        if let Some(audit) = audit {
            message.push_str(&format!(":audit:{}", audit.to_hex()));
        }
        FixedHash::from_hex(&blake2b_256_hex(message.as_bytes())).expect("32-byte digest")
    }

    /// Builds a threshold policy from the output of a key generation: the group key and each member's
    /// public share (identifier = position + 1). Every member proves possession of their share over the
    /// policy id, the shares must be distinct, and *every* m-subset of them must interpolate to exactly
    /// the group key, which holds only if all shares lie on one polynomial of degree m - 1 through it.
    pub fn enroll_threshold(
        network: Network,
        threshold: usize,
        group: CompressedPublicKey,
        shares: Vec<CompressedPublicKey>,
        audit: Option<CompressedPublicKey>,
        proofs: &[WalletMessageSchnorrSignature],
    ) -> Option<Self> {
        let n = shares.len();
        if threshold < 2 || threshold > n || n > MAX_VAULT_MEMBERS || proofs.len() != n {
            return None;
        }
        let group_point = group.to_public_key().ok()?;
        if group_point == Default::default() {
            return None;
        }
        for (i, share) in shares.iter().enumerate() {
            if share.to_public_key().ok()? == Default::default() || shares[..i].contains(share) || *share == group {
                return None;
            }
        }
        if let Some(audit) = &audit {
            if audit.to_public_key().ok()? == Default::default() || shares.contains(audit) || *audit == group {
                return None;
            }
        }
        let id = Self::enrollment_id_threshold(network, threshold, &group, &shares, audit.as_ref());
        for (share, proof) in shares.iter().zip(proofs) {
            let key = share.to_public_key().ok()?;
            if *proof.get_public_nonce() == Default::default() || !proof.verify(&key, id.as_bytes()) {
                return None;
            }
        }
        for mask in 0u32..(1u32 << n) {
            if mask.count_ones() as usize != threshold {
                continue;
            }
            let ids: Vec<u64> = (0..n).filter(|i| mask & (1 << i) != 0).map(|i| i as u64 + 1).collect();
            let mut sum = UncompressedPublicKey::default();
            for &id_value in &ids {
                let lambda = lagrange_at_zero(&ids, id_value)?;
                sum = sum + &shares[id_value as usize - 1].to_public_key().ok()? * &lambda;
            }
            if sum != group_point {
                return None;
            }
        }
        Some(Self { network, threshold, members: shares, audit, group: Some(group), id })
    }

    fn lagrange_for(&self, quorum: &[usize], member: usize) -> Option<PrivateKey> {
        let ids: Vec<u64> = quorum.iter().map(|i| *i as u64 + 1).collect();
        lagrange_at_zero(&ids, member as u64 + 1)
    }

    /// The public key a signer must sign with in the given quorum: the member's own key in a multisig
    /// vault; in a threshold vault the member's public share weighted by its Lagrange coefficient for
    /// this quorum, so the quorum's keys add up to the group key.
    pub fn signer_public(&self, quorum: &[usize], member: usize) -> Option<UncompressedPublicKey> {
        let base = self.members.get(member)?.to_public_key().ok()?;
        if self.group.is_none() {
            return Some(base);
        }
        if !quorum.contains(&member) {
            return None;
        }
        Some(&base * &self.lagrange_for(quorum, member)?)
    }

    /// The matching secret, from the member's stored secret (its own key, or its share).
    pub fn signer_secret(&self, quorum: &[usize], member: usize, stored: &PrivateKey) -> Option<PrivateKey> {
        if self.group.is_none() {
            return Some(stored.clone());
        }
        if !quorum.contains(&member) {
            return None;
        }
        Some(&self.lagrange_for(quorum, member)? * stored)
    }

    /// The Diffie-Hellman point between `secret` and `point`, compressed.
    fn audit_point(secret: &PrivateKey, point: &CompressedPublicKey) -> Option<CompressedPublicKey> {
        let point = point.to_public_key().ok()?;
        let shared = &point * secret;
        (shared != Default::default()).then(|| CompressedPublicKey::new_from_pk(shared))
    }

    /// The commitment mask for an output built with sender-offset secret `offset`: derived from
    /// the shared point `offset * A` with the same derivation Tari uses for stealth outputs.
    pub fn audit_mask_for_offset(&self, offset: &PrivateKey) -> Option<PrivateKey> {
        let dh = Self::audit_point(offset, self.audit.as_ref()?)?;
        public_key_to_output_spending_key(&dh).ok()
    }

    /// The encryption key for the same output.
    pub fn audit_encryption_key_for_offset(&self, offset: &PrivateKey) -> Option<PrivateKey> {
        let dh = Self::audit_point(offset, self.audit.as_ref()?)?;
        public_key_to_output_encryption_key(&dh).ok()
    }

    /// A one-sided address whose view key is the audit key. Funding a vault "to" this address makes
    /// Tari's own stealth derivation encrypt the deposit to the audit key.
    pub fn audit_destination(&self) -> Option<TariAddress> {
        let audit = self.audit.clone()?;
        TariAddress::new_dual_address(
            audit.clone(),
            audit,
            self.network,
            TariAddressFeatures::create_one_sided_only(),
            None,
        )
        .ok()
    }

    /// What the holder of the audit secret can read from a vault output: its value and blinding
    /// factor, and nothing else. Returns `None` for an output that is not this vault's, was not built
    /// for the audit key, or does not open as it claims. It does not need, produce or reveal any
    /// spending key: the secret only unlocks the output's encrypted data.
    pub fn audit_open(&self, audit_secret: &PrivateKey, output: &TransactionOutput) -> Option<(u64, PrivateKey)> {
        let audit = self.audit.as_ref()?;
        if *audit_secret == PrivateKey::default() || CompressedPublicKey::from_secret_key(audit_secret) != *audit {
            return None;
        }
        if !self.matches_output(output) || output.sender_offset_public_key == Default::default() {
            return None;
        }
        Self::audit_read(audit_secret, &output.commitment, &output.encrypted_data, &output.sender_offset_public_key)
    }

    /// The reading step of `audit_open`, from the three fields a chain scan returns for an output
    /// (commitment, encrypted data, sender offset key). It does not check the script, so a caller
    /// that scans the chain uses it to find candidates and then confirms each one with `audit_open`
    /// on the full output. It reads nothing that was not encrypted to the audit key.
    pub fn audit_read(
        audit_secret: &PrivateKey,
        commitment: &CompressedCommitment,
        encrypted_data: &EncryptedData,
        sender_offset: &CompressedPublicKey,
    ) -> Option<(u64, PrivateKey)> {
        if *audit_secret == PrivateKey::default() {
            return None;
        }
        let dh = Self::audit_point(audit_secret, sender_offset)?;
        let mask = public_key_to_output_spending_key(&dh).ok()?;
        let key = public_key_to_output_encryption_key(&dh).ok()?;
        let (value, recovered, _memo) = EncryptedData::decrypt_data(&key, commitment, encrypted_data).ok()?;
        let factory = CommitmentFactory::default();
        if recovered != mask || CompressedCommitment::from_commitment(factory.commit_value(&mask, value.0)) != *commitment {
            return None;
        }
        Some((value.0, mask))
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn id(&self) -> &FixedHash {
        &self.id
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn members(&self) -> &[CompressedPublicKey] {
        &self.members
    }

    /// The aggregate key of a quorum: member indexes strictly ascending, exactly `threshold` of
    /// them, and a non-identity sum.
    pub fn quorum(&self, set: &[usize]) -> Option<CompressedPublicKey> {
        if set.len() != self.threshold || !set.windows(2).all(|pair| pair[0] < pair[1]) {
            return None;
        }
        if let Some(group) = &self.group {
            return set.iter().all(|i| *i < self.members.len()).then(|| group.clone());
        }
        let mut key = UncompressedPublicKey::default();
        for index in set {
            key = key + self.members.get(*index)?.to_public_key().ok()?;
        }
        (key != Default::default()).then(|| CompressedPublicKey::new_from_pk(key))
    }

    pub fn script(&self) -> Result<TariScript, tari_script::ScriptError> {
        // A threshold vault looks like an ordinary single-key output: one public key, signed once.
        if let Some(group) = &self.group {
            return TariScript::new(vec![Opcode::PushPubKey(Box::new(group.clone()))]);
        }
        TariScript::new(vec![Opcode::CheckMultiSigVerifyAggregatePubKey(
            self.threshold as u8,
            self.members.len() as u8,
            self.members.clone(),
            Box::new(self.id.into_array()),
        )])
    }

    pub fn matches_output(&self, resolved_output: &TransactionOutput) -> bool {
        self.script()
            .is_ok_and(|script| resolved_output.script == script)
    }
}

#[derive(Clone)]
pub struct RecipientDhProof {
    pub generator_nonce: UncompressedPublicKey,
    pub view_nonce: UncompressedPublicKey,
    pub response: PrivateKey,
}

impl RecipientDhProof {
    pub fn prove(
        context: &FixedHash,
        view: &UncompressedPublicKey,
        offset_secret: &PrivateKey,
    ) -> Option<(UncompressedPublicKey, Self)> {
        if view == &Default::default() || offset_secret == &Default::default() {
            return None;
        }
        let offset = UncompressedPublicKey::from_secret_key(offset_secret);
        let share = view * offset_secret;
        let nonce = PrivateKey::random(&mut rand::rng());
        let generator_nonce = UncompressedPublicKey::from_secret_key(&nonce);
        let view_nonce = view * &nonce;
        let challenge = Self::challenge(
            context,
            view,
            &offset,
            &share,
            &generator_nonce,
            &view_nonce,
        );
        let proof = Self {
            generator_nonce,
            view_nonce,
            response: &nonce + &(&challenge * offset_secret),
        };
        Some((share, proof))
    }

    pub fn verify(
        &self,
        context: &FixedHash,
        view: &UncompressedPublicKey,
        offset: &UncompressedPublicKey,
        share: &UncompressedPublicKey,
    ) -> bool {
        if [view, offset, share, &self.generator_nonce, &self.view_nonce]
            .iter()
            .any(|p| **p == Default::default())
        {
            return false;
        }
        let challenge = Self::challenge(
            context,
            view,
            offset,
            share,
            &self.generator_nonce,
            &self.view_nonce,
        );
        UncompressedPublicKey::from_secret_key(&self.response)
            == &self.generator_nonce + &(offset * &challenge)
            && view * &self.response == &self.view_nonce + &(share * &challenge)
    }

    fn challenge(
        context: &FixedHash,
        view: &UncompressedPublicKey,
        offset: &UncompressedPublicKey,
        share: &UncompressedPublicKey,
        generator_nonce: &UncompressedPublicKey,
        view_nonce: &UncompressedPublicKey,
    ) -> PrivateKey {
        let mut hash = Sha512::new();
        hash.update(b"outruna-tari-vault-recipient-dh-v1");
        hash.update(context.as_bytes());
        for point in [view, offset, share, generator_nonce, view_nonce] {
            hash.update(point.as_bytes());
        }
        PrivateKey::from_uniform_bytes(&hash.finalize()).expect("64-byte digest")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_dh_proof_binds_both_bases_and_the_session() {
        let context = FixedHash::new([1; 32]);
        let view_secret = PrivateKey::random(&mut rand::rng());
        let view = UncompressedPublicKey::from_secret_key(&view_secret);
        let offset_secret = PrivateKey::random(&mut rand::rng());
        let offset = UncompressedPublicKey::from_secret_key(&offset_secret);
        let (share, proof) = RecipientDhProof::prove(&context, &view, &offset_secret).unwrap();

        assert_eq!(share, &offset * &view_secret);
        assert!(proof.verify(&context, &view, &offset, &share));
        assert!(!proof.verify(&context, &view, &offset, &(&share + &view)));
        assert!(!proof.verify(&context, &view, &(&offset + &view), &share));
        assert!(!proof.verify(&context, &offset, &offset, &share));
        assert!(!proof.verify(&FixedHash::new([2; 32]), &view, &offset, &share));
        assert!(!proof.verify(&context, &Default::default(), &offset, &share));
    }
}
