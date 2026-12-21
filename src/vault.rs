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

use sha2::{Digest, Sha512};
use tari_common::configuration::Network;
use tari_common_types::types::{
    CompressedPublicKey, FixedHash, PrivateKey, UncompressedPublicKey,
    WalletMessageSchnorrSignature,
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
    id: FixedHash,
}

impl VaultPolicy {
    pub fn enrollment_id(
        network: Network,
        threshold: usize,
        members: &[CompressedPublicKey],
    ) -> FixedHash {
        let list = members
            .iter()
            .map(|member| member.to_hex())
            .collect::<Vec<_>>()
            .join(":");
        let message = format!(
            "outruna-tari-vault-policy-v1:{}:{}:{}:{}",
            network.as_byte(),
            threshold,
            members.len(),
            list
        );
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
        let id = Self::enrollment_id(network, threshold, &members);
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
            id,
        };
        for mask in 0u32..(1u32 << n) {
            if mask.count_ones() as usize != threshold {
                continue;
            }
            let quorum: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
            policy.quorum(&quorum)?;
        }
        Some(policy)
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
        let mut key = UncompressedPublicKey::default();
        for index in set {
            key = key + self.members.get(*index)?.to_public_key().ok()?;
        }
        (key != Default::default()).then(|| CompressedPublicKey::new_from_pk(key))
    }

    pub fn script(&self) -> Result<TariScript, tari_script::ScriptError> {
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
