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

pub mod sweep;

use tari_common_types::{
    tari_address::TariAddress,
    types::{
        CompressedPublicKey, FixedHash, PrivateKey, UncompressedPublicKey,
        WalletMessageSchnorrSignature,
    },
};
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_script::{CheckSigSchnorrSignature, CompressedCheckSigSchnorrSignature};
use tari_transaction_components::transaction_components::{Transaction, TransactionOutput};
use tari_utilities::{ByteArray, hex::Hex};

use super::{RecipientDhProof, VaultPolicy};
use crate::{
    hashing::blake2b_256_hex,
    wallet::{VaultSweepReview, valid_vault_recipient},
};
use sweep::{MaskCommitments, VaultPartial};

/// Upper bound on the network fee of a single vault sweep, in micro-Minotari (1 XTM).
pub const MAX_VAULT_FEE_MICRO: u64 = 1_000_000;

/// Part of the input that is returned to the vault instead of being paid out.
///
/// The change output is built by the coordinator alone (it needs no signer secrets: its only
/// protection is that it is locked to the vault's own policy script). Signers never trust it: they
/// check the script, the commitment opening, the range proof and the value balance themselves.
#[derive(Clone)]
pub struct ChangeTerms {
    pub amount: u64,
    /// The commitment mask of the change output. It is shared with every signer through the session
    /// so that the vault can spend the change later; it is not secret from the group.
    pub mask: PrivateKey,
}

#[derive(Clone)]
pub struct VaultRound {
    policy: VaultPolicy,
    quorum: Vec<usize>,
    attempt: FixedHash,
    input: TransactionOutput,
    recipient: TariAddress,
    amount: u64,
    fee: u64,
    change: Option<ChangeTerms>,
    /// True when the payment deliberately goes ahead without the recipient wallet's receipt. This is
    /// part of the context, so signers that disagree about it cannot complete a round together.
    receipt_waived: bool,
    /// The audit secret, when this signer holds it. A signer that has it refuses a change output
    /// that is not built for the policy's audit key; see `change_is_auditable`. It never leaves
    /// this struct and is not part of any message.
    audit_secret: Option<PrivateKey>,
    context: FixedHash,
    masks: MaskCommitments,
}

impl VaultRound {
    pub fn new(
        policy: VaultPolicy,
        quorum: Vec<usize>,
        attempt: FixedHash,
        input: TransactionOutput,
        recipient: TariAddress,
        amount: u64,
        fee: u64,
        masks: MaskCommitments,
    ) -> Option<Self> {
        Self::new_with_change(policy, quorum, attempt, input, recipient, amount, fee, None, masks)
    }

    pub fn new_with_change(
        policy: VaultPolicy,
        quorum: Vec<usize>,
        attempt: FixedHash,
        input: TransactionOutput,
        recipient: TariAddress,
        amount: u64,
        fee: u64,
        change: Option<ChangeTerms>,
        masks: MaskCommitments,
    ) -> Option<Self> {
        policy.quorum(&quorum)?;
        if let Some(change) = &change {
            if change.amount == 0
                || change.mask == PrivateKey::default()
                || amount.checked_add(fee)?.checked_add(change.amount).is_none()
            {
                return None;
            }
        }
        if attempt == FixedHash::zero()
            || !policy.matches_output(&input)
            || !valid_vault_recipient(&recipient, policy.network())
            || !masks.valid()
            || amount == 0
            || amount.checked_add(fee).is_none()
            // A signer approves the fee the coordinator chose, and the sweep always spends the whole
            // input, so an unchecked fee would let a coordinator burn the vault to miners. Cap it
            // absolutely and relative to the payment.
            || fee > MAX_VAULT_FEE_MICRO
            || fee > amount
        {
            return None;
        }
        let change_tag = match &change {
            // The legacy (no change) context is unchanged byte for byte.
            None => String::new(),
            Some(change) => format!(":change:{}:{}", change.amount, blake2b_256_hex(change.mask.as_bytes())),
        };
        let context = digest(
            format!(
                "outruna-vault-round-v1:{}:{}:{}:{}:{}:{}:{}:{}:{}{}",
                policy.id().to_hex(),
                quorum.iter().map(|index| index.to_string()).collect::<Vec<_>>().join(","),
                attempt.to_hex(),
                input.hash().to_hex(),
                recipient.to_base58(),
                amount,
                fee,
                masks.input.to_hex(),
                masks.output.to_hex(),
                change_tag,
            )
            .as_bytes(),
        );
        Some(Self {
            policy,
            quorum,
            attempt,
            input,
            recipient,
            amount,
            fee,
            change,
            receipt_waived: false,
            audit_secret: None,
            context,
            masks,
        })
    }

    /// Gives the round the audit secret so the signer can check that change is auditable.
    pub fn with_audit_secret(mut self, secret: Option<PrivateKey>) -> Self {
        self.audit_secret = secret;
        self
    }

    /// Marks the round as not needing the recipient's receipt. The output is still locked to the
    /// recipient's address and checked by every signer; only the proof that the recipient wallet
    /// can recover it is dropped. Changes the context, so it must be decided before anyone commits.
    pub fn with_receipt_waived(mut self) -> Self {
        if !self.receipt_waived {
            self.receipt_waived = true;
            self.context = digest(format!("outruna-vault-round-v1-norcpt:{}", self.context.to_hex()).as_bytes());
        }
        self
    }

    pub fn receipt_waived(&self) -> bool {
        self.receipt_waived
    }

    pub fn change(&self) -> Option<&ChangeTerms> {
        self.change.as_ref()
    }

    /// Value of the vault input being spent: the payment, the fee and any change.
    pub fn input_value(&self) -> u64 {
        self.amount + self.fee + self.change.as_ref().map_or(0, |change| change.amount)
    }

    /// Splits a proposal's outputs into the recipient output and (when this round has change) the
    /// change output. The change output is the one locked to the vault script; there must be exactly
    /// one of those when, and only when, the round has change.
    pub fn split_outputs<'a>(
        &self,
        proposal: &'a Transaction,
    ) -> Option<(&'a TransactionOutput, Option<&'a TransactionOutput>)> {
        let script = self.policy.script().ok()?;
        match (proposal.body.outputs().as_slice(), &self.change) {
            ([output], None) => Some((output, None)),
            ([first, second], Some(_)) => match (first.script == script, second.script == script) {
                (false, true) => Some((first, Some(second))),
                (true, false) => Some((second, Some(first))),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn context(&self) -> &FixedHash {
        &self.context
    }

    pub fn policy(&self) -> &VaultPolicy {
        &self.policy
    }

    pub fn quorum(&self) -> &[usize] {
        &self.quorum
    }

    pub fn attempt(&self) -> &FixedHash {
        &self.attempt
    }

    pub fn input(&self) -> &TransactionOutput {
        &self.input
    }

    pub fn recipient(&self) -> &TariAddress {
        &self.recipient
    }

    pub fn amount(&self) -> u64 {
        self.amount
    }

    pub fn fee(&self) -> u64 {
        self.fee
    }

    pub fn masks(&self) -> &MaskCommitments {
        &self.masks
    }

    pub fn commit(&self, member: usize, key: PrivateKey) -> Option<CommittedSigner> {
        let public_key = UncompressedPublicKey::from_secret_key(&key);
        if !self.quorum.contains(&member)
            || self.policy.signer_public(&self.quorum, member)? != public_key
        {
            return None;
        }
        let mut rng = rand::rng();
        let sender_offset = PrivateKey::random(&mut rng);
        let script_nonce = PrivateKey::random(&mut rng);
        let metadata_nonce = PrivateKey::random(&mut rng);
        let view = self.recipient.public_view_key()?.to_public_key().ok()?;
        let (dh_share, dh_proof) = RecipientDhProof::prove(&self.context, &view, &sender_offset)?;
        let reveal = VaultReveal {
            sender_offset: UncompressedPublicKey::from_secret_key(&sender_offset),
            script_nonce: UncompressedPublicKey::from_secret_key(&script_nonce),
            metadata_nonce: UncompressedPublicKey::from_secret_key(&metadata_nonce),
            dh_share,
            dh_proof,
        };
        let hash = reveal.digest(&self.context);
        let signature =
            WalletMessageSchnorrSignature::sign(&key, hash.as_bytes(), &mut rng).ok()?;
        Some(CommittedSigner {
            round: self.clone(),
            member,
            key,
            sender_offset,
            script_nonce,
            metadata_nonce,
            reveal,
            commitment: VaultCommitment {
                context: self.context,
                hash,
                signature,
            },
        })
    }

    fn verify_commitment(&self, slot: usize, commitment: &VaultCommitment) -> bool {
        let Some(key) = self.policy.signer_public(&self.quorum, self.quorum[slot]) else {
            return false;
        };
        commitment.context == self.context
            && *commitment.signature.get_public_nonce() != Default::default()
            && commitment
                .signature
                .verify(&key, commitment.hash.as_bytes())
    }

    fn verify_reveals(
        &self,
        commitments: &[VaultCommitment],
        reveals: &[VaultReveal],
    ) -> Option<UncompressedPublicKey> {
        let view = self.recipient.public_view_key()?.to_public_key().ok()?;
        let m = self.quorum.len();
        if commitments.len() != m || reveals.len() != m {
            return None;
        }
        for (slot, reveal) in reveals.iter().enumerate() {
            if reveal.digest(&self.context) != commitments[slot].hash
                || !self.verify_commitment(slot, &commitments[slot])
                || !reveal.dh_proof.verify(
                    &self.context,
                    &view,
                    &reveal.sender_offset,
                    &reveal.dh_share,
                )
            {
                return None;
            }
        }
        // Every secret share point of every signer must be non-identity and pairwise distinct.
        let mut public_shares: Vec<&UncompressedPublicKey> = Vec::with_capacity(3 * m);
        for reveal in reveals {
            public_shares.extend([&reveal.sender_offset, &reveal.script_nonce, &reveal.metadata_nonce]);
        }
        for (index, share) in public_shares.iter().enumerate() {
            if **share == Default::default() || public_shares[..index].contains(share) {
                return None;
            }
        }
        let mut offset = UncompressedPublicKey::default();
        let mut script_nonce = UncompressedPublicKey::default();
        let mut metadata_nonce = UncompressedPublicKey::default();
        for reveal in reveals {
            offset = &offset + &reveal.sender_offset;
            script_nonce = &script_nonce + &reveal.script_nonce;
            metadata_nonce = &metadata_nonce + &reveal.metadata_nonce;
        }
        if offset == Default::default()
            || script_nonce == Default::default()
            || metadata_nonce == Default::default()
            || script_nonce == metadata_nonce
        {
            return None;
        }
        Some(offset)
    }
}

#[derive(Clone)]
pub struct VaultCommitment {
    pub context: FixedHash,
    pub hash: FixedHash,
    pub signature: WalletMessageSchnorrSignature,
}

#[derive(Clone)]
pub struct VaultReveal {
    pub sender_offset: UncompressedPublicKey,
    pub script_nonce: UncompressedPublicKey,
    pub metadata_nonce: UncompressedPublicKey,
    pub dh_share: UncompressedPublicKey,
    pub dh_proof: RecipientDhProof,
}

impl VaultReveal {
    fn digest(&self, context: &FixedHash) -> FixedHash {
        let mut bytes = b"outruna-vault-signing-commitment-v1".to_vec();
        bytes.extend(context.as_bytes());
        for point in [
            &self.sender_offset,
            &self.script_nonce,
            &self.metadata_nonce,
            &self.dh_share,
            &self.dh_proof.generator_nonce,
            &self.dh_proof.view_nonce,
        ] {
            bytes.extend(point.as_bytes());
        }
        bytes.extend(self.dh_proof.response.as_bytes());
        digest(&bytes)
    }
}

pub struct CommittedSigner {
    round: VaultRound,
    member: usize,
    key: PrivateKey,
    sender_offset: PrivateKey,
    script_nonce: PrivateKey,
    metadata_nonce: PrivateKey,
    reveal: VaultReveal,
    commitment: VaultCommitment,
}

/// A signer's one-time secrets for one round, for sealed storage between visits (see
/// `VaultRound::restore_committed`). Each must be used for at most one signature.
pub struct RoundSecrets {
    pub sender_offset: PrivateKey,
    pub script_nonce: PrivateKey,
    pub metadata_nonce: PrivateKey,
}

impl VaultRound {
    /// Rebuilds a committed signer from stored state. Every public part must follow from the stored
    /// secrets and be the commitment this signer made, or nothing is restored: a stored record that was
    /// changed cannot make the signer reveal or sign anything it did not commit to.
    pub fn restore_committed(
        &self,
        member: usize,
        key: PrivateKey,
        secrets: RoundSecrets,
        reveal: VaultReveal,
        commitment: VaultCommitment,
    ) -> Option<CommittedSigner> {
        let slot = self.quorum.iter().position(|&m| m == member)?;
        if self.policy.signer_public(&self.quorum, member)? != UncompressedPublicKey::from_secret_key(&key) {
            return None;
        }
        let view = self.recipient.public_view_key()?.to_public_key().ok()?;
        if reveal.sender_offset != UncompressedPublicKey::from_secret_key(&secrets.sender_offset)
            || reveal.script_nonce != UncompressedPublicKey::from_secret_key(&secrets.script_nonce)
            || reveal.metadata_nonce != UncompressedPublicKey::from_secret_key(&secrets.metadata_nonce)
            || !reveal.dh_proof.verify(&self.context, &view, &reveal.sender_offset, &reveal.dh_share)
            || commitment.hash != reveal.digest(&self.context)
            || !self.verify_commitment(slot, &commitment)
        {
            return None;
        }
        Some(CommittedSigner {
            round: self.clone(),
            member,
            key,
            sender_offset: secrets.sender_offset,
            script_nonce: secrets.script_nonce,
            metadata_nonce: secrets.metadata_nonce,
            reveal,
            commitment,
        })
    }
}

impl CommittedSigner {
    pub fn commitment(&self) -> VaultCommitment {
        self.commitment.clone()
    }

    /// The one-time secrets, for sealed storage only.
    pub fn secrets(&self) -> RoundSecrets {
        RoundSecrets {
            sender_offset: self.sender_offset.clone(),
            script_nonce: self.script_nonce.clone(),
            metadata_nonce: self.metadata_nonce.clone(),
        }
    }

    pub fn public_shares(&self) -> VaultReveal {
        self.reveal.clone()
    }

    pub fn reveal(self, commitments: Vec<VaultCommitment>) -> Option<RevealedSigner> {
        let slot = self
            .round
            .quorum
            .iter()
            .position(|&member| member == self.member)?;
        if commitments.get(slot)?.hash != self.commitment.hash
            || commitments.len() != self.round.quorum.len()
            || commitments
                .iter()
                .enumerate()
                .any(|(index, commitment)| !self.round.verify_commitment(index, commitment))
        {
            return None;
        }
        Some(RevealedSigner {
            committed: self,
            commitments,
        })
    }
}

pub struct RevealedSigner {
    committed: CommittedSigner,
    commitments: Vec<VaultCommitment>,
}

impl RevealedSigner {
    pub fn public_shares(&self) -> VaultReveal {
        self.committed.reveal.clone()
    }

    pub fn commitments(&self) -> Vec<VaultCommitment> {
        self.commitments.clone()
    }

    pub fn approve(
        self,
        reveals: &[VaultReveal],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        receipt: &WalletMessageSchnorrSignature,
    ) -> Option<ApprovedSigner> {
        self.approve_optional(reveals, proposal, input_mask, Some(receipt))
    }

    /// Like `approve`, but a missing receipt is accepted when (and only when) the round waived it.
    pub fn approve_optional(
        self,
        reveals: &[VaultReveal],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        receipt: Option<&WalletMessageSchnorrSignature>,
    ) -> Option<ApprovedSigner> {
        let review = self.committed.round.verify_proposal(
            &self.commitments,
            reveals,
            proposal,
            input_mask,
            receipt,
        )?;
        let signature = CheckSigSchnorrSignature::sign(
            &self.committed.key,
            self.committed.round.policy.id().as_bytes(),
            &mut rand::rng(),
        )
        .ok()?;
        Some(ApprovedSigner {
            approved: self.committed,
            review,
            proposal: proposal.clone(),
            reveals: reveals.to_vec(),
            gate: CompressedCheckSigSchnorrSignature::new_from_schnorr(signature),
        })
    }
}

impl RevealedSigner {
    /// Rebuilds an approved signer from stored state: the proposal is reviewed again exactly as
    /// `approve` does, and the stored gate must be this signer's own signature. Nothing new is signed.
    pub fn restore_approved(
        self,
        reveals: &[VaultReveal],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        receipt: Option<&WalletMessageSchnorrSignature>,
        gate: CompressedCheckSigSchnorrSignature,
    ) -> Option<ApprovedSigner> {
        let review = self.committed.round.verify_proposal(&self.commitments, reveals, proposal, input_mask, receipt)?;
        let public = UncompressedPublicKey::from_secret_key(&self.committed.key);
        if !gate.to_schnorr_signature().ok()?.verify(&public, self.committed.round.policy.id().as_bytes()) {
            return None;
        }
        Some(ApprovedSigner {
            approved: self.committed,
            review,
            proposal: proposal.clone(),
            reveals: reveals.to_vec(),
            gate,
        })
    }
}

pub struct ApprovedSigner {
    approved: CommittedSigner,
    review: VaultSweepReview,
    proposal: Transaction,
    reveals: Vec<VaultReveal>,
    gate: CompressedCheckSigSchnorrSignature,
}

impl ApprovedSigner {
    pub fn session_id(&self) -> &FixedHash {
        self.review.session_id()
    }

    pub fn gate_signature(&self) -> CompressedCheckSigSchnorrSignature {
        self.gate.clone()
    }

    pub fn sign(self, gates: &[CompressedCheckSigSchnorrSignature]) -> Option<VaultPartial> {
        let round = &self.approved.round;
        let slot = round
            .quorum
            .iter()
            .position(|&member| member == self.approved.member)?;
        if gates.len() != round.quorum.len() || gates[slot] != self.gate {
            return None;
        }
        let challenges = round.challenges(&self.proposal, &self.reveals, gates)?;
        VaultPartial::sign(self.approved, self.review.session_id(), &challenges)
    }
}

fn digest(bytes: &[u8]) -> FixedHash {
    FixedHash::from_hex(&blake2b_256_hex(bytes)).expect("32-byte digest")
}
