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

use tari_common_types::types::{
    ComAndPubSignature, CommitmentFactory, CompressedCommitment, CompressedSignature,
    UncompressedComAndPubSignature, UncompressedSignature,
};
use tari_crypto::commitment::HomomorphicCommitmentFactory;
use tari_script::{ExecutionStack, StackItem, push_pubkey_script};
use tari_transaction_components::{
    MicroMinotari,
    consensus::ConsensusManager,
    crypto_factories::CryptoFactories,
    key_manager::{KeyManager, TransactionKeyManagerInterface},
    transaction_components::{
        EncryptedData, MemoField, TransactionInput, TransactionInputVersion, TransactionKernel,
        TransactionKernelVersion, TransactionOutputVersion, OutputFeatures,
        memo_field::TxType,
        one_sided::{public_key_to_output_encryption_key, public_key_to_output_spending_key},
    },
    validation::transaction::TransactionInternalConsistencyValidator,
};

use super::*;
use crate::wallet::review_vault_sweep_with_change;

#[derive(Clone, PartialEq, Eq)]
pub struct MaskCommitments {
    pub input: CompressedCommitment,
    pub output: CompressedCommitment,
}

impl MaskCommitments {
    pub(super) fn valid(&self) -> bool {
        self.input != Default::default()
            && self.output != Default::default()
            && self.input != self.output
            && self.input.to_commitment().is_ok()
            && self.output.to_commitment().is_ok()
    }
}

pub struct MaskNonces {
    input_value: PrivateKey,
    input_mask: PrivateKey,
    output_value: PrivateKey,
    output_mask: PrivateKey,
    /// Sender-offset secret of the change output, when the sweep has change. Only the coordinator
    /// holds it; it is needed twice (build the change output, then fix up the script offset).
    change_offset: Option<PrivateKey>,
}

impl MaskNonces {
    pub fn fresh() -> Self {
        let mut rng = rand::rng();
        Self {
            input_value: PrivateKey::random(&mut rng),
            input_mask: PrivateKey::random(&mut rng),
            output_value: PrivateKey::random(&mut rng),
            output_mask: PrivateKey::random(&mut rng),
            change_offset: None,
        }
    }

    pub fn fresh_with_change() -> Self {
        let mut nonces = Self::fresh();
        nonces.change_offset = Some(PrivateKey::random(&mut rand::rng()));
        nonces
    }

    pub fn change_offset(&self) -> Option<&PrivateKey> {
        self.change_offset.as_ref()
    }

    /// The four secret nonces, hex encoded. They are secret to the signing group: anyone who holds
    /// them together with the input mask can finish this one session, and nobody else can.
    pub fn to_hex(&self) -> Vec<String> {
        let mut parts = vec![
            self.input_value.to_hex(),
            self.input_mask.to_hex(),
            self.output_value.to_hex(),
            self.output_mask.to_hex(),
        ];
        parts.extend(self.change_offset.as_ref().map(|offset| offset.to_hex()));
        parts
    }

    pub fn from_hex(parts: &[String]) -> Option<Self> {
        let parse = |hex: &String| (hex.len() == 64).then(|| PrivateKey::from_hex(hex).ok()).flatten();
        let (core, change) = match parts {
            [a, b, c, d] => ([a, b, c, d], None),
            [a, b, c, d, e] => ([a, b, c, d], Some(parse(e).filter(|key| *key != PrivateKey::default())?)),
            _ => return None,
        };
        let [input_value, input_mask, output_value, output_mask] = core;
        Some(Self {
            input_value: parse(input_value)?,
            input_mask: parse(input_mask)?,
            output_value: parse(output_value)?,
            output_mask: parse(output_mask)?,
            change_offset: change,
        })
    }

    pub fn commitments(&self) -> MaskCommitments {
        let factory = CommitmentFactory::default();
        MaskCommitments {
            input: CompressedCommitment::from_commitment(
                factory.commit(&self.input_mask, &self.input_value),
            ),
            output: CompressedCommitment::from_commitment(
                factory.commit(&self.output_mask, &self.output_value),
            ),
        }
    }
}

pub struct VaultPartial {
    pub approval: WalletMessageSchnorrSignature,
    pub script: CompressedSignature,
    pub metadata: CompressedSignature,
    pub paired_offset: PrivateKey,
}

impl VaultPartial {
    pub(super) fn sign(
        signer: CommittedSigner,
        session: &FixedHash,
        challenges: &Challenges,
    ) -> Option<Self> {
        let approval = WalletMessageSchnorrSignature::sign(
            &signer.key,
            challenges
                .approval_digest(&signer.round.context, session)
                .as_bytes(),
            &mut rand::rng(),
        )
        .ok()?;
        let script = UncompressedSignature::sign_raw_uniform(
            &signer.key,
            signer.script_nonce,
            &challenges.script,
        )
        .ok()?;
        let metadata = UncompressedSignature::sign_raw_uniform(
            &signer.sender_offset,
            signer.metadata_nonce,
            &challenges.metadata,
        )
        .ok()?;
        Some(Self {
            approval,
            script: CompressedSignature::new_from_schnorr(script),
            metadata: CompressedSignature::new_from_schnorr(metadata),
            paired_offset: &signer.key - &signer.sender_offset,
        })
    }
}

pub(super) struct Challenges {
    stack: ExecutionStack,
    script: [u8; 64],
    metadata: [u8; 64],
}

impl Challenges {
    fn approval_digest(&self, context: &FixedHash, session: &FixedHash) -> FixedHash {
        let mut bytes = b"outruna-vault-signing-approval-v1".to_vec();
        bytes.extend(context.as_bytes());
        bytes.extend(session.as_bytes());
        bytes.extend(self.script);
        bytes.extend(self.metadata);
        digest(&bytes)
    }
}

impl VaultRound {
    pub fn propose(
        &self,
        commitments: &[VaultCommitment],
        reveals: &[VaultReveal],
        input_mask: &PrivateKey,
    ) -> Option<Transaction> {
        self.propose_with_change(commitments, reveals, input_mask, None)
    }

    /// `change_offset` is the coordinator's change-output sender-offset secret; it must be given
    /// exactly when this round has change.
    pub fn propose_with_change(
        &self,
        commitments: &[VaultCommitment],
        reveals: &[VaultReveal],
        input_mask: &PrivateKey,
        change_offset: Option<&PrivateKey>,
    ) -> Option<Transaction> {
        if self.change.is_some() != change_offset.is_some() {
            return None;
        }
        let offset = self.verify_reveals(commitments, reveals)?;
        self.build_proposal(offset, &shared_secret(reveals)?, input_mask, change_offset)
    }

    /// The change output: locked to the vault policy script, opening to `change.amount` under the
    /// session's change mask, with a complete metadata signature made by the coordinator alone.
    fn build_change_output(&self, change: &ChangeTerms, sender_offset: &PrivateKey) -> Option<TransactionOutput> {
        let factory = CommitmentFactory::default();
        let mut rng = rand::rng();
        let key_manager = KeyManager::new_random().ok()?;
        let mask_id = key_manager.create_encrypted_key(change.mask.clone(), None).ok()?;
        let commitment =
            CompressedCommitment::from_commitment(factory.commit_value(&change.mask, change.amount));
        let range_proof = key_manager.construct_range_proof(&mask_id, change.amount, 0).ok()?;
        // Without an audit key nobody needs to recover the change from the chain: every member holds
        // the mask through the session, and a throwaway encryption key keeps the output well-formed.
        // With one, the encryption key comes from the shared point with the audit key, and the mask
        // must be the one derived from the same point, so the audit key opens this output.
        let encryption_key = match self.policy.audit() {
            None => PrivateKey::random(&mut rng),
            Some(_) => {
                if self.policy.audit_mask_for_offset(sender_offset).as_ref() != Some(&change.mask) {
                    return None;
                }
                self.policy.audit_encryption_key_for_offset(sender_offset)?
            }
        };
        let encrypted_data = EncryptedData::encrypt_data(
            &encryption_key,
            &commitment,
            change.amount.into(),
            &change.mask,
            MemoField::new_empty(),
        )
        .ok()?;
        let script = self.policy.script().ok()?;
        let version = TransactionOutputVersion::get_current_version();
        let features = OutputFeatures::default();
        let covenant = Default::default();
        let sender_offset_public = CompressedPublicKey::from_secret_key(sender_offset);
        let r_value = PrivateKey::random(&mut rng);
        let r_mask = PrivateKey::random(&mut rng);
        let r_offset = PrivateKey::random(&mut rng);
        let ephemeral_commitment = CompressedCommitment::from_commitment(factory.commit(&r_mask, &r_value));
        let ephemeral_pubkey = CompressedPublicKey::from_secret_key(&r_offset);
        let challenge = TransactionOutput::build_metadata_signature_challenge(
            version,
            &script,
            &features,
            &sender_offset_public,
            &ephemeral_commitment,
            &ephemeral_pubkey,
            &commitment,
            &covenant,
            &encrypted_data,
            MicroMinotari::zero(),
        );
        let signature = UncompressedComAndPubSignature::sign(
            &PrivateKey::from(change.amount),
            &change.mask,
            sender_offset,
            &r_value,
            &r_mask,
            &r_offset,
            &challenge,
            &factory,
        )
        .ok()?;
        Some(TransactionOutput::new_current_version(
            features,
            commitment,
            Some(range_proof),
            script,
            sender_offset_public,
            ComAndPubSignature::new_from_capk_signature(signature),
            covenant,
            encrypted_data,
            MicroMinotari::zero(),
        ))
    }

    fn build_proposal(
        &self,
        offset: UncompressedPublicKey,
        dh: &CompressedPublicKey,
        input_mask: &PrivateKey,
        change_offset: Option<&PrivateKey>,
    ) -> Option<Transaction> {
        let output_mask = public_key_to_output_spending_key(dh).ok()?;
        let encryption_key = public_key_to_output_encryption_key(dh).ok()?;
        let factory = CommitmentFactory::default();
        if CompressedCommitment::from_commitment(
            factory.commit_value(input_mask, self.input_value()),
        ) != self.input.commitment
        {
            return None;
        }
        let key_manager = KeyManager::new_random().ok()?;
        let mask_id = key_manager
            .create_encrypted_key(output_mask.clone(), None)
            .ok()?;
        let script_key = key_manager
            .stealth_address_script_spending_key(&mask_id, self.recipient.public_spend_key())
            .ok()?;
        let commitment =
            CompressedCommitment::from_commitment(factory.commit_value(&output_mask, self.amount));
        let memo = MemoField::new_open(
            self.recipient.get_memo_field_payment_id_bytes(),
            TxType::PaymentToOther,
        )
        .ok()?;
        let encrypted_data = EncryptedData::encrypt_data(
            &encryption_key,
            &commitment,
            self.amount.into(),
            &output_mask,
            memo,
        )
        .ok()?;
        let output = TransactionOutput::new_current_version(
            Default::default(),
            commitment,
            Some(
                key_manager
                    .construct_range_proof(&mask_id, self.amount, 0)
                    .ok()?,
            ),
            push_pubkey_script(&script_key),
            CompressedPublicKey::new_from_pk(offset),
            Default::default(),
            Default::default(),
            encrypted_data,
            MicroMinotari::zero(),
        );
        let change_output = match (self.change(), change_offset) {
            (Some(change), Some(sender_offset)) => Some((change, self.build_change_output(change, sender_offset)?)),
            (None, None) => None,
            _ => return None,
        };
        let mut rng = rand::rng();
        let kernel_offset = PrivateKey::random(&mut rng);
        let mut output_masks = output_mask.clone();
        if let Some((change, _)) = &change_output {
            output_masks = &output_masks + &change.mask;
        }
        let excess = &(&output_masks - input_mask) - &kernel_offset;
        let excess_pub = CompressedPublicKey::from_secret_key(&excess);
        let nonce = PrivateKey::random(&mut rng);
        let challenge = TransactionKernel::build_kernel_signature_challenge(
            TransactionKernelVersion::get_current_version(),
            &CompressedPublicKey::from_secret_key(&nonce),
            &excess_pub,
            self.fee.into(),
            0,
            &Default::default(),
            &None,
        );
        let signature = UncompressedSignature::sign_raw_uniform(&excess, nonce, &challenge).ok()?;
        let kernel = TransactionKernel::new_current_version(
            Default::default(),
            self.fee.into(),
            0,
            CompressedCommitment::from_commitment(factory.commit_value(&excess, 0)),
            CompressedSignature::new_from_schnorr(signature),
            None,
        );
        let mut input = TransactionInput::new_with_output_hash(
            self.input.hash(),
            Default::default(),
            Default::default(),
        );
        input.add_output_data(self.input.clone());
        let mut outputs = vec![output];
        outputs.extend(change_output.map(|(_, change)| change));
        let mut transaction = Transaction::new(vec![input], outputs, vec![kernel], kernel_offset, PrivateKey::default());
        // Outputs are ordered by commitment, which neither the metadata signature nor the script
        // offset (both filled in at finalize) can change.
        transaction.body.sort();
        Some(transaction)
    }

    /// For a policy with an audit key: a change output must open under the audit secret to exactly
    /// the session's amount and mask. A signer that has no audit secret cannot check this and
    /// therefore refuses (fail closed). Without an audit key, or without change, there is nothing to
    /// check.
    pub fn change_is_auditable(&self, proposal: &Transaction) -> bool {
        if self.policy.audit().is_none() {
            return true;
        }
        let Some(change) = self.change() else {
            return true;
        };
        let Some(secret) = self.audit_secret.as_ref() else {
            return false;
        };
        let Some((_, Some(change_output))) = self.split_outputs(proposal) else {
            return false;
        };
        matches!(
            self.policy.audit_open(secret, change_output),
            Some((value, mask)) if value == change.amount && mask == change.mask
        )
    }

    pub(super) fn verify_proposal(
        &self,
        commitments: &[VaultCommitment],
        reveals: &[VaultReveal],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        receipt: Option<&WalletMessageSchnorrSignature>,
    ) -> Option<VaultSweepReview> {
        let offset = self.verify_reveals(commitments, reveals)?;
        let (output, _) = self.split_outputs(proposal)?;
        if CompressedPublicKey::new_from_pk(offset) != output.sender_offset_public_key {
            return None;
        }
        let dh = shared_secret(reveals)?;
        let mask = public_key_to_output_spending_key(&dh).ok()?;
        let encryption_key = public_key_to_output_encryption_key(&dh).ok()?;
        let (value, recovered_mask, memo) = EncryptedData::decrypt_data(
            &encryption_key,
            &output.commitment,
            &output.encrypted_data,
        )
        .ok()?;
        let factory = CommitmentFactory::default();
        if value.0 != self.amount
            || recovered_mask != mask
            || CompressedCommitment::from_commitment(factory.commit_value(&mask, self.amount))
                != output.commitment
            || memo.get_payment_id() != self.recipient.get_memo_field_payment_id_bytes()
        {
            return None;
        }
        let key_manager = KeyManager::new_random().ok()?;
        let mask_id = key_manager.create_encrypted_key(mask, None).ok()?;
        let key = key_manager
            .stealth_address_script_spending_key(&mask_id, self.recipient.public_spend_key())
            .ok()?;
        if output.script != push_pubkey_script(&key) {
            return None;
        }
        if !self.change_is_auditable(proposal) {
            return None;
        }
        let review = self.review(proposal, input_mask)?;
        match receipt {
            Some(receipt) => review.verify_recipient(receipt).then_some(review),
            // No receipt is acceptable only for a round that said so up front.
            None => self.receipt_waived.then_some(review),
        }
    }

    pub fn review(
        &self,
        proposal: &Transaction,
        input_mask: &PrivateKey,
    ) -> Option<VaultSweepReview> {
        review_vault_sweep_with_change(
            &self.policy,
            &self.quorum,
            &self.attempt,
            &self.input,
            input_mask,
            &self.recipient,
            self.amount,
            self.fee,
            self.change.as_ref().map(|change| (change.amount, &change.mask)),
            proposal,
        )
    }

    pub(super) fn challenges(
        &self,
        proposal: &Transaction,
        reveals: &[VaultReveal],
        gates: &[CompressedCheckSigSchnorrSignature],
    ) -> Option<Challenges> {
        let [input] = proposal.body.inputs().as_slice() else {
            return None;
        };
        let (output, _) = self.split_outputs(proposal)?;
        if input.version != TransactionInputVersion::get_current_version()
            || output.version != TransactionOutputVersion::get_current_version()
        {
            return None;
        }
        let script = self.policy.script().ok()?;
        let quorum = self.policy.quorum(&self.quorum)?;
        if reveals.len() != self.quorum.len() || gates.len() != self.quorum.len() {
            return None;
        }
        // A multisig vault puts each signer's gate signature on the stack and the script checks them. A
        // threshold vault's script takes no input, so the gates stay off chain and are checked here.
        let stack = if self.policy.is_threshold() {
            for (slot, gate) in gates.iter().enumerate() {
                let key = self.policy.signer_public(&self.quorum, self.quorum[slot])?;
                if !gate.to_schnorr_signature().ok()?.verify(&key, self.policy.id().as_bytes()) {
                    return None;
                }
            }
            ExecutionStack::new(vec![])
        } else {
            ExecutionStack::new(gates.iter().cloned().map(StackItem::Signature).collect())
        };
        if script.execute(&stack).ok()? != StackItem::PublicKey(quorum.clone()) {
            return None;
        }
        let mut script_sum = UncompressedPublicKey::default();
        let mut metadata_sum = UncompressedPublicKey::default();
        for reveal in reveals {
            script_sum = &script_sum + &reveal.script_nonce;
            metadata_sum = &metadata_sum + &reveal.metadata_nonce;
        }
        let script_nonce = CompressedPublicKey::new_from_pk(script_sum);
        let metadata_nonce = CompressedPublicKey::new_from_pk(metadata_sum);
        Some(Challenges {
            script: TransactionInput::build_script_signature_challenge(
                input.version,
                &self.masks.input,
                &script_nonce,
                &script,
                &stack,
                &quorum,
                &self.input.commitment,
            ),
            metadata: TransactionOutput::build_metadata_signature_challenge(
                output.version,
                &output.script,
                &output.features,
                &output.sender_offset_public_key,
                &self.masks.output,
                &metadata_nonce,
                &output.commitment,
                &output.covenant,
                &output.encrypted_data,
                output.minimum_value_promise,
            ),
            stack,
        })
    }

    pub fn finalize(
        &self,
        commitments: &[VaultCommitment],
        reveals: &[VaultReveal],
        proposal: Transaction,
        input_mask: &PrivateKey,
        receipt: &WalletMessageSchnorrSignature,
        gates: &[CompressedCheckSigSchnorrSignature],
        partials: &[VaultPartial],
        nonces: &MaskNonces,
        height: u64,
    ) -> Option<Transaction> {
        self.finalize_optional(commitments, reveals, proposal, input_mask, Some(receipt), gates, partials, nonces, height)
    }

    pub fn finalize_optional(
        &self,
        commitments: &[VaultCommitment],
        reveals: &[VaultReveal],
        proposal: Transaction,
        input_mask: &PrivateKey,
        receipt: Option<&WalletMessageSchnorrSignature>,
        gates: &[CompressedCheckSigSchnorrSignature],
        partials: &[VaultPartial],
        nonces: &MaskNonces,
        height: u64,
    ) -> Option<Transaction> {
        let review = self.verify_proposal(commitments, reveals, &proposal, input_mask, receipt)?;
        if nonces.commitments() != self.masks {
            return None;
        }
        // The change sender-offset must be exactly the one the proposal's change output was built with.
        match (self.split_outputs(&proposal)?.1, nonces.change_offset()) {
            (None, None) => {},
            (Some(change), Some(offset)) => {
                if CompressedPublicKey::from_secret_key(offset) != change.sender_offset_public_key {
                    return None;
                }
            },
            _ => return None,
        }
        let challenges = self.challenges(&proposal, reveals, gates)?;
        let approval = challenges.approval_digest(&self.context, review.session_id());
        if partials.len() != self.quorum.len() {
            return None;
        }
        for (slot, partial) in partials.iter().enumerate() {
            if !self.partial_is_valid(slot, partial, reveals, &challenges, &approval) {
                return None;
            }
        }
        let result = self.assemble(proposal, input_mask, reveals, partials, nonces, challenges)?;
        Self::validate(&self.policy, &result, height)?;
        Some(result)
    }

    /// One signer's partial, checked against that signer's own key and revealed nonces. This is the
    /// check `finalize` runs on every partial; it is separate so a failure can be pinned on a signer.
    fn partial_is_valid(
        &self,
        slot: usize,
        partial: &VaultPartial,
        reveals: &[VaultReveal],
        challenges: &Challenges,
        approval: &FixedHash,
    ) -> bool {
        let check = || -> Option<bool> {
            let key = self.policy.signer_public(&self.quorum, *self.quorum.get(slot)?)?;
            let reveal = reveals.get(slot)?;
            let script = partial.script.to_schnorr_signature().ok()?;
            let metadata = partial.metadata.to_schnorr_signature().ok()?;
            Some(
                *partial.approval.get_public_nonce() != Default::default()
                    && partial.approval.verify(&key, approval.as_bytes())
                    && script.get_public_nonce() == &reveal.script_nonce
                    && metadata.get_public_nonce() == &reveal.metadata_nonce
                    && script.verify_raw_uniform(&key, &challenges.script)
                    && metadata.verify_raw_uniform(&reveal.sender_offset, &challenges.metadata)
                    && UncompressedPublicKey::from_secret_key(&partial.paired_offset) == &key - &reveal.sender_offset,
            )
        };
        check().unwrap_or(false)
    }

    /// Which signers sent a partial that does not verify, as policy member indexes. `None` if the
    /// round itself (proposal, reveals, gates) does not verify, in which case no partial can be
    /// blamed. An empty list means every partial checked out. Only public data is used.
    pub fn bad_partials(
        &self,
        commitments: &[VaultCommitment],
        reveals: &[VaultReveal],
        proposal: &Transaction,
        input_mask: &PrivateKey,
        receipt: Option<&WalletMessageSchnorrSignature>,
        gates: &[CompressedCheckSigSchnorrSignature],
        partials: &[VaultPartial],
    ) -> Option<Vec<usize>> {
        let review = self.verify_proposal(commitments, reveals, proposal, input_mask, receipt)?;
        let challenges = self.challenges(proposal, reveals, gates)?;
        let approval = challenges.approval_digest(&self.context, review.session_id());
        if partials.len() != self.quorum.len() {
            return None;
        }
        Some(
            partials
                .iter()
                .enumerate()
                .filter(|(slot, partial)| !self.partial_is_valid(*slot, partial, reveals, &challenges, &approval))
                .map(|(slot, _)| self.quorum[slot])
                .collect(),
        )
    }

    pub(crate) fn validate(policy: &VaultPolicy, proposal: &Transaction, height: u64) -> Option<()> {
        let validator = TransactionInternalConsistencyValidator::new(
            false,
            ConsensusManager::builder(policy.network()).build(),
            CryptoFactories::default(),
        );
        validator.validate(proposal, None, None, height).ok()
    }

    fn assemble(
        &self,
        mut proposal: Transaction,
        input_mask: &PrivateKey,
        reveals: &[VaultReveal],
        partials: &[VaultPartial],
        nonces: &MaskNonces,
        challenges: Challenges,
    ) -> Option<Transaction> {
        let output_mask = public_key_to_output_spending_key(&shared_secret(reveals)?).ok()?;
        let recipient_commitment = self.split_outputs(&proposal)?.0.commitment.clone();
        let factory = CommitmentFactory::default();
        let zero = PrivateKey::default();
        let mut input_signature = UncompressedComAndPubSignature::sign(
            &PrivateKey::from(self.input_value()),
            input_mask,
            &zero,
            &nonces.input_value,
            &nonces.input_mask,
            &zero,
            &challenges.script,
            &factory,
        )
        .ok()?;
        let mut output_signature = UncompressedComAndPubSignature::sign(
            &PrivateKey::from(self.amount),
            &output_mask,
            &zero,
            &nonces.output_value,
            &nonces.output_mask,
            &zero,
            &challenges.metadata,
            &factory,
        )
        .ok()?;
        let mut script_offset = PrivateKey::default();
        for partial in partials {
            input_signature = &input_signature + &partial.script.to_schnorr_signature().ok()?;
            output_signature = &output_signature + &partial.metadata.to_schnorr_signature().ok()?;
            script_offset = &script_offset + &partial.paired_offset;
        }
        // script_offset = (sum of input script keys) - (sum of every output's sender offset). The
        // signers' paired offsets already carry the recipient output's; the change output's belongs to
        // the coordinator.
        if let Some(change_offset) = nonces.change_offset() {
            script_offset = &script_offset - change_offset;
        }
        proposal.script_offset = script_offset;
        let (inputs, _) = proposal.body.inputs_mut_with_outputs();
        let [input] = inputs else { return None };
        input.add_output_data(self.input.clone());
        input.input_data = challenges.stack;
        input.script_signature = ComAndPubSignature::new_from_capk_signature(input_signature);
        proposal
            .body
            .update_metadata_signature(
                &recipient_commitment,
                ComAndPubSignature::new_from_capk_signature(output_signature),
            )
            .ok()?;
        Some(proposal)
    }
}

fn shared_secret(reveals: &[VaultReveal]) -> Option<CompressedPublicKey> {
    let mut shared = UncompressedPublicKey::default();
    for reveal in reveals {
        shared = &shared + &reveal.dh_share;
    }
    (shared != Default::default()).then(|| CompressedPublicKey::new_from_pk(shared))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
