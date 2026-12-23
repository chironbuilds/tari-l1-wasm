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

use std::str::FromStr;

use borsh::BorshDeserialize;
use tari_common::configuration::Network;
use tari_common_types::{
    seeds::cipher_seed::CipherSeed,
    tari_address::{TariAddress, TariAddressFeatures},
    types::{
        ComAndPubSignature, CompressedCommitment, CompressedPublicKey, FixedHash, PrivateKey,
        RangeProof, WalletMessageSchnorrSignature,
    },
};
use tari_script::{script, TariScript};
use tari_transaction_components::{
    consensus::{ConsensusConstants, NetworkConsensus},
    key_manager::{
        error::KeyManagerError,
        wallet_types::{SeedWordsWallet, ViewWallet, WalletType},
        KeyManager, SerializedKeyString, TariKeyId, TransactionKeyManagerInterface,
    },
    transaction_components::TransactionError,
    transaction_components::{
        memo_field::TxType,
        covenants::Covenant, CoinBaseExtra, EncryptedData, MemoField, OutputFeatures,
        OutputFeaturesVersion, OutputType, RangeProofType, TransactionOutput,
        TransactionOutputVersion, WalletOutput,
    },
    MicroMinotari, TransactionBuilder,
};
use tari_utilities::hex::Hex;
use tari_utilities::ByteArray;
use wasm_bindgen::prelude::*;

fn js_err<E: std::fmt::Display>(context: &str, err: E) -> JsValue {
    JsValue::from_str(&format!("{context}: {err}"))
}

fn parse_network(network: &str) -> Result<Network, JsValue> {
    let network = Network::from_str(network).map_err(|e| {
        js_err(
            "invalid network (mainnet|stagenet|nextnet|localnet|igor|esmeralda)",
            e,
        )
    })?;
    set_current_network(network)?;
    Ok(network)
}

/// Pins the process-wide current network.
///
/// Every consensus hash (output hashes, and the kernel, metadata and script signature challenges)
/// is domain-separated with the *current* network byte via
/// `DomainSeparatedConsensusHasher::new`, which reads `Network::get_current_or_user_setting_or_default()`.
/// A wasm32 build has neither the `tari_target_network_*` cfg nor a `TARI_NETWORK` environment
/// variable, so without this the default (Esmeralda) is used no matter which network the wallet was
/// created for, and a base node on any other network recomputes different hashes for the very same
/// transaction — the input's output hash misses the UTXO set and the kernel signature does not
/// verify, so the transaction is rejected.
pub(crate) fn set_current_network(network: Network) -> Result<(), JsValue> {
    // `set_current` is a `OnceLock`: the first wallet in this instance wins.
    if Network::set_current(network).is_err() {
        let current = Network::get_current_or_user_setting_or_default();
        if current != network {
            return Err(JsValue::from_str(&format!(
                "this instance is already pinned to the {current} network; reload before using {network}"
            )));
        }
    }
    Ok(())
}

/// Selects the consensus constants effective at `tip_height`.
pub fn constants_for_height(network: Network, tip_height: u64) -> ConsensusConstants {
    let all = NetworkConsensus::from(network).create_consensus_constants();
    // Constants epochs are ordered by `effective_from_height`; pick the newest applicable one.
    match all
        .iter()
        .rev()
        .find(|c| c.effective_from_height() <= tip_height)
    {
        Some(c) => c.clone(),
        None => NetworkConsensus::from(network)
            .create_consensus_constants()
            .pop()
            .expect("consensus constants are never empty"),
    }
}

/// A self-contained Tari wallet capable of building fully-signed L1 transactions entirely in WASM.
///
/// Keys are derived from a CipherSeed; the seed can be exported/imported as an enciphered hex blob
/// (no passphrase) for persistence. Recipients must be dual ("one-sided") addresses since payments
/// are constructed as stealth one-sided transactions.
#[derive(Clone)]
#[wasm_bindgen]
pub struct WasmWallet {
    pub(crate) key_manager: KeyManager,
    pub(crate) network: Network,
    cipher_seed: Option<CipherSeed>,
}

/// A verified output value and memo, without spending authority. Free the handle after use.
#[wasm_bindgen]
pub struct WasmViewedOutput {
    commitment_hex: String,
    value: MicroMinotari,
    memo: MemoField,
}

#[wasm_bindgen]
impl WasmViewedOutput {
    /// Commitment encoded as lowercase hex.
    #[wasm_bindgen(getter, js_name = commitmentHex)]
    pub fn commitment_hex(&self) -> String {
        self.commitment_hex.clone()
    }

    /// Recovered value in microMinotari, verified against the commitment.
    #[wasm_bindgen(getter, js_name = valueMicro)]
    pub fn value_micro(&self) -> u64 {
        self.value.as_u64()
    }

    /// Raw payment ID bytes from the memo.
    #[wasm_bindgen(getter, js_name = paymentId)]
    pub fn payment_id(&self) -> Vec<u8> {
        self.memo.get_payment_id()
    }

    /// Payment ID as UTF-8 text, or undefined if decoding fails.
    #[wasm_bindgen(getter, js_name = paymentIdText)]
    pub fn payment_id_text(&self) -> Option<String> {
        String::from_utf8(self.memo.get_payment_id()).ok()
    }

    /// Sender-reported fee in microMinotari, when present in the memo.
    #[wasm_bindgen(getter, js_name = senderFeeMicro)]
    pub fn sender_fee_micro(&self) -> Option<u64> {
        self.memo.get_fee().map(|fee| fee.as_u64())
    }

    /// Transaction type label reported by the memo.
    #[wasm_bindgen(getter, js_name = txType)]
    pub fn tx_type(&self) -> String {
        self.memo.get_type().to_string()
    }

    /// Complete serialized memo, including its type and payment ID.
    #[wasm_bindgen(getter, js_name = memoBytes)]
    pub fn memo_bytes(&self) -> Vec<u8> {
        self.memo.to_bytes()
    }
}

impl WasmWallet {
    /// Builds a wallet around an existing key manager. Native-only: the wasm bindings always come
    /// in through a seed, but a test needs to drive the same wallet from both sides of a payment.
    pub fn from_key_manager_for_test(key_manager: KeyManager, network: Network) -> Self {
        WasmWallet {
            key_manager,
            network,
            cipher_seed: None,
        }
    }

    fn from_view_parts(
        private_view_key: PrivateKey,
        public_spend_key: CompressedPublicKey,
        network: Network,
    ) -> Result<Self, JsValue> {
        if private_view_key == PrivateKey::default() {
            return Err(JsValue::from_str("private view key must not be zero"));
        }
        public_spend_key
            .to_public_key()
            .map_err(|e| js_err("invalid public spend key", e))?;
        if public_spend_key == CompressedPublicKey::default() {
            return Err(JsValue::from_str(
                "public spend key must not be the identity",
            ));
        }
        let wallet = ViewWallet::new(public_spend_key, private_view_key, None);
        let key_manager = KeyManager::new(WalletType::ViewWallet(wallet))
            .map_err(|e| js_err("failed to create view wallet", e))?;
        Ok(Self {
            key_manager,
            network,
            cipher_seed: None,
        })
    }

    fn recover_output_data(
        &self,
        commitment_hex: &str,
        encrypted_data_hex: &str,
        sender_offset_pub_hex: &str,
    ) -> Result<Option<(CompressedCommitment, MicroMinotari, MemoField)>, JsValue> {
        let commitment = CompressedCommitment::from_hex(commitment_hex)
            .map_err(|e| js_err("invalid commitment", e))?;
        let encrypted_bytes = Vec::<u8>::from_hex(encrypted_data_hex)
            .map_err(|e| js_err("invalid encrypted data", e))?;
        let encrypted_data = EncryptedData::from_bytes(&encrypted_bytes)
            .map_err(|e| js_err("invalid encrypted data", e))?;
        let sender_offset_pub = CompressedPublicKey::from_hex(sender_offset_pub_hex)
            .map_err(|e| js_err("invalid sender offset public key", e))?;
        let Some((_, value, memo)) =
            self.recover_output_keys(&commitment, &encrypted_data, &sender_offset_pub)?
        else {
            return Ok(None);
        };
        Ok(Some((commitment, value, memo)))
    }

    fn recover_output_keys(
        &self,
        commitment: &CompressedCommitment,
        encrypted_data: &EncryptedData,
        sender_offset_pub: &CompressedPublicKey,
    ) -> Result<Option<(TariKeyId, MicroMinotari, MemoField)>, JsValue> {
        let recovered = self
            .key_manager
            .try_output_key_recovery(commitment, encrypted_data, sender_offset_pub)
            .map_err(|e| js_err("recovery failed", e))?;
        let Some((key_id, value, memo, _provenance)) = recovered else {
            return Ok(None);
        };
        match self.key_manager.verify_mask(commitment, &key_id, value.as_u64()) {
            Ok(()) => Ok(Some((key_id, value, memo))),
            Err(KeyManagerError::InvalidMask) => Ok(None),
            Err(e) => Err(js_err("mask verification failed", e)),
        }
    }
}

#[wasm_bindgen]
impl WasmWallet {
    /// Confirms recipient recovery only; this does not authorize the vault input.
    #[wasm_bindgen(js_name = confirmVaultRecipient)]
    pub fn confirm_vault_recipient(
        &self,
        session_id_hex: &str,
        recipient_address: &str,
        output_json: &str,
        expected_amount_micro: u64,
    ) -> Result<String, JsValue> {
        if session_id_hex.len() != 64
            || recipient_address.len() > 512
            || output_json.len() > 64 * 1024
            || expected_amount_micro == 0
        {
            return Err(JsValue::from_str("invalid recipient review"));
        }
        let session =
            FixedHash::from_hex(session_id_hex).map_err(|e| js_err("invalid session", e))?;
        let recipient = TariAddress::from_base58(recipient_address)
            .map_err(|e| js_err("invalid recipient address", e))?;
        let spend = self.key_manager.get_spend_key();
        if !valid_vault_recipient(&recipient, self.network)
            || recipient.public_view_key() != Some(&self.key_manager.get_view_key().pub_key)
            || recipient.public_spend_key() != &spend.pub_key
        {
            return Err(JsValue::from_str(
                "recipient address does not match the wallet",
            ));
        }
        let output: TransactionOutput =
            serde_json::from_str(output_json).map_err(|e| js_err("invalid output", e))?;
        if !vault_recipient_output_is_plain(&output) {
            return Err(JsValue::from_str("invalid vault recipient output"));
        }
        let Some((mask, amount, memo)) = self.recover_output_keys(
            &output.commitment,
            &output.encrypted_data,
            &output.sender_offset_public_key,
        )?
        else {
            return Err(JsValue::from_str("recipient cannot recover output"));
        };
        let payment_id = recipient.get_memo_field_payment_id_bytes();
        let script_key = self
            .key_manager
            .stealth_address_script_spending_key(&mask, &spend.pub_key)
            .map_err(|e| js_err("recipient script derivation failed", e))?;
        if amount.0 != expected_amount_micro
            || output.script != tari_script::push_pubkey_script(&script_key)
            || (!payment_id.is_empty() && payment_id != memo.get_payment_id())
        {
            return Err(JsValue::from_str(
                "recipient output does not match the payment",
            ));
        }
        let output_hash = vault_recipient_output_hash(output);
        let message = vault_recipient_message(&recipient, &session, &output_hash, amount.0);
        let signature = self
            .key_manager
            .sign_message_with_spend_key(message.as_bytes(), None)
            .map_err(|e| js_err("recipient authentication failed", e))?;
        Ok(serde_json::json!({
            "reviewedOutputHashHex": output_hash.to_hex(),
            "nonceHex": signature.get_public_nonce().to_hex(),
            "signatureHex": signature.get_signature().to_hex(),
        })
        .to_string())
    }
    #[wasm_bindgen(constructor)]
    pub fn new(network: &str) -> Result<WasmWallet, JsValue> {
        let network = parse_network(network)?;
        let cipher_seed = CipherSeed::random();
        let seed_wallet = SeedWordsWallet::construct_new(cipher_seed.clone())
            .map_err(|e| js_err("failed to derive keys", e))?;
        Ok(WasmWallet {
            key_manager: KeyManager::new(WalletType::SeedWords(seed_wallet))
                .map_err(|e| js_err("failed to create wallet", e))?,
            network,
            cipher_seed: Some(cipher_seed),
        })
    }

    /// Restores a wallet from an enciphered seed blob (see `getBackupHex`).
    #[wasm_bindgen(js_name = fromBackupHex)]
    pub fn from_backup_hex(backup_hex: &str, network: &str) -> Result<WasmWallet, JsValue> {
        let network = parse_network(network)?;
        let bytes = Vec::<u8>::from_hex(backup_hex).map_err(|e| js_err("invalid backup hex", e))?;
        let seed = CipherSeed::from_enciphered_bytes(&bytes, None)
            .map_err(|e| js_err("invalid backup data", e))?;
        let seed_wallet = SeedWordsWallet::construct_new(seed.clone())
            .map_err(|e| js_err("failed to derive keys", e))?;
        Ok(WasmWallet {
            key_manager: KeyManager::new(WalletType::SeedWords(seed_wallet))
                .map_err(|e| js_err("failed to restore wallet", e))?,
            network,
            cipher_seed: Some(seed),
        })
    }

    #[wasm_bindgen(js_name = fromViewKeyHex)]
    pub fn from_view_key_hex(
        private_view_key_hex: &str,
        public_spend_key_hex: &str,
        network: &str,
    ) -> Result<WasmWallet, JsValue> {
        let network = parse_network(network)?;
        let private_view_key = PrivateKey::from_hex(private_view_key_hex)
            .map_err(|e| js_err("invalid private view key", e))?;
        let public_spend_key = CompressedPublicKey::from_hex(public_spend_key_hex)
            .map_err(|e| js_err("invalid public spend key", e))?;
        Self::from_view_parts(private_view_key, public_spend_key, network)
    }

    #[wasm_bindgen(js_name = fromViewKeyAndAddress)]
    pub fn from_view_key_and_address(
        private_view_key_hex: &str,
        address: &str,
    ) -> Result<WasmWallet, JsValue> {
        let private_view_key = PrivateKey::from_hex(private_view_key_hex)
            .map_err(|e| js_err("invalid private view key", e))?;
        let address = TariAddress::from_base58(address)
            .or_else(|_| TariAddress::from_emoji_string(address))
            .or_else(|_| TariAddress::from_hex(address))
            .map_err(|e| js_err("invalid address", e))?;
        let expected = address
            .public_view_key()
            .ok_or_else(|| JsValue::from_str("view-key wallets require a dual Tari address"))?;
        if &CompressedPublicKey::from_secret_key(&private_view_key) != expected {
            return Err(JsValue::from_str(
                "private view key does not match the Tari address public view key",
            ));
        }
        let network = address.network();
        set_current_network(network)?;
        Self::from_view_parts(
            private_view_key,
            address.public_spend_key().clone(),
            network,
        )
    }

    #[wasm_bindgen(js_name = exportPrivateViewKeyHex)]
    pub fn export_private_view_key_hex(&self) -> String {
        self.key_manager.get_private_view_key().to_hex()
    }

    #[wasm_bindgen(getter, js_name = publicViewKeyHex)]
    pub fn public_view_key_hex(&self) -> String {
        self.key_manager.get_view_key().pub_key.to_hex()
    }

    #[wasm_bindgen(getter, js_name = publicSpendKeyHex)]
    pub fn public_spend_key_hex(&self) -> String {
        self.key_manager.get_spend_key().pub_key.to_hex()
    }

    #[wasm_bindgen(getter, js_name = isViewOnly)]
    pub fn is_view_only(&self) -> bool {
        matches!(
            self.key_manager.get_wallet_type(),
            WalletType::ViewWallet(_)
        )
    }

    #[wasm_bindgen(getter, js_name = canSpend)]
    pub fn can_spend(&self) -> bool {
        !self.is_view_only()
    }

    /// Exports the wallet seed as an enciphered hex blob for persistence.
    #[wasm_bindgen(js_name = getBackupHex)]
    pub fn get_backup_hex(&self) -> Result<String, JsValue> {
        self.cipher_seed
            .as_ref()
            .ok_or_else(|| JsValue::from_str("wallet has no seed"))?
            .encipher(None)
            .map(|b| b.to_hex())
            .map_err(|e| js_err("failed to encipher seed", e))
    }

    /// The wallet's own dual one-sided payment address.
    #[wasm_bindgen(js_name = getAddress)]
    pub fn get_address(&self) -> Result<crate::address::WasmTariAddress, JsValue> {
        let view_key = self.key_manager.get_view_key();
        let spend_key = self.key_manager.get_spend_key();
        let address = TariAddress::new_dual_address(
            view_key.pub_key.clone(),
            spend_key.pub_key.clone(),
            self.network,
            TariAddressFeatures::create_one_sided_only(),
            None,
        )
        .map_err(|e| js_err("failed to derive address", e))?;
        Ok(crate::address::WasmTariAddress::from_inner(address))
    }

    /// Answers only "is this one mine", and builds nothing.
    ///
    /// A chain scan asks this of every output that has ever existed, and the answer is no for all
    /// but a handful. Routing that through `importScannedOutput` makes each miss pay for a hex
    /// parse of the script, metadata signature, covenant and coinbase extra, the construction of
    /// an `OutputFeatures`, and a thrown JS exception to report the miss — none of which the
    /// answer depends on. Ownership is settled by the commitment, the encrypted data and the
    /// sender offset key alone, so those are all this takes, and it returns a plain bool.
    ///
    /// The caller re-fetches and imports the winners properly; this is a filter, not an import.
    /// Returns false if decryption fails or the recovered value/mask does not match the commitment.
    /// Malformed input returns an error.
    #[wasm_bindgen(js_name = isOutputMine)]
    pub fn is_output_mine(
        &self,
        commitment_hex: &str,
        encrypted_data_hex: &str,
        sender_offset_pub_hex: &str,
    ) -> Result<bool, JsValue> {
        Ok(self
            .recover_output_data(commitment_hex, encrypted_data_hex, sender_offset_pub_hex)?
            .is_some())
    }

    /// Recovers a verified value and memo using the view key; errors if the output is not recoverable.
    /// Free the returned handle after use.
    #[wasm_bindgen(js_name = viewOutput)]
    pub fn view_output(
        &self,
        commitment_hex: &str,
        encrypted_data_hex: &str,
        sender_offset_pub_hex: &str,
    ) -> Result<WasmViewedOutput, JsValue> {
        let (commitment, value, memo) = self
            .recover_output_data(commitment_hex, encrypted_data_hex, sender_offset_pub_hex)?
            .ok_or_else(|| JsValue::from_str("output does not belong to this wallet"))?;
        Ok(WasmViewedOutput {
            commitment_hex: commitment.to_hex(),
            value,
            memo,
        })
    }

    /// Recovers a spendable output owned by this wallet from scanned chain data.
    ///
    /// The encrypted value/mask are decrypted internally (view-key and DH stealth flows), verified
    /// against the commitment, and the resulting UTXO becomes spendable by `WasmTxBuilder`.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = importScannedOutput)]
    pub fn import_scanned_output(
        &self,
        commitment_hex: &str,
        encrypted_data_hex: &str,
        sender_offset_pub_hex: &str,
        script_hex: &str,
        metadata_sig_hex: &str,
        minimum_value_promise_micro: u64,
        maturity: u64,
        output_type_byte: u8,
        range_proof_type_byte: u8,
        coinbase_extra_hex: &str,
        covenant_hex: &str,
        range_proof_hex: &str,
        output_hash_hex: &str,
    ) -> Result<WasmWalletOutput, JsValue> {
        if self.is_view_only() {
            return Err(JsValue::from_str(
                "view-only wallet cannot import spendable outputs",
            ));
        }
        let commitment = CompressedCommitment::from_hex(commitment_hex)
            .map_err(|e| js_err("invalid commitment", e))?;
        let encrypted_bytes = Vec::<u8>::from_hex(encrypted_data_hex)
            .map_err(|e| js_err("invalid encrypted data", e))?;
        let encrypted_data = EncryptedData::from_bytes(&encrypted_bytes)
            .map_err(|e| js_err("invalid encrypted data", e))?;
        let sender_offset_pub = CompressedPublicKey::from_hex(sender_offset_pub_hex)
            .map_err(|e| js_err("invalid sender offset public key", e))?;

        let (mask_key_id, value, memo) = self
            .recover_output_keys(&commitment, &encrypted_data, &sender_offset_pub)?
            .ok_or_else(|| JsValue::from_str("output does not belong to this wallet"))?;

        let mut covenant_bytes =
            Vec::<u8>::from_hex(covenant_hex).map_err(|e| js_err("invalid covenant", e))?;
        let covenant = Covenant::deserialize(&mut covenant_bytes.as_slice())
            .map_err(|e| js_err("invalid covenant", e))?;

        let range_proof = if range_proof_hex.is_empty() {
            None
        } else {
            let proof_bytes = Vec::<u8>::from_hex(range_proof_hex)
                .map_err(|e| js_err("invalid range proof", e))?;
            Some(
                RangeProof::from_canonical_bytes(&proof_bytes)
                    .map_err(|e| js_err("invalid range proof", e))?,
            )
        };

        let script_bytes =
            Vec::<u8>::from_hex(script_hex).map_err(|e| js_err("invalid script", e))?;
        let script =
            TariScript::from_bytes(&script_bytes).map_err(|e| js_err("invalid script", e))?;
        let sig_bytes = Vec::<u8>::from_hex(metadata_sig_hex)
            .map_err(|e| js_err("invalid metadata signature", e))?;
        let metadata_sig = ComAndPubSignature::deserialize(&mut sig_bytes.as_slice())
            .map_err(|e| js_err("invalid metadata signature", e))?;

        let coinbase_extra = Vec::<u8>::from_hex(coinbase_extra_hex)
            .map_err(|e| js_err("invalid coinbase extra", e))?;
        let features = OutputFeatures::new(
            OutputFeaturesVersion::get_current_version(),
            OutputType::from_byte(output_type_byte)
                .ok_or_else(|| JsValue::from_str("invalid output type byte"))?,
            maturity,
            CoinBaseExtra::try_from(coinbase_extra)
                .map_err(|e| js_err("invalid coinbase extra", e))?,
            None,
            RangeProofType::from_byte(range_proof_type_byte)
                .ok_or_else(|| JsValue::from_str("invalid range proof type byte"))?,
        );

        let recovered_payment_id = memo.payment_id_as_bytes();
        // A one-sided payment reveals nothing about its sender by design; an address only appears
        // here because the sending wallet chose to put one in the memo (the `AddressAndData`
        // variant). An unset one serialises as the all-zero address, which base58-encodes to a run
        // of `1`s — meaningless to show, so it is reported as absent rather than passed through.
        let recovered_sender_fee = memo.get_fee().map(|f| f.as_u64());
        let recovered_sender = memo.get_sender_address().and_then(|address| {
            let is_unset = address
                .public_spend_key()
                .as_bytes()
                .iter()
                .all(|b| *b == 0);
            if is_unset {
                None
            } else {
                Some(address.to_base58())
            }
        });
        let mask_str = SerializedKeyString::from(mask_key_id.to_string());
        let script_key_id = self
            .key_manager
            .find_script_key_id_from_commitment_mask_key_id(&mask_key_id, None)
            .map_err(|e| js_err("script key derivation failed", e))?
            .unwrap_or(TariKeyId::Derived { key: mask_str });

        let mut wallet_output = WalletOutput::new_current_version(
            value,
            mask_key_id,
            features,
            script,
            Default::default(),
            script_key_id,
            sender_offset_pub,
            metadata_sig,
            0,
            covenant,
            encrypted_data,
            MicroMinotari::from(minimum_value_promise_micro),
            memo,
            &self.key_manager,
        )
        .map_err(|e| js_err("failed to build spendable output", e))?;
        wallet_output.set_range_proof(range_proof);

        let chain_hash = if output_hash_hex.is_empty() {
            None
        } else {
            let hash_bytes = Vec::<u8>::from_hex(output_hash_hex)
                .map_err(|e| js_err("invalid output hash", e))?;
            Some(
                FixedHash::try_from(&hash_bytes[..])
                    .map_err(|e| js_err("invalid output hash", e))?,
            )
        };

        Ok(WasmWalletOutput {
            inner: wallet_output,
            chain_output_hash_hex: chain_hash.map(|h| h.to_hex()),
            seed_error: std::cell::RefCell::new(None),
            payment_id: recovered_payment_id,
            sender_address: recovered_sender,
            sender_fee_micro: recovered_sender_fee,
        })
    }

    /// Creates a fresh spendable UTXO handle owned by this wallet (useful for testing flows and
    /// self-transfer construction before on-chain confirmation).
    #[wasm_bindgen(js_name = createSelfUtxo)]
    pub fn create_self_utxo(&self, value_micro: u64) -> Result<WasmWalletOutput, JsValue> {
        if self.is_view_only() {
            return Err(JsValue::from_str(
                "view-only wallet cannot create spendable outputs",
            ));
        }
        let inner = create_self_utxo_impl(&self.key_manager, value_micro)
            .map_err(|e| js_err("failed to build output", e))?;
        Ok(WasmWalletOutput {
            inner,
            chain_output_hash_hex: None,
            seed_error: std::cell::RefCell::new(None),
            payment_id: Vec::new(),
            sender_address: None,
            sender_fee_micro: None,
        })
    }

    /// Creates a vault input: a policy-script UTXO plus the commitment mask for the deposit record.
    /// The returned `inputMaskHex` is a secret — seal it and do not leave it in JS state.
    #[wasm_bindgen(js_name = createVaultInput)]
    pub fn create_vault_input(
        &self,
        policy_record: &str,
        value_micro: u64,
    ) -> Result<String, JsValue> {
        if self.is_view_only() {
            return Err(JsValue::from_str(
                "view-only wallet cannot create vault inputs",
            ));
        }
        let policy = crate::vault::wasm::parse_policy_record(policy_record)
            .map_err(|e| JsValue::from_str(&e))?;
        let (output, input_mask) =
            create_vault_input_impl(&self.key_manager, &policy, value_micro)
                .map_err(|e| JsValue::from_str(&e))?;
        let output_json =
            serde_json::to_string(&output).map_err(|e| js_err("vault input serialize", e))?;
        Ok(serde_json::json!({
            "outputJson": output_json,
            "inputMaskHex": input_mask.to_hex(),
            "valueMicro": value_micro.to_string(),
            "policyIdHex": policy.id().to_hex(),
        })
        .to_string())
    }

    /// Debug: hashes range-proof hex with Tari's domain hasher (matches chain rangeproof_hash).
    #[wasm_bindgen(js_name = debugHashRangeProof)]
    pub fn debug_hash_range_proof(range_proof_hex: &str) -> Result<String, JsValue> {
        use tari_common_types::types::BulletRangeProof;
        let bytes =
            Vec::<u8>::from_hex(range_proof_hex).map_err(|e| js_err("invalid range proof", e))?;
        Ok(BulletRangeProof(bytes).hash().to_hex())
    }

    /// Debug: build marker to verify the served wasm is current.
    #[wasm_bindgen(js_name = wasmBuildMarker)]
    pub fn wasm_build_marker() -> String {
        format!(
            "compact-v3 (compact={} full={})",
            COMPACT_CALLS.load(std::sync::atomic::Ordering::Relaxed),
            FULL_CALLS.load(std::sync::atomic::Ordering::Relaxed)
        )
    }
}

fn vault_recipient_message(
    recipient: &TariAddress,
    session: &FixedHash,
    output: &FixedHash,
    amount_micro: u64,
) -> String {
    format!(
        "outruna-vault-recipient-v1:{}:{}:{}:{}:{}",
        recipient.network().as_byte(),
        recipient.to_base58(),
        session.to_hex(),
        output.to_hex(),
        amount_micro,
    )
}

/// The aggregate metadata signature is added after recipient review.
pub(crate) fn valid_vault_recipient(recipient: &TariAddress, network: Network) -> bool {
    recipient.network() == network
        && recipient
            .features()
            .contains(TariAddressFeatures::ONE_SIDED)
        && recipient.public_view_key().is_some_and(|key| {
            *key != CompressedPublicKey::default() && key.to_public_key().is_ok()
        })
        && *recipient.public_spend_key() != CompressedPublicKey::default()
        && recipient.public_spend_key().to_public_key().is_ok()
}

fn vault_recipient_output_is_plain(output: &TransactionOutput) -> bool {
    use tari_transaction_components::crypto_factories::CryptoFactories;
    output.features == OutputFeatures::default()
        && output.covenant == Covenant::default()
        && output.minimum_value_promise == MicroMinotari::zero()
        && output
            .verify_range_proof(&CryptoFactories::default().range_proof)
            .is_ok()
}

pub fn vault_recipient_output_hash(mut output: TransactionOutput) -> FixedHash {
    output.metadata_signature = Default::default();
    output.hash()
}

/// Derive the session ID from the actual candidate and locally pinned review terms.
/// This checks the sweep shape and kernel balance, not ownership or quorum authorization.
pub struct VaultSweepReview {
    session: FixedHash,
    output: FixedHash,
    recipient: TariAddress,
    amount_micro: u64,
}

impl VaultSweepReview {
    pub fn session_id(&self) -> &FixedHash {
        &self.session
    }

    pub fn verify_recipient(&self, confirmation: &WalletMessageSchnorrSignature) -> bool {
        verify_vault_receipt(
            &self.recipient,
            &self.session,
            &self.output,
            self.amount_micro,
            confirmation,
        )
    }
}

pub fn review_vault_sweep(
    policy: &crate::vault::VaultPolicy,
    quorum: &[usize],
    attempt: &FixedHash,
    resolved_input: &TransactionOutput,
    input_mask: &PrivateKey,
    recipient: &TariAddress,
    amount_micro: u64,
    fee_micro: u64,
    tx: &tari_transaction_components::transaction_components::Transaction,
) -> Option<VaultSweepReview> {
    review_vault_sweep_with_change(
        policy,
        quorum,
        attempt,
        resolved_input,
        input_mask,
        recipient,
        amount_micro,
        fee_micro,
        None,
        tx,
    )
}

/// As `review_vault_sweep`, for a sweep that also returns `change = (amount, mask)` to the vault.
///
/// A change output is accepted only if it is locked to the vault's own policy script, opens to the
/// stated amount under the stated mask, is otherwise plain with a valid range proof, and the whole
/// transaction balances (input = payment + fee + change). Nothing about it is taken on trust.
pub fn review_vault_sweep_with_change(
    policy: &crate::vault::VaultPolicy,
    quorum: &[usize],
    attempt: &FixedHash,
    resolved_input: &TransactionOutput,
    input_mask: &PrivateKey,
    recipient: &TariAddress,
    amount_micro: u64,
    fee_micro: u64,
    change: Option<(u64, &PrivateKey)>,
    tx: &tari_transaction_components::transaction_components::Transaction,
) -> Option<VaultSweepReview> {
    use tari_common_types::types::CommitmentFactory;
    use tari_crypto::commitment::HomomorphicCommitmentFactory;
    let [input] = tx.body.inputs().as_slice() else {
        return None;
    };
    let policy_script = policy.script().ok()?;
    let (output, change_output) = match (tx.body.outputs().as_slice(), change) {
        ([output], None) => (output, None),
        ([first, second], Some(_)) => match (first.script == policy_script, second.script == policy_script) {
            (false, true) => (first, Some(second)),
            (true, false) => (second, Some(first)),
            _ => return None,
        },
        _ => return None,
    };
    let [kernel] = tx.body.kernels().as_slice() else {
        return None;
    };
    let network = policy.network();
    let quorum_key = policy.quorum(quorum)?;
    let input_hash = resolved_input.hash();
    if attempt == &FixedHash::zero()
        || !policy.matches_output(resolved_input)
        || !valid_vault_recipient(recipient, network)
        || input.output_hash() != input_hash
        || kernel.fee.0 != fee_micro
        || amount_micro == 0
        || !kernel.features.is_empty()
        || kernel.lock_height != 0
        || kernel.burn_commitment.is_some()
        || !vault_recipient_output_is_plain(output)
    {
        return None;
    }
    kernel.verify_signature().ok()?;
    let spent = resolved_input.commitment.to_commitment().ok()?;
    let mut paid = output.commitment.to_commitment().ok()?;
    let mut change_hash = None;
    let mut change_amount = 0u64;
    if let (Some((amount, mask)), Some(change_output)) = (change, change_output) {
        let factory = CommitmentFactory::default();
        if amount == 0
            || *mask == PrivateKey::default()
            || change_output.commitment
                != tari_common_types::types::CompressedCommitment::from_commitment(factory.commit_value(mask, amount))
            || change_output.version != TransactionOutputVersion::get_current_version()
            || change_output.sender_offset_public_key == Default::default()
            || !vault_recipient_output_is_plain(change_output)
        {
            return None;
        }
        paid = &paid + &change_output.commitment.to_commitment().ok()?;
        change_amount = amount;
        change_hash = Some(vault_recipient_output_hash(change_output.clone()));
    }
    let excess = kernel.excess.to_commitment().ok()?;
    let factory = CommitmentFactory::default();
    let offset = factory.commit_value(&tx.offset, 0);
    let fee = factory.commit_value(&PrivateKey::default(), fee_micro);
    if factory.commit_value(input_mask, amount_micro.checked_add(fee_micro)?.checked_add(change_amount)?) != spent
        || &(&paid - &spent) + &fee != &excess + &offset
    {
        return None;
    }
    let output = vault_recipient_output_hash(output.clone());
    // No change keeps the original session id format exactly; change is bound in as extra fields.
    let change_tag = change_hash.map_or_else(String::new, |hash| format!(":change:{change_amount}:{}", hash.to_hex()));
    let digest = crate::hashing::blake2b_256_hex(
        format!(
            "outruna-vault-sweep-v1:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}{}",
            network.as_byte(),
            policy.id().to_hex(),
            attempt.to_hex(),
            input_hash.to_hex(),
            quorum.iter().map(|index| index.to_string()).collect::<Vec<_>>().join(","),
            quorum_key.to_hex(),
            recipient.to_base58(),
            amount_micro,
            fee_micro,
            output.to_hex(),
            kernel.hash().to_hex(),
            tx.offset.to_hex(),
            change_tag,
        )
        .as_bytes(),
    );
    Some(VaultSweepReview {
        session: FixedHash::from_hex(&digest).ok()?,
        output,
        recipient: recipient.clone(),
        amount_micro,
    })
}

#[wasm_bindgen(js_name = verifyVaultRecipientConfirmation)]
pub fn verify_vault_recipient_confirmation(
    network: &str,
    address: &str,
    session_id_hex: &str,
    output_hash_hex: &str,
    amount_micro: u64,
    nonce_hex: &str,
    signature_hex: &str,
) -> Result<bool, JsValue> {
    if address.len() > 512
        || [session_id_hex, output_hash_hex, nonce_hex, signature_hex]
            .iter()
            .any(|s| s.len() != 64)
    {
        return Ok(false);
    }
    let network = Network::from_str(network).map_err(|e| js_err("invalid network", e))?;
    let address =
        TariAddress::from_base58(address).map_err(|e| js_err("invalid recipient address", e))?;
    if address.network() != network {
        return Ok(false);
    }
    let session = FixedHash::from_hex(session_id_hex).map_err(|e| js_err("invalid session", e))?;
    let output =
        FixedHash::from_hex(output_hash_hex).map_err(|e| js_err("invalid output hash", e))?;
    let Ok(nonce) = CompressedPublicKey::from_hex(nonce_hex).map_err(|_| ()).and_then(|k| k.to_public_key().map_err(|_| ())) else {
        return Ok(false);
    };
    let Ok(scalar) = PrivateKey::from_hex(signature_hex) else {
        return Ok(false);
    };
    Ok(verify_vault_receipt(
        &address,
        &session,
        &output,
        amount_micro,
        &WalletMessageSchnorrSignature::new(nonce, scalar),
    ))
}

fn verify_vault_receipt(
    address: &TariAddress,
    session: &FixedHash,
    output: &FixedHash,
    amount_micro: u64,
    signature: &WalletMessageSchnorrSignature,
) -> bool {
    let Ok(public) = address.public_spend_key().to_public_key() else {
        return false;
    };
    amount_micro != 0
        && valid_vault_recipient(address, address.network())
        && *signature.get_public_nonce() != Default::default()
        && signature.verify(
            &public,
            vault_recipient_message(address, session, output, amount_micro).as_bytes(),
        )
}

static COMPACT_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static FULL_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Creates a fresh spendable output owned by the key manager's wallet (mirrors change-output construction).
pub fn create_self_utxo_impl(
    km: &KeyManager,
    value_micro: u64,
) -> Result<WalletOutput, tari_transaction_components::transaction_components::TransactionError> {
    let (mask_key, script_key) = km
        .get_next_commitment_mask_and_script_key()
        .map_err(|e| TransactionError::BuilderError(e.to_string()))?;
    let sender_offset = km
        .get_random_key(None, None)
        .map_err(|e| TransactionError::BuilderError(e.to_string()))?;
    let sender_offset_public = km
        .get_public_key_at_key_id(&sender_offset.key_id)
        .map_err(|e| TransactionError::BuilderError(e.to_string()))?;

    let value = MicroMinotari::from(value_micro);
    let script = script!(PushPubKey(Box::new(script_key.pub_key.clone())))
        .map_err(|e| TransactionError::BuilderError(format!("script creation failed: {e}")))?;

    let encrypted_data = km
        .encrypt_data_for_recovery(
            &mask_key.key_id,
            None,
            value.as_u64(),
            MemoField::new_empty(),
        )
        .map_err(|e| TransactionError::BuilderError(e.to_string()))?;

    let features = OutputFeatures::default();
    let covenant = Covenant::default();
    let message = TransactionOutput::metadata_signature_message_from_parts(
        TransactionOutputVersion::get_current_version(),
        &script,
        &features,
        &covenant,
        &encrypted_data,
        &MicroMinotari::zero(),
    );

    let metadata_sig = km
        .get_metadata_signature(
            &mask_key.key_id,
            &value.into(),
            &sender_offset.key_id,
            TransactionOutputVersion::get_current_version(),
            &message,
            features.range_proof_type,
        )
        .map_err(|e| TransactionError::BuilderError(e.to_string()))?;

    WalletOutput::new_current_version(
        value,
        mask_key.key_id,
        features,
        script,
        Default::default(),
        script_key.key_id,
        sender_offset_public,
        metadata_sig,
        0,
        covenant,
        encrypted_data,
        MicroMinotari::zero(),
        MemoField::new_empty(),
        km,
    )
}

/// Builds a vault input (policy-script UTXO) with a known commitment mask.
/// The output is spendable by the enrolled quorum; `input_mask` is the deposit-record secret.
pub fn create_vault_input_impl(
    km: &KeyManager,
    policy: &crate::vault::VaultPolicy,
    value_micro: u64,
) -> Result<
    (
        tari_transaction_components::transaction_components::TransactionOutput,
        PrivateKey,
    ),
    String,
> {
    use tari_crypto::keys::SecretKey as _;
    use tari_transaction_components::key_manager::SecretTransactionKeyManagerInterface;

    let (mask_key, script_key) = km
        .get_next_commitment_mask_and_script_key()
        .map_err(|e| format!("vault input mask: {e}"))?;
    let sender_offset = km
        .get_random_key(None, None)
        .map_err(|e| format!("vault input sender offset: {e}"))?;
    let sender_offset_public = km
        .get_public_key_at_key_id(&sender_offset.key_id)
        .map_err(|e| format!("vault input sender offset: {e}"))?;
    let value = MicroMinotari::from(value_micro);
    let script = policy.script().map_err(|e| format!("policy script: {e}"))?;
    // A vault with an audit key gets a deposit that the audit key can read: the mask and the
    // encryption key come from the shared point (sender offset * audit key), the same derivation a
    // stealth output uses. Otherwise the mask is the wallet's own random one, as before.
    let (mask_key_id, input_mask, encrypted_data) = if policy.audit().is_some() {
        use tari_crypto::commitment::HomomorphicCommitmentFactory as _;
        let offset_secret = km
            .get_private_key(&sender_offset.key_id)
            .map_err(|e| format!("vault input sender offset: {e}"))?;
        let mask = policy
            .audit_mask_for_offset(&offset_secret)
            .ok_or_else(|| "audit mask derivation failed".to_string())?;
        let key = policy
            .audit_encryption_key_for_offset(&offset_secret)
            .ok_or_else(|| "audit encryption key derivation failed".to_string())?;
        let mask_id = km
            .create_encrypted_key(mask.clone(), None)
            .map_err(|e| format!("vault input mask: {e}"))?;
        let commitment = tari_common_types::types::CompressedCommitment::from_commitment(
            tari_common_types::types::CommitmentFactory::default().commit_value(&mask, value_micro),
        );
        let data = tari_transaction_components::transaction_components::EncryptedData::encrypt_data(
            &key,
            &commitment,
            value.into(),
            &mask,
            MemoField::new_empty(),
        )
        .map_err(|e| format!("vault input encryption: {e}"))?;
        (mask_id, mask, data)
    } else {
        let input_mask = km
            .get_private_key(&mask_key.key_id)
            .map_err(|e| format!("vault input mask: {e}"))?;
        let data = km
            .encrypt_data_for_recovery(&mask_key.key_id, None, value.as_u64(), MemoField::new_empty())
            .map_err(|e| format!("vault input encryption: {e}"))?;
        (mask_key.key_id.clone(), input_mask, data)
    };
    let features = OutputFeatures::default();
    let covenant = Covenant::default();
    let message = TransactionOutput::metadata_signature_message_from_parts(
        TransactionOutputVersion::get_current_version(),
        &script,
        &features,
        &covenant,
        &encrypted_data,
        &MicroMinotari::zero(),
    );
    let metadata_sig = km
        .get_metadata_signature(
            &mask_key_id,
            &value.into(),
            &sender_offset.key_id,
            TransactionOutputVersion::get_current_version(),
            &message,
            features.range_proof_type,
        )
        .map_err(|e| format!("vault input metadata signature: {e}"))?;
    let wallet_output = WalletOutput::new_current_version(
        value,
        mask_key_id,
        features,
        script,
        Default::default(),
        script_key.key_id,
        sender_offset_public,
        metadata_sig,
        0,
        covenant,
        encrypted_data,
        MicroMinotari::zero(),
        MemoField::new_empty(),
        km,
    )
    .map_err(|e| format!("vault input build: {e}"))?;
    let output = wallet_output
        .to_transaction_output()
        .map_err(|e| format!("vault input convert: {e}"))?;
    Ok((output, input_mask))
}

/// Funds a vault by spending wallet inputs into a policy-script UTXO.
/// Returns the signed funding transaction plus the deposit record (output + mask).
pub fn build_vault_funding(
    km: &KeyManager,
    network: Network,
    inputs: Vec<WalletOutput>,
    policy: &crate::vault::VaultPolicy,
    amount_micro: u64,
    fee_micro: u64,
    destination: &TariAddress,
    audit_secret: Option<&PrivateKey>,
) -> Result<
    (
        tari_transaction_components::transaction_components::Transaction,
        tari_transaction_components::transaction_components::TransactionOutput,
        PrivateKey,
    ),
    String,
> {
    use tari_transaction_components::{
        TransactionBuilder,
        key_manager::SecretTransactionKeyManagerInterface,
        transaction_builder::RecipientSpec,
    };

    if inputs.is_empty() {
        return Err("at least one input is required".to_string());
    }
    // A vault with an audit key is funded "to" the audit address, so the deposit is encrypted to it.
    let audit_destination = policy.audit_destination();
    let destination = audit_destination.as_ref().unwrap_or(destination);
    set_current_network(network).map_err(|_| "invalid network".to_string())?;
    let constants = constants_for_height(network, 100);
    let mut builder =
        TransactionBuilder::new(constants, km.clone(), network).map_err(|e| e.to_string())?;
    builder
        .with_fee(fee_micro.into())
        .with_change_required();
    for input in inputs {
        builder.with_input(input).map_err(|e| e.to_string())?;
    }
    let script = policy.script().map_err(|e| format!("policy script: {e}"))?;
    builder
        .with_recipient_spec(
            RecipientSpec::stealth(
                destination.clone(),
                amount_micro.into(),
                Default::default(),
                Default::default(),
            )
            .with_script(script),
        )
        .map_err(|e| e.to_string())?;
    builder
        .reserve_sender_offset_keys(&[])
        .map_err(|e| e.to_string())?;
    let built = builder.build().map_err(|e| e.to_string())?;
    let tx = built.transaction;
    let mut deposit = None;
    for output in tx.body.outputs() {
        if policy.matches_output(output) {
            deposit = Some(output.clone());
            break;
        }
    }
    let deposit_output = deposit.ok_or_else(|| "funding did not create a policy output".to_string())?;
    // With an audit key the deposit is encrypted to that key, not to this wallet, so the mask comes
    // from the audit secret (every member can derive it). Without the secret we cannot record the
    // deposit, so this fails rather than return a deposit nobody can spend.
    if policy.audit().is_some() {
        let secret = audit_secret.ok_or_else(|| "this vault has an audit key: the audit secret is required to record the deposit".to_string())?;
        let (value, mask) = policy
            .audit_open(secret, &deposit_output)
            .ok_or_else(|| "the deposit is not readable with the audit secret".to_string())?;
        if value != amount_micro {
            return Err("the deposit value does not match".to_string());
        }
        return Ok((tx, deposit_output, mask));
    }
    // Recover the deposit mask from the wallet (stealth DH to our own address).
    let recovered = km
        .try_output_key_recovery(
            &deposit_output.commitment,
            &deposit_output.encrypted_data,
            &deposit_output.sender_offset_public_key,
        )
        .map_err(|e| format!("deposit mask recovery: {e}"))?
        .ok_or_else(|| "cannot recover vault deposit mask".to_string())?;
    let (key_id, _value, _memo, _prov) = recovered;
    let input_mask = km
        .get_private_key(&key_id)
        .map_err(|e| format!("deposit mask: {e}"))?;
    Ok((tx, deposit_output, input_mask))
}

/// Core transaction-building logic shared by the WASM bindings and native tests.
///
/// Consumes the given inputs, sends the specified amounts to the recipients as stealth one-sided
/// outputs, adds change back to the wallet and returns the fully-signed transaction.
pub fn build_stealth_payment(
    km: &KeyManager,
    network: Network,
    inputs: Vec<WalletOutput>,
    compact_output_hashes: Vec<Option<FixedHash>>,
    recipients: Vec<(TariAddress, u64)>,
    fee_per_gram_micro: u64,
    lock_height: u64,
    tip_height: u64,
    reveal_sender: bool,
) -> Result<
    (
        tari_transaction_components::transaction_components::Transaction,
        u64,
        Option<u64>,
        Option<String>,
    ),
    JsValue,
> {
    if inputs.is_empty() {
        return Err(JsValue::from_str("at least one input is required"));
    }
    if recipients.is_empty() {
        return Err(JsValue::from_str("at least one recipient is required"));
    }
    set_current_network(network)?;
    let constants = constants_for_height(network, tip_height);
    // A one-sided payment is unlinkable to its sender on chain. The recipient only learns who
    // paid if the sender puts their own address in the memo, which travels inside the output's
    // encrypted data and is readable with the recipient's view key. That is a disclosure, so it
    // is opt-in per transaction rather than a default.
    //
    // The fee is recorded as zero rather than the real one: the memo has to be built before the
    // transaction is, and the fee depends on the very weight this memo contributes. Tari's own
    // wallet solves that with a two-pass estimate the builder here does not expose; the address is
    // the part that matters to a recipient, and an honest zero beats a wrong number.
    let sender_address = if reveal_sender {
        let view_key = km.get_view_key();
        let spend_key = km.get_spend_key();
        Some(
            TariAddress::new_dual_address(
                view_key.pub_key.clone(),
                spend_key.pub_key.clone(),
                network,
                TariAddressFeatures::create_one_sided_only(),
                None,
            )
            .map_err(|e| js_err("failed to derive this wallet's address", e))?,
        )
    } else {
        None
    };
    // One whole build of the transaction, with `memo_fee` written into the recipient's memo.
    let build_pass = |memo_fee: MicroMinotari| {
        let mut builder = TransactionBuilder::new(constants.clone(), km.clone(), network)
            .map_err(|e| js_err("builder init failed", e))?;
        builder
            .with_lock_height(lock_height)
            .with_fee_per_gram(MicroMinotari::from(fee_per_gram_micro))
            .with_prevent_fee_gt_amount(true);
        for input in inputs.iter().cloned() {
            builder.with_input(input).map_err(|e| js_err("adding input failed", e))?;
        }
        for (address, amount) in recipients.iter() {
            // A payment id carried by the recipient's address is what an exchange credits a deposit
            // by, so it must reach the output's memo. Tari's own wallet does the same (the
            // "Address contains memo, overriding memo" path in transaction_service).
            let address_payment_id = address.get_memo_field_payment_id_bytes();
            let base_memo = if address.features().contains(TariAddressFeatures::PAYMENT_ID)
                && !address_payment_id.is_empty()
            {
                MemoField::new_open(address_payment_id, TxType::PaymentToOther)
                    .map_err(|e| js_err("recipient payment id rejected", e))?
            } else {
                MemoField::new_empty()
            };
            let memo = match &sender_address {
                Some(own) => base_memo
                    .add_sender_address(own.clone(), true, memo_fee, None)
                    .map_err(|e| js_err("failed to attach the sender address", e))?,
                None => base_memo,
            };
            builder
                .add_stealth_recipient(
                    address.clone(),
                    MicroMinotari::from(*amount),
                    OutputFeatures::default(),
                    memo,
                )
                .map_err(|e| js_err("adding recipient failed", e))?;
        }
        // Every recipient above registered a spec rather than a key; this is the single point
        // that folds the input script keys into the script offset and allocates one sender
        // offset key per spec (plus one for change, decided here too) -- `build()` refuses to
        // run before it.
        builder
            .reserve_sender_offset_keys(&[])
            .map_err(|e| js_err("reserving sender offset keys failed", e))?;
        builder
            .build()
            .map_err(|e| js_err("building transaction failed", e))
    };

    // The memo carries the fee the sender paid, but the fee depends on the weight the memo itself
    // contributes — so it cannot be known when the memo is written. Tari's own wallet resolves
    // this with a fee *estimate* that excludes the change output; a second full build does better,
    // because `MemoField::new_address_and_data` pads to a size derived from the address and
    // payment id, never from the fee value. The memo is therefore the same size whatever number
    // goes in it, the weight is unchanged, and the second pass settles on exactly the fee the
    // recipient will see recorded. Only worth paying for when there is a fee to disclose: a
    // payment that reveals nothing skips the second pass and its range-proof work entirely.
    let mut finalized = if sender_address.is_some() {
        let first = build_pass(MicroMinotari::zero())?;
        let settled = build_pass(first.fee)?;
        // Size-stability is what makes one extra pass sufficient. If it ever failed to hold, the
        // memo would advertise a fee the transaction does not pay, so say so rather than ship a
        // plausible-looking wrong number.
        if settled.fee != first.fee {
            return Err(JsValue::from_str(&format!(
                "fee did not settle between passes ({} then {}) — refusing to record a fee the transaction does not pay",
                first.fee, settled.fee
            )));
        }
        settled
    } else {
        build_pass(MicroMinotari::zero())?
    };

    let mut compact = std::collections::HashMap::new();
    for (input, hash) in inputs.iter().zip(&compact_output_hashes) {
        if let Some(hash) = hash {
            if compact.insert(input.commitment().to_hex(), *hash).is_some() {
                return Err(JsValue::from_str("duplicate compact input commitment"));
            }
        }
    }
    let count = compact.len();
    if count > 0 {
        let (signed, _) = finalized.transaction.body.inputs_mut_with_outputs();
        for input in signed.iter_mut() {
            let key = input.commitment().map_err(|e| js_err("missing input commitment", e))?.to_hex();
            if let Some(hash) = compact.remove(&key) {
                input.spent_output = tari_transaction_components::transaction_components::SpentOutput::OutputHash(hash);
            }
        }
        signed.sort();
        if !compact.is_empty() || signed.windows(2).any(|pair| pair[0].output_hash() == pair[1].output_hash()) {
            return Err(JsValue::from_str("ambiguous compact input references"));
        }
    }
    COMPACT_CALLS.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    FULL_CALLS.fetch_add(inputs.len() - count, std::sync::atomic::Ordering::Relaxed);
    let change_value_micro = finalized.change.as_ref().map(|o| o.value().as_u64());
    let change_commitment_hex = finalized.change.as_ref().map(|o| o.commitment().to_hex());
    Ok((
        finalized.transaction,
        finalized.fee.as_u64(),
        change_value_micro,
        change_commitment_hex,
    ))
}

/// A spendable output owned by a `WasmWallet`.
#[wasm_bindgen]
pub struct WasmWalletOutput {
    pub(crate) inner: WalletOutput,
    pub(crate) chain_output_hash_hex: Option<String>,
    pub(crate) seed_error: std::cell::RefCell<Option<String>>,
    /// The payment id the sender attached, recovered from this output's encrypted data. Empty for
    /// an output with no memo. This is what attributes an incoming payment to a sub-address.
    pub(crate) payment_id: Vec<u8>,
    /// The sender's own address, when their wallet chose to include it in the memo.
    pub(crate) sender_address: Option<String>,
    /// The fee the sender recorded paying, when the memo carries one.
    pub(crate) sender_fee_micro: Option<u64>,
}

#[wasm_bindgen]
impl WasmWalletOutput {
    #[wasm_bindgen(getter, js_name = valueMicro)]
    pub fn value_micro(&self) -> u64 {
        self.inner.value().as_u64()
    }

    #[wasm_bindgen(getter, js_name = commitmentHex)]
    pub fn commitment_hex(&self) -> String {
        self.inner.commitment().to_hex()
    }

    /// The chain-stored output hash (if this output was imported from scanned chain data).
    #[wasm_bindgen(getter, js_name = chainOutputHash)]
    pub fn chain_output_hash(&self) -> Option<String> {
        self.chain_output_hash_hex.clone()
    }

    /// Error from the last compact-input seeding attempt, if any.
    #[wasm_bindgen(getter, js_name = seedError)]
    pub fn seed_error(&self) -> Option<String> {
        self.seed_error.borrow().clone()
    }

    /// The payment id the sender attached, as raw bytes — empty when the output carries no memo.
    /// Matching these against a sub-address's payment id is what attributes a received payment.
    #[wasm_bindgen(getter, js_name = paymentId)]
    pub fn payment_id(&self) -> Vec<u8> {
        self.payment_id.clone()
    }

    /// The sender's base58 address, when their wallet included one in the memo.
    ///
    /// Absent for anything that did not: coinbase/mining rewards, wallets that do not attach a
    /// sender address, and anyone who deliberately stayed anonymous. A one-sided payment is
    /// unlinkable to its sender on-chain, so this is a courtesy from the sender, never a
    /// guarantee — and never something to treat as proof of who paid.
    #[wasm_bindgen(getter, js_name = senderAddress)]
    pub fn sender_address(&self) -> Option<String> {
        self.sender_address.clone()
    }

    /// The fee the sender recorded paying for this payment, when the memo carries one.
    #[wasm_bindgen(getter, js_name = senderFeeMicro)]
    pub fn sender_fee_micro(&self) -> Option<u64> {
        self.sender_fee_micro
    }

    /// The payment id as UTF-8 text, when it is valid UTF-8 — sub-addresses created by this wallet
    /// use the label itself, so this is normally the human-readable label.
    #[wasm_bindgen(getter, js_name = paymentIdText)]
    pub fn payment_id_text(&self) -> Option<String> {
        if self.payment_id.is_empty() {
            return None;
        }
        String::from_utf8(self.payment_id.clone()).ok()
    }
}

/// Builds and signs a complete one-sided Minotari transaction entirely in WASM.
///
/// # Example (JS)
/// ```js
/// const builder = new WasmTxBuilder(wallet);
/// builder.addInput(utxo1);
/// builder.addRecipient(recipientAddress, 5_000_000n);
/// builder.withFeePerGram(2n);
/// builder.withTipHeight(currentTipHeight); // selects the consensus-constants epoch
/// const signed = builder.build();
/// // A base node speaks gRPC, not JSON-RPC: hand `signed.toJson()` to a gRPC-speaking
/// // middleware that maps it onto `tari.rpc.BaseNode/SubmitTransaction`.
/// ```
#[wasm_bindgen]
pub struct WasmTxBuilder {
    wallet: WasmWallet,
    inputs: Vec<WalletOutput>,
    compact_output_hashes: Vec<Option<FixedHash>>,
    recipient_addresses: Vec<TariAddress>,
    recipient_amounts: Vec<u64>,
    fee_per_gram_micro: u64,
    lock_height: u64,
    tip_height: u64,
    reveal_sender: bool,
}

#[wasm_bindgen]
impl WasmTxBuilder {
    #[wasm_bindgen(constructor)]
    pub fn new(wallet: &WasmWallet) -> WasmTxBuilder {
        WasmTxBuilder {
            wallet: wallet.clone(),
            inputs: Vec::new(),
            compact_output_hashes: Vec::new(),
            recipient_addresses: Vec::new(),
            recipient_amounts: Vec::new(),
            fee_per_gram_micro: 0,
            lock_height: 0,
            tip_height: 0,
            reveal_sender: false,
        }
    }

    /// Adds a spendable output (from this wallet) to be consumed by the transaction.
    ///
    /// The output is spent as a FULL input, carrying all of the spent output's data. A base node
    /// only hydrates compact inputs while validating a *block* body, so a transaction submitted to
    /// its mempool must carry the data itself — see `addCompactInput`.
    #[wasm_bindgen(js_name = addInput)]
    pub fn add_input(&mut self, input: &WasmWalletOutput) {
        self.compact_output_hashes.push(None);
        self.inputs.push(input.inner.clone());
    }

    /// Adds a spendable output as a COMPACT input, referencing the spent output by its
    /// chain-stored hash only.
    ///
    /// Only valid where the consumer hydrates compact inputs from its own database (block
    /// propagation and block validation). The mempool does NOT, so a transaction built this way is
    /// rejected by `SubmitTransaction`; use `addInput` for anything submitted to a base node.
    /// Falls back to a full input when the output has no known chain hash.
    #[wasm_bindgen(js_name = addCompactInput)]
    pub fn add_compact_input(&mut self, input: &WasmWalletOutput) {
        let chain_hash = input.chain_output_hash_hex.as_ref().and_then(|hex_str| {
            let bytes = Vec::<u8>::from_hex(hex_str).ok()?;
            FixedHash::try_from(&bytes[..]).ok()
        });
        self.compact_output_hashes.push(chain_hash);
        self.inputs.push(input.inner.clone());
    }

    /// Adds a recipient; `address` may be emoji, base58 or hex. Must be a dual/one-sided address.
    #[wasm_bindgen(js_name = addRecipient)]
    pub fn add_recipient(&mut self, address: &str, amount_micro: u64) -> Result<(), JsValue> {
        let address =
            TariAddress::from_str(address).map_err(|e| js_err("invalid recipient address", e))?;
        if address.public_view_key().is_none() {
            return Err(JsValue::from_str(
                "recipient address must be a dual (one-sided) address containing a view key",
            ));
        }
        self.recipient_addresses.push(address);
        self.recipient_amounts.push(amount_micro);
        Ok(())
    }

    #[wasm_bindgen(js_name = withFeePerGram)]
    pub fn with_fee_per_gram(&mut self, fee_per_gram_micro: u64) {
        self.fee_per_gram_micro = fee_per_gram_micro;
    }

    #[wasm_bindgen(js_name = withLockHeight)]
    pub fn with_lock_height(&mut self, lock_height: u64) {
        self.lock_height = lock_height;
    }

    /// Sets the current chain tip so the correct consensus-constants epoch is used.
    #[wasm_bindgen(js_name = withTipHeight)]
    pub fn with_tip_height(&mut self, tip_height: u64) {
        self.tip_height = tip_height;
    }

    /// Includes this wallet's own address in the recipient's memo, so they can see who paid.
    ///
    /// Off by default. A one-sided payment reveals nothing about its sender on chain, and this
    /// deliberately gives that up: anyone who can read the recipient's view key — the recipient,
    /// or whoever they show it to — learns the payment came from this wallet. It cannot be undone
    /// once the transaction is broadcast.
    #[wasm_bindgen(js_name = withSenderRevealed)]
    pub fn with_sender_revealed(&mut self, reveal: bool) {
        self.reveal_sender = reveal;
    }

    /// Produces the fully-signed transaction (range proofs included).
    pub fn build(self) -> Result<WasmSignedTransaction, JsValue> {
        if self.wallet.is_view_only() {
            return Err(JsValue::from_str(
                "view-only wallet cannot build transactions",
            ));
        }
        let recipients: Vec<_> = self
            .recipient_addresses
            .into_iter()
            .zip(self.recipient_amounts)
            .collect();
        let (transaction, fee_micro, change_value_micro, change_commitment_hex) =
            build_stealth_payment(
                &self.wallet.key_manager,
                self.wallet.network,
                self.inputs,
                self.compact_output_hashes,
                recipients,
                self.fee_per_gram_micro,
                self.lock_height,
                self.tip_height,
                self.reveal_sender,
            )?;

        Ok(WasmSignedTransaction {
            transaction,
            fee_micro,
            change_value_micro,
            change_commitment_hex,
        })
    }
}

/// Collects wallet inputs and funds a policy-script vault UTXO.
#[wasm_bindgen]
pub struct WasmVaultFundingBuilder {
    wallet: WasmWallet,
    policy_record: String,
    inputs: Vec<WalletOutput>,
    amount_micro: u64,
    fee_micro: u64,
    audit_secret: Option<PrivateKey>,
}

#[wasm_bindgen]
impl WasmVaultFundingBuilder {
    /// Gives the builder the vault's audit secret. Needed, and checked against the policy, when the
    /// vault has an audit key.
    #[wasm_bindgen(js_name = withAuditSecret)]
    pub fn with_audit_secret(&mut self, secret_hex: &str) -> Result<(), JsValue> {
        let secret = PrivateKey::from_hex(secret_hex).map_err(|_| JsValue::from_str("invalid audit secret"))?;
        let policy = crate::vault::wasm::parse_policy_record(&self.policy_record).map_err(|e| JsValue::from_str(&e))?;
        match policy.audit() {
            Some(a) if *a == CompressedPublicKey::from_secret_key(&secret) => {}
            _ => return Err(JsValue::from_str("audit secret does not match the policy")),
        }
        self.audit_secret = Some(secret);
        Ok(())
    }

    /// Creates a funding builder from a spending wallet and a verified policy record.
    #[wasm_bindgen(constructor)]
    pub fn new(wallet: &WasmWallet, policy_record: &str) -> Result<WasmVaultFundingBuilder, JsValue> {
        if wallet.is_view_only() {
            return Err(JsValue::from_str("view-only wallet cannot fund a vault"));
        }
        let _ = crate::vault::wasm::parse_policy_record(policy_record)
            .map_err(|e| JsValue::from_str(&e))?;
        Ok(WasmVaultFundingBuilder {
            wallet: wallet.clone(),
            policy_record: policy_record.to_string(),
            inputs: Vec::new(),
            amount_micro: 0,
            fee_micro: 0,
            audit_secret: None,
        })
    }

    /// Adds a spendable wallet output to fund the vault.
    #[wasm_bindgen(js_name = addInput)]
    pub fn add_input(&mut self, input: &WasmWalletOutput) {
        self.inputs.push(input.inner.clone());
    }

    /// Sets the vault deposit value in micro-Minotari.
    #[wasm_bindgen(js_name = withAmount)]
    pub fn with_amount(&mut self, amount_micro: u64) {
        self.amount_micro = amount_micro;
    }

    /// Sets the total transaction fee in micro-Minotari, not a per-gram rate.
    #[wasm_bindgen(js_name = withFee)]
    pub fn with_fee(&mut self, fee_micro: u64) {
        self.fee_micro = fee_micro;
    }

    /// Returns transaction and deposit JSON, including the input mask needed for future vault spends.
    #[wasm_bindgen]
    pub fn build(&self) -> Result<String, JsValue> {
        let policy = crate::vault::wasm::parse_policy_record(&self.policy_record)
            .map_err(|e| JsValue::from_str(&e))?;
        let destination = TariAddress::from_base58(&self.wallet.get_address().unwrap().to_base58())
            .map_err(|e| js_err("destination", e))?;
        let (tx, output, input_mask) = build_vault_funding(
            &self.wallet.key_manager,
            self.wallet.network,
            self.inputs.clone(),
            &policy,
            self.amount_micro,
            self.fee_micro,
            &destination,
            self.audit_secret.as_ref(),
        )
        .map_err(|e| JsValue::from_str(&e))?;
        Ok(serde_json::json!({
            "transactionJson": serde_json::to_string(&tx).map_err(|e| js_err("tx", e))?,
            "outputJson": serde_json::to_string(&output).map_err(|e| js_err("output", e))?,
            "inputMaskHex": input_mask.to_hex(),
            "valueMicro": self.amount_micro.to_string(),
            "policyIdHex": policy.id().to_hex(),
        })
        .to_string())
    }
}

/// A fully-signed transaction ready for submission to a base node.
#[wasm_bindgen]
pub struct WasmSignedTransaction {
    pub(crate) transaction: tari_transaction_components::transaction_components::Transaction,
    fee_micro: u64,
    change_value_micro: Option<u64>,
    change_commitment_hex: Option<String>,
}

#[wasm_bindgen]
impl WasmSignedTransaction {
    /// Absolute fee in micro-Minotari.
    #[wasm_bindgen(getter, js_name = feeMicro)]
    pub fn fee_micro(&self) -> u64 {
        self.fee_micro
    }

    /// Change returned to this wallet, if any.
    #[wasm_bindgen(getter, js_name = changeValueMicro)]
    pub fn change_value_micro(&self) -> Option<u64> {
        self.change_value_micro
    }

    #[wasm_bindgen(getter, js_name = changeCommitmentHex)]
    pub fn change_commitment_hex(&self) -> Option<String> {
        self.change_commitment_hex.clone()
    }

    /// Serde JSON representation of the transaction, for a middleware that maps it onto the
    /// `tari.rpc.BaseNode/SubmitTransaction` gRPC request.
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> Result<String, JsValue> {
        serde_json::to_string(&self.transaction).map_err(|e| js_err("json serialization failed", e))
    }

    /// Protobuf-encoded `proto.types.Transaction` message.
    #[wasm_bindgen(js_name = toProtoBytes)]
    pub fn to_proto_bytes(&self) -> Result<Vec<u8>, JsValue> {
        crate::wire::transaction_proto_bytes(&self.transaction).map_err(|e| JsValue::from_str(&e))
    }

    /// Protobuf-encoded `SubmitTransactionRequest` for gRPC submission.
    #[wasm_bindgen(js_name = toSubmitRequestBytes)]
    pub fn to_submit_request_bytes(&self) -> Result<Vec<u8>, JsValue> {
        crate::wire::submit_transaction_request_bytes(&self.transaction)
            .map_err(|e| JsValue::from_str(&e))
    }
}

// ---------------------------------------------------------------------------------------------
// Vault membership by address key
//
// A shared-vault member is identified by their wallet address, not by a secret handed out by the
// vault's creator. Three things follow from the address key alone:
//   * items: a member signs what they publish with `signVaultMember("item", ...)`, so a relay or a
//     fellow member cannot put words in their mouth; checked with `verifyVaultMember`;
//   * binding: a member signs the vault signing key they generated, so nobody else (the creator
//     included) can put a key of their choosing in that member's slot (`"bind"`);
//   * key delivery: the vault's sealing key travels encrypted to the member's address key
//     (`vaultWrapSecret` by the sender, `vaultUnwrapSecret` by the member), never in a link.
// Every message is domain-separated and carries the network, so a signature made for one purpose
// or network is worthless for another.
// ---------------------------------------------------------------------------------------------

const MEMBER_PURPOSES: [&str; 2] = ["item", "bind"];

pub(crate) fn vault_member_message(network: Network, purpose: &str, message: &str) -> Option<String> {
    (MEMBER_PURPOSES.contains(&purpose) && !message.is_empty() && message.len() <= 1024 && message.is_ascii())
        .then(|| format!("outruna-vault-member-v1:{}:{purpose}:{message}", network.as_byte()))
}

fn vault_wrap_key(point: &tari_crypto::ristretto::RistrettoPublicKey, context: &str) -> String {
    use tari_utilities::ByteArray as _;
    let mut data = format!("outruna-vault-wrap-v1:{context}:").into_bytes();
    data.extend_from_slice(point.as_bytes());
    crate::hashing::blake2b_256_hex(&data)
}

impl WasmWallet {
    /// The member's signing key for one vault, calculated from the wallet's spend key and the vault id
    /// with a one-way, domain-separated hash. The same wallet always gets the same key back (so a
    /// restored seed restores membership), different vaults get unrelated keys, and the spend key
    /// itself is never used to sign a vault round. Never exposed to JS; the signer is built inside.
    pub(crate) fn derive_vault_signing_key(&self, vault_id_hex: &str) -> Result<PrivateKey, String> {
        self.derive_vault_scalar(b"outruna-vault-signer-v1", vault_id_hex)
    }

    pub(crate) fn network_for_dkg(&self) -> Network {
        self.network
    }

    /// Seed material for one member's part of a seed-recoverable threshold key generation. Bound to a hash of
    /// the vault's **whole** definition (id, network, m, n, ordered member addresses, flags), never to the
    /// vault id alone: a fake vault that reused the id with other members would otherwise be sent evaluations
    /// of this same polynomial and could rebuild it. Also bound to this member's identifier and m, n.
    pub(crate) fn derive_vault_dkg_seed(&self, definition: &[u8; 32], identifier: u16, n: u16, m: u16) -> Result<[u8; 64], String> {
        use tari_transaction_components::key_manager::SecretTransactionKeyManagerInterface;
        use blake2::{digest::consts::U64, Blake2b, Digest};
        if self.is_view_only() {
            return Err("cannot derive a vault key".to_string());
        }
        let spend = self.key_manager.get_spend_key();
        let secret = self.key_manager.get_private_key(&spend.key_id).map_err(|e| format!("spend key unavailable: {e}"))?;
        let mut hasher = Blake2b::<U64>::new();
        hasher.update(b"outruna-vault-dkg-seed-v1");
        hasher.update([self.network.as_byte()]);
        hasher.update(secret.as_bytes());
        hasher.update(definition);
        hasher.update(identifier.to_le_bytes());
        hasher.update(n.to_le_bytes());
        hasher.update(m.to_le_bytes());
        let mut out = [0u8; 64];
        out.copy_from_slice(&hasher.finalize());
        Ok(out)
    }

    fn derive_vault_scalar(&self, domain: &[u8], vault_id_hex: &str) -> Result<PrivateKey, String> {
        use tari_transaction_components::key_manager::SecretTransactionKeyManagerInterface;
        use blake2::{digest::consts::U64, Blake2b, Digest};
        use tari_crypto::keys::SecretKey as _;
        if self.is_view_only() || vault_id_hex.is_empty() || vault_id_hex.len() > 128 || !vault_id_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("cannot derive a vault key".to_string());
        }
        let spend = self.key_manager.get_spend_key();
        let secret = self.key_manager.get_private_key(&spend.key_id).map_err(|e| format!("spend key unavailable: {e}"))?;
        let mut hasher = Blake2b::<U64>::new();
        hasher.update(domain);
        hasher.update([self.network.as_byte()]);
        hasher.update(secret.as_bytes());
        hasher.update(vault_id_hex.to_ascii_lowercase().as_bytes());
        let key = PrivateKey::from_uniform_bytes(&hasher.finalize()).map_err(|_| "key derivation failed".to_string())?;
        if key == PrivateKey::default() {
            return Err("key derivation failed".to_string());
        }
        Ok(key)
    }
}

#[wasm_bindgen]
impl WasmWallet {
    /// The member's relay write token for one vault (32 bytes, hex), calculated from the wallet seed
    /// and the vault id. The relay stores only its hash, so it is never handed out and can always be
    /// re-created from the seed.
    #[wasm_bindgen(js_name = vaultRelayToken)]
    pub fn vault_relay_token(&self, vault_id_hex: &str) -> Result<String, JsValue> {
        let scalar = self
            .derive_vault_scalar(b"outruna-vault-relay-token-v1", vault_id_hex)
            .map_err(|e| JsValue::from_str(&e))?;
        Ok(scalar.to_hex())
    }

    /// Signs a vault membership message (`purpose` is `item` or `bind`) with the wallet's spend key.
    #[wasm_bindgen(js_name = signVaultMember)]
    pub fn sign_vault_member(&self, purpose: &str, message: &str) -> Result<String, JsValue> {
        if self.is_view_only() {
            return Err(JsValue::from_str("view-only wallet cannot sign"));
        }
        let text = vault_member_message(self.network, purpose, message)
            .ok_or_else(|| JsValue::from_str("invalid membership message"))?;
        let signature = self
            .key_manager
            .sign_message_with_spend_key(text.as_bytes(), None)
            .map_err(|e| js_err("membership signature failed", e))?;
        Ok(serde_json::json!({
            "nonceHex": signature.get_public_nonce().to_hex(),
            "signatureHex": signature.get_signature().to_hex(),
        })
        .to_string())
    }

    /// The shared secret for a payload someone encrypted to this wallet's address with
    /// `vaultWrapSecret`. `ephemeral_pub_hex` is the sender's one-time public key.
    #[wasm_bindgen(js_name = vaultUnwrapSecret)]
    pub fn vault_unwrap_secret(&self, ephemeral_pub_hex: &str, context: &str) -> Result<String, JsValue> {
        use tari_transaction_components::key_manager::SecretTransactionKeyManagerInterface;
        if self.is_view_only() || context.is_empty() || context.len() > 256 {
            return Err(JsValue::from_str("cannot unwrap"));
        }
        let ephemeral = CompressedPublicKey::from_hex(ephemeral_pub_hex)
            .map_err(|e| js_err("invalid ephemeral key", e))?
            .to_public_key()
            .map_err(|e| js_err("invalid ephemeral key", e))?;
        let spend = self.key_manager.get_spend_key();
        let secret = self
            .key_manager
            .get_private_key(&spend.key_id)
            .map_err(|e| js_err("spend key unavailable", e))?;
        Ok(vault_wrap_key(&(&ephemeral * &secret), context))
    }
}

#[wasm_bindgen]
impl WasmWallet {
    /// The key that encrypts this wallet's `index`-th vault backup. Derived from the seed with a
    /// one-way, domain-separated hash, so the same seed always gets the same key back, it is unrelated
    /// to every signing key, and it is never stored. Returns 32 bytes as hex.
    #[wasm_bindgen(js_name = vaultBackupKey)]
    pub fn vault_backup_key(&self, index: u32) -> Result<String, JsValue> {
        let scalar = self
            .derive_vault_scalar(b"outruna-vault-backup-key-v1", &format!("{index:08x}"))
            .map_err(|e| JsValue::from_str(&e))?;
        Ok(crate::hashing::blake2b_256_hex(scalar.as_bytes()))
    }

    /// The public name of this wallet's `index`-th backup: a hash that links to neither the vault nor the
    /// address, so a stored backup cannot be tied to its owner by anyone who lacks the seed. A restoring
    /// wallet does not know its vault ids, so it tries index 0, 1, 2 until it finds none.
    #[wasm_bindgen(js_name = vaultBackupId)]
    pub fn vault_backup_id(&self, index: u32) -> Result<String, JsValue> {
        let scalar = self
            .derive_vault_scalar(b"outruna-vault-backup-id-v1", &format!("{index:08x}"))
            .map_err(|e| JsValue::from_str(&e))?;
        Ok(crate::hashing::blake2b_256_hex(scalar.as_bytes()))
    }
}

/// The vault's audit key pair, derived from the sealing key `K` (which every member holds and the
/// relay never sees) and the vault id. Every member derives the same pair, so nothing has to be
/// agreed or delivered. The audit secret cannot be used to recover `K` (one-way hash), and it is a
/// different scalar from every signing key (a separate domain), so it can read amounts and do
/// nothing else. Returns `{secretHex, publicHex}`.
#[wasm_bindgen(js_name = deriveVaultAudit)]
pub fn derive_vault_audit(network: &str, sealing_key_hex: &str, vault_id_hex: &str) -> Result<String, String> {
    use blake2::{digest::consts::U64, Blake2b, Digest};
    use tari_crypto::keys::SecretKey as _;
    let network = Network::from_str(network).map_err(|_| "invalid network".to_string())?;
    let sealing = hex_bytes(sealing_key_hex).filter(|b| b.len() == 32).ok_or_else(|| "invalid sealing key".to_string())?;
    if vault_id_hex.is_empty() || vault_id_hex.len() > 128 || !vault_id_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid vault id".to_string());
    }
    let mut hasher = Blake2b::<U64>::new();
    hasher.update(b"outruna-vault-audit-v1");
    hasher.update([network.as_byte()]);
    hasher.update(&sealing);
    hasher.update(vault_id_hex.to_ascii_lowercase().as_bytes());
    let secret = PrivateKey::from_uniform_bytes(&hasher.finalize()).map_err(|_| "key derivation failed".to_string())?;
    if secret == PrivateKey::default() {
        return Err("key derivation failed".to_string());
    }
    Ok(serde_json::json!({
        "secretHex": secret.to_hex(),
        "publicHex": CompressedPublicKey::from_secret_key(&secret).to_hex(),
    })
    .to_string())
}

fn hex_bytes(hex: &str) -> Option<Vec<u8>> {
    use tari_utilities::hex::Hex as _;
    Vec::<u8>::from_hex(hex).ok()
}

/// What the audit secret can read from one vault output: `{valueMicro, maskHex}`, or `null` if the
/// output is not this vault's or was not built for the audit key. It reads the amount and the
/// blinding factor and does nothing else.
#[wasm_bindgen(js_name = vaultAuditOpen)]
pub fn vault_audit_open(policy_record: &str, audit_secret_hex: &str, output_json: &str) -> Result<String, String> {
    let policy = crate::vault::wasm::parse_policy_record(policy_record)?;
    let secret = PrivateKey::from_hex(audit_secret_hex).map_err(|_| "invalid audit secret".to_string())?;
    let output: tari_transaction_components::transaction_components::TransactionOutput =
        serde_json::from_str(output_json).map_err(|_| "invalid output".to_string())?;
    Ok(match policy.audit_open(&secret, &output) {
        Some((value, mask)) => serde_json::json!({ "valueMicro": value.to_string(), "maskHex": mask.to_hex() }).to_string(),
        None => "null".to_string(),
    })
}

/// The output hash the chain knows a vault output by: what a base node returns as  and
/// takes in , and what a sweep spends as its input hash. Lets a member check that a
/// deposit is mined before a payment starts.
#[wasm_bindgen(js_name = vaultOutputHash)]
pub fn vault_output_hash(network: &str, output_json: &str) -> Result<String, String> {
    let network = Network::from_str(network).map_err(|_| "invalid network".to_string())?;
    set_current_network(network).map_err(|_| "invalid network".to_string())?;
    let output: tari_transaction_components::transaction_components::TransactionOutput =
        serde_json::from_str(output_json).map_err(|_| "invalid output".to_string())?;
    Ok(output.hash().to_hex())
}

/// Whether a deposit record can be spent by this vault: its output carries the vault's policy script, and the
/// record's mask opens the output's commitment to exactly the record's value. Any member can write a deposit
/// record, so a wallet counts, shows and keeps only the records that pass; anything else is junk or a forgery.
#[wasm_bindgen(js_name = vaultDepositValid)]
pub fn vault_deposit_valid(policy_record: &str, output_json: &str, mask_hex: &str, value_micro: u64) -> bool {
    use tari_common_types::types::{CommitmentFactory, CompressedCommitment};
    use tari_crypto::commitment::HomomorphicCommitmentFactory;
    if value_micro == 0 || output_json.len() > 64 * 1024 || mask_hex.len() != 64 {
        return false;
    }
    let Ok(policy) = crate::vault::wasm::parse_policy_record(policy_record) else {
        return false;
    };
    let Ok(output) = serde_json::from_str::<tari_transaction_components::transaction_components::TransactionOutput>(output_json) else {
        return false;
    };
    let Ok(mask) = PrivateKey::from_hex(mask_hex) else {
        return false;
    };
    mask != PrivateKey::default()
        && policy.matches_output(&output)
        && CompressedCommitment::from_commitment(CommitmentFactory::default().commit_value(&mask, value_micro)) == output.commitment
}

/// First step of an audit scan: reads an output from the three fields the chain scan returns
/// (commitment, encrypted data, sender offset key, all hex). Returns the amount in micro-units as a
/// string, or `null` if the output was not built for this audit secret. The caller must confirm
/// every hit against the full output with `vaultAuditOpen`, which also checks the vault script.
#[wasm_bindgen(js_name = vaultAuditProbe)]
pub fn vault_audit_probe(audit_secret_hex: &str, commitment_hex: &str, encrypted_data_hex: &str, sender_offset_hex: &str) -> Result<String, String> {
    let secret = PrivateKey::from_hex(audit_secret_hex).map_err(|_| "invalid audit secret".to_string())?;
    let commitment = tari_common_types::types::CompressedCommitment::from_hex(commitment_hex).map_err(|_| "invalid commitment".to_string())?;
    let data = hex_bytes(encrypted_data_hex)
        .and_then(|b| tari_transaction_components::transaction_components::EncryptedData::from_bytes(&b).ok())
        .ok_or_else(|| "invalid encrypted data".to_string())?;
    let offset = CompressedPublicKey::from_hex(sender_offset_hex).map_err(|_| "invalid sender offset".to_string())?;
    Ok(match crate::vault::VaultPolicy::audit_read(&secret, &commitment, &data, &offset) {
        Some((value, _)) => value.to_string(),
        None => "null".to_string(),
    })
}

/// Checks a signature made with `signVaultMember` against an address.
#[wasm_bindgen(js_name = verifyVaultMember)]
pub fn verify_vault_member(
    address: &str,
    purpose: &str,
    message: &str,
    nonce_hex: &str,
    signature_hex: &str,
) -> Result<bool, JsValue> {
    if address.len() > 512 || nonce_hex.len() != 64 || signature_hex.len() != 64 {
        return Ok(false);
    }
    let address = TariAddress::from_base58(address).map_err(|e| js_err("invalid address", e))?;
    let Some(text) = vault_member_message(address.network(), purpose, message) else {
        return Ok(false);
    };
    let Ok(public) = address.public_spend_key().to_public_key() else {
        return Ok(false);
    };
    let nonce = CompressedPublicKey::from_hex(nonce_hex)
        .map_err(|e| js_err("invalid nonce", e))?
        .to_public_key()
        .map_err(|e| js_err("invalid nonce", e))?;
    let scalar = PrivateKey::from_hex(signature_hex).map_err(|e| js_err("invalid signature", e))?;
    let signature = WalletMessageSchnorrSignature::new(nonce, scalar);
    Ok(*signature.get_public_nonce() != Default::default() && signature.verify(&public, text.as_bytes()))
}

/// Encrypts to an address: returns `{ephemeralPubHex, sharedHex}`. `sharedHex` is a 256-bit secret
/// only the sender and the address's wallet can compute; use it as a symmetric key for the payload.
#[wasm_bindgen(js_name = vaultWrapSecret)]
pub fn vault_wrap_secret(address: &str, context: &str) -> Result<String, JsValue> {
    use tari_crypto::keys::{PublicKey as _, SecretKey as _};
    if address.len() > 512 || context.is_empty() || context.len() > 256 {
        return Err(JsValue::from_str("invalid wrap request"));
    }
    let address = TariAddress::from_base58(address).map_err(|e| js_err("invalid address", e))?;
    let recipient = address
        .public_spend_key()
        .to_public_key()
        .map_err(|e| js_err("invalid address key", e))?;
    let ephemeral = PrivateKey::random(&mut rand::rng());
    let ephemeral_pub = tari_crypto::ristretto::RistrettoPublicKey::from_secret_key(&ephemeral);
    Ok(serde_json::json!({
        "ephemeralPubHex": CompressedPublicKey::new_from_pk(ephemeral_pub).to_hex(),
        "sharedHex": vault_wrap_key(&(&recipient * &ephemeral), context),
    })
    .to_string())
}

/// The consensus bytes (hex) of a policy's vault script, so a chain scan can tell a vault output
/// from any other output by comparing the script of the full output it fetched.
#[wasm_bindgen(js_name = vaultScriptHex)]
pub fn vault_script_hex(policy_record: &str) -> Result<String, String> {
    use tari_utilities::ByteArray as _;
    let policy = crate::vault::wasm::parse_policy_record(policy_record)?;
    let script = policy.script().map_err(|e| format!("policy script: {e}"))?;
    Ok(tari_utilities::hex::to_hex(&script.to_bytes()))
}
