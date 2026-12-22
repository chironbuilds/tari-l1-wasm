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

//! WASM-facing multi-party vault sweep surface.
//!
//! Private member keys, per-round nonce scalars, output masks and sender-offset shares stay inside
//! these opaque types. JS only ever sees public transcript messages.

use std::str::FromStr;

use blake2::{Blake2b, Digest, digest::consts::U32};
use serde_json::{Value, json};
use tari_common::configuration::Network;
use tari_common_types::{
    tari_address::TariAddress,
    types::{
        CompressedCommitment, CompressedPublicKey, CompressedSignature, FixedHash, PrivateKey,
        UncompressedPublicKey, WalletMessageSchnorrSignature,
    },
};
use tari_crypto::keys::{PublicKey, SecretKey};
use tari_script::CompressedCheckSigSchnorrSignature;
use tari_transaction_components::transaction_components::{Transaction, TransactionOutput};
use tari_utilities::{ByteArray, hex::Hex};
use wasm_bindgen::prelude::*;

use super::{
    RecipientDhProof, VaultPolicy,
    round::{
        ChangeTerms, VaultCommitment, VaultReveal, VaultRound,
        sweep::{MaskCommitments, MaskNonces, VaultPartial},
    },
};
use crate::{hashing::blake2b_256_hex, wallet::vault_recipient_output_hash};

fn js_err<E: std::fmt::Display>(context: &str, err: E) -> String {
    format!("{context}: {err}")
}

fn fail(msg: &str) -> String {
    msg.to_string()
}


fn parse_network(network: &str) -> Result<Network, String> {
    Network::from_str(network).map_err(|e| js_err("invalid network", e))
}

fn parse_fixed_hex(field: &str, hex: &str) -> Result<FixedHash, String> {
    if hex.len() != 64 {
        return Err(fail("invalid hash length"));
    }
    FixedHash::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_key_hex(field: &str, hex: &str) -> Result<PrivateKey, String> {
    if hex.len() != 64 {
        return Err(fail("invalid key length"));
    }
    PrivateKey::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_pub_hex(field: &str, hex: &str) -> Result<UncompressedPublicKey, String> {
    if hex.len() != 64 {
        return Err(fail("invalid public key length"));
    }
    UncompressedPublicKey::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_compressed_pub_hex(field: &str, hex: &str) -> Result<CompressedPublicKey, String> {
    if hex.len() != 64 {
        return Err(fail("invalid public key length"));
    }
    CompressedPublicKey::from_hex(hex).map_err(|e| js_err(field, e))
}

fn parse_commitment_hex(field: &str, hex: &str) -> Result<CompressedCommitment, String> {
    if hex.len() != 64 {
        return Err(fail("invalid commitment length"));
    }
    CompressedCommitment::from_hex(hex).map_err(|e| js_err(field, e))
}

/// A quorum member index: an integer below the member cap, parsed without a lossy `as usize` cast (wasm32
/// `usize` is 32 bits, so a cast would silently wrap large values).
fn parse_member_index(value: &Value) -> Result<usize, String> {
    value
        .as_u64()
        .filter(|index| (*index as usize) < super::MAX_VAULT_MEMBERS)
        .map(|index| index as usize)
        .ok_or_else(|| fail("invalid quorum index"))
}

fn parse_quorum(items: &[Value]) -> Result<Vec<usize>, String> {
    if items.len() < 2 || items.len() > super::MAX_VAULT_MEMBERS {
        return Err(fail("invalid quorum size"));
    }
    items.iter().map(parse_member_index).collect()
}

/// Parses a JSON array that must hold exactly `expected` entries (one per quorum member).
fn parse_exact<T>(
    json: &str,
    expected: usize,
    what: &str,
    parse: impl Fn(&Value) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let value: Value = serde_json::from_str(json).map_err(|e| js_err(what, e))?;
    let items = value
        .as_array()
        .ok_or_else(|| fail(&format!("{what} must be an array")))?;
    if items.len() != expected {
        return Err(fail(&format!("expected {expected} {what}")));
    }
    items.iter().map(parse).collect()
}

fn parse_u64(field: &str, value: &Value) -> Result<u64, String> {
    match value {
        Value::String(s) => s.parse::<u64>().map_err(|e| js_err(field, e)),
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| fail("amount must be an unsigned integer")),
        _ => Err(fail("amount must be a string or number")),
    }
}

fn request_hash(bytes: &[u8]) -> [u8; 32] {
    Blake2b::<U32>::digest(bytes).into()
}

pub(crate) fn fingerprint(public: &CompressedPublicKey) -> String {
    blake2b_256_hex(public.as_bytes())[..8].to_string()
}

fn wallet_sig_to_json(sig: &WalletMessageSchnorrSignature) -> Value {
    json!({
        "nonceHex": sig.get_public_nonce().to_hex(),
        "signatureHex": sig.get_signature().to_hex(),
    })
}

fn wallet_sig_from_json(value: &Value) -> Result<WalletMessageSchnorrSignature, String> {
    let nonce = parse_pub_hex(
        "signature nonce",
        value
            .get("nonceHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing signature nonce"))?,
    )?;
    let scalar = parse_key_hex(
        "signature scalar",
        value
            .get("signatureHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing signature scalar"))?,
    )?;
    Ok(WalletMessageSchnorrSignature::new(nonce, scalar))
}

fn check_sig_to_json(sig: &CompressedCheckSigSchnorrSignature) -> Value {
    json!({
        "nonceHex": sig.get_compressed_public_nonce().to_hex(),
        "signatureHex": sig.get_signature().to_hex(),
    })
}

fn check_sig_from_json(value: &Value) -> Result<CompressedCheckSigSchnorrSignature, String> {
    let nonce = parse_compressed_pub_hex(
        "gate nonce",
        value
            .get("nonceHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing gate nonce"))?,
    )?;
    let scalar = parse_key_hex(
        "gate scalar",
        value
            .get("signatureHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing gate scalar"))?,
    )?;
    Ok(CompressedCheckSigSchnorrSignature::new(nonce, scalar))
}

fn compressed_sig_to_json(sig: &CompressedSignature) -> Value {
    json!({
        "nonceHex": sig.get_compressed_public_nonce().to_hex(),
        "signatureHex": sig.get_signature().to_hex(),
    })
}

fn compressed_sig_from_json(value: &Value) -> Result<CompressedSignature, String> {
    let nonce = parse_compressed_pub_hex(
        "partial nonce",
        value
            .get("nonceHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing partial nonce"))?,
    )?;
    let scalar = parse_key_hex(
        "partial scalar",
        value
            .get("signatureHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing partial scalar"))?,
    )?;
    Ok(CompressedSignature::new(nonce, scalar))
}

fn commitment_to_json(commitment: &VaultCommitment) -> Value {
    json!({
        "contextHex": commitment.context.to_hex(),
        "hashHex": commitment.hash.to_hex(),
        "signature": wallet_sig_to_json(&commitment.signature),
    })
}

fn commitment_from_json(value: &Value) -> Result<VaultCommitment, String> {
    Ok(VaultCommitment {
        context: parse_fixed_hex(
            "commitment context",
            value
                .get("contextHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing commitment context"))?,
        )?,
        hash: parse_fixed_hex(
            "commitment hash",
            value
                .get("hashHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing commitment hash"))?,
        )?,
        signature: wallet_sig_from_json(
            value
                .get("signature")
                .ok_or_else(|| fail("missing commitment signature"))?,
        )?,
    })
}

fn reveal_to_json(reveal: &VaultReveal) -> Value {
    json!({
        "senderOffsetHex": reveal.sender_offset.to_hex(),
        "scriptNonceHex": reveal.script_nonce.to_hex(),
        "metadataNonceHex": reveal.metadata_nonce.to_hex(),
        "dhShareHex": reveal.dh_share.to_hex(),
        "dhProof": {
            "generatorNonceHex": reveal.dh_proof.generator_nonce.to_hex(),
            "viewNonceHex": reveal.dh_proof.view_nonce.to_hex(),
            "responseHex": reveal.dh_proof.response.to_hex(),
        },
    })
}

fn reveal_from_json(value: &Value) -> Result<VaultReveal, String> {
    let proof = value.get("dhProof").ok_or_else(|| fail("missing DH proof"))?;
    Ok(VaultReveal {
        sender_offset: parse_pub_hex(
            "sender offset",
            value
                .get("senderOffsetHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing sender offset"))?,
        )?,
        script_nonce: parse_pub_hex(
            "script nonce",
            value
                .get("scriptNonceHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing script nonce"))?,
        )?,
        metadata_nonce: parse_pub_hex(
            "metadata nonce",
            value
                .get("metadataNonceHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing metadata nonce"))?,
        )?,
        dh_share: parse_pub_hex(
            "DH share",
            value
                .get("dhShareHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing DH share"))?,
        )?,
        dh_proof: RecipientDhProof {
            generator_nonce: parse_pub_hex(
                "DH generator nonce",
                proof
                    .get("generatorNonceHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("missing DH generator nonce"))?,
            )?,
            view_nonce: parse_pub_hex(
                "DH view nonce",
                proof
                    .get("viewNonceHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("missing DH view nonce"))?,
            )?,
            response: parse_key_hex(
                "DH response",
                proof
                    .get("responseHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("missing DH response"))?,
            )?,
        },
    })
}

fn partial_to_json(partial: &VaultPartial) -> Value {
    json!({
        "approval": wallet_sig_to_json(&partial.approval),
        "script": compressed_sig_to_json(&partial.script),
        "metadata": compressed_sig_to_json(&partial.metadata),
        "pairedOffsetHex": partial.paired_offset.to_hex(),
    })
}

fn partial_from_json(value: &Value) -> Result<VaultPartial, String> {
    Ok(VaultPartial {
        approval: wallet_sig_from_json(
            value
                .get("approval")
                .ok_or_else(|| fail("missing approval"))?,
        )?,
        script: compressed_sig_from_json(
            value.get("script").ok_or_else(|| fail("missing script share"))?,
        )?,
        metadata: compressed_sig_from_json(
            value
                .get("metadata")
                .ok_or_else(|| fail("missing metadata share"))?,
        )?,
        paired_offset: parse_key_hex(
            "paired offset",
            value
                .get("pairedOffsetHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing paired offset"))?,
        )?,
    })
}

fn parse_members(members_value: &[Value]) -> Result<Vec<CompressedPublicKey>, String> {
    if members_value.len() < 2 || members_value.len() > super::MAX_VAULT_MEMBERS {
        return Err(fail("policy requires between 2 and 12 members"));
    }
    members_value
        .iter()
        .map(|member| {
            let hex = match member {
                Value::String(hex) => hex.as_str(),
                Value::Object(_) => member
                    .get("publicKeyHex")
                    .and_then(Value::as_str)
                    .ok_or_else(|| fail("missing member public key"))?,
                _ => return Err(fail("invalid member entry")),
            };
            parse_compressed_pub_hex("member public key", hex)
        })
        .collect()
}

fn parse_threshold(value: &Value) -> Result<usize, String> {
    value
        .as_u64()
        .filter(|t| (2..=super::MAX_VAULT_MEMBERS as u64).contains(t))
        .map(|t| t as usize)
        .ok_or_else(|| fail("invalid policy threshold"))
}

pub(crate) fn parse_policy_record(record: &str) -> Result<VaultPolicy, String> {
    if record.len() > 64 * 1024 {
        return Err(fail("policy record too large"));
    }
    let value: Value = serde_json::from_str(record).map_err(|e| js_err("invalid policy record", e))?;
    let network = parse_network(
        value
            .get("network")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing policy network"))?,
    )?;
    let members = parse_members(
        value
            .get("members")
            .and_then(Value::as_array)
            .ok_or_else(|| fail("missing policy members"))?,
    )?;
    let threshold = parse_threshold(
        value
            .get("threshold")
            .ok_or_else(|| fail("missing policy threshold"))?,
    )?;
    let proofs_value = value
        .get("proofs")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("missing policy proofs"))?;
    if proofs_value.len() != members.len() {
        return Err(fail("policy requires one proof per member"));
    }
    let proofs = proofs_value
        .iter()
        .map(wallet_sig_from_json)
        .collect::<Result<Vec<_>, String>>()?;
    let audit = match value.get("auditKeyHex") {
        None | Some(Value::Null) => None,
        Some(Value::String(hex)) => Some(parse_compressed_pub_hex("audit public key", hex)?),
        Some(_) => return Err(fail("invalid audit key")),
    };
    // A threshold vault: `members` are the members' public shares and `groupKeyHex` is the group key.
    match value.get("groupKeyHex") {
        None | Some(Value::Null) => VaultPolicy::enroll_with_audit(network, threshold, members, audit, &proofs),
        Some(Value::String(hex)) => {
            let group = parse_compressed_pub_hex("group key", hex)?;
            VaultPolicy::enroll_threshold(network, threshold, group, members, audit, &proofs)
        }
        Some(_) => return Err(fail("invalid group key")),
    }
    .ok_or_else(|| fail("policy enrollment rejected"))
}

struct SessionFields {
    network: Option<String>,
    policy_id: FixedHash,
    quorum: Vec<usize>,
    attempt: FixedHash,
    input: TransactionOutput,
    recipient: TariAddress,
    amount: u64,
    fee: u64,
    change: Option<ChangeTerms>,
    receipt_waived: bool,
    masks: MaskCommitments,
}

fn session_fields(value: &Value) -> Result<SessionFields, String> {
    let network = value
        .get("network")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    let policy_id = parse_fixed_hex(
        "session policy",
        value
            .get("policyIdHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing session policy id"))?,
    )?;
    let quorum_value = value
        .get("quorum")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("missing session quorum"))?;
    let quorum = parse_quorum(quorum_value)?;
    let attempt = parse_fixed_hex(
        "session attempt",
        value
            .get("attemptHex")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing session attempt"))?,
    )?;
    let input: TransactionOutput = serde_json::from_value(
        value
            .get("input")
            .cloned()
            .ok_or_else(|| fail("missing session input"))?,
    )
    .map_err(|e| js_err("invalid session input", e))?;
    let recipient = TariAddress::from_base58(
        value
            .get("recipient")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("missing session recipient"))?,
    )
    .map_err(|e| js_err("invalid session recipient", e))?;
    let amount = parse_u64(
        "session amount",
        value
            .get("amountMicro")
            .ok_or_else(|| fail("missing session amount"))?,
    )?;
    let fee = parse_u64(
        "session fee",
        value.get("feeMicro").ok_or_else(|| fail("missing session fee"))?,
    )?;
    let masks = MaskCommitments {
        input: parse_commitment_hex(
            "input mask commitment",
            value
                .get("maskInputHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing input mask commitment"))?,
        )?,
        output: parse_commitment_hex(
            "output mask commitment",
            value
                .get("maskOutputHex")
                .and_then(Value::as_str)
                .ok_or_else(|| fail("missing output mask commitment"))?,
        )?,
    };
    let change = match (value.get("changeMicro"), value.get("changeMaskHex")) {
        (None, None) => None,
        (Some(amount), Some(mask)) => Some(ChangeTerms {
            amount: parse_u64("session change", amount)?,
            mask: parse_key_hex("session change mask", mask.as_str().ok_or_else(|| fail("invalid change mask"))?)?,
        }),
        _ => return Err(fail("incomplete change terms")),
    };
    let receipt_waived = match value.get("receiptWaived") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(fail("invalid receiptWaived")),
    };
    Ok(SessionFields {
        network,
        policy_id,
        quorum,
        attempt,
        input,
        recipient,
        amount,
        fee,
        change,
        receipt_waived,
        masks,
    })
}

fn build_round(policy: &VaultPolicy, fields: &SessionFields) -> Result<VaultRound, String> {
    if fields.policy_id != *policy.id() {
        return Err(fail("session does not match policy"));
    }
    if let Some(network) = &fields.network {
        if network != policy.network().as_key_str() {
            return Err(fail("session network mismatch"));
        }
    }
    if fields.recipient.network() != policy.network() {
        return Err(fail("recipient network mismatch"));
    }
    if policy.quorum(&fields.quorum).is_none() {
        return Err(fail("invalid session quorum"));
    }
    let round = VaultRound::new_with_change(
        policy.clone(),
        fields.quorum.clone(),
        fields.attempt,
        fields.input.clone(),
        fields.recipient.clone(),
        fields.amount,
        fields.fee,
        fields.change.clone(),
        fields.masks.clone(),
    )
    .ok_or_else(|| fail("invalid session terms"))?;
    Ok(if fields.receipt_waived { round.with_receipt_waived() } else { round })
}

/// An empty or `null` receipt means "none"; anything else must parse as a receipt.
fn optional_receipt(receipt_json: &str) -> Result<Option<WalletMessageSchnorrSignature>, String> {
    let trimmed = receipt_json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|e| js_err("invalid receipt", e))?;
    Ok(Some(receipt_from_json(&value)?))
}

fn receipt_from_json(value: &Value) -> Result<WalletMessageSchnorrSignature, String> {
    wallet_sig_from_json(value)
}

type ReplayCache = std::collections::HashMap<[u8; 32], String>;

enum SignerState {
    Idle,
    Committed(super::round::CommittedSigner),
    Revealed(super::round::RevealedSigner),
    Approved(super::round::ApprovedSigner),
    Signed,
}

/// Per-signer round state. Nonces stay internal; member secrets can be explicitly exported for backup.
#[wasm_bindgen]
pub struct WasmVaultSigner {
    network: Network,
    key: PrivateKey,
    public: CompressedPublicKey,
    policy: Option<VaultPolicy>,
    member: usize,
    state: SignerState,
    cache: ReplayCache,
    input_mask: Option<PrivateKey>,
    /// The vault's audit secret, if this member holds it. Used only to check that change outputs
    /// are built for the audit key. It is never sent anywhere.
    audit_secret: Option<PrivateKey>,
    /// The record `exportRound` returns: what this round has produced so far, with its one-time secrets.
    /// Built step by step as the round advances.
    saved: Option<Value>,
}

impl WasmVaultSigner {
    fn replay(
        &mut self,
        operation: &str,
        request: &str,
        produce: impl FnOnce(&mut Self) -> Result<String, String>,
    ) -> Result<String, String> {
        let hash = request_hash(&[operation.as_bytes(), request.as_bytes()].concat());
        if let Some(response) = self.cache.get(&hash) {
            return Ok(response.clone());
        }
        let response = produce(self)?;
        self.cache.insert(hash, response.clone());
        Ok(response)
    }

    #[cfg(test)]
    pub(crate) fn has_audit_secret(&self) -> bool {
        self.audit_secret.is_some()
    }

    fn require_policy(&self) -> Result<&VaultPolicy, String> {
        self.policy.as_ref().ok_or_else(|| fail("signer not bound"))
    }

    fn parse_session(&self, session_json: &str) -> Result<(SessionFields, VaultRound), String> {
        if session_json.len() > 256 * 1024 {
            return Err(fail("session too large"));
        }
        let value: Value =
            serde_json::from_str(session_json).map_err(|e| js_err("invalid session", e))?;
        let fields = session_fields(&value)?;
        let policy = self.require_policy()?;
        let round = build_round(policy, &fields)?.with_audit_secret(self.audit_secret.clone());
        Ok((fields, round))
    }
}

#[wasm_bindgen]
impl WasmVaultSigner {
    /// Generates an independent member key. The secret stays inside this object.
    #[wasm_bindgen(constructor)]
    pub fn new(network: &str) -> Result<WasmVaultSigner, String> {
        let network = parse_network(network)?;
        let key = PrivateKey::random(&mut rand::rng());
        let public = CompressedPublicKey::from_secret_key(&key);
        Ok(WasmVaultSigner {
            network,
            key,
            public,
            policy: None,
            member: 0,
            state: SignerState::Idle,
            cache: ReplayCache::new(),
            input_mask: None,
            audit_secret: None,
            saved: None,
        })
    }

    /// Restores a member key previously exported for sealed backup only.
    #[wasm_bindgen(js_name = fromSecretKeyHex)]
    pub fn from_secret_key_hex(network: &str, secret: &str) -> Result<WasmVaultSigner, String> {
        let network = parse_network(network)?;
        let key = parse_key_hex("member secret", secret)?;
        if key == PrivateKey::default() {
            return Err(fail("secret key must not be zero"));
        }
        let public = CompressedPublicKey::from_secret_key(&key);
        Ok(WasmVaultSigner {
            network,
            key,
            public,
            policy: None,
            member: 0,
            state: SignerState::Idle,
            cache: ReplayCache::new(),
            input_mask: None,
            audit_secret: None,
            saved: None,
        })
    }

    /// The signer for this wallet in one vault: the key is calculated from the wallet seed and the
    /// vault id, so it can always be re-created from the seed (see `WasmWallet`'s derivation).
    #[wasm_bindgen(js_name = fromWallet)]
    pub fn from_wallet(wallet: &crate::wallet::WasmWallet, vault_id_hex: &str) -> Result<WasmVaultSigner, String> {
        let key = wallet.derive_vault_signing_key(vault_id_hex).map_err(|e| fail(&e))?;
        let public = CompressedPublicKey::from_secret_key(&key);
        Ok(WasmVaultSigner {
            network: wallet.network,
            key,
            public,
            policy: None,
            member: 0,
            state: SignerState::Idle,
            cache: ReplayCache::new(),
            input_mask: None,
            audit_secret: None,
            saved: None,
        })
    }

    /// Exports the member secret for sealed backup. Do not leave this value in JS state.
    #[wasm_bindgen(js_name = exportSecretKeyHex)]
    pub fn export_secret_key_hex(&self) -> String {
        self.key.to_hex()
    }

    /// Member public key encoded as compressed Ristretto hex.
    #[wasm_bindgen(getter, js_name = publicKeyHex)]
    pub fn public_key_hex(&self) -> String {
        self.public.to_hex()
    }

    /// Eight-character key fingerprint for display, not proof of identity.
    #[wasm_bindgen(getter, js_name = fingerprint)]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public)
    }

    /// Network this signer is bound to.
    #[wasm_bindgen(getter, js_name = network)]
    pub fn network(&self) -> String {
        self.network.as_key_str().to_string()
    }

    /// Signs a proof of possession over the policy enrollment id.
    #[wasm_bindgen(js_name = enrollmentProof)]
    pub fn enrollment_proof(&self, members_json: &str, threshold: u32) -> Result<String, String> {
        let value: Value =
            serde_json::from_str(members_json).map_err(|e| js_err("invalid members", e))?;
        let members = parse_members(
            value
                .as_array()
                .ok_or_else(|| fail("members must be an array"))?,
        )?;
        let threshold = parse_threshold(&Value::from(threshold))?;
        if threshold > members.len() {
            return Err(fail("invalid policy threshold"));
        }
        let id = VaultPolicy::enrollment_id(self.network, threshold, &members);
        let signature = WalletMessageSchnorrSignature::sign(&self.key, id.as_bytes(), &mut rand::rng())
            .map_err(|e| js_err("enrollment proof failed", e))?;
        Ok(wallet_sig_to_json(&signature).to_string())
    }

    /// As `enrollmentProof`, for a policy that carries an audit public key.
    #[wasm_bindgen(js_name = enrollmentProofWithAudit)]
    pub fn enrollment_proof_with_audit(&self, members_json: &str, threshold: u32, audit_key_hex: &str) -> Result<String, String> {
        let value: Value =
            serde_json::from_str(members_json).map_err(|e| js_err("invalid members", e))?;
        let members = parse_members(
            value
                .as_array()
                .ok_or_else(|| fail("members must be an array"))?,
        )?;
        let threshold = parse_threshold(&Value::from(threshold))?;
        if threshold > members.len() {
            return Err(fail("invalid policy threshold"));
        }
        let audit = parse_compressed_pub_hex("audit public key", audit_key_hex)?;
        let id = VaultPolicy::enrollment_id_with_audit(self.network, threshold, &members, Some(&audit));
        let signature = WalletMessageSchnorrSignature::sign(&self.key, id.as_bytes(), &mut rand::rng())
            .map_err(|e| js_err("enrollment proof failed", e))?;
        Ok(wallet_sig_to_json(&signature).to_string())
    }

    /// A member's proof of possession for a threshold policy: signed with this signer's share over the
    /// threshold policy id, which covers the group key and every public share. `audit_key_hex` may be empty.
    #[wasm_bindgen(js_name = enrollmentProofThreshold)]
    pub fn enrollment_proof_threshold(&self, shares_json: &str, threshold: u32, group_key_hex: &str, audit_key_hex: &str) -> Result<String, String> {
        let value: Value = serde_json::from_str(shares_json).map_err(|e| js_err("invalid shares", e))?;
        let shares = parse_members(value.as_array().ok_or_else(|| fail("shares must be an array"))?)?;
        let threshold = parse_threshold(&Value::from(threshold))?;
        if threshold > shares.len() {
            return Err(fail("invalid policy threshold"));
        }
        let group = parse_compressed_pub_hex("group key", group_key_hex)?;
        let audit = if audit_key_hex.is_empty() { None } else { Some(parse_compressed_pub_hex("audit public key", audit_key_hex)?) };
        let id = VaultPolicy::enrollment_id_threshold(self.network, threshold, &group, &shares, audit.as_ref());
        let signature = WalletMessageSchnorrSignature::sign(&self.key, id.as_bytes(), &mut rand::rng())
            .map_err(|e| js_err("enrollment proof failed", e))?;
        Ok(wallet_sig_to_json(&signature).to_string())
    }

    /// Gives this signer the vault's audit secret. It must match the audit key in the bound policy.
    /// With it the signer checks, before approving, that any change output can be read with the
    /// audit key. Without it, a signer refuses any sweep with change under an audit policy.
    #[wasm_bindgen(js_name = setAuditSecret)]
    pub fn set_audit_secret(&mut self, secret_hex: &str) -> Result<(), String> {
        let secret = parse_key_hex("audit secret", secret_hex)?;
        let policy = self.require_policy()?;
        match policy.audit() {
            Some(audit) if *audit == CompressedPublicKey::from_secret_key(&secret) && secret != PrivateKey::default() => {}
            _ => return Err(fail("audit secret does not match the policy")),
        }
        self.audit_secret = Some(secret);
        Ok(())
    }

    /// Binds this signer to a verified policy record and member slot.
    #[wasm_bindgen]
    pub fn bind(&mut self, policy_record: &str, member_index: u32) -> Result<String, String> {
        let policy = parse_policy_record(policy_record)?;
        if policy.network() != self.network {
            return Err(fail("policy network mismatch"));
        }
        if member_index as usize >= policy.members().len() {
            return Err(fail("member index out of range"));
        }
        let expected = policy.members()[member_index as usize]
            .to_public_key()
            .map_err(|e| js_err("member key", e))?;
        if expected != UncompressedPublicKey::from_secret_key(&self.key) {
            return Err(fail("member key does not match policy slot"));
        }
        let id = policy.id().to_hex();
        self.policy = Some(policy);
        self.audit_secret = None;
        self.member = member_index as usize;
        self.state = SignerState::Idle;
        self.saved = None;
        self.cache.clear();
        Ok(id)
    }

    /// Round 1: produce the signing commitment. Idempotent for identical request bytes.
    #[wasm_bindgen(js_name = beginRound)]
    pub fn begin_round(&mut self, session_json: &str) -> Result<String, String> {
        self.replay("begin_round", session_json, |this| {
            if !matches!(this.state, SignerState::Idle) {
                return Err(fail("round already started"));
            }
            let (_, round) = this.parse_session(session_json)?;
            let member_key = round.policy().members()[this.member]
                .to_public_key()
                .map_err(|e| js_err("member", e))?;
            if member_key != UncompressedPublicKey::from_secret_key(&this.key) {
                return Err(fail("member key mismatch"));
            }
            // In a threshold vault the signer signs with its share weighted for this quorum.
            let key = round
                .policy()
                .signer_secret(round.quorum(), this.member, &this.key)
                .ok_or_else(|| fail("this member is not in the quorum"))?;
            let committed = round.commit(this.member, key).ok_or_else(|| fail("commit rejected"))?;
            let response = commitment_to_json(&committed.commitment()).to_string();
            let secrets = committed.secrets();
            this.saved = Some(json!({
                "v": 1,
                "session": session_json,
                "member": this.member,
                "secrets": [secrets.sender_offset.to_hex(), secrets.script_nonce.to_hex(), secrets.metadata_nonce.to_hex()],
                "reveal": reveal_to_json(&committed.public_shares()),
                "commitment": commitment_to_json(&committed.commitment()),
            }));
            this.state = SignerState::Committed(committed);
            Ok(response)
        })
    }

    /// Round 2: open the commitment after both commitments are collected.
    #[wasm_bindgen(js_name = reveal)]
    pub fn reveal(&mut self, commitments_json: &str) -> Result<String, String> {
        self.replay("reveal", commitments_json, |this| {
            let commitments = parse_exact(commitments_json, this.require_policy()?.threshold(), "commitments", commitment_from_json)?;
            let state = std::mem::replace(&mut this.state, SignerState::Idle);
            let SignerState::Committed(committed) = state else {
                this.state = state;
                return Err(fail("signer has not committed"));
            };
            // `reveal` consumes the commitment; a rejected reveal burns the one-time nonces.
            let revealed = committed
                .reveal(commitments)
                .ok_or_else(|| fail("commitment reveal rejected"))?;
            let response = reveal_to_json(&revealed.public_shares()).to_string();
            if let Some(saved) = this.saved.as_mut() {
                saved["commitments"] = Value::from(commitments_json);
            }
            this.state = SignerState::Revealed(revealed);
            Ok(response)
        })
    }

    /// Independently reviews the proposed sweep. Returns display data only.
    #[wasm_bindgen]
    pub fn review(&self, session_json: &str, proposal_json: &str) -> Result<String, String> {
        let (_, round) = self.parse_session(session_json)?;
        let proposal: Transaction = serde_json::from_str(proposal_json)
            .map_err(|e| js_err("invalid proposal", e))?;
        let input_mask = self.input_mask.as_ref().ok_or_else(|| fail("input mask not imported"))?;
        let review = round.review(&proposal, input_mask).ok_or_else(|| fail("review rejected"))?;
        if !round.change_is_auditable(&proposal) {
            return Err(fail("the change output is not built for the vault's audit key"));
        }
        let (output, _) = round
            .split_outputs(&proposal)
            .ok_or_else(|| fail("proposal outputs do not match the session"))?;
        let [input] = proposal.body.inputs().as_slice() else {
            return Err(fail("proposal must contain one input"));
        };
        let [kernel] = proposal.body.kernels().as_slice() else {
            return Err(fail("proposal must contain one kernel"));
        };
        Ok(json!({
            "network": self.network.as_key_str(),
            "policyIdHex": round.policy().id().to_hex(),
            "quorum": round.quorum(),
            "recipient": round.recipient().to_base58(),
            "amountMicro": round.amount().to_string(),
            "feeMicro": round.fee().to_string(),
            "changeMicro": round.change().map_or(0, |change| change.amount).to_string(),
            "inputHashHex": round.input().hash().to_hex(),
            "sessionIdHex": review.session_id().to_hex(),
            "outputHashHex": vault_recipient_output_hash(output.clone()).to_hex(),
            "kernelHashHex": kernel.hash().to_hex(),
            "proposalInputHashHex": input.output_hash().to_hex(),
        })
        .to_string())
    }

    /// Imports the vault input commitment mask (deposit record). Stays inside this object.
    #[wasm_bindgen(js_name = importInputMask)]
    pub fn import_input_mask(&mut self, mask_hex: &str) -> Result<(), String> {
        let mask = parse_key_hex("input mask", mask_hex)?;
        if mask == PrivateKey::default() {
            return Err(fail("input mask must not be zero"));
        }
        self.input_mask = Some(mask);
        Ok(())
    }

    /// Approves the reviewed proposal and produces the TariScript gate signature.
    #[wasm_bindgen]
    pub fn approve(
        &mut self,
        proposal_json: &str,
        receipt_json: &str,
        reveals_json: &str,
    ) -> Result<String, String> {
        let request = json!([proposal_json, receipt_json, reveals_json]).to_string();
        self.replay("approve", &request, |this| {
            let proposal: Transaction = serde_json::from_str(proposal_json)
                .map_err(|e| js_err("invalid proposal", e))?;
            let receipt = optional_receipt(receipt_json)?;
            let reveals = parse_exact(reveals_json, this.require_policy()?.threshold(), "reveals", reveal_from_json)?;
            let input_mask = this
                .input_mask
                .clone()
                .ok_or_else(|| fail("input mask not imported"))?;
            let state = std::mem::replace(&mut this.state, SignerState::Idle);
            let SignerState::Revealed(revealed) = state else {
                this.state = state;
                return Err(fail("signer has not revealed"));
            };
            // `approve` consumes the revealed state; rejection burns the one-time nonces.
            let approved = revealed
                .approve_optional(&reveals, &proposal, &input_mask, receipt.as_ref())
                .ok_or_else(|| fail("approval rejected"))?;
            let response = check_sig_to_json(&approved.gate_signature()).to_string();
            if let Some(saved) = this.saved.as_mut() {
                saved["approval"] = json!({ "proposal": proposal_json, "receipt": receipt_json, "reveals": reveals_json, "gate": check_sig_to_json(&approved.gate_signature()) });
            }
            this.state = SignerState::Approved(approved);
            Ok(response)
        })
    }

    /// Produces the script/metadata partial. Consumes the signer's one-time nonces.
    #[wasm_bindgen]
    pub fn sign(&mut self, gates_json: &str) -> Result<String, String> {
        self.replay("sign", gates_json, |this| {
            let gates = parse_exact(gates_json, this.require_policy()?.threshold(), "gates", check_sig_from_json)?;
            let state = std::mem::replace(&mut this.state, SignerState::Idle);
            let SignerState::Approved(approved) = state else {
                this.state = state;
                return Err(fail("signer has not approved"));
            };
            // `sign` consumes the approved state and the one-time nonces.
            let partial = approved
                .sign(&gates)
                .ok_or_else(|| fail("partial signature rejected"))?;
            let response = partial_to_json(&partial).to_string();
            // The one-time secrets are gone for good; what remains to keep is the partial itself.
            this.saved = Some(json!({ "v": 1, "stage": "signed" }));
            this.state = SignerState::Signed;
            Ok(response)
        })
    }

    /// This round's state, for sealed storage so the round can continue after the page closes. It holds
    /// one-time secrets: store it sealed, and store it BEFORE posting what the step that produced it made,
    /// so a restored signer can only ever repeat an output, never make a second, different one. After
    /// `sign` it holds no secrets. Fails when no round has started.
    #[wasm_bindgen(js_name = exportRound)]
    pub fn export_round(&self) -> Result<String, String> {
        let stage = match self.state {
            SignerState::Idle => return Err(fail("no round in progress")),
            SignerState::Committed(_) => "committed",
            SignerState::Revealed(_) => "revealed",
            SignerState::Approved(_) => "approved",
            SignerState::Signed => "signed",
        };
        let mut saved = self.saved.clone().ok_or_else(|| fail("no round in progress"))?;
        saved["stage"] = Value::from(stage);
        Ok(saved.to_string())
    }

    /// Continues a round from `exportRound`'s record. The signer must be bound (and given its audit
    /// secret and the input mask, as for `approve`). Every stored part is checked again: the public
    /// shares against the secrets, the commitment against this member's key, and an approval by
    /// reviewing the proposal again. Returns the stage reached.
    #[wasm_bindgen(js_name = importRound)]
    pub fn import_round(&mut self, record: &str) -> Result<String, String> {
        if record.len() > 1024 * 1024 {
            return Err(fail("round record too large"));
        }
        let value: Value = serde_json::from_str(record).map_err(|e| js_err("invalid round record", e))?;
        if value["v"] != 1 {
            return Err(fail("unknown round record version"));
        }
        self.require_policy()?;
        self.cache.clear();
        if value["stage"] == "signed" {
            self.state = SignerState::Signed;
            self.saved = Some(json!({ "v": 1, "stage": "signed" }));
            return Ok("signed".into());
        }
        let session = value["session"].as_str().ok_or_else(|| fail("round record has no session"))?;
        if value["member"].as_u64() != Some(self.member as u64) {
            return Err(fail("round record is for another member"));
        }
        let (_, round) = self.parse_session(session)?;
        let key = round
            .policy()
            .signer_secret(round.quorum(), self.member, &self.key)
            .ok_or_else(|| fail("this member is not in the quorum"))?;
        let secrets = value["secrets"].as_array().filter(|a| a.len() == 3).ok_or_else(|| fail("round record secrets"))?;
        let secret = |i: usize| -> Result<PrivateKey, String> {
            let key = parse_key_hex("round secret", secrets[i].as_str().ok_or_else(|| fail("round record secrets"))?)?;
            if key == PrivateKey::default() {
                return Err(fail("round secret must not be zero"));
            }
            Ok(key)
        };
        let round_secrets = super::round::RoundSecrets { sender_offset: secret(0)?, script_nonce: secret(1)?, metadata_nonce: secret(2)? };
        let committed = round
            .restore_committed(self.member, key, round_secrets, reveal_from_json(&value["reveal"])?, commitment_from_json(&value["commitment"])?)
            .ok_or_else(|| fail("round record does not match this signer"))?;
        let threshold = self.require_policy()?.threshold();
        let Some(commitments_json) = value["commitments"].as_str() else {
            self.state = SignerState::Committed(committed);
            self.saved = Some(value);
            return Ok("committed".into());
        };
        let commitments = parse_exact(commitments_json, threshold, "commitments", commitment_from_json)?;
        let revealed = committed.reveal(commitments).ok_or_else(|| fail("round record commitments rejected"))?;
        let approval = &value["approval"];
        if approval.is_null() {
            self.state = SignerState::Revealed(revealed);
            self.saved = Some(value);
            return Ok("revealed".into());
        }
        let proposal_json = approval["proposal"].as_str().ok_or_else(|| fail("round record approval"))?;
        let proposal: Transaction = serde_json::from_str(proposal_json).map_err(|e| js_err("invalid proposal", e))?;
        let receipt = optional_receipt(approval["receipt"].as_str().ok_or_else(|| fail("round record approval"))?)?;
        let reveals = parse_exact(approval["reveals"].as_str().ok_or_else(|| fail("round record approval"))?, threshold, "reveals", reveal_from_json)?;
        let gate = check_sig_from_json(&approval["gate"])?;
        let input_mask = self.input_mask.clone().ok_or_else(|| fail("input mask not imported"))?;
        let approved = revealed
            .restore_approved(&reveals, &proposal, &input_mask, receipt.as_ref(), gate)
            .ok_or_else(|| fail("round record approval rejected"))?;
        self.state = SignerState::Approved(approved);
        self.saved = Some(value);
        Ok("approved".into())
    }
}

/// Coordinator-side state: holds one-time mask nonces and assembles the final transaction.
#[wasm_bindgen]
pub struct WasmVaultAssembler {
    policy: VaultPolicy,
    round: VaultRound,
    nonces: Option<MaskNonces>,
    input_mask: Option<PrivateKey>,
    cache: ReplayCache,
}

#[wasm_bindgen]
impl WasmVaultAssembler {
    /// Creates a sweep session and binds the one-time mask nonces inside this object.
    #[wasm_bindgen(constructor)]
    pub fn new(
        policy_record: &str,
        quorum_json: &str,
        attempt_hex: &str,
        input_json: &str,
        recipient: &str,
        amount_micro: u64,
        fee_micro: u64,
    ) -> Result<WasmVaultAssembler, String> {
        Self::build(policy_record, quorum_json, attempt_hex, input_json, recipient, amount_micro, fee_micro, 0)
    }

    /// Like the constructor, but spends only part of the deposit: `amount_micro` goes to the
    /// recipient and `change_micro` returns to the vault as a new deposit. The deposit's value must
    /// be exactly amount + fee + change (the input mask commitment check enforces it).
    #[wasm_bindgen(js_name = withChange)]
    pub fn with_change(
        policy_record: &str,
        quorum_json: &str,
        attempt_hex: &str,
        input_json: &str,
        recipient: &str,
        amount_micro: u64,
        fee_micro: u64,
        change_micro: u64,
    ) -> Result<WasmVaultAssembler, String> {
        Self::build(policy_record, quorum_json, attempt_hex, input_json, recipient, amount_micro, fee_micro, change_micro)
    }
}

impl WasmVaultAssembler {
    fn build(
        policy_record: &str,
        quorum_json: &str,
        attempt_hex: &str,
        input_json: &str,
        recipient: &str,
        amount_micro: u64,
        fee_micro: u64,
        change_micro: u64,
    ) -> Result<WasmVaultAssembler, String> {
        let policy = parse_policy_record(policy_record)?;
        let quorum_value: Value =
            serde_json::from_str(quorum_json).map_err(|e| js_err("invalid quorum", e))?;
        let quorum = parse_quorum(
            quorum_value
                .as_array()
                .ok_or_else(|| fail("quorum must be an array"))?,
        )?;
        let attempt = parse_fixed_hex("attempt", attempt_hex)?;
        let input: TransactionOutput =
            serde_json::from_str(input_json).map_err(|e| js_err("invalid input", e))?;
        let recipient = TariAddress::from_base58(recipient)
            .map_err(|e| js_err("invalid recipient", e))?;
        let (nonces, change) = if change_micro > 0 {
            let nonces = MaskNonces::fresh_with_change();
            let mask = match policy.audit() {
                // Built for the audit key: the mask is derived from the change offset and the key.
                Some(_) => nonces
                    .change_offset()
                    .and_then(|offset| policy.audit_mask_for_offset(offset))
                    .ok_or_else(|| fail("could not derive the change mask"))?,
                None => PrivateKey::random(&mut rand::rng()),
            };
            (nonces, Some(ChangeTerms { amount: change_micro, mask }))
        } else {
            (MaskNonces::fresh(), None)
        };
        let masks = nonces.commitments();
        let round = VaultRound::new_with_change(
            policy.clone(),
            quorum,
            attempt,
            input,
            recipient,
            amount_micro,
            fee_micro,
            change,
            masks,
        )
        .ok_or_else(|| fail("invalid sweep session"))?;
        Ok(WasmVaultAssembler {
            policy,
            round,
            nonces: Some(nonces),
            input_mask: None,
            cache: ReplayCache::new(),
        })
    }

}

#[wasm_bindgen]
impl WasmVaultAssembler {
    /// Rebuilds an assembler for an existing session from its exported secret nonces, so that any
    /// holder of the group's secrets can finish a sweep whose proposer has gone offline. The
    /// nonces must open the mask commitments in the session or the call fails.
    #[wasm_bindgen(js_name = restore)]
    pub fn restore(
        policy_record: &str,
        session_json: &str,
        nonces_json: &str,
    ) -> Result<WasmVaultAssembler, String> {
        if session_json.len() > 256 * 1024 || nonces_json.len() > 4 * 1024 {
            return Err(fail("restore input too large"));
        }
        let policy = parse_policy_record(policy_record)?;
        let session: Value =
            serde_json::from_str(session_json).map_err(|e| js_err("invalid session", e))?;
        let fields = session_fields(&session)?;
        let round = build_round(&policy, &fields)?;
        let parts: Vec<String> = serde_json::from_str(nonces_json)
            .map_err(|e| js_err("invalid nonces", e))?;
        let nonces = MaskNonces::from_hex(&parts).ok_or_else(|| fail("invalid nonces"))?;
        if nonces.commitments() != *round.masks() || nonces.change_offset().is_some() != round.change().is_some() {
            return Err(fail("nonces do not match the session"));
        }
        Ok(WasmVaultAssembler {
            policy,
            round,
            nonces: Some(nonces),
            input_mask: None,
            cache: ReplayCache::new(),
        })
    }

    /// The secret mask nonces for `restore`. Treat as a group secret (see `MaskNonces::to_hex`).
    #[wasm_bindgen(js_name = exportNonces)]
    pub fn export_nonces(&self) -> Result<String, String> {
        let nonces = self
            .nonces
            .as_ref()
            .ok_or_else(|| fail("assembler already finalized"))?;
        serde_json::to_string(&nonces.to_hex()).map_err(|e| js_err("nonces", e))
    }

    /// Declares that this payment goes ahead without the recipient wallet's receipt. Must be called
    /// before `sessionJson` is shared; it is part of the session id.
    #[wasm_bindgen(js_name = waiveReceipt)]
    pub fn waive_receipt(&mut self) {
        self.round = self.round.clone().with_receipt_waived();
    }

    /// Session JSON for the signers. Includes only public mask commitments (and, for a sweep with
    /// change, the change amount and mask, which every member of the group needs).
    #[wasm_bindgen(js_name = sessionJson)]
    pub fn session_json(&self) -> Result<String, String> {
        let mut session = json!({
            "kind": "outruna-tari-vault-session-v1",
            "network": self.policy.network().as_key_str(),
            "policyIdHex": self.policy.id().to_hex(),
            "quorum": self.round.quorum(),
            "attemptHex": self.round.attempt().to_hex(),
            "input": serde_json::to_value(self.round.input()).map_err(|e| js_err("input", e))?,
            "recipient": self.round.recipient().to_base58(),
            "amountMicro": self.round.amount().to_string(),
            "feeMicro": self.round.fee().to_string(),
            "maskInputHex": self.round.masks().input.to_hex(),
            "maskOutputHex": self.round.masks().output.to_hex(),
        });
        if let Some(change) = self.round.change() {
            session["changeMicro"] = json!(change.amount.to_string());
            session["changeMaskHex"] = json!(change.mask.to_hex());
        }
        if self.round.receipt_waived() {
            session["receiptWaived"] = json!(true);
        }
        Ok(session.to_string())
    }

    /// The new vault deposit created by a finished sweep's change output, as
    /// `{outputJson, inputMaskHex, valueMicro}`, or nothing if the sweep had no change. The output
    /// is verified to be locked to this policy and to open to the session's change terms.
    #[wasm_bindgen(js_name = changeDeposit)]
    pub fn change_deposit(&self, transaction_json: &str) -> Result<Option<String>, String> {
        let Some(change) = self.round.change() else {
            return Ok(None);
        };
        let tx: Transaction = serde_json::from_str(transaction_json).map_err(|e| js_err("transaction", e))?;
        let (_, output) = self
            .round
            .split_outputs(&tx)
            .ok_or_else(|| fail("transaction outputs do not match the session"))?;
        let output = output.ok_or_else(|| fail("transaction has no change output"))?;
        use tari_common_types::types::CommitmentFactory;
        use tari_crypto::commitment::HomomorphicCommitmentFactory;
        if output.commitment
            != CompressedCommitment::from_commitment(CommitmentFactory::default().commit_value(&change.mask, change.amount))
            || !self.policy.matches_output(output)
        {
            return Err(fail("change output does not match the session"));
        }
        Ok(Some(
            json!({
                "outputJson": serde_json::to_string(output).map_err(|e| js_err("output", e))?,
                "inputMaskHex": change.mask.to_hex(),
                "valueMicro": change.amount.to_string(),
            })
            .to_string(),
        ))
    }

    /// Names the members whose partial signature does not verify, as a JSON array of policy member
    /// indexes (empty when all verify). Fails if the round itself does not verify. Public data only;
    /// it does not use or consume the one-time nonces, so it is safe to call after a failed `finalize`.
    #[wasm_bindgen(js_name = badPartials)]
    pub fn bad_partials(
        &self,
        proposal_json: &str,
        receipt_json: &str,
        gates_json: &str,
        partials_json: &str,
        reveals_json: &str,
        commitments_json: &str,
    ) -> Result<String, String> {
        let proposal: Transaction = serde_json::from_str(proposal_json).map_err(|e| js_err("invalid proposal", e))?;
        let receipt = optional_receipt(receipt_json)?;
        let gates = parse_exact(gates_json, self.policy.threshold(), "gates", check_sig_from_json)?;
        let partials = parse_exact(partials_json, self.policy.threshold(), "partials", partial_from_json)?;
        let reveals = parse_exact(reveals_json, self.policy.threshold(), "reveals", reveal_from_json)?;
        let commitments = parse_exact(commitments_json, self.policy.threshold(), "commitments", commitment_from_json)?;
        let input_mask = self.input_mask.as_ref().ok_or_else(|| fail("input mask not imported"))?;
        let bad = self
            .round
            .bad_partials(&commitments, &reveals, &proposal, input_mask, receipt.as_ref(), &gates, &partials)
            .ok_or_else(|| fail("the round does not verify, so no partial can be blamed"))?;
        Ok(serde_json::to_string(&bad).map_err(|e| js_err("blame", e))?)
    }

    /// Gives the assembler the vault's audit secret. `finalize` re-runs the same review as a signer,
    /// including the audit check on change, so it needs the secret for an audit policy.
    #[wasm_bindgen(js_name = setAuditSecret)]
    pub fn set_audit_secret(&mut self, secret_hex: &str) -> Result<(), String> {
        let secret = parse_key_hex("audit secret", secret_hex)?;
        match self.policy.audit() {
            Some(audit) if *audit == CompressedPublicKey::from_secret_key(&secret) && secret != PrivateKey::default() => {}
            _ => return Err(fail("audit secret does not match the policy")),
        }
        self.round = self.round.clone().with_audit_secret(Some(secret));
        Ok(())
    }

    /// Imports the vault input commitment mask. Stays inside this object.
    #[wasm_bindgen(js_name = importInputMask)]
    pub fn import_input_mask(&mut self, mask_hex: &str) -> Result<(), String> {
        let mask = parse_key_hex("input mask", mask_hex)?;
        if mask == PrivateKey::default() {
            return Err(fail("input mask must not be zero"));
        }
        self.input_mask = Some(mask);
        Ok(())
    }

    /// The payment output of a proposal (the one the recipient must confirm), as output JSON.
    /// With change the output order is by commitment, so callers must not assume an index.
    #[wasm_bindgen(js_name = recipientOutput)]
    pub fn recipient_output(&self, proposal_json: &str) -> Result<String, String> {
        let proposal: Transaction = serde_json::from_str(proposal_json).map_err(|e| js_err("invalid proposal", e))?;
        let (output, _) = self
            .round
            .split_outputs(&proposal)
            .ok_or_else(|| fail("proposal outputs do not match the session"))?;
        serde_json::to_string(output).map_err(|e| js_err("output", e))
    }

    /// Builds the proposed sweep from both reveals.
    #[wasm_bindgen]
    pub fn propose(&self, reveals_json: &str, commitments_json: &str) -> Result<String, String> {
        let reveals = parse_exact(reveals_json, self.policy.threshold(), "reveals", reveal_from_json)?;
        let commitments = parse_exact(commitments_json, self.policy.threshold(), "commitments", commitment_from_json)?;
        let input_mask = self
            .input_mask
            .as_ref()
            .ok_or_else(|| fail("input mask not imported"))?;
        let change_offset = self.nonces.as_ref().and_then(|nonces| nonces.change_offset());
        let proposal = self
            .round
            .propose_with_change(&commitments, &reveals, input_mask, change_offset)
            .ok_or_else(|| fail("propose rejected"))?;
        Ok(serde_json::to_string(&proposal).map_err(|e| js_err("proposal", e))?)
    }

    #[wasm_bindgen(js_name = validateFinal)]
    pub fn validate_final(record: &str, transaction: &str, height: u64) -> Result<(), String> {
        let policy = parse_policy_record(record)?;
        let tx: Transaction = serde_json::from_str(transaction).map_err(|e| js_err("transaction", e))?;
        let [input] = tx.body.inputs().as_slice() else {
            return Err(fail("expected one vault input"));
        };
        let vault_script = policy.script().ok();
        let vault_outputs = tx.body.outputs().iter().filter(|o| Some(&o.script) == vault_script.as_ref()).count();
        // One payment output, plus at most one change output locked back to the vault.
        if !(1..=2).contains(&tx.body.outputs().len())
            || vault_outputs != tx.body.outputs().len() - 1
            || tx.body.kernels().len() != 1
            || input.script().ok() != vault_script.as_ref()
        {
            return Err(fail("invalid vault sweep"));
        }
        VaultRound::validate(&policy, &tx, height).ok_or_else(|| fail("invalid final transaction"))
    }

    /// Verifies partials and assembles a validated transaction. Consumes the mask nonces.
    #[wasm_bindgen]
    pub fn finalize(
        &mut self,
        proposal_json: &str,
        receipt_json: &str,
        gates_json: &str,
        partials_json: &str,
        reveals_json: &str,
        commitments_json: &str,
        height: u64,
    ) -> Result<String, String> {
        let request = json!([
            proposal_json, receipt_json, gates_json, partials_json, reveals_json, commitments_json, height
        ])
        .to_string();
        let hash = request_hash(request.as_bytes());
        if let Some(response) = self.cache.get(&hash) {
            return Ok(response.clone());
        }
        // The mask nonces are consumed only on success. A failed finalize publishes no signature,
        // so the coordinator can retry after replacing a bad partial instead of losing the session.
        if self.nonces.is_none() {
            return Err(fail("assembler already finalized"));
        }
        let result = (|| -> Result<String, String> {
            let proposal: Transaction = serde_json::from_str(proposal_json)
                .map_err(|e| js_err("invalid proposal", e))?;
            let receipt = optional_receipt(receipt_json)?;
            let gates = parse_exact(gates_json, self.policy.threshold(), "gates", check_sig_from_json)?;
            let partials = parse_exact(partials_json, self.policy.threshold(), "partials", partial_from_json)?;
            let reveals = parse_exact(reveals_json, self.policy.threshold(), "reveals", reveal_from_json)?;
            let commitments = parse_exact(commitments_json, self.policy.threshold(), "commitments", commitment_from_json)?;
            let input_mask = self
                .input_mask
                .as_ref()
                .ok_or_else(|| fail("input mask not imported"))?;
            let tx = self
                .round
                .finalize_optional(
                    &commitments,
                    &reveals,
                    proposal,
                    input_mask,
                    receipt.as_ref(),
                    &gates,
                    &partials,
                    self.nonces.as_ref().ok_or_else(|| fail("assembler already finalized"))?,
                    height,
                )
                .ok_or_else(|| fail("finalize rejected"))?;
            Ok(serde_json::to_string(&tx).map_err(|e| js_err("transaction", e))?)
        })();
        match result {
            Ok(response) => {
                self.nonces = None;
                self.cache.insert(hash, response.clone());
                Ok(response)
            }
            Err(err) => Err(err),
        }
    }

    /// Independently recomputes the session id from reviewed proposal bytes.
    #[wasm_bindgen(js_name = reviewSessionId)]
    pub fn review_session_id(
        &self,
        proposal_json: &str,
        input_mask_hex: &str,
    ) -> Result<String, String> {
        let proposal: Transaction = serde_json::from_str(proposal_json)
            .map_err(|e| js_err("invalid proposal", e))?;
        let input_mask = parse_key_hex("input mask", input_mask_hex)?;
        let review = self
            .round
            .review(&proposal, &input_mask)
            .ok_or_else(|| fail("review rejected"))?;
        Ok(review.session_id().to_hex())
    }
}

#[cfg(test)]
#[path = "wasm/tests.rs"]
mod tests;
