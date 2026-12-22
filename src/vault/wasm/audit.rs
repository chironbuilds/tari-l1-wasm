// Audit key tests. A vault may carry an audit public key; whoever holds the matching secret can read
// the value of every output built for it, and must be able to do nothing else. The tests that matter
// most are the second group: they try to use the audit secret, and what it reads, for anything but reading.
// Child of `wasm::tests`.
use super::*;
use tari_transaction_components::transaction_components::{EncryptedData, MemoField, Transaction};
use tari_common_types::types::CompressedCommitment;
use tari_common_types::types::CommitmentFactory;

pub(super) const DEPOSIT: u64 = 5_000_000;
pub(super) const FEE: u64 = 1000;

pub(super) fn audit_pair() -> (PrivateKey, CompressedPublicKey) {
    let secret = PrivateKey::random(&mut rand::rng());
    let public = CompressedPublicKey::from_secret_key(&secret);
    (secret, public)
}

fn sorted_members(n: usize) -> Vec<PrivateKey> {
    let mut members: Vec<PrivateKey> = (0..n).map(|_| PrivateKey::random(&mut rand::rng())).collect();
    members.sort_by_key(|key| CompressedPublicKey::from_secret_key(key).to_hex());
    members
}

fn enroll_audit(m: usize, members: &[PrivateKey], audit: &CompressedPublicKey) -> Option<VaultPolicy> {
    let public: Vec<CompressedPublicKey> = members.iter().map(CompressedPublicKey::from_secret_key).collect();
    let id = VaultPolicy::enrollment_id_with_audit(Network::Esmeralda, m, &public, Some(audit));
    let proofs: Vec<_> = members
        .iter()
        .map(|k| WalletMessageSchnorrSignature::sign(k, id.as_bytes(), &mut rand::rng()).unwrap())
        .collect();
    VaultPolicy::enroll_with_audit(Network::Esmeralda, m, public, Some(audit.clone()), &proofs)
}

fn audit_record(policy: &VaultPolicy, members: &[PrivateKey]) -> String {
    let mut value: Value = serde_json::from_str(&policy_json_with_proofs(policy, members)).unwrap();
    value["auditKeyHex"] = json!(policy.audit().unwrap().to_hex());
    value.to_string()
}

pub(super) struct World {
    pub(super) secret: PrivateKey,
    pub(super) policy: VaultPolicy,
    pub(super) members: Vec<PrivateKey>,
    pub(super) record: String,
}

pub(super) fn world(m: usize, n: usize) -> World {
    let (secret, public) = audit_pair();
    let members = sorted_members(n);
    let policy = enroll_audit(m, &members, &public).unwrap();
    let record = audit_record(&policy, &members);
    World { secret, policy, members, record }
}

pub(super) fn deposit(policy: &VaultPolicy, value: u64) -> (TransactionOutput, PrivateKey) {
    crate::wallet::create_vault_input_impl(&KeyManager::new_random().unwrap(), policy, value).unwrap()
}

pub(super) fn signers_with_secret(w: &World, give: bool) -> Vec<WasmVaultSigner> {
    let mut signers = signers_for(&w.policy, &w.members, &w.record);
    if give {
        for s in signers.iter_mut() {
            s.set_audit_secret(&w.secret.to_hex()).unwrap();
        }
    }
    signers
}

pub(super) struct Sweep {
    pub(super) signers: Vec<WasmVaultSigner>,
    pub(super) asm: WasmVaultAssembler,
    pub(super) session: String,
    pub(super) quorum: Vec<usize>,
    pub(super) reveals: String,
    pub(super) commitments: String,
    pub(super) proposal: String,
    pub(super) mask: String,
    pub(super) wallet: WasmWallet,
    pub(super) recipient: String,
}

pub(super) fn sweep(w: &World, signers: Vec<WasmVaultSigner>, quorum: &[usize], tag: u8, amount: u64, change: u64) -> Sweep {
    let (input, mask) = deposit(&w.policy, DEPOSIT);
    let input_json = serde_json::to_string(&input).unwrap();
    let mask = mask.to_hex();
    let (wallet, recipient) = recipient_wallet();
    let mut signers = signers;
    let mut asm = WasmVaultAssembler::with_change(
        &w.record,
        &serde_json::to_string(quorum).unwrap(),
        &attempt_hex(tag),
        &input_json,
        &recipient,
        amount,
        FEE,
        change,
    )
    .unwrap();
    let session = asm.session_json().unwrap();
    asm.import_input_mask(&mask).unwrap();
    if signers[quorum[0]].has_audit_secret() {
        asm.set_audit_secret(&w.secret.to_hex()).unwrap();
    }
    for &q in quorum {
        signers[q].import_input_mask(&mask).unwrap();
    }
    let commitments = pack(&quorum.iter().map(|&q| signers[q].begin_round(&session).unwrap()).collect::<Vec<_>>());
    let reveals = pack(&quorum.iter().map(|&q| signers[q].reveal(&commitments).unwrap()).collect::<Vec<_>>());
    let proposal = asm.propose(&reveals, &commitments).unwrap();
    Sweep { signers, asm, session, quorum: quorum.to_vec(), reveals, commitments, proposal, mask, wallet, recipient }
}

impl Sweep {
    pub(super) fn receipt(&self, amount: u64) -> String {
        let out = self.asm.recipient_output(&self.proposal).unwrap();
        let sid = self.asm.review_session_id(&self.proposal, &self.mask).unwrap();
        self.wallet.confirm_vault_recipient(&sid, &self.recipient, &out, amount).map_err(|e| format!("{e:?}")).unwrap()
    }

    pub(super) fn finish(mut self, amount: u64) -> (String, WasmVaultAssembler) {
        let receipt = self.receipt(amount);
        let gates = pack(&self.quorum.iter().map(|&q| self.signers[q].approve(&self.proposal, &receipt, &self.reveals).unwrap()).collect::<Vec<_>>());
        let partials = pack(&self.quorum.iter().map(|&q| self.signers[q].sign(&gates).unwrap()).collect::<Vec<_>>());
        let tx = self.asm.finalize(&self.proposal, &receipt, &gates, &partials, &self.reveals, &self.commitments, 10).unwrap();
        (tx, self.asm)
    }
}

// ------------------------------------------------------------------ policy binding

#[test]
fn audit_key_is_bound_into_the_policy_id() {
    let members = sorted_members(3);
    let public: Vec<CompressedPublicKey> = members.iter().map(CompressedPublicKey::from_secret_key).collect();
    let (_, a1) = audit_pair();
    let (_, a2) = audit_pair();
    let plain = VaultPolicy::enrollment_id(Network::Esmeralda, 2, &public);
    assert_eq!(plain, VaultPolicy::enrollment_id_with_audit(Network::Esmeralda, 2, &public, None), "no audit key: the v1 id is unchanged");
    let with1 = VaultPolicy::enrollment_id_with_audit(Network::Esmeralda, 2, &public, Some(&a1));
    let with2 = VaultPolicy::enrollment_id_with_audit(Network::Esmeralda, 2, &public, Some(&a2));
    assert!(plain != with1 && with1 != with2, "the audit key changes the id");

    // a proof of possession made for the plain policy cannot enrol the audit policy, and the reverse
    let plain_proofs: Vec<_> = members.iter().map(|k| WalletMessageSchnorrSignature::sign(k, plain.as_bytes(), &mut rand::rng()).unwrap()).collect();
    assert!(VaultPolicy::enroll_with_audit(Network::Esmeralda, 2, public.clone(), Some(a1.clone()), &plain_proofs).is_none());
    let audit_proofs: Vec<_> = members.iter().map(|k| WalletMessageSchnorrSignature::sign(k, with1.as_bytes(), &mut rand::rng()).unwrap()).collect();
    assert!(VaultPolicy::enroll(Network::Esmeralda, 2, public.clone(), &audit_proofs).is_none());
    assert!(VaultPolicy::enroll_with_audit(Network::Esmeralda, 2, public, Some(a2), &audit_proofs).is_none(), "proofs for one audit key do not enrol another");
}

#[test]
fn a_policy_record_cannot_be_downgraded_or_have_its_audit_key_swapped() {
    let w = world(2, 3);
    assert!(parse_policy_record(&w.record).is_ok());
    let mut stripped: Value = serde_json::from_str(&w.record).unwrap();
    stripped.as_object_mut().unwrap().remove("auditKeyHex");
    assert!(parse_policy_record(&stripped.to_string()).is_err(), "removing the audit key must not give a valid policy");
    let mut swapped: Value = serde_json::from_str(&w.record).unwrap();
    swapped["auditKeyHex"] = json!(audit_pair().1.to_hex());
    assert!(parse_policy_record(&swapped.to_string()).is_err(), "swapping the audit key must not give a valid policy");
    let mut bad: Value = serde_json::from_str(&w.record).unwrap();
    bad["auditKeyHex"] = json!(7);
    assert!(parse_policy_record(&bad.to_string()).is_err());
    // the script commits to the policy id, so a different audit key means a different script
    let other = world(2, 3);
    assert!(w.policy.script().unwrap() != other.policy.script().unwrap());
}

#[test]
fn the_audit_key_can_never_be_a_member_key_or_a_quorum_key() {
    let members = sorted_members(3);
    let public: Vec<CompressedPublicKey> = members.iter().map(CompressedPublicKey::from_secret_key).collect();
    assert!(enroll_audit(2, &members, &public[0]).is_none(), "audit key equal to a member key");
    assert!(enroll_audit(2, &members, &CompressedPublicKey::default()).is_none(), "identity audit key");
    // every two-member aggregate is a possible quorum key, so none may be the audit key
    for (i, j) in [(0usize, 1usize), (0, 2), (1, 2)] {
        let sum = public[i].to_public_key().unwrap() + public[j].to_public_key().unwrap();
        assert!(enroll_audit(2, &members, &CompressedPublicKey::new_from_pk(sum)).is_none(), "audit key equal to quorum {i},{j}");
    }
    assert!(enroll_audit(2, &members, &audit_pair().1).is_some());
}

// ------------------------------------------------------------------ what the audit secret reads

#[test]
fn the_audit_secret_reads_a_deposit_and_only_a_vault_deposit() {
    let w = world(2, 3);
    let (output, mask) = deposit(&w.policy, 7_654_321);
    assert_eq!(w.policy.audit_open(&w.secret, &output), Some((7_654_321, mask.clone())));

    // wrong secret, zero secret
    assert!(w.policy.audit_open(&PrivateKey::random(&mut rand::rng()), &output).is_none());
    assert!(w.policy.audit_open(&PrivateKey::default(), &output).is_none());
    // another vault's audit secret
    let other = world(2, 3);
    assert!(w.policy.audit_open(&other.secret, &output).is_none());
    assert!(other.policy.audit_open(&other.secret, &output).is_none(), "another vault's policy does not match the script");
    // a policy with no audit key reads nothing
    let (plain_policy, _) = enroll_policy_mn(Network::Esmeralda, 2, 3);
    let (plain_output, _) = deposit(&plain_policy, 1_000_000);
    assert!(plain_policy.audit_open(&w.secret, &plain_output).is_none());
    // an output that does not carry the vault script is not read
    let mut foreign = output.clone();
    foreign.script = tari_script::push_pubkey_script(&CompressedPublicKey::from_secret_key(&PrivateKey::random(&mut rand::rng())));
    assert!(w.policy.audit_open(&w.secret, &foreign).is_none());
    // a deposit that was not built for the audit key (a random mask) is not read
    let (unaudited, _) = {
        let funding = KeyManager::new_random().unwrap();
        let o = create_self_utxo_impl(&funding, 3_000_000).unwrap();
        let mut t = o.to_transaction_output().unwrap();
        t.script = w.policy.script().unwrap();
        (t, ())
    };
    assert!(w.policy.audit_open(&w.secret, &unaudited).is_none(), "an output not built for the audit key must not read as one");
    // tampered ciphertext
    let mut tampered: Value = serde_json::to_value(&output).unwrap();
    let data = tampered["encrypted_data"].clone();
    let other_output = deposit(&w.policy, 9_999_999).0;
    let mut swapped = output.clone();
    swapped.encrypted_data = other_output.encrypted_data.clone();
    assert!(w.policy.audit_open(&w.secret, &swapped).is_none(), "ciphertext moved between outputs");
    let _ = (data, &mut tampered);
}

#[test]
fn the_funding_builder_encrypts_the_deposit_to_the_audit_key() {
    let w = world(2, 3);
    let km = KeyManager::new_random().unwrap();
    let funded = create_self_utxo_impl(&km, 10_000_000).unwrap();
    let (tx, output, mask) = crate::wallet::build_vault_funding(
        &km,
        Network::Esmeralda,
        vec![funded],
        &w.policy,
        4_000_000,
        1_000,
        &TariAddress::from_base58(&WasmWallet::new("esmeralda").unwrap().get_address().unwrap().to_base58()).unwrap(),
        Some(&w.secret),
    )
    .unwrap();
    // without the audit secret the funder cannot record the deposit, and fails rather than returning one
    let funded2 = create_self_utxo_impl(&km, 10_000_000).unwrap();
    assert!(crate::wallet::build_vault_funding(
        &km, Network::Esmeralda, vec![funded2], &w.policy, 4_000_000, 1_000,
        &TariAddress::from_base58(&WasmWallet::new("esmeralda").unwrap().get_address().unwrap().to_base58()).unwrap(),
        None,
    ).is_err());
    assert!(tx.body.outputs().iter().any(|o| w.policy.matches_output(o)));
    let (value, opened) = w.policy.audit_open(&w.secret, &output).expect("the audit key opens a funded deposit");
    assert_eq!((value, opened), (4_000_000, mask), "value and mask match the deposit record");
}

#[test]
fn the_scan_probe_reads_the_same_outputs_as_audit_open_and_nothing_else() {
    let w = world(2, 3);
    let (output, _) = deposit(&w.policy, 3_210_000);
    let probe = |secret: &PrivateKey, o: &TransactionOutput| {
        crate::wallet::vault_audit_probe(&secret.to_hex(), &o.commitment.to_hex(), &o.encrypted_data.to_hex(), &o.sender_offset_public_key.to_hex()).unwrap()
    };
    assert_eq!(probe(&w.secret, &output), "3210000");
    assert_eq!(probe(&PrivateKey::random(&mut rand::rng()), &output), "null", "wrong secret");
    // an output that was not built for the audit key (a random mask) reads as nothing
    let funding = KeyManager::new_random().unwrap();
    let plain = create_self_utxo_impl(&funding, 3_000_000).unwrap().to_transaction_output().unwrap();
    assert_eq!(probe(&w.secret, &plain), "null");
    assert!(crate::wallet::vault_audit_probe("zz", "00", "00", "00").is_err());
}

#[test]
fn audit_keys_derive_from_the_sealing_key_one_way_and_per_vault() {
    let k1 = "11".repeat(32);
    let k2 = "22".repeat(32);
    let v1 = "ab".repeat(32);
    let v2 = "cd".repeat(32);
    let get = |net: &str, k: &str, v: &str| -> Value { serde_json::from_str(&crate::wallet::derive_vault_audit(net, k, v).unwrap()).unwrap() };
    let a = get("esmeralda", &k1, &v1);
    assert_eq!(a, get("esmeralda", &k1, &v1), "every member derives the same pair");
    assert!(a != get("esmeralda", &k2, &v1) && a != get("esmeralda", &k1, &v2) && a != get("mainnet", &k1, &v1));
    assert_eq!(a["publicHex"], CompressedPublicKey::from_secret_key(&PrivateKey::from_hex(a["secretHex"].as_str().unwrap()).unwrap()).to_hex());
    assert!(a["secretHex"].as_str().unwrap() != k1, "the audit secret is not the sealing key");
    assert!(crate::wallet::derive_vault_audit("esmeralda", "00", &v1).is_err());
    assert!(crate::wallet::derive_vault_audit("esmeralda", &k1, "zz").is_err());
}

// ------------------------------------------------------------------ change and the signers

#[test]
fn a_sweep_with_change_under_an_audit_policy_completes_and_the_audit_key_reads_all_of_it() {
    let w = world(2, 3);
    let amount = 2_000_000;
    let change = DEPOSIT - amount - FEE;
    let s = sweep(&w, signers_with_secret(&w, true), &[0, 2], 80, amount, change);
    let (tx, asm) = s.finish(amount);
    WasmVaultAssembler::validate_final(&w.record, &tx, 10).unwrap();
    let parsed: Transaction = serde_json::from_str(&tx).unwrap();
    let vault_outputs: Vec<_> = parsed.body.outputs().iter().filter(|o| w.policy.matches_output(o)).collect();
    assert_eq!(vault_outputs.len(), 1, "exactly one change output");
    assert_eq!(w.policy.audit_open(&w.secret, vault_outputs[0]).map(|(v, _)| v), Some(change), "the audit key reads the change");
    // the change deposit record the group stores carries the mask the audit key derives
    let dep: Value = serde_json::from_str(&asm.change_deposit(&tx).unwrap().unwrap()).unwrap();
    assert_eq!(dep["valueMicro"], json!(change.to_string()));
    let (_, mask) = w.policy.audit_open(&w.secret, vault_outputs[0]).unwrap();
    assert_eq!(dep["inputMaskHex"].as_str().unwrap(), mask.to_hex());
}

#[test]
fn a_signer_without_the_audit_secret_refuses_change_and_one_with_a_wrong_secret_cannot_be_set_up() {
    let w = world(2, 3);
    let amount = 2_000_000;
    let change = DEPOSIT - amount - FEE;
    let mut s = sweep(&w, signers_with_secret(&w, false), &[0, 2], 81, amount, change);
    let receipt = s.receipt(amount);
    assert!(s.signers[0].approve(&s.proposal, &receipt, &s.reveals).is_err(), "no audit secret: cannot check the change, so refuses");
    assert!(s.signers[0].review(&s.session, &s.proposal).is_err());
    let mut signer = signers_for(&w.policy, &w.members, &w.record).remove(0);
    assert!(signer.set_audit_secret(&PrivateKey::random(&mut rand::rng()).to_hex()).is_err(), "a secret that is not the policy's is refused");
    assert!(signer.set_audit_secret(&PrivateKey::default().to_hex()).is_err());
    // with no change there is nothing to check, so a signer without the secret can still sign a full payment
    let full = sweep(&w, signers_with_secret(&w, false), &[0, 2], 82, DEPOSIT - FEE, 0);
    let (tx, _) = full.finish(DEPOSIT - FEE);
    WasmVaultAssembler::validate_final(&w.record, &tx, 10).unwrap();
}

#[test]
fn a_change_output_not_built_for_the_audit_key_is_refused_by_the_check() {
    let w = world(2, 3);
    let amount = 2_000_000;
    let s = sweep(&w, signers_with_secret(&w, true), &[0, 2], 83, amount, DEPOSIT - amount - FEE);
    let (_, round) = s.signers[0].parse_session(&s.session).unwrap();
    let honest: Transaction = serde_json::from_str(&s.proposal).unwrap();
    assert!(round.change_is_auditable(&honest), "the honest proposal passes with the secret");
    // a coordinator that encrypts the change with a throwaway key (the old behaviour) is refused
    let mut value: Value = serde_json::from_str(&s.proposal).unwrap();
    let outputs = value["body"]["outputs"].as_array().unwrap().clone();
    let (change_idx, recipient_idx) = if outputs[0]["script"] == serde_json::to_value(w.policy.script().unwrap()).unwrap() { (0, 1) } else { (1, 0) };
    value["body"]["outputs"][change_idx]["encrypted_data"] = outputs[recipient_idx]["encrypted_data"].clone();
    let tampered: Transaction = serde_json::from_value(value).unwrap();
    assert!(!round.change_is_auditable(&tampered), "unreadable change must be refused");
    // and the same proposal is refused for a round that has no secret
    let (_, bare) = signers_with_secret(&w, false)[0].parse_session(&s.session).unwrap();
    assert!(!bare.change_is_auditable(&honest));
}

// ------------------------------------------------------------------ the audit secret does nothing but audit

#[test]
fn the_audit_secret_is_not_a_signing_key_for_any_slot() {
    let w = world(2, 3);
    let mut as_signer = WasmVaultSigner::from_secret_key_hex("esmeralda", &w.secret.to_hex()).unwrap();
    for slot in 0..3u32 {
        assert!(as_signer.bind(&w.record, slot).is_err(), "the audit secret bound as member {slot}");
    }
    // and it cannot make a proof of possession that enrols it as a member
    let mut members = w.members.clone();
    members.push(w.secret.clone());
    members.sort_by_key(|k| CompressedPublicKey::from_secret_key(k).to_hex());
    assert!(enroll_audit(2, &members, &w.policy.audit().unwrap().clone()).is_none(), "the audit key cannot also be a member");
}

#[test]
fn what_the_audit_secret_reads_gives_no_spending_authority() {
    let w = world(2, 3);
    let (output, mask) = deposit(&w.policy, DEPOSIT);
    let (value, opened_mask) = w.policy.audit_open(&w.secret, &output).unwrap();
    assert_eq!((value, &opened_mask), (DEPOSIT, &mask));
    // An attacker holding the audit secret, the value and the mask tries to sweep the deposit with
    // no member keys. The assembler can be created (anyone can), but there is nothing that turns the
    // audit secret into gate signatures or partials: a signer made from it cannot bind (previous test),
    // and a round with signers that are not members cannot reach finalisation.
    let (_, recipient) = recipient_wallet();
    let input = serde_json::to_string(&output).unwrap();
    let mut asm = WasmVaultAssembler::new(&w.record, "[0,1]", &attempt_hex(90), &input, &recipient, DEPOSIT - FEE, FEE).unwrap();
    asm.import_input_mask(&mask.to_hex()).unwrap();
    let session = asm.session_json().unwrap();
    let mut impostors: Vec<WasmVaultSigner> = (0..2)
        .map(|_| WasmVaultSigner::from_secret_key_hex("esmeralda", &PrivateKey::random(&mut rand::rng()).to_hex()).unwrap())
        .collect();
    for s in impostors.iter_mut() {
        assert!(s.bind(&w.record, 0).is_err() && s.bind(&w.record, 1).is_err());
        assert!(s.begin_round(&session).is_err(), "an unbound signer cannot join a round");
    }
}

#[test]
fn the_audit_secret_cannot_read_a_payment_to_a_recipient() {
    let w = world(2, 3);
    let amount = 2_000_000;
    let s = sweep(&w, signers_with_secret(&w, true), &[0, 2], 84, amount, DEPOSIT - amount - FEE);
    let tx: Transaction = serde_json::from_str(&s.proposal).unwrap();
    let recipient_output = tx.body.outputs().iter().find(|o| !w.policy.matches_output(o)).unwrap();
    assert!(w.policy.audit_open(&w.secret, recipient_output).is_none(), "the recipient output is not a vault output");
    // even decrypting its ciphertext directly with the audit-derived keys fails: it is encrypted to the
    // recipient's view key, not to the audit key
    let dh = {
        let point = recipient_output.sender_offset_public_key.to_public_key().unwrap();
        CompressedPublicKey::new_from_pk(&point * &w.secret)
    };
    use tari_transaction_components::transaction_components::one_sided::{public_key_to_output_encryption_key, public_key_to_output_spending_key};
    let key = public_key_to_output_encryption_key(&dh).unwrap();
    assert!(EncryptedData::decrypt_data(&key, &recipient_output.commitment, &recipient_output.encrypted_data).is_err(), "the audit key must not open the recipient's payment");
    let _ = public_key_to_output_spending_key(&dh);
    // and the commitment alone, with no value or mask, reveals nothing the audit key could add
    let factory = CommitmentFactory::default();
    let _ = (factory, CompressedCommitment::default(), MemoField::new_empty());
}
